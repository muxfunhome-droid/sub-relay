#!/usr/bin/env python3
"""Local HTTPS subscription relay.

Fetches a subscription URL with curl (cookies, redirects, timeouts) and serves
the result to a local client such as Hiddify or v2rayNG.

Saved subscriptions are stored in ~/.config/sub-relay/subscriptions.json.
Every subscription gets a short SHA-256 fingerprint (its "id"), so it can be
selected later with --sub instead of typing the URL again.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

APP_NAME = "sub-relay"
VERSION = "1.2.1"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8787
DEFAULT_TTL = 300
DEFAULT_USER_AGENT = f"{APP_NAME}/{VERSION}"
ENDPOINT = "/subscription"

MAX_BODY_BYTES = 20 * 1024 * 1024
CONNECT_TIMEOUT = 15
TOTAL_TIMEOUT = 60
CURL_TIMEOUT = TOTAL_TIMEOUT + 10
MIN_ID_PREFIX = 4


class UserError(Exception):
    """An error that should be shown to the user without a traceback."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def log(message: str) -> None:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{stamp}] {message}", flush=True)


def config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME", "").strip()
    base = Path(xdg).expanduser() if xdg else Path.home() / ".config"
    return base / APP_NAME


def normalize_url(raw: str) -> str:
    """Validate and normalize a subscription URL. Only HTTPS is allowed."""
    url = raw.strip()
    if not url:
        raise ValueError("URL is empty")
    if any(ch.isspace() for ch in url) or any(
        ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url
    ):
        raise ValueError("URL contains whitespace or control characters")
    try:
        parts = urlsplit(url)
    except ValueError as exc:
        raise ValueError(f"cannot parse URL: {exc}") from exc
    if parts.scheme.lower() != "https":
        raise ValueError("only https:// URLs are allowed")
    if not parts.hostname:
        raise ValueError("URL has no host")
    if parts.username is not None or parts.password is not None:
        raise ValueError("credentials embedded in the URL are not supported")
    return url


def subscription_id(url: str) -> str:
    """Stable short fingerprint used to identify a saved subscription."""
    return hashlib.sha256(url.encode("utf-8")).hexdigest()[:12]


def display_host(url: str) -> str:
    try:
        return urlsplit(url).netloc or "?"
    except ValueError:
        return "?"


def sanitize_header_value(value: str, limit: int = 200) -> str:
    cleaned = "".join(ch for ch in value if ch not in "\r\n\0").strip()
    return cleaned[:limit]


def looks_like_html(data: bytes) -> bool:
    head = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    return (
        head.startswith(b"<!doctype html")
        or head.startswith(b"<html")
        or head.startswith(b"<head")
        or head.startswith(b"<body")
        or head.startswith(b"<title")
    )


@dataclass
class Subscription:
    id: str
    url: str
    added: str
    last_used: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "url": self.url,
            "added": self.added,
            "last_used": self.last_used,
        }


class Config:
    """JSON-backed list of saved subscriptions."""

    def __init__(self, path: Path):
        self.path = path
        self.subscriptions: list[Subscription] = []
        self._load()

    def _load(self) -> None:
        if not self.path.exists():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise UserError(f"cannot read config {self.path}: {exc}") from exc

        if not isinstance(raw, dict):
            raise UserError(f"invalid config {self.path}: root must be an object")

        entries = raw.get("subscriptions", [])
        if not isinstance(entries, list):
            raise UserError(f"invalid config {self.path}: 'subscriptions' must be a list")

        seen: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            try:
                url = normalize_url(str(entry.get("url", "")))
            except ValueError as exc:
                print(
                    f"warning: skipping an invalid saved subscription in {self.path}: {exc}",
                    file=sys.stderr,
                )
                continue

            sid = subscription_id(url)
            if sid in seen:
                continue
            seen.add(sid)

            added = entry.get("added")
            last_used = entry.get("last_used")
            self.subscriptions.append(
                Subscription(
                    id=sid,
                    url=url,
                    added=added if isinstance(added, str) and added else utc_now(),
                    last_used=last_used if isinstance(last_used, str) else "",
                )
            )

    def save(self) -> None:
        payload = {
            "version": 1,
            "subscriptions": [sub.to_dict() for sub in self.subscriptions],
        }
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                dir=self.path.parent, prefix=".subscriptions-", text=True
            )
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(payload, handle, ensure_ascii=False, indent=2)
                    handle.write("\n")
                os.chmod(tmp_name, 0o600)
                os.replace(tmp_name, self.path)
            finally:
                try:
                    os.unlink(tmp_name)
                except FileNotFoundError:
                    pass
        except OSError as exc:
            raise UserError(f"cannot save config {self.path}: {exc}") from exc

    def add(self, url: str) -> Subscription:
        """Add a subscription by URL, or return the existing entry for the
        same URL. URLs are always stored canonical, so a duplicate is found by
        its fingerprint and returned unchanged."""
        normalized = normalize_url(url)
        sid = subscription_id(normalized)
        for sub in self.subscriptions:
            if sub.id == sid:
                return sub
        sub = Subscription(id=sid, url=normalized, added=utc_now())
        self.subscriptions.append(sub)
        return sub

    def touch(self, sub: Subscription) -> None:
        sub.last_used = utc_now()
        self.save()

    def remove(self, sid: str) -> None:
        self.subscriptions = [s for s in self.subscriptions if s.id != sid]
        self.save()

    def resolve(self, prefix: str) -> Subscription:
        prefix = prefix.strip().lower()
        if len(prefix) < MIN_ID_PREFIX:
            raise UserError(
                f"subscription id must be at least {MIN_ID_PREFIX} characters "
                "(run --list to see saved ids)"
            )
        matches = [s for s in self.subscriptions if s.id.startswith(prefix)]
        if not matches:
            raise UserError(f"no saved subscription matches id {prefix!r}")
        if len(matches) > 1:
            options = ", ".join(s.id for s in matches)
            raise UserError(f"id {prefix!r} is ambiguous; it matches {options}")
        return matches[0]


def print_table(subs: list[Subscription]) -> None:
    if not subs:
        print("No saved subscriptions.")
        return
    rows = [("ID", "HOST", "ADDED", "LAST USED")]
    for sub in subs:
        rows.append(
            (
                sub.id,
                display_host(sub.url),
                sub.added[:10],
                (sub.last_used or "never")[:10],
            )
        )

    widths = [max(len(row[i]) for row in rows) for i in range(4)]
    for row in rows:
        print("  ".join(cell.ljust(widths[i]) for i, cell in enumerate(row)).rstrip())


def prompt_for_url(cfg: Config) -> Subscription:
    while True:
        try:
            raw = input("Subscription URL (https://...): ")
        except EOFError as exc:
            raise UserError("no subscription URL provided") from exc
        try:
            return cfg.add(raw)
        except ValueError as exc:
            print(f"  {exc}. Try again.")


def select_subscription(cfg: Config, args: argparse.Namespace) -> Subscription:
    if args.url:
        try:
            sub = cfg.add(args.url)
        except ValueError as exc:
            raise UserError(str(exc)) from exc
        cfg.touch(sub)
        return sub

    if args.sub:
        sub = cfg.resolve(args.sub)
        cfg.touch(sub)
        return sub

    if not cfg.subscriptions:
        print("No saved subscriptions yet.")
        sub = prompt_for_url(cfg)
        cfg.touch(sub)
        return sub

    if len(cfg.subscriptions) == 1:
        sub = cfg.subscriptions[0]
        cfg.touch(sub)
        return sub

    ordered = sorted(
        cfg.subscriptions, key=lambda s: s.last_used or "", reverse=True
    )

    if not sys.stdin.isatty():
        listing = ", ".join(f"{s.id} ({display_host(s.url)})" for s in ordered)
        raise UserError(
            "several subscriptions are saved; choose one with --sub <ID>.\n"
            f"Saved: {listing}"
        )

    print("Saved subscriptions:")
    for index, sub in enumerate(ordered, 1):
        used = (sub.last_used or "never")[:10]
        print(f"  {index}) {sub.id}  {display_host(sub.url):<35} last used: {used}")
    print("  a) add a new subscription")

    while True:
        try:
            choice = input(
                f"Choose [1-{len(ordered)}], Enter = {ordered[0].id}, a = new, q = quit: "
            ).strip().lower()
        except EOFError as exc:
            raise UserError("no subscription selected") from exc

        if not choice:
            sub = ordered[0]
            break
        if choice in ("q", "quit"):
            raise SystemExit(0)
        if choice == "a":
            sub = prompt_for_url(cfg)
            break
        if choice.isdigit() and 1 <= int(choice) <= len(ordered):
            sub = ordered[int(choice) - 1]
            break
        print("  Please enter a number from the list, 'a', or 'q'.")

    cfg.touch(sub)
    return sub


def ensure_cookie_jar(directory: Path, sid: str) -> Path:
    jar = directory / f"cookies-{sid}.txt"
    try:
        jar.parent.mkdir(parents=True, exist_ok=True)
        jar.touch(mode=0o600, exist_ok=True)
        jar.chmod(0o600)
    except OSError as exc:
        raise UserError(f"cannot prepare cookie jar {jar}: {exc}") from exc
    return jar


class FetchError(Exception):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


@dataclass
class FetchResult:
    data: bytes
    content_type: str


def redact(text: str, url: str) -> str:
    if url:
        text = text.replace(url, "<subscription-url>")
    return text.strip()


def fetch_subscription(url: str, cookie_jar: Path, user_agent: str) -> FetchResult:
    with tempfile.TemporaryDirectory(prefix="sub-relay-") as tmp:
        body_path = Path(tmp) / "body"

        def run_curl() -> subprocess.CompletedProcess:
            command = [
                "curl",
                "-sS",
                "-L",
                "--max-redirs",
                "10",
                "--connect-timeout",
                str(CONNECT_TIMEOUT),
                "--max-time",
                str(TOTAL_TIMEOUT),
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--max-filesize",
                str(MAX_BODY_BYTES),
                "-A",
                user_agent,
                "-b",
                str(cookie_jar),
                "-c",
                str(cookie_jar),
                "-o",
                str(body_path),
                "-w",
                "%{http_code}\n%{content_type}\n",
                url,
            ]
            return subprocess.run(
                command,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=CURL_TIMEOUT,
            )

        try:
            result = run_curl()

            # Some providers use a cookie challenge: first response redirects
            # to the same URL and sets a cookie. If the stored cookie has gone
            # stale, curl can bounce until the redirect limit. Start fresh once.
            if result.returncode == 47:
                log("redirect loop detected, resetting cookies and retrying once")
                try:
                    cookie_jar.write_text("", encoding="utf-8")
                    cookie_jar.chmod(0o600)
                except OSError as exc:
                    log(f"could not reset cookie jar: {exc}")
                result = run_curl()
        except FileNotFoundError as exc:
            raise FetchError("curl is not installed or not in PATH", 500) from exc
        except subprocess.TimeoutExpired as exc:
            raise FetchError("subscription download timed out", 504) from exc

        if result.returncode == 63:
            raise FetchError("subscription is larger than the allowed limit")
        if result.returncode == 28:
            raise FetchError("subscription download timed out", 504)
        if result.returncode == 47:
            raise FetchError("provider redirect loop (too many redirects)")
        if result.returncode != 0:
            details = redact(result.stderr, url).splitlines()
            reason = details[0] if details else f"curl exit code {result.returncode}"
            raise FetchError(f"subscription download failed: {reason}")

        lines = [line.strip() for line in result.stdout.splitlines() if line.strip()]
        if not lines:
            raise FetchError("curl produced no status output (write-out failed)")
        status_code = lines[0]
        content_type = lines[1] if len(lines) > 1 else ""

        if status_code in ("401", "403", "404"):
            raise FetchError(
                f"provider returned HTTP {status_code}; "
                "the subscription URL or token may be expired"
            )
        if status_code != "200":
            raise FetchError(f"provider returned HTTP {status_code}")

        try:
            data = body_path.read_bytes()
        except FileNotFoundError:
            data = b""

        if not data:
            raise FetchError("provider returned an empty response")
        if len(data) > MAX_BODY_BYTES:
            raise FetchError("subscription is larger than the allowed limit")

        content_type = sanitize_header_value(content_type) or "text/plain; charset=utf-8"
        # Do not trust Content-Type alone: many panels serve valid base64
        # subscriptions as text/html. Reject only bodies that really look HTML.
        if looks_like_html(data):
            raise FetchError(
                "provider returned an HTML page instead of a subscription "
                "(expired token, login required, or request blocked?)"
            )

        return FetchResult(data=data, content_type=content_type)


class Relay:
    """Thread-safe fetcher with an in-memory TTL cache."""

    def __init__(self, sub: Subscription, cookie_jar: Path, ttl: int):
        self.sub = sub
        self.cookie_jar = cookie_jar
        self.ttl = ttl
        self._lock = threading.Lock()
        self._cache: tuple[float, bytes, str] | None = None

    def get(self, user_agent: str, force: bool = False) -> tuple[bytes, str]:
        with self._lock:
            if not force and self._cache is not None:
                expires_at, data, content_type = self._cache
                if time.monotonic() < expires_at:
                    log(f"cache hit {self.sub.id} ({len(data)} bytes)")
                    return data, content_type

            log(f"fetching {self.sub.id} ({display_host(self.sub.url)})")
            result = fetch_subscription(self.sub.url, self.cookie_jar, user_agent)
            log(f"fetched {len(result.data)} bytes ({result.content_type})")

            if self.ttl > 0:
                self._cache = (
                    time.monotonic() + self.ttl,
                    result.data,
                    result.content_type,
                )
            else:
                self._cache = None
            return result.data, result.content_type


class RelayHandler(BaseHTTPRequestHandler):
    server_version = f"{APP_NAME}/{VERSION}"
    sys_version = ""

    def version_string(self) -> str:
        return self.server_version

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        if parsed.path != ENDPOINT:
            self._send_text(404, f"Not found. Use {ENDPOINT}.\n")
            return

        query = parse_qs(parsed.query)
        refresh = query.get("refresh", ["0"])[0].lower() in ("1", "true", "yes")
        cache_headers = " ".join(
            filter(
                None,
                [
                    self.headers.get("Cache-Control", ""),
                    self.headers.get("Pragma", ""),
                ],
            )
        ).lower()
        force = refresh or "no-cache" in cache_headers

        incoming_ua = sanitize_header_value(self.headers.get("User-Agent", ""))
        user_agent = incoming_ua or self.server.default_user_agent

        try:
            data, content_type = self.server.relay.get(user_agent, force=force)
        except FetchError as exc:
            log(f"request failed: HTTP {exc.status}: {exc}")
            self._send_text(exc.status, f"{exc}\n")
            return
        except Exception as exc:  # keep the relay alive on unexpected bugs
            log(f"unexpected error: {exc!r}")
            self._send_text(500, "internal relay error\n")
            return

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(data)
            self.wfile.flush()
        except OSError:
            log("client disconnected before the response was sent")

    def _send_text(self, status: int, text: str) -> None:
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
            self.wfile.flush()
        except OSError:
            pass

    def log_message(self, fmt: str, *args) -> None:
        log(f"{self.client_address[0]} {fmt % args}")


class RelayServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], relay: Relay, default_user_agent: str):
        super().__init__(address, RelayHandler)
        self.relay = relay
        self.default_user_agent = default_user_agent


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog=APP_NAME,
        description="Local relay for an HTTPS subscription.",
        epilog=(
            "Examples:\n"
            "  %(prog)s                      use a saved subscription (prompt once)\n"
            "  %(prog)s --url https://...    add/update a subscription and run\n"
            "  %(prog)s --list               show saved subscriptions and ids\n"
            "  %(prog)s --sub a1b2c3d4e5f6   run with a saved subscription\n"
            "  %(prog)s --forget a1b2c3d4    delete a saved subscription\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--url", metavar="URL", help="add/update a subscription URL and use it")
    action.add_argument("--sub", metavar="ID", help="use a saved subscription by its id prefix")
    action.add_argument("--list", dest="list_subs", action="store_true", help="list saved subscriptions")
    action.add_argument("--forget", metavar="ID", help="delete a saved subscription")

    parser.add_argument("--host", default=DEFAULT_HOST, help=f"listen address (default: {DEFAULT_HOST})")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"listen port (default: {DEFAULT_PORT})")
    parser.add_argument(
        "--ttl",
        type=int,
        default=DEFAULT_TTL,
        help=f"response cache in seconds, 0 disables it (default: {DEFAULT_TTL})",
    )
    parser.add_argument(
        "--user-agent",
        default=DEFAULT_USER_AGENT,
        help="fallback User-Agent when the client does not send one",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if not 1 <= args.port <= 65535:
        print("error: port must be between 1 and 65535", file=sys.stderr)
        return 1
    if args.ttl < 0:
        print("error: --ttl cannot be negative", file=sys.stderr)
        return 1

    directory = config_dir()
    config_path = directory / "subscriptions.json"

    try:
        cfg = Config(config_path)

        if args.list_subs:
            if not cfg.subscriptions:
                print("No saved subscriptions.")
            else:
                print_table(cfg.subscriptions)
                print(f"\nConfig: {config_path}")
            return 0

        if args.forget:
            sub = cfg.resolve(args.forget)
            cfg.remove(sub.id)
            jar = directory / f"cookies-{sub.id}.txt"
            try:
                jar.unlink()
            except FileNotFoundError:
                pass
            except OSError as exc:
                print(f"warning: could not remove {jar}: {exc}", file=sys.stderr)
            print(f"Forgot {sub.id} ({display_host(sub.url)}).")
            return 0

        sub = select_subscription(cfg, args)
        jar = ensure_cookie_jar(directory, sub.id)
    except UserError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    relay = Relay(sub, jar, args.ttl)
    try:
        server = RelayServer((args.host, args.port), relay, args.user_agent)
    except OSError as exc:
        print(f"error: cannot listen on {args.host}:{args.port}: {exc}", file=sys.stderr)
        if exc.errno == errno.EADDRINUSE:
            print("hint: another relay is probably already running:", file=sys.stderr)
            print(f"  ss -ltnp 'sport = :{args.port}'", file=sys.stderr)
            print("  pkill -f 'sub_relay.py'", file=sys.stderr)
            print(
                "if the process is suspended (Ctrl+Z, state T), use: kill -9 <PID>",
                file=sys.stderr,
            )
        return 1

    print()
    print(f"{APP_NAME} {VERSION}")
    print(f"Subscription: {sub.id} ({display_host(sub.url)})")
    print(f"Relay:        http://{args.host}:{args.port}{ENDPOINT}")
    print(f"Cache:        {args.ttl}s" + (" (disabled)" if args.ttl == 0 else ""))
    if args.host not in ("127.0.0.1", "::1", "localhost"):
        print(
            "warning: the relay has no authentication; anyone who can reach "
            f"{args.host}:{args.port} can download the subscription.",
            file=sys.stderr,
        )
    print("Press Ctrl+C to stop.")

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
