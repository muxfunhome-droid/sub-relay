import contextlib
import io
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import sub_relay


class UrlTests(unittest.TestCase):
    def test_accepts_https(self):
        url = "https://example.com/sub?token=secret"
        self.assertEqual(sub_relay.normalize_url(url), url)

    def test_rejects_http(self):
        with self.assertRaises(ValueError):
            sub_relay.normalize_url("http://example.com/sub")

    def test_rejects_embedded_credentials(self):
        with self.assertRaises(ValueError):
            sub_relay.normalize_url("https://user:pass@example.com/sub")

    def test_rejects_whitespace(self):
        with self.assertRaises(ValueError):
            sub_relay.normalize_url("https://example.com/sub token")

    def test_rejects_empty(self):
        with self.assertRaises(ValueError):
            sub_relay.normalize_url("   ")

    def test_fingerprint_is_stable_and_short(self):
        url = "https://example.com/sub"
        first = sub_relay.subscription_id(url)
        self.assertEqual(first, sub_relay.subscription_id(url))
        self.assertEqual(len(first), 12)
        int(first, 16)


class HtmlDetectionTests(unittest.TestCase):
    def test_detects_html(self):
        self.assertTrue(sub_relay.looks_like_html(b"<!DOCTYPE html><html>"))
        self.assertTrue(sub_relay.looks_like_html(b"\xef\xbb\xbf  <html>"))
        self.assertTrue(sub_relay.looks_like_html(b"<body>login</body>"))
        self.assertTrue(sub_relay.looks_like_html(b"<title>Sign in</title>"))
        self.assertFalse(sub_relay.looks_like_html(b"dmxlc3M6Ly8..."))


class RedactTests(unittest.TestCase):
    def test_removes_url_from_curl_errors(self):
        url = "https://example.com/sub?token=secret"
        text = f"curl: (6) Could not resolve host: {url}"
        self.assertNotIn("secret", sub_relay.redact(text, url))
        self.assertIn("<subscription-url>", sub_relay.redact(text, url))


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "subscriptions.json"

    def test_add_save_reload(self):
        cfg = sub_relay.Config(self.path)
        sub = cfg.add("https://example.com/sub?token=abc")
        cfg.touch(sub)

        self.assertTrue(self.path.exists())
        reloaded = sub_relay.Config(self.path)
        self.assertEqual(len(reloaded.subscriptions), 1)
        self.assertEqual(reloaded.subscriptions[0].id, sub.id)
        self.assertEqual(reloaded.subscriptions[0].url, sub.url)
        self.assertTrue(reloaded.subscriptions[0].last_used)

    def test_duplicate_url_returns_same_entry(self):
        cfg = sub_relay.Config(self.path)
        first = cfg.add("https://example.com/sub")
        second = cfg.add(" https://example.com/sub ")
        self.assertEqual(first.id, second.id)
        self.assertEqual(len(cfg.subscriptions), 1)

    def test_saved_file_is_private(self):
        cfg = sub_relay.Config(self.path)
        cfg.add("https://example.com/sub")
        cfg.save()
        mode = stat.S_IMODE(self.path.stat().st_mode)
        self.assertEqual(mode, 0o600)

    def test_resolve_by_prefix(self):
        cfg = sub_relay.Config(self.path)
        sub = cfg.add("https://example.com/sub")
        self.assertEqual(cfg.resolve(sub.id[:6]).id, sub.id)
        with self.assertRaises(sub_relay.UserError):
            cfg.resolve("zzzz")

    def test_resolve_rejects_short_prefix(self):
        cfg = sub_relay.Config(self.path)
        cfg.add("https://example.com/sub")
        with self.assertRaises(sub_relay.UserError):
            cfg.resolve("ab")

    def test_remove(self):
        cfg = sub_relay.Config(self.path)
        sub = cfg.add("https://example.com/sub")
        cfg.remove(sub.id)
        self.assertEqual(cfg.subscriptions, [])
        self.assertEqual(json.loads(self.path.read_text())["subscriptions"], [])

    def test_skips_invalid_entries_but_keeps_valid_ones(self):
        self.path.write_text(
            json.dumps(
                {
                    "version": 1,
                    "subscriptions": [
                        {"url": "http://insecure.example.com/sub"},
                        {"url": "https://good.example.com/sub"},
                    ],
                }
            )
        )
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            cfg = sub_relay.Config(self.path)
        self.assertEqual(len(cfg.subscriptions), 1)
        self.assertEqual(cfg.subscriptions[0].url, "https://good.example.com/sub")


class FetchTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.jar = Path(self.tmp.name) / "cookies.txt"
        self.jar.write_text("")

    @staticmethod
    def fake_curl(command, body=b"", code=200, ctype="text/plain; charset=utf-8", returncode=0, stderr=""):
        if body:
            Path(command[command.index("-o") + 1]).write_bytes(body)
        return subprocess.CompletedProcess(
            command,
            returncode,
            stdout=f"{code}\n{ctype}\n",
            stderr=stderr,
        )

    def test_accepts_base64_body_even_with_html_content_type(self):
        body = b"dmxlc3M6Ly8wMzgzNWJiZi05MmU4QGV4YW1wbGUuY29tOjQ0Mw=="
        with mock.patch.object(
            sub_relay.subprocess,
            "run",
            side_effect=lambda command, **kwargs: self.fake_curl(
                command, body=body, ctype="text/html; charset=utf-8"
            ),
        ):
            result = sub_relay.fetch_subscription(
                "https://example.com/sub", self.jar, "test-agent"
            )
        self.assertEqual(result.data, body)
        self.assertEqual(result.content_type, "text/html; charset=utf-8")

    def test_rejects_real_html_page(self):
        body = b"<!DOCTYPE html><html><body>login</body></html>"
        with mock.patch.object(
            sub_relay.subprocess,
            "run",
            side_effect=lambda command, **kwargs: self.fake_curl(command, body=body),
        ):
            with self.assertRaises(sub_relay.FetchError) as ctx:
                sub_relay.fetch_subscription(
                    "https://example.com/sub", self.jar, "test-agent"
                )
        self.assertEqual(ctx.exception.status, 502)
        self.assertIn("HTML page", str(ctx.exception))

    def test_retries_once_on_redirect_loop(self):
        body = b"dmxlc3M6Ly8..."
        calls = []

        def fake(command, **kwargs):
            calls.append(command)
            if len(calls) == 1:
                return self.fake_curl(
                    command,
                    code=307,
                    ctype="text/html",
                    returncode=47,
                    stderr="curl: (47) Maximum (10) redirects followed",
                )
            return self.fake_curl(command, body=body)

        with mock.patch.object(sub_relay.subprocess, "run", side_effect=fake):
            result = sub_relay.fetch_subscription(
                "https://example.com/sub", self.jar, "test-agent"
            )

        self.assertEqual(len(calls), 2)
        self.assertEqual(result.data, body)
        self.assertEqual(self.jar.read_text(), "")

    def test_empty_write_out_raises_clear_error(self):
        def fake(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, stdout="\n", stderr="")

        with mock.patch.object(sub_relay.subprocess, "run", side_effect=fake):
            with self.assertRaises(sub_relay.FetchError) as ctx:
                sub_relay.fetch_subscription(
                    "https://example.com/sub", self.jar, "test-agent"
                )
        self.assertIn("no status output", str(ctx.exception))


class CliTests(unittest.TestCase):
    def test_invalid_url_returns_error_instead_of_traceback(self):
        with tempfile.TemporaryDirectory() as tmp:
            stderr = io.StringIO()
            with mock.patch.dict(sub_relay.os.environ, {"XDG_CONFIG_HOME": tmp}):
                with contextlib.redirect_stderr(stderr):
                    code = sub_relay.main(["--url", "http://insecure.example/sub"])
        self.assertEqual(code, 1)
        self.assertIn("only https:// URLs are allowed", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
