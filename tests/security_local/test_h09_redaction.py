"""H09: sensitive values are masked in error messages, logs and local diagnostics,
while a useful error code survives. Fake values only."""
import contextlib
import io
import json
import unittest

from raven.api import server
from raven.security.redaction import MASK, forget_secret, redact, redact_obj, register_secret

from _harness import LoopbackServerCase

FAKE = {
    "anthropic": "sk-ant-api03-" + "Hh7Kk2" * 7,
    "aws": "AKIA" + "ABCDEFGHIJKLMNOP",
    "jwt": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2lnbmF0dXJlLXZhbHVl",
    "pw": "Pa55-word-synthetic",
    "registered": "opaque-registered-value-9f8e7d",
}


class RedactUnit(unittest.TestCase):
    def setUp(self):
        register_secret(FAKE["registered"])

    def tearDown(self):
        forget_secret(FAKE["registered"])

    def _text(self):
        return (f"key={FAKE['anthropic']} again {FAKE['anthropic']} aws {FAKE['aws']} "
                f"Authorization: Bearer {FAKE['jwt']} password={FAKE['pw']} "
                f"x {FAKE['registered']}{FAKE['registered']} code=E_TIMEOUT")

    def test_flat_and_repeated_values_masked(self):
        out = redact(self._text())
        for v in FAKE.values():
            self.assertNotIn(v, out)
        self.assertIn(MASK, out)
        self.assertIn("code=E_TIMEOUT", out)

    def test_nested_structures_masked(self):
        obj = {"a": [self._text(), {"b": (self._text(),)}], "n": 5,
               "headers": {"x-api-key": FAKE["registered"]}}
        dumped = json.dumps(redact_obj(obj), default=str)
        for v in FAKE.values():
            self.assertNotIn(v, dumped)
        self.assertIn('"n": 5', dumped)

    def test_plain_text_untouched(self):
        s = "status 500 on /api/v7/terminal/status — نص عربي"
        self.assertEqual(redact(s), s)


class ServerOutputsMasked(LoopbackServerCase):
    def test_error_body_and_logs_masked_but_code_kept(self):
        register_secret(FAKE["registered"])
        out = io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                status, body = self.request(
                    "POST", "/api/v7/workspace/create",
                    {"name": "Acme " + FAKE["anthropic"], "allow_private": "false"})
                self.request("GET", "/api/v7/terminal/status?api_key=" + FAKE["registered"])
        finally:
            forget_secret(FAKE["registered"])
        self.assertEqual(status, 400)
        self.assertIn("error", body)
        self.assertNotIn(FAKE["anthropic"], json.dumps(body))
        logs = out.getvalue()
        self.assertNotIn(FAKE["registered"], logs)
        self.assertNotIn(server.SESSION_TOKEN, logs)

    def test_unhandled_exception_traceback_masked(self):
        import raven.api.server as srv
        out = io.StringIO()
        boom_secret = FAKE["anthropic"]

        def boom(*a, **k):
            raise RuntimeError(f"failed with {boom_secret}")
        saved = srv.api_terminal_status
        srv.api_terminal_status = boom
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                status, body = self.request("GET", "/api/v7/terminal/status")
        finally:
            srv.api_terminal_status = saved
        self.assertGreaterEqual(status, 500)
        self.assertNotIn(boom_secret, out.getvalue())
        self.assertNotIn(boom_secret, json.dumps(body) if not isinstance(body, bytes) else body.decode("utf-8", "replace"))


if __name__ == "__main__":
    unittest.main()
