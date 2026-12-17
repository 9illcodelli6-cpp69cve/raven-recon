"""H02: reading the page never grants a sensitive privilege.

The page token (window.RAVEN_TOKEN) is readable by anything that can load the page,
so on its own it must not unlock host execution, API-key storage or native model
selection. A trusted session comes only from the desktop window's private bridge,
lives in memory, expires, and is gone after a restart. Its value is never in the
page, in public JS, in URLs, in error messages or in logs.
"""
import contextlib
import io
import unittest

from raven.api import server
from raven.security.local_trust import LocalTrust, TRUSTED_SESSION_HEADER

from _harness import LoopbackServerCase

FAKE_KEY = "sk-ant-api03-" + "Q" * 40   # synthetic, never valid


class LocalTrustUnit(unittest.TestCase):
    def test_no_channel_no_session(self):
        t = LocalTrust()
        self.assertIsNone(t.issue())
        self.assertFalse(t.verify("anything"))

    def test_missing_wrong_and_expired_are_rejected(self):
        now = [1000.0]
        t = LocalTrust(ttl_s=60, clock=lambda: now[0])
        t.register_channel()
        v = t.issue()
        self.assertTrue(t.verify(v))
        for bad in (None, "", "x" * len(v), v + "x", v.upper() if v != v.upper() else v + "1"):
            self.assertFalse(t.verify(bad), bad)
        now[0] += 61
        self.assertFalse(t.verify(v))

    def test_value_from_previous_process_is_rejected(self):
        old = LocalTrust()
        old.register_channel()
        v = old.issue()
        fresh = LocalTrust()   # a restart: new process, empty memory
        fresh.register_channel()
        self.assertFalse(fresh.verify(v))

    def test_unregister_revokes(self):
        t = LocalTrust()
        t.register_channel()
        v = t.issue()
        t.unregister_channel()
        self.assertFalse(t.verify(v))
        self.assertIsNone(t.issue())


class PageAloneGrantsNothing(LoopbackServerCase):
    def setUp(self):
        server.LOCAL_TRUST.unregister_channel()

    def tearDown(self):
        server.LOCAL_TRUST.unregister_channel()

    def test_key_save_refused_with_page_token_only(self):
        status, body = self.request("POST", "/api/v7/claude/key", {"api_key": FAKE_KEY})
        self.assertEqual(status, 403)
        self.assertEqual(body["code"], "trusted_session_required")
        self.assertNotIn(FAKE_KEY, str(body))

    def test_native_select_refused_with_page_token_only(self):
        status, body = self.request("POST", "/api/v7/native/select", {"model_id": "m1"})
        self.assertEqual(status, 403)
        self.assertEqual(body["code"], "trusted_session_required")

    def test_terminal_run_refused_with_page_token_only(self):
        saved = server._host_terminal_decide
        server._host_terminal_decide = lambda: {"exec_enabled": True, "reason": ""}
        from raven.agent_env.terminal import TerminalTool
        from _harness import FakeExecutor
        saved_tool, fake = server._TERMINAL_TOOL, FakeExecutor()
        server._TERMINAL_TOOL = TerminalTool(executor=fake)
        try:
            status, body = self.request("POST", "/api/v7/terminal/run", {"command": "echo hi"})
            self.assertTrue(body["blocked"])
            self.assertEqual(len(fake.calls), 0)
        finally:
            server._host_terminal_decide = saved
            server._TERMINAL_TOOL = saved_tool

    def test_stale_and_forged_sessions_rejected_over_http(self):
        server.LOCAL_TRUST.register_channel()
        v = server.LOCAL_TRUST.issue()
        server.LOCAL_TRUST.revoke_all()       # e.g. a restart cleared memory
        for bad in (v, "forged-value", ""):
            status, body = self.request("POST", "/api/v7/claude/key", {"api_key": FAKE_KEY},
                                        extra={TRUSTED_SESSION_HEADER: bad})
            self.assertEqual(status, 403, bad)

    def test_trusted_value_never_in_page_or_logs(self):
        server.LOCAL_TRUST.register_channel()
        v = server.LOCAL_TRUST.issue()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            for path in ("/", "/workbench"):
                status, page = self.request("GET", path, token=False, raw=True)
                self.assertNotIn(v.encode(), page)
            self.request("POST", "/api/v7/native/select", {"model_id": ""},
                         extra={TRUSTED_SESSION_HEADER: v})
            self.request("GET", "/api/v7/terminal/status?session=" + v)
        self.assertNotIn(v, out.getvalue())
        self.assertNotIn(server.SESSION_TOKEN, out.getvalue())

    def test_status_reports_trust_without_the_value(self):
        server.LOCAL_TRUST.register_channel()
        v = server.LOCAL_TRUST.issue()
        status, body = self.request("GET", "/api/v7/terminal/status")
        self.assertEqual(status, 200)
        self.assertNotIn(v, str(body))


class BridgeIsTheOnlyIssuer(unittest.TestCase):
    """No HTTP route hands out a trusted session; only launch.py's window bridge."""

    def test_no_route_issues_sessions(self):
        from pathlib import Path
        src = Path(server.__file__).read_text("utf-8")
        self.assertEqual(src.count("LOCAL_TRUST.issue("), 0)
        launch = (Path(server.__file__).resolve().parents[2] / "launch.py").read_text("utf-8")
        self.assertIn("def trusted_session(self)", launch)
        self.assertIn("LOCAL_TRUST.register_channel()", launch)


if __name__ == "__main__":
    unittest.main()
