"""H01: host command execution from the web UI is OFF by default, server-side.

Acceptance: the fake executor's call count stays 0 in the default mode even with a
valid UI session (page token + valid trusted session); also when no sandbox exists
and when the setting cannot be read. No real command ever runs.
"""
import unittest

from raven.agent_env.terminal import TerminalTool
from raven.api import server
from raven.security import host_terminal_policy as htp
from raven.security.policy_gate import PolicyGate

from _harness import FakeExecutor, LoopbackServerCase


class _Base:
    _GLOBALS = ("_TERMINAL_TOOL", "_PROCESS_EXECUTOR", "_CAP_GATE", "_CAP_GATE_WS",
                "_ACTIVE_WORKSPACE_ID", "_host_terminal_decide")

    def _install_fake(self):
        PolicyGate._reset_emergency_stop_for_test()
        self._saved = {n: getattr(server, n) for n in self._GLOBALS}
        server._CAP_GATE = None
        server._CAP_GATE_WS = None
        self.fake = FakeExecutor()
        server._TERMINAL_TOOL = TerminalTool(executor=self.fake)

    def _restore(self):
        for n, v in self._saved.items():
            setattr(server, n, v)
        PolicyGate._reset_emergency_stop_for_test()


class PolicyDecision(unittest.TestCase):
    def test_default_is_off(self):
        d = htp.decide(env={})
        self.assertFalse(d["exec_enabled"])
        self.assertEqual(d["reason"], htp.REASON_DEFAULT_OFF)

    def test_opt_in_without_sandbox_stays_off(self):
        d = htp.decide(env={htp.ENV_VAR: htp.OPT_IN_VALUE}, sandbox_probe=lambda: False)
        self.assertFalse(d["exec_enabled"])
        self.assertEqual(d["reason"], htp.REASON_NO_SANDBOX)

    def test_unreadable_setting_fails_closed(self):
        class Boom(dict):
            def get(self, *a, **k):
                raise OSError("settings unreadable")
        d = htp.decide(env=Boom())
        self.assertFalse(d["exec_enabled"])
        self.assertEqual(d["reason"], htp.REASON_SETTINGS_UNREADABLE)

    def test_sandbox_probe_error_fails_closed(self):
        def probe():
            raise RuntimeError("probe failed")
        d = htp.decide(env={htp.ENV_VAR: htp.OPT_IN_VALUE}, sandbox_probe=probe)
        self.assertFalse(d["exec_enabled"])

    def test_no_sandbox_backend_ships(self):
        self.assertFalse(htp.sandbox_available())


class DefaultModeNeverExecutes(_Base, unittest.TestCase):
    def setUp(self):
        self._install_fake()

    def tearDown(self):
        self._restore()

    def test_default_mode_with_trusted_session_executes_nothing(self):
        data, code = server.api_terminal_run({"command": "echo hi"}, trusted=True)
        self.assertEqual(code, 200)
        self.assertTrue(data["blocked"])
        self.assertEqual(len(self.fake.calls), 0)

    def test_policy_hook_raising_fails_closed(self):
        def boom():
            raise RuntimeError("cannot read settings")
        server._host_terminal_decide = boom
        data, _ = server.api_terminal_run({"command": "echo hi"}, trusted=True)
        self.assertTrue(data["blocked"])
        self.assertEqual(len(self.fake.calls), 0)

    def test_opt_in_without_sandbox_executes_nothing(self):
        server._host_terminal_decide = lambda: htp.decide(
            env={htp.ENV_VAR: htp.OPT_IN_VALUE}, sandbox_probe=lambda: False)
        data, _ = server.api_terminal_run({"command": "echo hi"}, trusted=True)
        self.assertTrue(data["blocked"])
        self.assertIn(htp.REASON_NO_SANDBOX, data["stderr"])
        self.assertEqual(len(self.fake.calls), 0)

    def test_enabled_but_untrusted_executes_nothing(self):
        server._host_terminal_decide = lambda: {"exec_enabled": True, "reason": ""}
        data, _ = server.api_terminal_run({"command": "echo hi"})
        self.assertTrue(data["blocked"])
        self.assertEqual(len(self.fake.calls), 0)

    def test_status_reports_real_state(self):
        st = server.api_terminal_status()
        self.assertIs(st["exec_enabled"], False)
        self.assertTrue(st["exec_disabled_reason"])


class DefaultModeOverHttp(_Base, LoopbackServerCase):
    """Through the real loopback route with a valid page token AND trusted session."""

    def setUp(self):
        self._install_fake()
        server.LOCAL_TRUST.register_channel()
        self.session = server.LOCAL_TRUST.issue()

    def tearDown(self):
        server.LOCAL_TRUST.unregister_channel()
        self._restore()

    def test_route_executes_nothing_in_default_mode(self):
        status, body = self.request("POST", "/api/v7/terminal/run",
                                    {"command": "echo hi", "shell": "bash"},
                                    extra={"X-RAVEN-Trusted-Session": self.session})
        self.assertEqual(status, 200)
        self.assertTrue(body["blocked"])
        self.assertEqual(len(self.fake.calls), 0)


class UiShowsServerState(unittest.TestCase):
    """Both UIs read exec_enabled from the server and disable input (not just hide)."""

    def _read(self, name):
        from pathlib import Path
        return (Path(server.__file__).resolve().parents[2] / "web" / name).read_text("utf-8")

    def test_index_disables_input_from_server_state(self):
        s = self._read("index.html")
        self.assertIn("d.exec_enabled===false", s)
        self.assertIn("tin.disabled=true", s)

    def test_prototype_reads_server_state(self):
        s = self._read("prototype.html")
        self.assertIn("ravenShellExec=!!(d&&d.exec_enabled===true)", s)
        self.assertNotIn("any command runs in", s)


if __name__ == "__main__":
    unittest.main()
