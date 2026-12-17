"""H10 — emergency stop refuses, and interrupted work is never re-run by itself.

Uses temporary SQLite files, a fake executor that spawns nothing, and the policy
hook forced ON only inside the test (it is OFF by default, see H01).
"""
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path

from raven.agent_env.terminal import TerminalTool
from raven.api import server
from raven.runtime.tasks import TaskRegistry, TaskStatus
from raven.security.policy_gate import PolicyGate
from raven.store import Store

from _harness import FakeExecutor, LoopbackServerCase


class _FakeTerminal:
    _GLOBALS = ("_TERMINAL_TOOL", "_PROCESS_EXECUTOR", "_CAP_GATE", "_CAP_GATE_WS",
                "_host_terminal_decide")

    def _install(self):
        PolicyGate._reset_emergency_stop_for_test()
        self._saved = {n: getattr(server, n) for n in self._GLOBALS}
        server._CAP_GATE = None
        server._CAP_GATE_WS = None
        self.fake = FakeExecutor()
        server._TERMINAL_TOOL = TerminalTool(executor=self.fake)
        # Test-only: pretend a sandboxed terminal is enabled, so the ONLY thing that
        # can stop the fake executor below is the emergency stop itself.
        server._host_terminal_decide = lambda: {"exec_enabled": True, "reason": ""}

    def _restore(self):
        for n, v in self._saved.items():
            setattr(server, n, v)
        PolicyGate._reset_emergency_stop_for_test()


class EmergencyStopRefuses(_FakeTerminal, unittest.TestCase):
    def setUp(self):
        self._install()

    def tearDown(self):
        self._restore()

    def test_control_without_stop_reaches_fake_only(self):
        server.api_terminal_run({"command": "echo hi"}, trusted=True)
        self.assertEqual(len(self.fake.calls), 1)  # fake recorded it; nothing spawned

    def test_stop_refuses_and_executor_is_not_called(self):
        PolicyGate.trigger_emergency_stop()
        data, _ = server.api_terminal_run({"command": "echo hi"}, trusted=True)
        self.assertTrue(data.get("blocked") or data.get("status") == "denied"
                        or data.get("error"))
        self.assertEqual(len(self.fake.calls), 0)


class EmergencyStopRoute(_FakeTerminal, LoopbackServerCase):
    def setUp(self):
        self._install()
        server.LOCAL_TRUST.register_channel()
        self.session = server.LOCAL_TRUST.issue()
        super().setUp()

    def tearDown(self):
        try:
            self.request("POST", "/api/clear-stop", {})
        finally:
            super().tearDown()
            server.LOCAL_TRUST.unregister_channel()
            self._restore()

    def test_route_stop_then_terminal_refused(self):
        status, body = self.request("POST", "/api/emergency-stop", {})
        self.assertEqual(status, 200)
        self.assertIn("stopped", body)
        status, body = self.request("POST", "/api/v7/terminal/run", {"command": "echo hi"},
                                    extra={"X-RAVEN-Trusted-Session": self.session})
        self.assertEqual(len(self.fake.calls), 0)


class InterruptedWorkIsNotReplayed(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="raven-h10-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_running_task_comes_back_interrupted_and_nothing_starts(self):
        path = str(Path(self.tmp) / "tasks.db")
        db = sqlite3.connect(path, check_same_thread=False)
        reg = TaskRegistry(db)
        task = reg.create("synthetic task", workspace_id="ws-a")
        reg.transition(task.task_id, TaskStatus.QUEUED)
        reg.transition(task.task_id, TaskStatus.RUNNING)
        db.close()

        events = []
        db2 = sqlite3.connect(path, check_same_thread=False)
        reg2 = TaskRegistry(db2, event_callback=lambda kind, t: events.append(kind))
        self.assertEqual(reg2.get(task.task_id).status, TaskStatus.INTERRUPTED)
        reg2.reconcile_interrupted()
        db2.close()
        # Nothing was started again on reopen.
        self.assertFalse(any("start" in str(k).lower() or "running" in str(k).lower()
                             for k in events), events)

        db3 = sqlite3.connect(path, check_same_thread=False)
        try:
            row = db3.execute("SELECT status FROM v7_tasks WHERE task_id=?",
                              (task.task_id,)).fetchone()
            self.assertEqual(row[0], TaskStatus.INTERRUPTED.value)
        finally:
            db3.close()

    def test_running_collection_is_marked_interrupted_not_rerun(self):
        ws = Path(self.tmp) / "workspaces" / "ws-a"
        store = Store(ws)
        run_id = store.start("synthetic", {"headers": {}})
        store.db.close()

        again = Store(ws)
        try:
            self.assertEqual(again.mark_interrupted(), 1)
            state, note = again.db.execute(
                "SELECT state, note FROM runs WHERE id=?", (run_id,)).fetchone()
            self.assertEqual(state, "interrupted")
            self.assertIn("recovered on startup", note)
            running = again.db.execute(
                "SELECT COUNT(*) FROM runs WHERE state='running'").fetchone()[0]
            self.assertEqual(running, 0)
        finally:
            again.db.close()


if __name__ == "__main__":
    unittest.main()
