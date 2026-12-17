"""H05: cancelling a task changes state only through an authorised POST.

GET and HEAD must not change state, and an unauthorised change attempt fails with no
effect. Uses a temporary task database and a fake task record.
"""
import sqlite3
import unittest

from raven.api import server
from raven.runtime.tasks import TaskRegistry, TaskStatus

from _harness import LoopbackServerCase


class TaskCancelRoute(LoopbackServerCase):
    def setUp(self):
        self._saved_reg = server._TASK_REGISTRY
        server._TASK_REGISTRY = TaskRegistry(sqlite3.connect(":memory:", check_same_thread=False))
        self.task = server._TASK_REGISTRY.create("synthetic task", workspace_id="sec-ws")

    def tearDown(self):
        server._TASK_REGISTRY = self._saved_reg

    def _status(self):
        return server._TASK_REGISTRY.get(self.task.task_id).status

    def test_get_does_not_cancel(self):
        before = self._status()
        status, _ = self.request("GET", f"/api/v7/tasks/{self.task.task_id}/cancel")
        self.assertEqual(status, 405)
        self.assertEqual(self._status(), before)

    def test_head_does_not_cancel(self):
        before = self._status()
        status, _ = self.request("HEAD", f"/api/v7/tasks/{self.task.task_id}/cancel", raw=True)
        self.assertNotEqual(status, 200)
        self.assertEqual(self._status(), before)

    def test_post_without_token_has_no_effect(self):
        before = self._status()
        status, _ = self.request("POST", f"/api/v7/tasks/{self.task.task_id}/cancel", {},
                                 token=False)
        self.assertIn(status, (401, 403))
        self.assertEqual(self._status(), before)

    def test_post_from_foreign_origin_has_no_effect(self):
        before = self._status()
        status, _ = self.request("POST", f"/api/v7/tasks/{self.task.task_id}/cancel", {},
                                 extra={"Origin": "http://evil.example"})
        self.assertIn(status, (401, 403))
        self.assertEqual(self._status(), before)

    def test_authorised_post_cancels(self):
        status, body = self.request("POST", f"/api/v7/tasks/{self.task.task_id}/cancel", {})
        self.assertEqual(status, 200, body)
        self.assertEqual(self._status(), TaskStatus.CANCELLED)


if __name__ == "__main__":
    unittest.main()
