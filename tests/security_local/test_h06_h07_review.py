"""H06 / H07 — review decisions are saved atomically with their audit event, and
stay inside the workspace the researcher saw.

Everything runs on temporary SQLite workspaces with synthetic findings; nothing
leaves the machine and no scanner, model or command is involved.
"""
import shutil
import tempfile
import unittest
import uuid
from pathlib import Path
from unittest import mock

from raven.canonical_service import CanonicalService
from raven.review_workflow import FindingReviewState, ReviewWorkflow, WorkflowError
from raven.store import ReviewConflict, Store

ROOT = Path(__file__).resolve().parents[2]


class _FailingDB:
    """Proxy around a sqlite3 connection that fails one statement mid-write."""

    def __init__(self, real, fail_on):
        self._real = real
        self._fail_on = fail_on

    def execute(self, sql, *args, **kw):
        if self._fail_on in sql:
            raise RuntimeError("simulated disk failure during write")
        return self._real.execute(sql, *args, **kw)

    def __getattr__(self, name):
        return getattr(self._real, name)


class _TempWorkspaces(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="raven-h06-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def open_store(self, name="ws-a"):
        return Store(Path(self.tmp) / "workspaces" / name)

    def new_finding(self, store, name="ws-a"):
        wid = uuid.uuid4().hex
        store.ensure_workspace_record(wid, name)
        svc = CanonicalService(store, wid, name)
        fid = svc.create_candidate_xss_reflection("http://127.0.0.1/x", "html-text")
        self.assertIsNotNone(fid)
        return svc, wid, fid


class H06AtomicReviewTest(_TempWorkspaces):
    def _assert_untouched_after_reopen(self, store, wid, fid, status="new"):
        store.db.close()
        again = self.open_store()
        try:
            row = again.get_finding(fid, wid)
            self.assertEqual(row["review_status"], status)
            self.assertEqual(again.get_review_events(fid, wid), [])
        finally:
            again.db.close()

    def test_audit_insert_failure_saves_nothing_and_reports_error(self):
        store = self.open_store()
        svc, wid, fid = self.new_finding(store)
        real = store.db
        store.db = _FailingDB(real, "INSERT INTO review_events")
        result = svc.submit_review(fid, "in_review")
        store.db = real
        self.assertNotIn("ok", result)
        self.assertEqual(result.get("code"), "review_not_saved")
        self._assert_untouched_after_reopen(store, wid, fid)

    def test_finding_update_failure_saves_nothing(self):
        store = self.open_store()
        svc, wid, fid = self.new_finding(store)
        real = store.db
        store.db = _FailingDB(real, "UPDATE findings")
        result = svc.submit_review(fid, "dismissed")
        store.db = real
        self.assertNotIn("ok", result)
        self.assertEqual(result.get("code"), "review_not_saved")
        self._assert_untouched_after_reopen(store, wid, fid)

    def test_success_writes_decision_and_audit_together(self):
        store = self.open_store()
        svc, wid, fid = self.new_finding(store)
        result = svc.submit_review(fid, "in_review", note="looked at it")
        self.assertTrue(result.get("ok"))
        store.db.close()
        again = self.open_store()
        try:
            self.assertEqual(again.get_finding(fid, wid)["review_status"], "in_review")
            events = again.get_review_events(fid, wid)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["id"], result["event_id"])
        finally:
            again.db.close()

    def test_stale_status_is_a_conflict_not_a_silent_overwrite(self):
        store = self.open_store()
        svc, wid, fid = self.new_finding(store)
        event = {"id": uuid.uuid4().hex, "finding_id": fid, "actor": "researcher",
                 "action": "in_review", "from_state": "in_review", "to_state": "confirmed",
                 "field": "review_status", "value": "{}", "timestamp": "t", "note": None}
        with self.assertRaises(ReviewConflict):
            store.apply_review(fid, wid, event, "in_review",
                               {"review_status": "confirmed"})
        self.assertEqual(store.get_finding(fid, wid)["review_status"], "new")
        self.assertEqual(store.get_review_events(fid, wid), [])
        store.db.close()

    def test_duplicate_audit_id_fails_instead_of_being_ignored(self):
        store = self.open_store()
        svc, wid, fid = self.new_finding(store)
        first = svc.submit_review(fid, "in_review")
        self.assertTrue(first.get("ok"))
        dup = {"id": first["event_id"], "finding_id": fid, "actor": "researcher",
               "action": "dismissed", "from_state": "in_review", "to_state": "dismissed",
               "field": "review_status", "value": "{}", "timestamp": "t", "note": None}
        with self.assertRaises(Exception):
            store.apply_review(fid, wid, dup, "in_review", {"review_status": "dismissed"})
        self.assertEqual(store.get_finding(fid, wid)["review_status"], "in_review")
        self.assertEqual(len(store.get_review_events(fid, wid)), 1)
        store.db.close()


class H07WorkspaceAndHumanOnlyTest(_TempWorkspaces):
    def test_two_workspaces_do_not_leak(self):
        store = self.open_store()
        svc_a, wid_a, fid_a = self.new_finding(store, "ws-a")
        wid_b = uuid.uuid4().hex
        store.ensure_workspace_record(wid_b, "ws-b")
        svc_b = CanonicalService(store, wid_b, "ws-b")
        self.assertIsNone(store.get_finding(fid_a, wid_b))
        self.assertEqual(svc_b.submit_review(fid_a, "in_review"), {"error": "finding not found"})
        event = {"id": uuid.uuid4().hex, "finding_id": fid_a, "actor": "researcher",
                 "action": "in_review", "from_state": "new", "to_state": "in_review",
                 "field": "review_status", "value": "{}", "timestamp": "t", "note": None}
        with self.assertRaises(ReviewConflict):
            store.apply_review(fid_a, wid_b, event, "new", {"review_status": "in_review"})
        self.assertEqual(store.get_finding(fid_a, wid_a)["review_status"], "new")
        self.assertEqual(store.get_review_events(fid_a, wid_a), [])
        store.db.close()

    def test_automation_cannot_confirm(self):
        state = FindingReviewState(finding_id="f1", review_status="in_review",
                                   verification_status="unverified")
        with self.assertRaises(WorkflowError):
            ReviewWorkflow().transition(state, "confirmed", actor="agent", is_automated=True)
        self.assertEqual(state.review_status, "in_review")

    def test_api_refuses_decision_for_other_workspace_and_ignores_body_actor(self):
        from raven.api import server
        store = self.open_store()
        svc, wid, fid = self.new_finding(store)
        with mock.patch.object(server, "_v5_store_and_workspace", lambda: (store, wid)), \
                mock.patch.object(server, "_canonical_svc", lambda: svc):
            body, code = server.api_finding_review(
                fid, {"action": "in_review", "workspace_id": "some-other-workspace"})
            self.assertEqual(code, 409)
            self.assertEqual(body.get("code"), "workspace_mismatch")
            self.assertEqual(store.get_finding(fid, wid)["review_status"], "new")
            self.assertEqual(store.get_review_events(fid, wid), [])

            body, code = server.api_finding_review(
                fid, {"action": "in_review", "workspace_id": wid, "actor": "automation"})
            self.assertEqual(code, 200)
            events = store.get_review_events(fid, wid)
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["actor"], "researcher")
        store.db.close()

    def test_api_save_failure_is_not_reported_as_approval(self):
        from raven.api import server
        store = self.open_store()
        svc, wid, fid = self.new_finding(store)
        real = store.db
        store.db = _FailingDB(real, "INSERT INTO review_events")
        try:
            with mock.patch.object(server, "_v5_store_and_workspace", lambda: (store, wid)), \
                    mock.patch.object(server, "_canonical_svc", lambda: svc):
                body, code = server.api_finding_review(fid, {"action": "dismissed"})
        finally:
            store.db = real
        self.assertEqual(code, 409)
        self.assertNotIn("ok", body)
        self.assertEqual(store.get_finding(fid, wid)["review_status"], "new")
        store.db.close()

    def test_prototype_binds_decision_to_shown_workspace(self):
        html = (ROOT / "web" / "prototype.html").read_text(encoding="utf-8")
        self.assertIn("v5FSelectedGen!==workspaceGeneration", html)
        self.assertIn("body.workspace_id=v5FSelectedWs", html)
        self.assertIn("if(sentGen!==workspaceGeneration)", html)


if __name__ == "__main__":
    unittest.main()
