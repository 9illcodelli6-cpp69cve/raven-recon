"""The routes added for steering an agent and tightening a hunt keep to the gates of every other state change."""
from tests.security_local._harness import LoopbackServerCase

ROUTES = (("/api/v7/claude/agent/abcdef123456/say", {"text": "x"}), ("/api/v7/claude/agent/abcdef123456/resume", {}),
          ("/api/v7/claude/settings", {"daily_cap_usd": 5}), ("/api/v7/autopilot/tighten", {"rate": 1}))


class NewRoutes(LoopbackServerCase):
    def _status(self, *a, **kw):
        got = self.request(*a, **kw)
        return got[0] if isinstance(got, tuple) else got.status

    def test_gates(self):
        for path, body in ROUTES:
            self.assertIn(self._status("POST", path, body, token=False), (401, 403), path)
            self.assertIn(self._status("POST", path, body, extra={"X-RAVEN-Token": "x"}), (401, 403), path)
            self.assertIn(self._status("POST", path, body, extra={"Origin": "http://evil.test"}), (401, 403), path)
            self.assertIn(self._status("POST", path, body, extra={"Host": f"evil.test:{self.port}"}), (400, 401, 403, 421), path)
            self.assertIn(self._status("GET", path), (403, 404, 405), path)

    def test_run_ids_are_no_paths(self):
        for run in ("..%2f..%2fetc", "../../etc", "ABCDEF123456", "abcdef123456%00", "a" * 33):
            self.assertIn(self._status("POST", f"/api/v7/claude/agent/{run}/resume", {}), (400, 404), run)
        self.assertEqual(self._status("POST", "/api/v7/claude/agent/abcdef123456/resume", {}) // 100, 4)
