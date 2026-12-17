"""Shared helpers for the local-hardening security tests (H01-H10).

Everything here is local and synthetic: temporary folders and databases, a real
loopback-only HTTP server bound to 127.0.0.1 on a free port, and fake executors that
record calls and never spawn a process. No network, no keys, no models.
"""
import http.client
import json
import os
import shutil
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

from raven.api import server
from raven.runtime.execution import ToolStatus
from raven.runtime.process_executor import ProcessResult
from raven.security.policy_gate import PolicyGate


class FakeExecutor:
    """Counts calls; spawns nothing; returns a successful empty result."""

    def __init__(self):
        self.calls = []

    def execute(self, spec):
        self.calls.append(spec)
        return ProcessResult(execution_id="fake", argv=list(spec.argv),
                             return_code=0, status=ToolStatus.SUCCESS)


class LoopbackServerCase(unittest.TestCase):
    """A throwaway RAVEN API server on 127.0.0.1 with a temporary data folder."""

    @classmethod
    def setUpClass(cls):
        cls._saved_state = dict(server.STATE)
        cls._saved_mgr = server._WORKSPACE_MGR
        cls._cwd = os.getcwd()
        cls._tmp = tempfile.mkdtemp(prefix="raven-sec-")
        os.chdir(cls._tmp)
        server._WORKSPACE_MGR = None
        server.use_workspace("sec.example.com")
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        cls.port = cls.httpd.server_address[1]
        server.STATE["port"] = cls.port
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        store = server.STATE.get("store")
        if store is not None:
            store.close()
        server._WORKSPACE_MGR = cls._saved_mgr
        server.STATE.clear()
        server.STATE.update(cls._saved_state)
        PolicyGate._reset_emergency_stop_for_test()
        try:
            server.SCHEDULER.clear_stop()
        except Exception:
            pass
        os.chdir(cls._cwd)
        shutil.rmtree(cls._tmp, ignore_errors=True)

    def request(self, method, path, body=None, *, token=True, extra=None, raw=False):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"Host": f"127.0.0.1:{self.port}", "Origin": f"http://127.0.0.1:{self.port}"}
        if token:
            headers["X-RAVEN-Token"] = server.SESSION_TOKEN
        headers.update(extra or {})
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        c.request(method, path, body=data, headers=headers)
        r = c.getresponse()
        payload = r.read()
        c.close()
        if raw:
            return r.status, payload
        try:
            return r.status, (json.loads(payload) if payload else None)
        except ValueError:
            return r.status, payload
