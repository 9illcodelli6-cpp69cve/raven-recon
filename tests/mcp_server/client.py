"""A small MCP client that drives the real server process over its pipes."""
import contextlib
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# The rate limit of a real run would make the tests slow: only its upper bound is lifted here.
LAUNCH = "import sys; from raven.autopilot import rules; rules.MAX_RATE = 1e5; from raven.active.cli import main; sys.exit(main())"
YES = {"action": "accept", "content": {"decision": "yes"}}
BORDER = re.compile(r"\[\[raven:target-data ([0-9a-f]{16}) begin: [^\]]*\]\]\n(.*)\n\[\[raven:target-data \1 end\]\]", re.S)


class Result:
    """RAVEN's facts and the framed text of one tool answer."""

    def __init__(self, raw: dict):
        self.raw, self.error = raw, raw["isError"]
        text = raw["content"][0]["text"]
        head, _, rest = text.partition("\n\n")
        self.facts = json.loads(head)
        m = BORDER.fullmatch(rest) if rest else None
        assert not rest or m, rest[:300]
        self.mark, self.text = (m[1], m[2]) if m else ("", "")

    def __getitem__(self, key):
        return self.facts.get(key)

    @property
    def data(self):
        return json.loads(self.text)


class Client:
    def __init__(self, args, env=None, answer=None, cwd=None, capabilities=None, version="2025-11-25", launch=LAUNCH):
        """``answer(params) -> elicitation result`` makes this a client that can ask its user."""
        self.p = subprocess.Popen([sys.executable, "-c", launch, "serve-mcp", *map(str, args)], cwd=cwd,
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  env={**os.environ, "PYTHONPATH": str(ROOT), "PYTHONUNBUFFERED": "", **(env or {})})
        self.answer, self.asked, self.notes, self.errors, self.lines = answer, [], [], [], []
        self._answers, self._number, self._lock, self.stderr = {}, 0, threading.Lock(), []
        self._out = threading.Thread(target=self._read, daemon=True)
        self._out.start()
        threading.Thread(target=lambda: self.stderr.extend(self.p.stderr), daemon=True).start()
        if capabilities is None:
            capabilities = {"elicitation": {}} if answer else {}
        if version:
            self.hello = self.rpc("initialize", {"protocolVersion": version, "capabilities": capabilities,
                                                 "clientInfo": {"name": "test", "version": "1"}})
            self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def _read(self):
        for line in self.p.stdout:
            self.lines.append(line)
            msg = json.loads(line)
            if "method" in msg and "id" in msg:
                self.asked.append(msg["params"])
                threading.Thread(target=self._reply, args=(msg,), daemon=True).start()
            elif "method" in msg:
                self.notes.append(msg)
            elif "id" in msg:
                self._box(msg["id"]).put(msg)
            else:
                self.errors.append(msg["error"])

    def _reply(self, msg):
        got = self.answer(msg["params"])
        if got is not None:
            self.send({"jsonrpc": "2.0", "id": msg["id"], "result": got})

    def _box(self, mid):
        with self._lock:
            return self._answers.setdefault(mid, queue.Queue())

    def raw(self, data: bytes):
        self.p.stdin.write(data)
        self.p.stdin.flush()

    def send(self, msg):
        self.raw(json.dumps(msg).encode() + b"\n")

    def post(self, method, params=None):
        self._number += 1
        self.send({"jsonrpc": "2.0", "id": self._number, "method": method, "params": params or {}})
        return self._number

    def get(self, mid, timeout=30):
        return self._box(mid).get(timeout=timeout)

    def rpc(self, method, params=None, timeout=30):
        msg = self.get(self.post(method, params), timeout)
        if "error" in msg:
            raise RuntimeError(msg["error"])
        return msg["result"]

    def call(self, name, **args):
        return Result(self.rpc("tools/call", {"name": name, "arguments": args}))

    def until(self, test, timeout=10):
        end = time.monotonic() + timeout
        while not test():
            assert time.monotonic() < end, "timed out"
            time.sleep(0.02)

    def close(self, timeout=10):
        """End the input as a client does; returns the exit code."""
        with contextlib.suppress(OSError):
            self.p.stdin.close()
        code = self.p.wait(timeout)
        self._out.join(5)
        return code


def profile(folder, lab, **kw):
    """A profile file for a loopback lab."""
    path = folder / "profile.json"
    path.write_text(json.dumps({"include": ["127.0.0.1"], "ports": [lab.port], "rate": 1e4, "max_requests": 3000, "reviewed": True,
                                "automation": "allowed", **kw}))
    path.chmod(0o600)
    return path


def session_file(folder, lab, **kw):
    path = folder / "session.json"
    path.write_text(json.dumps({"hosts": [lab.url("/")], **kw}))
    path.chmod(0o600)
    return path


@contextlib.contextmanager
def running(tmp_path, lab, *args, answer=None, rules=None, **kw):
    """A server for ``lab`` with its workspace in ``tmp_path``."""
    client = Client(["--profile", profile(tmp_path, lab, **(rules or {})), "--allow-private", *args],
                    env={"RAVEN_DATA_DIR": str(tmp_path / "data")}, answer=answer, cwd=tmp_path, **kw)
    try:
        yield client
    finally:
        client.p.kill()
        client.p.wait(10)
