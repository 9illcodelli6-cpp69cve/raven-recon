"""Stand-ins for the Claude tests: a scripted client, the SDK's error classes, and a small loopback target."""
import copy
import http.server
import os
import sys
import threading
import types
from contextlib import contextmanager
from types import SimpleNamespace as NS
from urllib.parse import parse_qs, urlsplit

from raven.claude import MODEL


def text(t):
    return NS(type="text", text=t)


def think(sig):
    return NS(type="thinking", thinking="", signature=sig)


def call(i, name, /, **inp):
    return NS(type="tool_use", id=i, name=name, input=inp)


def resp(*content, stop=None, model=MODEL, tokens=(100, 50), read=0, written=0, **usage):
    stop = stop or ("tool_use" if any(b.type == "tool_use" for b in content) else "end_turn")
    return NS(content=list(content), stop_reason=stop, stop_details=None, model=model,
              usage=NS(input_tokens=tokens[0], output_tokens=tokens[1], cache_read_input_tokens=read, cache_creation_input_tokens=written, **usage))


class Client:
    """Gives the scripted answers in order; an exception in the script is raised, a function is called for its answer."""

    def __init__(self, *script, ledger=None):
        self.script, self.calls = list(script), []
        self.beta = NS(messages=NS(create=self._create))
        if ledger:
            self.raven_ledger = ledger

    def _create(self, **kw):
        self.calls.append(copy.deepcopy(kw))
        item = self.script.pop(0)
        if callable(item):
            item = item()
        if isinstance(item, BaseException):
            raise item
        return item

    def sent(self, n=-1):
        """The blocks of the last message of call ``n``."""
        return self.calls[n]["messages"][-1]["content"]


class APIError(Exception):
    pass


class APIStatusError(APIError):
    def __init__(self, status, headers=None, code=None):
        super().__init__(f"status {status}")
        self.status_code, self.message = status, "x"
        self.response = NS(headers=headers or {})
        self.body = {"error": {"type": "x", "details": {"error_code": code}}}


class APIConnectionError(APIError):
    pass


class APITimeoutError(APIConnectionError):
    pass


def fake_sdk(monkeypatch):
    """``anthropic`` as far as raven looks at it, whether or not the real one is installed."""
    mod = types.ModuleType("anthropic")
    mod.APIStatusError, mod.APIConnectionError, mod.APITimeoutError = APIStatusError, APIConnectionError, APITimeoutError
    for name in ("AuthenticationError", "PermissionDeniedError", "NotFoundError", "RateLimitError", "BadRequestError"):
        setattr(mod, name, type(name, (APIStatusError,), {}))

    class Anthropic:
        def __init__(self, **kw):
            self.kw = kw

        def with_options(self, **kw):
            return Anthropic(**{**self.kw, **kw})
    mod.Anthropic = Anthropic
    monkeypatch.setitem(sys.modules, "anthropic", mod)
    return mod


def refused_connection():
    exc = APIConnectionError("x")
    exc.__cause__ = type("ConnectError", (Exception,), {})()
    return exc


@contextmanager
def target(routes):
    """A loopback server. ``routes``: path -> function(query dict, headers, body) -> (status, headers, text)."""
    hits = []

    class H(http.server.BaseHTTPRequestHandler):
        def go(self):
            u = urlsplit(self.path)
            body = self.rfile.read(int(self.headers.get("content-length") or 0)).decode()
            hits.append(f"{self.command} {self.path}")
            status, heads, out = routes[u.path]({k: v[0] for k, v in parse_qs(u.query).items()}, self.headers, body)
            self.send_response(status)
            for k, v in {"Content-Type": "text/html", "Content-Length": str(len(out.encode())), **heads}.items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(out.encode())
        do_GET = do_POST = go

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield NS(url=f"http://127.0.0.1:{srv.server_port}", hits=hits, port=srv.server_port)
    finally:
        srv.shutdown()
        srv.server_close()


def context(base="http://127.0.0.1", send=None, **over):
    """The callables a run gets; everything is in scope that starts with ``base``."""
    found = []

    def record(title, url, severity, description, evidence):
        found.append({"id": f"f{len(found) + 1}", "title": f"[Claude agent] {title}", "url": url, "review_status": "candidate",
                      "severity": severity, "description": description, "evidence": evidence})
        return found[-1]["id"]

    ctx = {"scope_dict": lambda: {"include": ["127.0.0.1"], "ports": (80,)}, "scope_url": lambda u: u.startswith(base),
           "scope_host": lambda h: h == "127.0.0.1", "send": send or sender, "job": lambda j: None, "assets": lambda: [],
           "urls": lambda: [], "traffic": lambda n: [], "findings": lambda n: list(found), "record_finding": record, "found": found}
    return {**ctx, **over}


def sender(req):
    """Plain stdlib request to the loopback target, in the shape of raven's sender."""
    import http.client
    u = urlsplit(req["url"])
    assert u.hostname == "127.0.0.1"
    con = http.client.HTTPConnection("127.0.0.1", u.port, timeout=5)
    try:
        con.request(req["method"], u.path + (f"?{u.query}" if u.query else ""), body=req.get("body") or None, headers=req.get("headers") or {})
        r = con.getresponse()
        body = r.read().decode()
        return {"ok": True, "status": r.status, "reason": r.reason, "headers": dict(r.getheaders()), "body": body, "bytes": len(body), "elapsed_ms": 1}
    finally:
        con.close()


def private(path):
    """Readable by the owner only (Windows has no such bits)."""
    return os.name == "nt" or path.stat().st_mode & 0o077 == 0


class Auto:
    """A guard that lets reads through, as far as the agent asks it."""

    def __init__(self):
        self.held = []

    def hold(self, what, why):
        self.held.append((what, why))
