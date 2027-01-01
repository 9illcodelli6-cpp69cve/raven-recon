"""A tiny local web lab for the active checks: routes are functions, no real target.

    lab = Lab({"/echo": lambda r: (200, {"Content-Type": "text/html"}, r.query.get("q", ""))})
    with lab.session() as s: ...

A handler gets a ``LabRequest`` and returns ``(status, headers, body)`` or just a body.
``lab.hits`` records every request. Use a *vulnerable* and a *fixed* route for every check:
the first proves detection, the second proves there is no false positive.
"""
from __future__ import annotations

import contextlib
import json
import socket
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from raven.active.http import Client
from raven.active.session import Session
from raven.scope import Scope


def hangup(*socks: socket.socket) -> None:
    """Close listening sockets. Closing alone does not wake a thread that waits in ``accept``: it would stay until the
    test run ends, and a few hundred of them reach the limit on processes that other tests work with."""
    for sock in socks:
        with contextlib.suppress(OSError):
            sock.shutdown(socket.SHUT_RDWR)
        sock.close()


class _Server(ThreadingHTTPServer):
    request_queue_size = 128          # the default of 5 stalls a second under parallel requests


@dataclass
class LabRequest:
    method: str
    path: str                       # decoded path
    raw_path: str                   # as sent, with query
    query: dict                     # first value per name
    query_all: dict
    headers: dict                   # lower-case names
    body: str
    form: dict = field(default_factory=dict)
    cookies: dict = field(default_factory=dict)

    @property
    def json(self):
        try:
            return json.loads(self.body)
        except ValueError:
            return None


class Lab:
    def __init__(self, routes: dict, fallback=None):
        """``routes``: path -> handler. A key ending in ``*`` matches as a prefix."""
        self.routes, self.hits = dict(routes), []
        self.fallback = fallback or (lambda r: (404, {"Content-Type": "text/html"}, "<h1>Not Found</h1>"))
        lab = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _run(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode("utf-8", "replace") if length else ""
                u = urlsplit(self.path)
                q = parse_qs(u.query, keep_blank_values=True)
                headers = {k.lower(): v for k, v in self.headers.items()}
                form = {k: v[0] for k, v in parse_qs(body, keep_blank_values=True).items()} \
                    if "urlencoded" in headers.get("content-type", "") else {}
                cookies = dict(p.strip().split("=", 1) for p in headers.get("cookie", "").split(";") if "=" in p)
                req = LabRequest(self.command, unquote(u.path), self.path, {k: v[0] for k, v in q.items()}, q,
                                 headers, body, form, cookies)
                lab.hits.append(req)
                out = lab.handler(u.path)(req)
                status, hdrs, text = out if isinstance(out, tuple) else (200, {"Content-Type": "text/html"}, out)
                data = text if isinstance(text, bytes) else str(text).encode()
                self.send_response(status)
                for k, v in (hdrs.items() if isinstance(hdrs, dict) else hdrs):
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(data)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = do_OPTIONS = _run

            def log_message(self, *a):
                pass

        self.server = _Server(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def handler(self, path):
        if path in self.routes:
            return self.routes[path]
        for key in sorted((k for k in self.routes if k.endswith("*")), key=len, reverse=True):
            if path.startswith(key[:-1]):
                return self.routes[key]
        return self.fallback

    def url(self, path: str) -> str:
        return self.base + path

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    @contextlib.contextmanager
    def session(self, *, budget: int = 5000, rate: float = 10_000, allow=("safe",), headers=None, **kw):
        """Real sockets to the lab through the same scoped sender the CLI uses."""
        from raven.sec_ai.cli import make_sender
        scope = Scope(include=["127.0.0.1"], exclude=[], ports=[self.port])
        client = Client(make_sender(scope, allow_private=True, timeout=10), allows_url=scope.allows_url,
                        max_requests=budget, rate=rate, headers=headers)
        try:
            yield Session(client, scope, allow_risk=tuple(allow), allow_private=True, **kw)
        finally:
            self.close()


def run_check(session, check, req, *, kind=None, name=None):
    """Findings of one check on one request, whatever its scope."""
    from raven.active.engine import origin_of
    from raven.active.model import insertion_points
    if check.info.scope == "host":
        return list(check.run_host(session, origin_of(req.url)) or ())
    base = session.baseline(req)
    assert base is not None, "lab did not answer"
    if check.info.scope == "request":
        return list(check.run_request(session, req, base.samples[0]) or ())
    out = []
    for p in insertion_points(req, headers=kind == "header"):
        if (kind is None or p.kind == kind) and (name is None or p.name == name):
            out += list(check.run_point(session, p, base.samples[0]) or ())
    return out
