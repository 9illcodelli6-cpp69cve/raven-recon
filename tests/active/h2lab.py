"""A small HTTP/2 server on loopback for the tests of ``raven.active.h2`` and the tools on top.

    with H2Lab({"/x": handler}, pem=certificate(tmp_path)) as lab, lab.session() as s: ...

Handlers work as in ``lab.py`` and may return a fourth value, the trailers (pairs). A request also
has ``data`` (body bytes) and ``read`` (number of the socket read that completed it: equal numbers
mean that the requests were completed by the same TLS record). Without ``pem`` the lab speaks
cleartext HTTP/2. ``raw_server`` is for hostile answers: the test writes the bytes.
"""
from __future__ import annotations

import contextlib
import datetime
import ipaddress
import select
import socket
import ssl
import threading
from collections import deque
from urllib.parse import parse_qs, unquote, urlsplit

from raven.active import h2
from raven.active.h2 import frame
from raven.active.http import Client
from raven.active.session import BoundRawSender, Session
from raven.scope import Scope
from raven.sec_ai.cli import make_sender

from .lab import LabRequest, hangup

PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def certificate(directory) -> str:
    """Self-made certificate for localhost and 127.0.0.1 (certificate and key in one file)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    now, day = datetime.datetime.now(datetime.timezone.utc), datetime.timedelta(days=1)
    names = [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key()).serial_number(1)
            .not_valid_before(now - day).not_valid_after(now + day)
            .add_extension(x509.SubjectAlternativeName(names), False)
            .add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
    path = directory / "h2lab.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(path)


def read_exact(conn, count: int) -> bytes:
    data = b""
    while len(data) < count:
        part = conn.recv(count - len(data))
        if not part:
            raise EOFError
        data += part
    return data


def read_frame(conn) -> tuple:
    head = read_exact(conn, 9)
    return head[3], head[4], int.from_bytes(head[5:9], "big"), read_exact(conn, int.from_bytes(head[:3], "big"))


@contextlib.contextmanager
def raw_server(handler, pem: str = "", alpn=("h2",)):
    """``handler(conn)`` per connection, on a thread. Yields the port."""
    listener = socket.create_server(("127.0.0.1", 0), backlog=64)
    ctx = None
    if pem:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(pem)
        ctx.set_alpn_protocols(list(alpn))

    def one(conn):
        with contextlib.suppress(OSError, EOFError):
            with conn:
                conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                if ctx:
                    conn = ctx.wrap_socket(conn, server_side=True)
                conn.settimeout(10)
                with conn:
                    handler(conn)

    def loop():
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(target=one, args=(listener.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        hangup(listener)


class _Conn:
    """One thread reads and writes the socket (an SSL object does not take both at once); handlers
    run on threads of their own and queue what they send."""

    def __init__(self, lab, sock):
        self.lab, self.sock = lab, sock
        self.queue, self.change = deque(), threading.Condition()
        self.wake, self.woken = socket.socketpair()
        self.window, self.initial, self.windows = 65_535, 65_535, {}
        self.hpack, self.requests, self.gone = h2.HpackDecoder(), {}, False

    def send(self, data):
        self.queue.append(data)
        with contextlib.suppress(OSError):
            self.wake.send(b"x")

    def receive(self) -> bytes:
        while True:
            self.sock.settimeout(10)
            while self.queue:
                self.sock.sendall(self.queue.popleft())
            self.sock.settimeout(0)
            try:
                return self.sock.recv(1 << 18)
            except (BlockingIOError, ssl.SSLWantReadError):
                if self.woken in select.select([self.sock, self.woken], [], [], 10)[0]:
                    self.woken.recv(4096)

    def serve(self):
        buf, reads = bytearray(read_exact(self.sock, len(PREFACE))), 0
        assert buf == PREFACE
        buf.clear()
        self.send(frame(h2.SETTINGS, 0, 0, b"".join(k.to_bytes(2, "big") + v.to_bytes(4, "big") for k, v in self.lab.settings)))
        block = b""
        try:
            while data := self.receive():
                reads += 1
                buf += data
                while len(buf) >= 9 and len(buf) >= (size := 9 + int.from_bytes(buf[:3], "big")):
                    kind, flags, sid, payload = buf[3], buf[4], int.from_bytes(buf[5:9], "big"), bytes(buf[9:size])
                    del buf[:size]
                    self.lab.frames.append((kind, flags, sid, len(payload)))
                    if kind in (h2.HEADERS, h2.CONTINUATION):
                        block += payload
                        if kind == h2.HEADERS:
                            self.requests[sid] = [None, bytearray(), bool(flags & h2.END_STREAM)]
                            self.windows[sid] = self.initial
                        if flags & h2.END_HEADERS:
                            self.requests[sid][0] = [(k.decode(), v.decode()) for k, v in self.hpack.decode(block)]
                            block = b""
                            if self.requests[sid][2]:
                                self.dispatch(sid, reads)
                    elif kind == h2.DATA:
                        self.requests[sid][1] += payload
                        if payload and self.lab.credit:
                            self.send(b"".join(frame(h2.WINDOW_UPDATE, 0, s, len(payload).to_bytes(4, "big")) for s in (0, sid)))
                        if flags & h2.END_STREAM:
                            self.dispatch(sid, reads)
                    elif kind == h2.SETTINGS and not flags:
                        for i in range(0, len(payload), 6):
                            if payload[i + 1] == 4:
                                self.initial = int.from_bytes(payload[i + 2:i + 6], "big")
                        self.send(frame(h2.SETTINGS, h2.ACK, 0))
                    elif kind == h2.PING and not flags:
                        self.send(frame(h2.PING, h2.ACK, 0, payload))
                    elif kind == h2.WINDOW_UPDATE:
                        with self.change:
                            if sid:
                                self.windows[sid] = self.windows.get(sid, self.initial) + int.from_bytes(payload, "big")
                            else:
                                self.window += int.from_bytes(payload, "big")
                            self.change.notify_all()
        finally:
            with self.change:
                self.gone = True
                self.change.notify_all()
            self.wake.close()
            self.woken.close()

    def dispatch(self, sid, reads):
        pairs, body, _ = self.requests[sid]
        headers = dict(pairs)
        u = urlsplit(headers[":path"])
        query = parse_qs(u.query, keep_blank_values=True)
        text = bytes(body).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(text, keep_blank_values=True).items()} \
            if "urlencoded" in headers.get("content-type", "") else {}
        req = LabRequest(headers[":method"], unquote(u.path), headers[":path"], {k: v[0] for k, v in query.items()}, query,
                         headers, text, form)
        req.data, req.read, req.connection = bytes(body), reads, id(self)
        self.lab.hits.append(req)
        threading.Thread(target=self.answer, args=(sid, req), daemon=True).start()

    def answer(self, sid, req):
        out = self.lab.routes.get(req.path, self.lab.fallback)(req)
        status, headers, body, trailers = (*out, ())[:4] if isinstance(out, tuple) else (200, {"content-type": "text/html"}, out, ())
        body = body if isinstance(body, bytes) else str(body).encode()
        pairs = headers.items() if isinstance(headers, dict) else headers
        block = h2.hpack_encode([(b":status", str(status).encode()), *((k.lower().encode(), v.encode()) for k, v in pairs)])
        self.send(frame(h2.HEADERS, h2.END_HEADERS | (0 if body or trailers else h2.END_STREAM), sid, block))
        pos = 0
        while pos < len(body):
            with self.change:
                while not (size := min(len(body) - pos, self.window, self.windows[sid], 16_384)) > 0 and not self.gone:
                    self.change.wait(5)
                if self.gone:
                    return
                self.window -= size
                self.windows[sid] -= size
            pos += size
            self.send(frame(h2.DATA, h2.END_STREAM if pos == len(body) and not trailers else 0, sid, body[pos - size:pos]))
        if trailers:
            self.send(frame(h2.HEADERS, h2.END_HEADERS | h2.END_STREAM, sid,
                            h2.hpack_encode([(k.encode(), v.encode()) for k, v in trailers])))


class H2Lab:
    def __init__(self, routes: dict, *, pem: str = "", alpn=("h2", "http/1.1"), settings=((3, 100),), credit=True, fallback=None):
        """``settings``: what the server announces. ``credit=False``: it never raises a window."""
        self.routes, self.settings, self.credit = dict(routes), tuple(settings), credit
        self.fallback = fallback or (lambda r: (404, {"content-type": "text/html"}, "<h1>Not Found</h1>"))
        self.hits, self.frames, self.pem = [], [], pem
        self._server = raw_server(self._serve, pem, alpn)

    def _serve(self, conn):
        if self.pem and conn.selected_alpn_protocol() != "h2":
            conn.recv(65_536)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nh1")
        else:
            _Conn(self, conn).serve()

    def __enter__(self):
        self.port = self._server.__enter__()
        self.base = f"http{'s' if self.pem else ''}://127.0.0.1:{self.port}"
        return self

    def __exit__(self, *exc):
        return self._server.__exit__(*exc)

    def session(self, **kw) -> Session:
        return session(self.port, **kw)


def session(port: int, *, budget=5000, rate=1e6, allow=("safe",), headers=None, private=True, timeout=5.0, **kw) -> Session:
    """A session as the command line builds it: scoped HTTP/1.1 sender plus the raw sender."""
    scope = Scope(include=["127.0.0.1", "localhost"], exclude=[], ports=[port])
    client = Client(make_sender(scope, allow_private=private, timeout=timeout), allows_url=scope.allows_url,
                    max_requests=budget, rate=rate, headers=headers)
    return Session(client, scope, allow_risk=tuple(allow), allow_private=private,
                   raw_send=BoundRawSender(scope, private, timeout, client), **kw)
