"""Scoped raw HTTP/1.1 sender for what an HTTP library cannot express.

Request-framing probes, last-byte synchronised races, WebSocket handshakes and the ``ports`` and
``tls`` tools need control over bytes or timing. This is the only module of the active engine
that connects to a target itself (the two tools use its connections), so it repeats every guarantee of the normal path
(``raven.sec_ai.cli.make_sender`` behind ``raven.active.http.Client``):

* canonical URL, checked against the scope *and* the client's own scope test,
* the name is resolved here, non-public addresses are refused unless ``allow_private``, and
  the connection is pinned to the checked address,
* TLS with certificate and host name validation, SNI, ALPN ``http/1.1``,
* every request is admitted by the client first (budget, per-host rate, stop event), and
  429/503 answers make the client back off,
* login attempts are claimed from the client's login guard, a parallel group as a whole,
* https is never used for a port that turns out to speak plain HTTP, nor the other way round: the error says so,
* wall-clock deadlines (a dripping server cannot extend them), capped response size,
* redirects are never followed and every connection is closed after use.

``build`` drops headers that contain CR, LF or NUL. ``exchange`` accepts hand-built bytes,
but only with an origin-form target and a single ``Host`` that names the URL's own
authority, and nothing after the head that looks like a second request, so it can neither address
another virtual host behind the same address nor slip requests past the budget. ``send_host`` is the
one place where ``Host`` differs: the target's own name with another port, and at most a random name that
exists nowhere after an ``@``. Servers choose the site by the name before the colon, so it stays the same site.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import ipaddress
import os
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Iterable, Optional
from urllib.parse import quote, urlsplit

from ..scope import canonical_url
from ..sec_ai.cli import _public, connect_pinned, pinned
from .http import Client, Req, Resp, StopScan, wrong_scheme
from .loginguard import LoginHeld

MAX_RACE = 30
MAX_REQUEST = 64 * 1024
MAX_HEAD = 64 * 1024
MAX_BODY = 1_000_000
SETTLE = 0.1            # seconds between the last prefix byte and the release of a race
_POLL = 0.25            # how often a blocked read looks at the stop event
_USER_AGENT = "RAVEN-Sec-cli/1.0 (authorized testing)"
_OWN_HEADERS = frozenset({"host", "content-length", "transfer-encoding", "connection",
                          "proxy-authorization", "accept-encoding"})
_TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_STATUS = re.compile(rb"HTTP/1\.[01] (\d{3})(?: [^\r\n]*)?\r?\n")
_HOST_SUFFIX = re.compile(r":\d{1,5}(?:@rvn[0-9a-f]{10}\.example)?")
_WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


@dataclass
class RawResult:
    """One answer on a raw connection.

    ``status`` is 0 when no response head arrived. ``timed_out``: the deadline passed before
    the response was complete. ``closed``: the peer ended the connection before that.
    ``leftover``: bytes already received after the end of the response."""

    status: int = 0
    headers: dict = field(default_factory=dict)     # lower-case names
    body: str = ""
    elapsed_ms: int = 0
    timed_out: bool = False
    closed: bool = False
    raw_head: bytes = b""
    leftover: bytes = b""
    error: str = ""
    blocked: bool = False
    truncated: bool = False
    upgraded: bool = False                          # valid WebSocket 101 (ws_handshake only)

    @property
    def silent(self) -> bool:
        """The server kept the connection open and did not send a single byte in time."""
        return self.timed_out and not (self.status or self.raw_head or self.leftover)

    def to_resp(self) -> Resp:
        ok = self.status > 0 and not self.timed_out and not self.closed
        return Resp(ok=ok, status=self.status, headers=self.headers, body=self.body, elapsed_ms=self.elapsed_ms,
                    error=self.error or ("" if ok else "timed out" if self.timed_out else "connection closed"),
                    blocked=self.blocked, truncated=self.truncated)


class _Refused(Exception):
    def __init__(self, text: str, blocked: bool = True):
        super().__init__(text)
        self.blocked = blocked


class WrongScheme(OSError):
    """The port does not speak what the URL says; the text names the URL to use."""


def _failure(exc: BaseException) -> str:
    return str(exc) if isinstance(exc, WrongScheme) else f"{type(exc).__name__}: {exc}"[:200]


@dataclass(frozen=True)
class _Target:
    url: str
    scheme: str
    host: str
    port: int
    authority: str
    path: str
    ips: tuple              # checked addresses to connect to, in order

    @property
    def ip(self) -> str:
        return self.ips[0]


class _Reader:
    """Reads one HTTP/1.x response from a socket, keeping what it has when time runs out."""

    def __init__(self, sock, deadline: float, stop):
        self.sock, self.deadline, self.stop = sock, deadline, stop
        self.buf, self.out = bytearray(), bytearray()
        self.headers: dict = {}
        self.status, self.raw_head, self.truncated = 0, b"", False

    def _fill(self) -> None:
        while True:
            left = self.deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            if self.stop.is_set():
                raise StopScan("stopped")
            self.sock.settimeout(min(left, _POLL))
            try:
                data = self.sock.recv(65536)
            except TimeoutError:
                continue
            if not data:
                raise EOFError
            self.buf += data
            return

    def _line(self, limit: int = 8192) -> bytes:
        while (end := self.buf.find(b"\n")) < 0:
            if len(self.buf) > limit:
                raise ValueError("oversized line")
            self._fill()
        line = bytes(self.buf[:end + 1])
        del self.buf[:end + 1]
        return line

    def _take(self, count: int) -> None:
        while count > 0:
            if not self.buf:
                self._fill()
            part = self.buf[:count]
            del self.buf[:len(part)]
            count -= len(part)
            room = MAX_BODY - len(self.out)
            self.out += part[:room]
            if len(part) > room:
                self.truncated = True
                raise OverflowError

    def _head(self) -> None:
        raw = bytearray()
        while True:
            line = self._line()
            raw += line
            self.raw_head = bytes(raw[:MAX_HEAD])
            if not line.strip(b"\r\n"):
                break
            if len(raw) > MAX_HEAD:
                raise ValueError("oversized response head")
        found = _STATUS.match(raw)
        if not found:
            raise ValueError("not an HTTP/1.x response")
        self.headers = {}
        for line in self.raw_head.splitlines()[1:]:
            name, sep, value = line.partition(b":")
            if sep:
                key, text = name.decode("latin-1").strip().lower(), value.decode("latin-1").strip()
                self.headers[key] = f"{self.headers[key]}, {text}" if key in self.headers else text
        self.status = int(found.group(1))

    def read(self, method: str) -> None:
        self._head()
        while 100 <= self.status < 200 and self.status != 101:
            self._head()
        if method == "HEAD" or self.status in (101, 204, 304):
            return
        length = self.headers.get("content-length", "").split(",")[0].strip()
        try:
            if "chunked" in self.headers.get("transfer-encoding", "").lower():
                while size := int(self._line().split(b";")[0].strip(), 16):
                    if size < 0:
                        raise ValueError("bad chunk size")
                    self._take(size)
                    self._line()
                while self._line().strip(b"\r\n"):
                    pass
            elif length.isascii() and length.isdigit():
                self._take(int(length))
            else:
                try:
                    while True:
                        self._take(max(len(self.buf), 1))
                except EOFError:
                    pass                    # a body without a length ends with the connection
        except OverflowError:
            pass


class RawSender:
    """See the module docstring. Thread-safe: it keeps no per-request state."""

    def __init__(self, scope, allow_private: bool, timeout: float, client: Client):
        self._scope, self._private, self.timeout, self.client = scope, bool(allow_private), float(timeout), client
        self._tls = ssl.create_default_context()
        self._tls.set_alpn_protocols(["http/1.1"])

    # ── target checks ────────────────────────────────────────────────────────

    def _target(self, url: str) -> _Target:
        try:
            url = canonical_url(str(url))
        except ValueError as exc:
            raise _Refused(f"invalid URL: {exc}") from None
        if not self._scope.allows_url(url) or not self.client.allows(url):
            raise _Refused("outside the engagement scope")
        if why := self.client.pace.closed(url):
            raise _Refused(why)
        u = urlsplit(url)
        port = u.port or (443 if u.scheme == "https" else 80)
        try:
            infos = socket.getaddrinfo(u.hostname, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as exc:
            raise _Refused(f"DNS: {exc}", blocked=False) from None
        ips = []
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            ips.append(getattr(ip, "ipv4_mapped", None) or ip)
        if not ips:
            raise _Refused("DNS: no address", blocked=False)
        if not self._private and not all(_public(ip) for ip in ips):
            raise _Refused("resolves to a non-public address (use --allow-private for a local lab)")
        return _Target(url, u.scheme, u.hostname, port, u.netloc, (u.path or "/") + (f"?{u.query}" if u.query else ""),
                       pinned(ips))

    def _connect(self, t: _Target, timeout: float):
        sock = connect_pinned(t.ips, t.port, timeout)
        try:
            sock.settimeout(timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return self._tls.wrap_socket(sock, server_hostname=t.host) if t.scheme == "https" else sock
        except BaseException as exc:
            sock.close()
            if wrong := wrong_scheme(t.url, f"{type(exc).__name__}: {exc}"):
                raise WrongScheme(wrong) from None
            raise

    # ── building requests ────────────────────────────────────────────────────

    def head_lines(self, req: Req, *, identity: bool = True) -> list:
        """Request line, ``Host`` and the safe headers of ``req`` as bytes, without framing
        headers and without the blank line. Raises ``ValueError`` on an unusable request."""
        u = urlsplit(canonical_url(req.url))
        if not _TOKEN.fullmatch(req.method):
            raise ValueError("invalid method")
        merged = {"user-agent": ("User-Agent", _USER_AGENT)}
        for name, value in (*(self.client.headers if identity else ()), *req.headers):
            if name.lower() in _OWN_HEADERS or not _TOKEN.fullmatch(name) or any(c in value for c in "\r\n\0"):
                continue
            merged[name.lower()] = (name, value)
        path = (u.path or "/") + (f"?{u.query}" if u.query else "")
        lines = [f"{req.method} {path} HTTP/1.1", f"Host: {u.netloc}", *(f"{k}: {v}" for k, v in merged.values()),
                 "Accept-Encoding: identity"]
        return [line.encode("utf-8") for line in lines]

    def build(self, req: Req, *, identity: bool = True) -> bytes:
        """A complete, correctly framed request."""
        body = req.body.encode("utf-8")
        lines = self.head_lines(req, identity=identity)
        if body or req.method in ("POST", "PUT", "PATCH"):
            lines.append(b"Content-Length: %d" % len(body))
        lines.append(b"Connection: close")
        return b"\r\n".join(lines) + b"\r\n\r\n" + body

    # ── sending ──────────────────────────────────────────────────────────────

    def _read(self, sock, method: str, started: float, timeout: float,
              target: Optional[_Target] = None) -> RawResult:
        reader, out = _Reader(sock, started + timeout, self.client.stop), RawResult()
        try:
            reader.read(method)
        except TimeoutError:
            out.timed_out = True
        except EOFError:
            out.closed = True
        except ValueError as exc:
            out.error = f"malformed response: {exc}"[:200]
        except OSError as exc:
            out.closed, out.error = True, f"{type(exc).__name__}: {exc}"[:200]
        out.elapsed_ms = int((time.monotonic() - started) * 1000)
        out.status, out.headers, out.raw_head = reader.status, reader.headers, reader.raw_head
        out.body, out.truncated = bytes(reader.out).decode("utf-8", "replace"), reader.truncated
        out.leftover = bytes(reader.buf[:MAX_HEAD])
        if target and (wrong := wrong_scheme(target.url, head=out.raw_head or out.leftover, body=out.body if out.status == 400 else "")):
            out.error = wrong
        return out

    @contextlib.contextmanager
    def logins(self, reqs: list):
        """Claim the login attempts in ``reqs`` from the client's guard for the time of one send. The caller puts the answers
        into the list this yields, in order; what has none was not sent. Raises ``LoginHeld``, also for what ``client.vet`` refuses."""
        answers: list = []
        why = self.client.vet(reqs) if self.client.vet is not None else ""
        if why:
            raise LoginHeld(why)
        ticket = self.client.logins.claim(reqs, self.client.stop)
        try:
            yield answers
        finally:
            if ticket is not None:
                answers += [Resp(blocked=True)] * (len(reqs) - len(answers))
                self.client.logins.settle(ticket, reqs, answers)

    def _elsewhere(self, url: str) -> str:
        """Hand-built bytes may name another path than the URL that was checked: it has to pass the same test."""
        u = urlsplit(url)
        plain = f"{u.scheme}://{u.netloc}{quote(u.path, safe='/%:@!$&()*+,;=-._~')}" + (f"?{quote(u.query, safe='/%?:@!$&()*+,;=-._~[]')}" if u.query else "")
        return "" if self.client.allows(plain) else "the request line names an address that the scope or the rules leave out"

    def _account(self, host: str, resp: Resp, req: Optional[Req] = None, raw: Optional[Req] = None,
                 sent: Optional[float] = None) -> None:
        """What ``Client.send`` does after an answer: error count, back-off, observers."""
        if not resp.ok:
            self.client.errors += 1
        about = req or raw
        self.client.back_off(host, resp, about.url if about else "", sent)
        if raw is not None and self.client.record is not None:
            self.client.record(raw, resp)
        for observe in list(self.client.observers) if req is not None else ():
            try:
                observe(req, resp)
            except Exception:  # an observer must never break a scan
                pass

    def _one(self, target: _Target, data: bytes, method: str, timeout: float) -> RawResult:
        asked = _as_req(target.url, data)
        if asked.url != target.url and (why := self._elsewhere(asked.url)):
            raise LoginHeld(why)
        with self.logins([asked]) as answers:
            self.client.admit(target.host)
            sent = self.client._clock()
            try:
                sock = self._connect(target, self.timeout)
            except OSError as exc:
                result = RawResult(error=_failure(exc))
            else:
                with sock:
                    if self.client.halted():    # while it connected
                        raise StopScan("stopped")
                    started = time.monotonic()
                    try:
                        sock.sendall(data)
                    except OSError:
                        pass                    # refused early: the answer may still be readable
                    try:
                        result = self._read(sock, method, started, timeout, target)
                    except StopScan:
                        self.client.journal(Req(asked.url, asked.method), "sent, stopped before the answer")
                        raise
            answers.append(result.to_resp())
        self._account(target.host, answers[0], raw=Req(target.url, method or "GET"), sent=sent)
        return result

    def exchange(self, url: str, data: bytes, read_timeout: Optional[float] = None) -> RawResult:
        """Send hand-built bytes on a fresh connection, read one response, close."""
        try:
            target = self._target(url)
            method = _check_head(data, target.authority)
        except _Refused as exc:
            return RawResult(blocked=exc.blocked, error=str(exc))
        try:
            return self._one(target, bytes(data), method, read_timeout or self.timeout)
        except LoginHeld as exc:
            return RawResult(blocked=True, error=str(exc))

    def send_host(self, req: Req, suffix: str) -> Resp:
        """``req`` with ``suffix`` after the target's own name in ``Host`` (see the module docstring)."""
        if not _HOST_SUFFIX.fullmatch(suffix):
            raise ValueError("only another port, or a port and a reserved random name, may follow the host")
        try:
            target = self._target(req.url)
            data = self.build(req)
        except (_Refused, ValueError) as exc:
            return Resp(blocked=getattr(exc, "blocked", True), error=str(exc))
        name = f"[{target.host}]" if ":" in target.host else target.host
        old, new = (f"\r\nHost: {h}\r\n".encode() for h in (target.authority, name + suffix))
        try:
            return self._one(target, data.replace(old, new, 1), req.method, self.timeout).to_resp()
        except LoginHeld as exc:
            return Resp(blocked=True, error=str(exc))

    def ws_handshake(self, url: str, headers: Iterable = ()) -> RawResult:
        """One WebSocket opening handshake (RFC 6455, 4.1); the connection is closed right after
        the answer and no frame is sent. ``ws://`` and ``wss://`` are accepted. Only ``headers``
        are sent, not the client's defaults: the caller decides which credentials go along."""
        url = re.sub(r"(?i)^ws(s?)://", r"http\1://", str(url))
        key = base64.b64encode(os.urandom(16))
        try:
            target = self._target(url)
            lines = self.head_lines(Req(target.url, headers=headers), identity=False)
        except (_Refused, ValueError) as exc:
            return RawResult(blocked=getattr(exc, "blocked", True), error=str(exc))
        skip = (b"upgrade:", b"sec-websocket-key:", b"sec-websocket-version:", b"sec-websocket-extensions:")
        lines = [ln for ln in lines if not ln.lower().startswith(skip)]
        lines += [b"Connection: Upgrade", b"Upgrade: websocket", b"Sec-WebSocket-Version: 13", b"Sec-WebSocket-Key: " + key]
        try:
            result = self._one(target, b"\r\n".join(lines) + b"\r\n\r\n", "GET", self.timeout)
        except LoginHeld as exc:
            return RawResult(blocked=True, error=str(exc))
        expected = base64.b64encode(hashlib.sha1(key + _WS_GUID).digest()).decode()
        result.upgraded = result.status == 101 and result.headers.get("sec-websocket-accept") == expected
        return result

    def race(self, reqs: list, warmup: bool = True) -> list:
        """Last-byte synchronisation: open one connection per request, send everything but the
        final byte, then release the final bytes together from one thread. Answers come back in
        the order of ``reqs`` and ``elapsed_ms`` counts from the release. ``warmup`` first sends
        one ordinary GET to the origin, so lazy start-up work does not spread the group.

        The whole group is admitted (budget, rate) *before* the first connection, so pacing
        delays the group but never splits it."""
        reqs = list(reqs)
        if not 1 <= len(reqs) <= MAX_RACE:
            raise ValueError(f"a race needs 1 to {MAX_RACE} requests")
        targets = {}
        try:
            for r in reqs:
                if r.url not in targets:
                    targets[r.url] = self._target(r.url)
            wire = [self.build(r) for r in reqs]
        except (_Refused, ValueError) as exc:
            return [Resp(blocked=getattr(exc, "blocked", True), error=str(exc)) for _ in reqs]
        if self.client.remaining < len(reqs) + bool(warmup):
            raise StopScan(f"request budget too small for a group of {len(reqs)}")
        try:
            with self.logins([_as_req(r.url, data) for r, data in zip(reqs, wire)]) as answers:
                answers += self._volley(reqs, wire, targets, warmup)
        except LoginHeld as exc:
            return [Resp(blocked=True, error=str(exc)) for _ in reqs]
        return answers

    def _volley(self, reqs: list, wire: list, targets: dict, warmup: bool) -> list:
        if warmup:
            first = targets[reqs[0].url]
            self.client.get(f"{first.scheme}://{first.authority}/")
        for r in reqs:
            self.client.admit(targets[r.url].host)

        def prepare(item):
            r, data = item
            sock = None
            try:
                sock = self._connect(targets[r.url], self.timeout)
                sock.sendall(data[:-1])
                return sock
            except OSError as exc:
                if sock is not None:
                    sock.close()
                return _failure(exc)

        def collect(item):
            r, sock, started = item
            if isinstance(sock, str):
                return Resp(error=sock)
            return self._read(sock, r.method, started, self.timeout, targets[r.url]).to_resp()

        socks, sent, out = [], self.client._clock(), None
        with ThreadPoolExecutor(max_workers=len(reqs), thread_name_prefix="raven-race") as pool:
            try:
                socks = list(pool.map(prepare, zip(reqs, wire)))
                if self.client.stop.wait(SETTLE):
                    raise StopScan("stopped")       # the requests stay incomplete and are dropped
                started = time.monotonic()
                for sock, data in zip(socks, wire):
                    if not isinstance(sock, str):
                        try:
                            sock.sendall(data[-1:])
                        except OSError:
                            pass
                out = list(pool.map(collect, ((r, s, started) for r, s in zip(reqs, socks))))
            finally:
                for sock in socks:
                    if not isinstance(sock, str):
                        sock.close()
                for r in reqs if out is None else ():
                    self.client.journal(Req(r.url, r.method), "part of a group, stopped before its answer")
        for r, resp in zip(reqs, out):
            self._account(targets[r.url].host, resp, r, sent=sent)
        return out


def _as_req(url: str, data: bytes) -> Req:
    """Hand-built bytes as the login guard reads them."""
    head, _, body = bytes(data).partition(b"\r\n\r\n")
    lines = [line.partition(":") for line in head.decode("latin-1").splitlines()[1:]]
    target = (head.split(b"\r\n", 1)[0].split(b" ") + [b""])[1].decode("latin-1")
    u = urlsplit(url)
    return Req(f"{u.scheme}://{u.netloc}{target}" if target.startswith("/") else url, head.split(b" ", 1)[0].decode("latin-1"),
               tuple((k.strip(), v.strip()) for k, _, v in lines), body.decode("utf-8", "replace"))


def _check_head(data: bytes, authority: str) -> str:
    """Method of hand-built bytes, after checking that they address ``authority`` only."""
    if len(data) > MAX_REQUEST:
        raise _Refused("request too large")
    top, _, rest = bytes(data).partition(b"\r\n\r\n")
    lines = re.split(rb"\r?\n", top)
    start = re.fullmatch(rb"([A-Z]{3,20}) /[^\s]* HTTP/1\.[01]", lines[0])
    hosts = [v.strip().lower() for n, _, v in (ln.partition(b":") for ln in lines[1:]) if n.strip().lower() == b"host"]
    if not start or hosts != [authority.lower().encode()]:
        raise _Refused("raw request must use an origin-form target and one Host header for the URL's own authority")
    if b"" in lines or re.search(rb"\r(?!\n)|\0", top):
        raise _Refused("raw request has an empty line, a bare CR or a NUL in its head")
    if re.search(rb"[ \t]HTTP/\d", rest):
        raise _Refused("raw request contains a second request")
    return start.group(1).decode()


def make_raw_sender(scope, allow_private: bool, timeout: float, client: Client) -> RawSender:
    return RawSender(scope, allow_private, timeout, client)
