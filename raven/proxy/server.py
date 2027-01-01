"""The listener: loopback only, one thread per browser connection, HTTP/1.1.

Who may use it: a client with this run's password, or, on the separate port made for raven's own
browser window, processes of the same user (checked on Linux). A web page cannot: pages send
origin-form requests, which reach nothing but the status page, and that wants a key in the address.

For a recorded host the proxy answers the browser with its own certificate and opens one verified TLS
connection to the address it resolved and checked itself, as raven's other senders do. An invalid
certificate ends the request; there is no switch. Bytes go to the browser first, copies go to the
store, which never makes the caller wait.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import html
import ipaddress
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
from collections import Counter, OrderedDict
from typing import Callable, Optional
from urllib.parse import parse_qs, urlsplit

from ..analysis import clean
from ..scope import hostname
from ..sec_ai.cli import _public, connect_pinned, pinned
from . import ws
from .rules import BLOCK, MAX_REWRITE, PASS, Decision, Rewriter
from .store import Exchange, TrafficStore
from .wire import (IO_SECONDS, Conn, Cut, Malformed, body, chunk, decode, end_to_end, listed, relay, request_head, request_size,
                   response_head, response_size, values, write_head)

MAX_CONNECTIONS = 128
MAX_SILENT = 64                         # connections that have not asked for anything yet: nobody knows whose they are
IDLE_SECONDS, ANSWER_SECONDS, STREAM_SECONDS = 120.0, 120.0, 600.0
WS_MESSAGES, WS_BYTES = 5000, 16 * 1024 * 1024
_TEXT = re.compile(r"text/|json|javascript|xml|x-www-form-urlencoded|graphql", re.I)
_WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_READS = ("GET", "HEAD")


class Refused(Exception):
    """The request is not passed on: ``status`` and the reason go to the browser and into the record."""

    def __init__(self, status: int, reason: str):
        super().__init__(reason)
        self.status = status


class _Gone(Exception):
    """A kept connection to the target had ended before this request."""


class Pace:
    """A per-host token bucket: a page may load in a burst, but never faster than ``rate`` for long."""

    def __init__(self, rate: float):
        self.rate, self._next, self._lock = rate, {}, threading.Lock()

    def wait(self, host: str, stop: threading.Event) -> None:
        with self._lock:
            now = time.monotonic()
            slot = max(self._next.get(host, 0.0), now - 1.0) + 1.0 / self.rate      # one second's worth may go at once
            self._next[host] = slot
        if slot > now:
            stop.wait(slot - now)


def peer_uid(peer: tuple, own: tuple, tables: str = "/proc/net/") -> Optional[int]:
    """User id behind a loopback connection, -1 when the system does not show it, None where it cannot tell (only Linux can).
    An IPv6 socket that connects to ``::ffff:127.0.0.1`` arrives here as IPv4 but is listed in the other table."""
    def form(address, before=""):
        return before + "%08X:%04X" % (int.from_bytes(socket.inet_aton(address[0]), sys.byteorder), address[1])
    known = None
    for name, before in (("tcp", ""), ("tcp6", "0" * 16 + "%08X" % int.from_bytes(b"\0\0\xff\xff", sys.byteorder))):
        try:
            with open(tables + name, encoding="ascii") as table:
                for line in table:
                    cells = line.split()
                    if len(cells) > 7 and cells[1] == form(peer, before) and cells[2] == form(own, before):
                        return int(cells[7])
            known = -1
        except (OSError, ValueError):
            pass
    return known


def _stranger(sock) -> bool:
    """Another user of this machine at the other end."""
    try:
        uid = peer_uid(sock.getpeername(), sock.getsockname())
    except OSError:
        return True
    return uid is not None and uid != os.getuid()


class _Link:
    """The connection to the target that belongs to one browser connection."""

    def __init__(self, conn: Conn, where: tuple):
        self.conn, self.where, self.used, self.idle_since = conn, where, False, time.monotonic()


class RecordingProxy:
    """``start`` opens the port with the password; ``open_door`` a second one without for raven's own
    browser. ``log`` gets single lines for the operator. ``upstream_tls`` is for tests."""

    def __init__(self, scope, store: TrafficStore, authority, *, label: str = "a", outside: str = BLOCK, pass_hosts=(), rules=(),
                 allow_private: bool = False, rate: float = 20.0, timeout: float = 15.0, stop: Optional[threading.Event] = None,
                 log: Callable[[str], None] = lambda text: None, upstream_tls: Optional[ssl.SSLContext] = None):
        self.scope, self.store, self.authority, self.label = scope, store, authority, label
        self.decide, self.rewrite = Decision(scope, outside, pass_hosts), Rewriter(rules, store.vault)
        self.private, self.timeout, self.stop_event, self.log = allow_private, timeout, stop or threading.Event(), log
        self.password, self.key = secrets.token_urlsafe(18), secrets.token_urlsafe(18)
        self.pace = Pace(rate)
        self.blocked, self.passed, self.refused_tls = Counter(), Counter(), Counter()
        self.requests = 0
        self.ports: list = []
        self._tls = upstream_tls or ssl.create_default_context()
        self._tls.set_alpn_protocols(["http/1.1"])
        self._listeners: list = []
        self._live: set = set()
        self._silent: OrderedDict = OrderedDict()
        self._lock = threading.Lock()
        self._closed = False

    # ── life ─────────────────────────────────────────────────────────────────

    def start(self, port: int = 0) -> int:
        return self._listen(port, door=False)

    def open_door(self) -> int:
        return self._listen(0, door=True)

    def _listen(self, port: int, door: bool) -> int:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        if sys.platform != "win32":                  # there the option would let others share the port
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
            sock.listen(128)
        except BaseException:
            sock.close()
            raise
        self._listeners.append(sock)
        self.ports.append(sock.getsockname()[1])
        threading.Thread(target=self._accept, args=(sock, door), name="raven-proxy", daemon=True).start()
        return self.ports[-1]

    def _accept(self, listener, door: bool) -> None:
        while not self._closed:
            try:
                sock, _ = listener.accept()
            except OSError:                          # closed, or out of file descriptors for a moment
                time.sleep(0.05)
                continue
            with self._lock:
                full = self._closed or len(self._live) >= 2 * MAX_CONNECTIONS       # both sides are counted
                if not full:
                    self._live.add(sock)
            if full:
                sock.close()
                continue
            threading.Thread(target=self._client, args=(sock, door), name="raven-proxy-client", daemon=True).start()

    def close(self) -> None:
        """Close the ports and every connection, running ones too."""
        with self._lock:
            self._closed = True
            live = list(self._live)
        for sock in [*self._listeners, *live]:
            try:
                socket.socket.shutdown(sock, socket.SHUT_RDWR)   # wakes a thread that is reading; not SSLSocket's own, which is not thread-safe
            except OSError:
                pass
        for sock in self._listeners:
            sock.close()
        end = time.monotonic() + 5
        while self._live and time.monotonic() < end:
            time.sleep(0.01)

    def _stopped(self) -> bool:
        return self._closed or self.stop_event.is_set()

    def _swap(self, old, new=None) -> None:
        with self._lock:
            self._live.discard(old)
            if new is not None:
                self._live.add(new)
            closed = self._closed
        if closed and new is not None:
            raise Cut("stopped")

    # ── a browser connection ─────────────────────────────────────────────────

    def _client(self, sock, door: bool) -> None:
        conn = Conn(sock)
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            if door and _stranger(sock):
                return
            self._first(conn, door)
        except (Cut, OSError, ValueError):
            pass
        except Malformed as exc:
            self._page(conn, 400, str(exc))
        finally:
            self._swap(conn.sock)
            conn.close()

    def _first(self, conn: Conn, door: bool) -> None:
        with self._lock:                             # the oldest makes room, or anybody could take all places without the password
            self._silent[conn.sock] = None
            oldest = self._silent.popitem(last=False)[0] if len(self._silent) > MAX_SILENT else None
        if oldest is not None:
            with contextlib.suppress(OSError):
                oldest.shutdown(socket.SHUT_RDWR)
        try:
            raw = conn.head(IDLE_SECONDS, strict=True)
        finally:
            with self._lock:
                self._silent.pop(conn.sock, None)
        if not raw:
            return
        request = request_head(raw)
        method, target, _, pairs = request
        if target.startswith("/"):
            return self._status_page(conn, target, pairs)
        if not door and not self._authorised(pairs):
            conn.send(write_head("HTTP/1.1 407 Proxy Authentication Required", [
                ("Proxy-Authenticate", 'Basic realm="RAVEN proxy"'), ("Content-Length", "0"), ("Connection", "close")]))
            return self._linger(conn)
        if method == "CONNECT":
            return self._tunnel(conn, target)
        self._plain(conn, request, door)

    def _authorised(self, pairs) -> bool:
        given = values(pairs, "proxy-authorization")
        wanted = "Basic " + base64.b64encode(f"raven:{self.password}".encode()).decode()
        return len(given) == 1 and secrets.compare_digest(given[0].encode("latin-1"), wanted.encode())

    def _status_page(self, conn: Conn, target: str, pairs) -> None:
        """Read-only. It needs the key, this machine's own name as ``Host`` and no foreign page behind it. The key stands in the
        command line of the browser window, which other users of the machine can read, so they get nothing either."""
        host = (values(pairs, "host") or [""])[0].lower()
        site = (values(pairs, "sec-fetch-site") or ["none"])[0].lower()
        u = urlsplit(target)
        key = (parse_qs(u.query).get("key") or [""])[0]
        if (_stranger(conn.sock) or host not in {f"{name}:{port}" for name in ("127.0.0.1", "localhost") for port in self.ports} or values(pairs, "origin")
                or site not in ("none", "same-origin") or u.path != "/" or not secrets.compare_digest(key.encode(), self.key.encode())):
            return self._page(conn, 404, "")

        def table(counter, empty):
            return "<ul>" + ("".join(f"<li>{html.escape(h)}: {n}</li>" for h, n in counter.most_common(200)) or f"<li>{empty}</li>") + "</ul>"
        rows = "".join(f"<li>{html.escape(k)}: {v}</li>" for k, v in self.snapshot()["store"].items())
        page = ("<!doctype html><meta charset=utf-8><title>RAVEN proxy</title><meta http-equiv=refresh content=5>"
                "<style>body{font:15px system-ui;max-width:50em;margin:2em auto;padding:0 1em}</style>"
                f"<h1>RAVEN proxy, label {html.escape(self.label)}</h1><p>In scope and recorded: {html.escape(', '.join(self.scope.include))}</p>"
                f"<ul>{rows}</ul><h2>Blocked</h2>{table(self.blocked, 'nothing')}<h2>Passed on, not recorded</h2>{table(self.passed, 'nothing')}"
                f"<h2>Refused raven's certificate</h2>{table(self.refused_tls, 'nobody')}").encode()
        conn.send(write_head("HTTP/1.1 200 OK", [
            ("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(page))), ("Cache-Control", "no-store"),
            ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'"),
            ("Referrer-Policy", "no-referrer"), ("X-Content-Type-Options", "nosniff"), ("Cross-Origin-Resource-Policy", "same-origin"),
            ("Connection", "close")]) + page)
        self._linger(conn)

    def snapshot(self) -> dict:
        return {"label": self.label, "requests": self.requests, "blocked": dict(self.blocked), "passed": dict(self.passed),
                "refused_certificate": dict(self.refused_tls), "store": dict(self.store.stats)}

    def _page(self, conn: Conn, status: int, reason: str) -> None:
        """Answer in raven's own name, then close."""
        data = (f"RAVEN proxy: {clean(reason, 500)}\n" if reason else "").encode()
        try:
            conn.send(write_head(f"HTTP/1.1 {status} RAVEN proxy", [
                ("Content-Type", "text/plain; charset=utf-8"), ("Content-Length", str(len(data))), ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"), ("Connection", "close")]) + data)
            self._linger(conn)
        except (OSError, ValueError):
            pass

    @staticmethod
    def _linger(conn: Conn) -> None:
        """Read a little of what the client still sends: closing on unread bytes could destroy the answer."""
        end, seen = time.monotonic() + 1.0, 0
        try:
            if not isinstance(conn.sock, ssl.SSLSocket):
                conn.sock.shutdown(socket.SHUT_WR)
            while seen < 1 << 20 and time.monotonic() < end and conn.fill(0.2):
                seen += len(conn.buf)
                conn.buf.clear()
        except OSError:
            pass

    def _note_blocked(self, host: str, why: str) -> None:
        with self._lock:
            new = host not in self.blocked
            if new and len(self.blocked) >= 5000:
                return
            self.blocked[host] += 1
        if new:
            self.log(f"blocked {host}: {why}")

    def _tunnel(self, conn: Conn, target: str) -> None:
        name, _, port = target.rpartition(":")
        if not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
            raise Malformed("CONNECT needs host:port")
        host, port = hostname(name), int(port)
        verdict, why = self.decide(host, port)
        if verdict == BLOCK:
            self._note_blocked(host, why)
            return self._page(conn, 403, f"{host}:{port} is {why}")
        if conn.buf:
            raise Malformed("data before the tunnel was opened")
        if verdict == PASS:
            return self._pass(conn, host, port)
        conn.send(b"HTTP/1.1 200 Connection established\r\n\r\n")
        conn.sock.settimeout(IDLE_SECONDS)
        opening = conn.sock.recv(1, socket.MSG_PEEK)
        if not opening:
            return
        if opening == b"\x16":
            conn.sock.settimeout(self.timeout)
            plain = conn.sock
            try:
                # Without the handshake first, so that close() can reach the socket meanwhile.
                secure = self.authority.context(host).wrap_socket(plain, server_side=True, do_handshake_on_connect=False)
                self._swap(plain, secure)
                conn.sock = secure
                secure.do_handshake()
            except (ssl.SSLError, ConnectionError) as exc:
                with self._lock:
                    self.refused_tls[host] += 1
                    first = self.refused_tls[host] == 1
                if first:
                    self.log(f"a client refused raven's certificate for {host} (it pins its own, or does not trust this run's key)")
                ex = Exchange(self.label, "https", host, port, "CONNECT", error=f"no TLS with the browser: {getattr(exc, 'reason', None) or exc}")
                return self.store.submit(ex)
        self._loop(conn, "https" if opening == b"\x16" else "http", host, port)

    def _pass(self, conn: Conn, host: str, port: int) -> None:
        """A blind tunnel: no decryption, no address, no size; only how often."""
        try:
            sock = self._dial(host, port)
        except Refused as exc:
            return self._page(conn, exc.status, str(exc))
        with self._lock:
            if len(self.passed) < 5000 or host in self.passed:
                self.passed[host] += 1
        self._swap(None, sock)
        try:
            conn.send(b"HTTP/1.1 200 Connection established\r\n\r\n")
            relay(conn, Conn(sock), idle=STREAM_SECONDS, stopped=self._stopped)
        finally:
            self._swap(sock)
            sock.close()

    # ── requests of one browser connection ───────────────────────────────────

    def _plain(self, conn: Conn, request: tuple, door: bool) -> None:
        """Absolute-form requests for http:// addresses, one after the other."""
        link: Optional[_Link] = None
        try:
            while True:
                method, target, version, pairs = request
                u = urlsplit(target)
                if u.scheme.lower() != "http" or not u.hostname or u.username is not None or "#" in target:
                    raise Malformed("this proxy takes CONNECT and http:// addresses")
                if not door and not self._authorised(pairs):
                    return self._page(conn, 400, "the proxy password is missing")
                host, port = hostname(u.hostname), u.port or 80
                if host in ("127.0.0.1", "localhost") and port in self.ports:
                    return self._status_page(conn, target[len("http://") + len(u.netloc):] or "/", pairs)
                verdict, why = self.decide(host, port)
                if verdict == BLOCK:
                    self._note_blocked(host, why)
                    return self._page(conn, 403, f"{host}:{port} is {why}")
                if verdict == PASS:
                    with self._lock:
                        self.passed[host] += 1
                target = target[target.index("://") + 3 + len(u.netloc):]
                request = method, target if target.startswith("/") else "/" + target, version, pairs
                keep, link = self._exchange(conn, request, "http", host, port, link, record=verdict != PASS)
                if not keep or not (raw := conn.head(IDLE_SECONDS, strict=True)):
                    return
                request = request_head(raw)
        finally:
            self._drop(link)

    def _loop(self, conn: Conn, scheme: str, host: str, port: int) -> None:
        """Requests inside a CONNECT tunnel."""
        link: Optional[_Link] = None
        try:
            while raw := conn.head(IDLE_SECONDS, strict=True):
                request = request_head(raw)
                if not (request[1].startswith("/") or request[1] == "*" and request[0] == "OPTIONS"):
                    raise Malformed("not an origin-form request")
                keep, link = self._exchange(conn, request, scheme, host, port, link, record=True)
                if not keep:
                    return
        finally:
            self._drop(link)

    def _drop(self, link: Optional[_Link]) -> None:
        if link is not None:
            self._swap(link.conn.sock)
            link.conn.close()

    def _dial(self, host: str, port: int):
        """TCP connection to an address that was resolved and checked here."""
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as exc:
            raise Refused(502, f"{host} could not be resolved: {exc}") from None
        ips = [getattr(ip, "ipv4_mapped", None) or ip for ip in (ipaddress.ip_address(info[4][0]) for info in infos)]
        if not ips or not self.private and not all(map(_public, ips)):
            raise Refused(403, f"{host} resolves to a non-public address (use --allow-private for a local lab)")
        if port in self.ports and any(ip.is_loopback for ip in ips):
            raise Refused(403, "that is this proxy itself")
        try:
            sock = connect_pinned(pinned(ips), port, self.timeout)
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return sock
        except OSError as exc:
            raise Refused(502, f"no connection to {host}:{port}: {exc}") from None

    def _connect(self, scheme: str, host: str, port: int) -> _Link:
        sock = self._dial(host, port)
        self._swap(None, sock)
        if scheme == "https":
            plain = sock
            try:
                sock.settimeout(self.timeout)
                sock = self._tls.wrap_socket(plain, server_hostname=host, do_handshake_on_connect=False)
                self._swap(plain, sock)
                sock.do_handshake()
            except ssl.SSLCertVerificationError as exc:
                self._swap(sock)
                sock.close()
                raise Refused(502, f"the certificate of {host} is not valid: {exc.verify_message}") from None
            except OSError as exc:
                self._swap(sock)
                sock.close()
                raise Refused(502, f"TLS with {host} failed: {getattr(exc, 'reason', None) or exc}") from None
        return _Link(Conn(sock, IO_SECONDS), (scheme, host, port))

    def _exchange(self, conn: Conn, request: tuple, scheme: str, host: str, port: int, link: Optional[_Link], *, record: bool) -> tuple:
        """One request and its answer: ``(keep the browser connection, connection to the target)``."""
        method, target, version, pairs = request
        ex = Exchange(self.label, scheme, host, port, method, target, version=version, request=end_to_end(pairs))
        started = time.monotonic()
        keep, state = False, {"link": link, "answered": False}
        try:
            keep = self._carry(conn, ex, pairs, state)
        except Refused as exc:
            ex.error = str(exc)
            if not state["answered"]:
                self._page(conn, exc.status, str(exc))
        except Malformed as exc:
            ex.error = f"refused: {exc}"
            if not state["answered"]:
                self._page(conn, 502 if ex.req_body and ex.req_body.complete else 400, str(exc))
        except (Cut, OSError) as exc:
            ex.error = str(exc) or type(exc).__name__
            if not state["answered"]:
                self._page(conn, 502, f"{host}: {ex.error}")
        finally:
            ex.ms = int((time.monotonic() - started) * 1000)
            with self._lock:
                self.requests += 1
            if record:
                if not state.get("submitted"):
                    self.store.submit(ex)
            else:
                for tee in filter(None, (ex.req_body, ex.resp_body)):
                    tee.release()
        if not keep:
            self._drop(state["link"])
            return False, None
        return True, state["link"]

    def _check(self, ex: Exchange, pairs) -> None:
        """Refuse what names another host than the connection."""
        names = values(pairs, "host")
        if len(names) != 1:
            raise Malformed("a request needs exactly one Host")
        try:
            u = urlsplit("//" + names[0])
            named = hostname(u.hostname or ""), u.port or (443 if ex.scheme == "https" else 80)
        except ValueError:
            raise Malformed("invalid Host") from None
        if named != (ex.host, ex.port) or u.username is not None or u.path or u.query:
            raise Refused(421, f"Host names {names[0][:200]}, the connection goes to {ex.host}:{ex.port}")

    def _carry(self, conn: Conn, ex: Exchange, pairs: list, state: dict) -> bool:
        self._check(ex, pairs)
        size = request_size(pairs, ex.version)
        state["last"] = "close" in listed(pairs, "connection")
        secure, notes = ex.scheme == "https", ex.notes
        upgrade = listed(pairs, "upgrade") == ["websocket"] and "upgrade" in listed(pairs, "connection") and ex.method == "GET" and size == 0
        # What the client may not decide: coding we can read, and plain WebSocket frames.
        head = end_to_end(pairs, drop=("expect", "sec-websocket-extensions", "accept-encoding"))
        wanted = [c.partition(";")[0] for c in listed(pairs, "accept-encoding")]
        if wanted:
            head.append(("Accept-Encoding", ", ".join(c for c in ("gzip", "deflate") if c in wanted or "*" in wanted) or "identity"))
        if values(pairs, "sec-websocket-extensions"):
            notes.append("WebSocket extensions were not offered to the target")
        head = self.rewrite.headers(head, ex.host, secure, "request", notes)
        ex.target = self.rewrite.url(ex.target, ex.host, secure, notes)
        if "100-continue" in listed(pairs, "expect") and size:
            conn.send(b"HTTP/1.1 100 Continue\r\n\r\n")
        pieces = body(conn, size)
        kind = (values(pairs, "content-type") or [""])[0]
        if size and self.rewrite.wants_body(ex.host, "request") and _TEXT.search(kind) and not values(pairs, "content-encoding"):
            pieces, whole = _gather(pieces, MAX_REWRITE)
            if whole is None:
                notes.append("body rules left out: the body is larger than 1 MiB")
            else:
                data = self.rewrite.body(whole, ex.host, secure, "request", notes)
                pieces, size = iter([data] if data else []), len(data)
                head = [(k, v) for k, v in head if k.lower() != "content-length"]
                head.append(("Content-Length", str(size)))
        if size == "chunked":
            head.append(("Transfer-Encoding", "chunked"))
        head += [("Connection", "Upgrade"), ("Upgrade", "websocket")] if upgrade else [("Connection", "keep-alive")]
        ex.request = head
        wire = write_head(f"{ex.method} {ex.target} {ex.version}", head)
        self.pace.wait(ex.host, self.stop_event)
        if self._stopped():
            raise Refused(503, "the proxy is stopping")
        answer = self._send(conn, ex, wire, pieces, size, state)
        return self._answer(conn, ex, answer, upgrade, state)

    def _send(self, conn: Conn, ex: Exchange, wire: bytes, pieces, size, state: dict) -> tuple:
        """Send the request, on a new connection if the kept one has ended, and read the answer's head."""
        where = ex.scheme, ex.host, ex.port
        link: Optional[_Link] = state["link"]
        # Only a read may be sent twice, so anything else does not rely on a connection that may be stale.
        if link and (link.where != where or ex.method not in _READS and time.monotonic() - link.idle_since > 2):
            self._drop(link)
            link = state["link"] = None
        for attempt in (1, 2):
            if link is None:
                link = state["link"] = self._connect(*where)
            try:
                return self._ask(ex, link, wire, pieces, size, state)
            except _Gone:
                self._drop(link)
                link = state["link"] = None
                if attempt == 2 or size or ex.method not in _READS:
                    raise Cut("the target closed the connection without an answer") from None
        raise AssertionError

    def _ask(self, ex: Exchange, link: _Link, wire: bytes, pieces, size, state: dict) -> tuple:
        up, reused = link.conn, link.used
        link.used = True
        ex.req_body = self.store.tee()
        try:
            up.send(wire)
            for piece in pieces:
                ex.req_body.feed(piece)
                up.send(chunk(piece) if size == "chunked" else piece)
            ex.req_body.complete = True
            if size == "chunked":
                up.send(b"0\r\n\r\n")
        except OSError:
            # The target may have answered and closed before the body was complete: read what it said.
            ex.notes.append("the target stopped reading the request")
        for _ in range(20):
            try:
                raw = up.head(ANSWER_SECONDS, strict=False)
            except (ConnectionError, ssl.SSLError):
                raw = b""
            except TimeoutError:
                raise Cut("the target did not answer in time") from None
            if not raw:
                raise _Gone if reused else Cut("the target closed the connection without an answer")
            status, reason, version, pairs = response_head(raw)
            if status >= 200 or status == 101:
                ex.status, ex.reason, ex.response = status, reason, pairs
                return status, reason, version, pairs
        raise Malformed("endless 1xx answers")

    def _answer(self, conn: Conn, ex: Exchange, answer: tuple, upgrade: bool, state: dict) -> bool:
        status, reason, version, pairs = answer
        up = state["link"].conn
        if status == 101:
            return self._websocket(conn, ex, pairs, upgrade, state)
        if status == 407:                            # would make the browser send the password of this proxy
            raise Refused(502, f"{ex.host} answered 407 as if it were the proxy")
        size = response_size(ex.method, status, pairs, version)
        head = self.rewrite.headers(end_to_end(pairs), ex.host, ex.scheme == "https", "response", ex.notes)
        if status in (429, 503) and (wait := (values(pairs, "retry-after") or [""])[0]):
            self.log(f"{ex.host} answered {status}, Retry-After {wait[:40]}: slow down")
        stream = "event-stream" in (values(pairs, "content-type") or [""])[0].lower()
        ex.resp_body = self.store.tee()
        pieces = self._watch(body(up, size, STREAM_SECONDS if stream else IO_SECONDS), ex)
        if size and not stream and self.rewrite.wants_body(ex.host, "response"):
            head, pieces, size = self._rewrite_answer(ex, pairs, head, pieces, size)
        keep = not state["last"] and ex.version == "HTTP/1.1"
        plain = ex.version == "HTTP/1.0" and size in ("chunked", "close")     # such a client reads to the end of the connection
        if size in ("chunked", "close") and not plain:
            head.append(("Transfer-Encoding", "chunked"))
        seen: set = set()
        head = [(k, v) for k, v in head if k.lower() != "content-length" or not (k.lower() in seen or seen.add(k.lower()))]
        head.append(("Connection", "keep-alive" if keep else "close"))
        conn.send(write_head(f"HTTP/1.1 {status} {reason}", head))
        state["answered"] = True
        for piece in pieces:
            conn.send(chunk(piece) if size in ("chunked", "close") and not plain else piece)
        if size in ("chunked", "close") and not plain:
            conn.send(b"0\r\n\r\n")
        link = state["link"]
        link.idle_since = time.monotonic()
        if up.buf:
            ex.notes.append(f"the target sent {len(up.buf)} bytes after the end of its answer")
        if up.buf or size == "close" or version == "HTTP/1.0" or "close" in listed(pairs, "connection") or not ex.req_body.complete:
            self._drop(link)
            state["link"] = None
        return keep and ex.req_body.complete and not plain

    def _watch(self, pieces, ex: Exchange):
        """Copies of the answer's pieces, as the target sent them, for the record."""
        for piece in pieces:
            ex.resp_body.feed(piece)
            yield piece
        if self._stopped():
            raise Cut("the proxy was stopped")
        ex.resp_body.complete = True

    def _rewrite_answer(self, ex: Exchange, pairs, head, pieces, size) -> tuple:
        if not _TEXT.search((values(pairs, "content-type") or [""])[0]):
            return head, pieces, size
        pieces, whole = _gather(pieces, MAX_REWRITE)
        text, note = (None, "") if whole is None else decode(",".join(values(pairs, "content-encoding")), whole, 4 * MAX_REWRITE)
        if text is None or note:
            ex.notes.append("body rules left out: " + (note or "the body is larger than 1 MiB"))
            return head, pieces if whole is None else iter([whole]), size
        data = self.rewrite.body(text, ex.host, ex.scheme == "https", "response", ex.notes)
        if data == text:
            return head, iter([whole] if whole else []), size
        head = [(k, v) for k, v in head if k.lower() not in ("content-length", "content-encoding", "etag", "digest", "content-digest")]
        return [*head, ("Content-Length", str(len(data)))], iter([data]), len(data)

    # ── WebSocket ────────────────────────────────────────────────────────────

    def _websocket(self, conn: Conn, ex: Exchange, pairs, upgrade: bool, state: dict) -> bool:
        key = (values(ex.request, "sec-websocket-key") or [""])[0]
        wanted = base64.b64encode(hashlib.sha1(key.encode("latin-1") + _WS_GUID).digest()).decode()
        if not upgrade or values(pairs, "sec-websocket-accept") != [wanted] or values(pairs, "sec-websocket-extensions"):
            raise Refused(502, "the target switched protocols without a valid WebSocket handshake")
        conn.send(write_head("HTTP/1.1 101 Switching Protocols",
                             [*end_to_end(pairs), ("Connection", "Upgrade"), ("Upgrade", "websocket")]))
        state["answered"] = state["submitted"] = True
        self.store.submit(ex)                        # now: the messages refer to it, and the socket may stay open for hours
        counts = {"seq": 0, "bytes": 0, "left": 0}

        def note(direction: str, kind: str, size: int, payload: bytes, last: bool = False) -> None:
            if not last and (counts["seq"] >= WS_MESSAGES or counts["bytes"] + len(payload) > WS_BYTES):
                counts["left"] += 1
                return
            counts["seq"] += 1
            counts["bytes"] += len(payload)
            self.store.message(ex, counts["seq"], direction, kind, size, payload)
        out = ws.Reader(True, lambda *m: note("out", *m))
        back = ws.Reader(False, lambda *m: note("in", *m))
        why = relay(conn, state["link"].conn, idle=STREAM_SECONDS, stopped=self._stopped, from_a=out.feed, from_b=back.feed)
        end = f"ended: {why}" + (f"; {counts['left']} more messages were not recorded" if counts["left"] else "")
        note("-", "end", 0, end.encode(), last=True)
        return False


def _gather(pieces, limit: int) -> tuple:
    """``(pieces, whole body)``; the body is None when it is larger than ``limit``, and the pieces still hold all of it."""
    held: list = []
    size = 0
    for piece in pieces:
        held.append(piece)
        size += len(piece)
        if size > limit:
            def rest():
                yield from held
                yield from pieces
            return rest(), None
    return iter(held), b"".join(held)
