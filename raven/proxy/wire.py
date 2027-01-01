"""HTTP/1.1 on sockets, as a proxy needs it: heads are parsed strictly and every message has exactly
one possible length. What two parties could read differently (two lengths, a length next to a
transfer coding, folded lines, bare line feeds, a hop-by-hop list that names an ordinary header) is
refused instead of passed on, so browsing through raven can never smuggle a request.

Bodies are generators of pieces: a piece is forwarded the moment it arrives.
"""
from __future__ import annotations

import re
import select
import socket
import ssl
import time
import zlib
from typing import Callable, Iterator, Optional

MAX_HEAD, MAX_FIELDS = 64 * 1024, 200
MAX_TRAILER = 16 * 1024
MAX_MEMBERS = 64                        # gzip streams in one body; each costs a copy of all that follows it
PIECE = 64 * 1024
HEAD_SECONDS, IO_SECONDS = 15.0, 60.0

TOKEN = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,256}")
_VERSION = re.compile(r"HTTP/1\.[01]")
_TARGET = re.compile("[\x21-\x7e\x80-\xff]{1,65536}")
_CHUNK = re.compile(rb"([0-9a-fA-F]{1,15})[ \t]{0,8}(?:;[^\r\n\x00]{0,1024})?")
_HOP = frozenset({"connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate",
                  "proxy-authentication-info", "te", "trailer", "transfer-encoding", "upgrade", "http2-settings"})
_CONNECTION = frozenset({"close", "keep-alive", "upgrade", "te", "proxy-connection", "http2-settings", "trailer", ""})


class Malformed(Exception):
    """The peer sent something that is not (unambiguous) HTTP/1.1."""


class Cut(Exception):
    """The peer went away or fell silent in the middle of a message."""


class Conn:
    """A socket with a read buffer."""

    def __init__(self, sock, seconds: float = IO_SECONDS):
        self.sock, self.seconds, self.buf = sock, seconds, bytearray()
        sock.settimeout(seconds)

    def fill(self, seconds: Optional[float] = None) -> bool:
        """Read what is there. False at the end of the stream, ``TimeoutError`` after ``seconds``."""
        self.sock.settimeout(max(0.001, self.seconds if seconds is None else seconds))
        data = self.sock.recv(PIECE)
        self.buf += data
        return bool(data)

    def take(self, count: int) -> bytes:
        out = bytes(self.buf[:count])
        del self.buf[:count]
        return out

    def send(self, data) -> None:
        self.sock.settimeout(self.seconds)
        self.sock.sendall(data)

    def head(self, first: float, *, strict: bool) -> bytes:
        """One message head up to and with its empty line; b"" when the peer closed before it began.
        ``first``: how long to wait for the first byte. After it, ``HEAD_SECONDS`` for all."""
        if not self.buf and not self.fill(first):
            return b""
        end_of_head, seen = re.compile(rb"\r\n\r\n" if strict else rb"\n\r?\n"), 0
        deadline = time.monotonic() + HEAD_SECONDS
        while not (found := end_of_head.search(self.buf, max(0, seen - 3))):
            seen = len(self.buf)
            if seen > MAX_HEAD:
                raise Malformed("the head is larger than 64 KiB")
            if not self.fill(deadline - time.monotonic() if deadline > time.monotonic() else 0.001):
                raise Cut("the connection ended inside the head")
        if found.end() > MAX_HEAD:
            raise Malformed("the head is larger than 64 KiB")
        return self.take(found.end())

    def line(self, limit: int) -> bytes:
        while (end := self.buf.find(b"\r\n")) < 0:
            if len(self.buf) > limit:
                raise Malformed("oversized line in a chunked body")
            if not self.fill():
                raise Cut("the connection ended inside a chunked body")
        if end > limit:
            raise Malformed("oversized line in a chunked body")
        line = self.take(end + 2)[:-2]
        if b"\n" in line or b"\r" in line:
            raise Malformed("bare line feed in a chunked body")
        return line

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


# ── heads ────────────────────────────────────────────────────────────────────

def _fields(lines: list) -> list:
    if len(lines) > MAX_FIELDS:
        raise Malformed(f"more than {MAX_FIELDS} header fields")
    pairs = []
    for line in lines:
        name, sep, value = line.partition(":")
        value = value.strip(" \t")
        if not sep or not TOKEN.fullmatch(name):
            raise Malformed("folded or malformed header line")
        if "\r" in value or "\n" in value or "\0" in value:
            raise Malformed("control character in a header")
        pairs.append((name, value))
    return pairs


def request_head(raw: bytes) -> tuple:
    """``(method, target, version, pairs)``"""
    lines = raw.decode("latin-1")[:-4].split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) != 3 or not TOKEN.fullmatch(parts[0]) or not _TARGET.fullmatch(parts[1]) or not _VERSION.fullmatch(parts[2]):
        raise Malformed("not an HTTP/1.1 request line")
    return (*parts, _fields(lines[1:]))


def response_head(raw: bytes) -> tuple:
    """``(status, reason, version, pairs)``. Servers may end lines with a bare line feed; it goes on as CRLF."""
    lines = re.split(r"\r?\n", raw.decode("latin-1").rstrip("\r\n"))
    found = re.fullmatch("(HTTP/1\\.[01]) ([1-5][0-9]{2})(?: ([^\x00-\x08\x0a-\x1f\x7f]{0,500}))?", lines[0])
    if not found:
        raise Malformed("the answer does not start with an HTTP/1.1 status line")
    return int(found[2]), found[3] or "", found[1], _fields(lines[1:])


def values(pairs, name: str) -> list:
    return [v for k, v in pairs if k.lower() == name]


def listed(pairs, name: str) -> list:
    """Lower-case members of a comma-separated header."""
    return [m.strip().lower() for v in values(pairs, name) for m in v.split(",")]


def _length(pairs, *, repeat: bool) -> Optional[int]:
    found = values(pairs, "content-length")
    if not found:
        return None
    if len(set(found)) > 1 or len(found) > 1 and not repeat or not re.fullmatch(r"[0-9]{1,18}", found[0]):
        raise Malformed("conflicting or invalid Content-Length")
    return int(found[0])


def _chunked(pairs, version: str) -> bool:
    codings = values(pairs, "transfer-encoding")
    if not codings:
        return False
    if len(codings) > 1 or codings[0].lower() != "chunked" or version != "HTTP/1.1":
        raise Malformed("unsupported Transfer-Encoding")
    if values(pairs, "content-length"):
        raise Malformed("Content-Length together with Transfer-Encoding")
    return True


def request_size(pairs, version: str):
    """Body length of a request, or "chunked"."""
    if not set(listed(pairs, "connection")) <= _CONNECTION:
        raise Malformed("Connection names an ordinary header")
    return "chunked" if _chunked(pairs, version) else _length(pairs, repeat=False) or 0


def response_size(method: str, status: int, pairs, version: str):
    """Body length of an answer, "chunked", or "close" when the connection's end is its end."""
    size = "chunked" if _chunked(pairs, version) else _length(pairs, repeat=True)
    if method == "HEAD" or status in (204, 304):
        return 0
    return "close" if size is None else size


def end_to_end(pairs, drop=()) -> list:
    """Headers without those that belong to one connection only."""
    return [(k, v) for k, v in pairs if k.lower() not in _HOP and k.lower() not in drop]


def write_head(first: str, pairs) -> bytes:
    return "\r\n".join([first, *(f"{k}: {v}" for k, v in pairs), "", ""]).encode("latin-1")


# ── bodies ───────────────────────────────────────────────────────────────────

def body(conn: Conn, size, seconds: float = IO_SECONDS) -> Iterator[bytes]:
    """The pieces of one body as they arrive, without chunk framing. Raises ``Cut`` when it ends early."""
    try:
        if size == "chunked":
            yield from _chunks(conn, seconds)
        elif size == "close":
            while conn.buf or conn.fill(seconds):
                yield conn.take(PIECE)
        else:
            left = size
            while left:
                if not conn.buf and not conn.fill(seconds):
                    raise Cut(f"the body ended {left} bytes early")
                piece = conn.take(min(left, PIECE))
                left -= len(piece)
                yield piece
    except OSError as exc:                       # includes timeouts
        raise Cut(f"{type(exc).__name__} while reading the body") from None


def _chunks(conn: Conn, seconds: float) -> Iterator[bytes]:
    while True:
        found = _CHUNK.fullmatch(conn.line(1100))
        if not found:
            raise Malformed("invalid chunk size")
        left = int(found[1], 16)
        if not left:
            break
        while left:
            if not conn.buf and not conn.fill(seconds):
                raise Cut("the connection ended inside a chunk")
            piece = conn.take(min(left, PIECE))
            left -= len(piece)
            yield piece
        if conn.line(2):
            raise Malformed("a chunk is longer than announced")
    total = 0
    while line := conn.line(MAX_TRAILER):        # trailers end here: nothing behind a proxy may rely on them
        total += len(line)
        if total > MAX_TRAILER:
            raise Malformed("oversized trailers")


def chunk(piece: bytes) -> bytes:
    return b"%x\r\n%b\r\n" % (len(piece), piece)


def decode(coding: str, data: bytes, limit: int) -> tuple:
    """``(text bytes or None, note)``. At most ``limit`` bytes come out of a compressed body; None
    means that the coding is unknown."""
    coding = coding.strip().lower()
    if coding in ("", "identity"):
        return data, ""
    if coding not in ("gzip", "x-gzip", "deflate"):
        return None, f"content coding {coding[:40]} is not supported"
    window = 31 if coding != "deflate" else 15 if data[:1] and data[0] & 15 == 8 and int.from_bytes(data[:2], "big") % 31 == 0 else -15
    out, members = bytearray(), 0
    try:
        while data and len(out) < limit:
            if members == MAX_MEMBERS:
                return bytes(out), f"unpacking stopped after {MAX_MEMBERS} gzip streams"
            members += 1
            unpack = zlib.decompressobj(window)
            out += unpack.decompress(data, limit - len(out))
            if not unpack.eof:
                break
            data = unpack.unused_data if window == 31 else b""
    except zlib.error:
        return bytes(out), "the compressed body is damaged"
    return bytes(out), f"unpacking stopped at {limit} bytes" if len(out) >= limit else ""


# ── tunnels ──────────────────────────────────────────────────────────────────

class _Side:
    def __init__(self, conn: Conn, seen: Optional[Callable]):
        self.sock, self.seen = conn.sock, seen
        self.out = conn.take(len(conn.buf))      # read ahead from this side, or waiting to be written to it
        self.ended = False
        self.sock.setblocking(False)

    def read(self) -> Optional[bytes]:
        """Bytes, b"" at the end, None when there is nothing now."""
        try:
            return self.sock.recv(PIECE)
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
            return None
        except OSError:
            return b""

    def write(self) -> bool:
        """Send what is waiting. False when the peer is gone."""
        try:
            self.out = self.out[self.sock.send(self.out):]
        except (ssl.SSLWantReadError, ssl.SSLWantWriteError, BlockingIOError):
            pass
        except OSError:
            return False
        return True


def relay(a: Conn, b: Conn, *, idle: float, stopped: Callable[[], bool],
          from_a: Optional[Callable] = None, from_b: Optional[Callable] = None) -> str:
    """Copy bytes both ways until one side ends; returns why. One thread does both directions: a TLS
    object must not be used by two. ``from_a``/``from_b`` see each piece after it was queued for
    sending and cannot change or stop it."""
    left, right = _Side(a, from_a), _Side(b, from_b)
    early = left.out, right.out                  # what was read before the tunnel began belongs to the other side
    left.out, right.out = early[1], early[0]
    for side, data in ((left, early[0]), (right, early[1])):
        if data and side.seen:
            side.seen(data)
    last = time.monotonic()
    while not stopped():
        poll = select.poll() if hasattr(select, "poll") else None
        reads, writes, busy = [], [], False
        for side, other in ((left, right), (right, left)):
            if not side.ended and not other.out:
                reads.append(side.sock)
                busy = busy or bool(getattr(side.sock, "pending", lambda: 0)())
            if side.out:
                writes.append(side.sock)
        if poll is not None:
            for sock in {*reads, *writes}:
                poll.register(sock, (select.POLLIN if sock in reads else 0) | (select.POLLOUT if sock in writes else 0))
            ready = bool(poll.poll(0 if busy else 500))
        else:
            ready = any(select.select(reads, writes, [], 0 if busy else 0.5)[:2])
        if not (ready or busy):
            if time.monotonic() - last > idle:
                return "idle for too long"
            continue
        moved = False
        for side, other in ((left, right), (right, left)):
            if side.out:
                before = len(side.out)
                if not side.write():
                    return "closed"
                moved = moved or len(side.out) < before
            if not side.ended and not other.out and (data := side.read()) is not None:
                moved = True
                if data:
                    other.out = data
                    if side.seen:
                        side.seen(data)
                    if not other.write():
                        return "closed"
                else:
                    side.ended = True
                    if isinstance(side.sock, ssl.SSLSocket) or isinstance(other.sock, ssl.SSLSocket):
                        return "closed"
                    try:
                        other.sock.shutdown(socket.SHUT_WR)
                    except OSError:
                        return "closed"
        if left.ended and right.ended:
            return "closed"
        if moved:
            last = time.monotonic()
        else:
            time.sleep(0.002)                    # TLS records without application data
    return "stopped"
