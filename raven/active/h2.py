"""Scoped HTTP/2 client for what HTTP/1.1 cannot do: single-packet races and gRPC.

It opens no connection of its own: :class:`H2Sender` wraps the session's ``RawSender`` and uses its
target check (scope, client scope test, resolved and pinned public address), its TLS validation,
its header rules (where the session may go) and its accounting, so every guarantee listed in
``raven/active/raw.py`` holds here too. Each stream is one request for ``Client.admit``.

* https with ALPN ``h2``. Cleartext HTTP/2 (prior knowledge) is possible only with
  ``allow_private`` and a non-public address: a local lab.
* One connection per call, closed afterwards. Redirects are never followed, push is refused.
* HPACK (RFC 7541): sent without Huffman and without the dynamic table, credentials as "never
  indexed"; received with both.
* A hostile server is held to one deadline per call, ``MAX_FRAMES`` frames, 16 KiB per frame,
  64 KiB per header block (packed and unpacked) and ``MAX_BODY`` bytes per stream. Both directions
  follow flow control.

Not here: server push, priorities, Huffman for what is sent, CONNECT, and anything malformed on
purpose (no HTTP/2 downgrade smuggling).
"""
from __future__ import annotations

import contextlib
import copy
import ipaddress
import os
import re
import ssl
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

from ..sec_ai.cli import _public
from .http import Req, Resp, StopScan, is_credential
from .loginguard import LoginHeld
from .raw import MAX_BODY, MAX_HEAD, MAX_RACE, MAX_REQUEST, SETTLE, RawSender, WrongScheme, _Reader, _Refused

MAX_STREAMS = MAX_RACE
MAX_FRAMES = 50_000             # per connection, all types
MAX_FRAME = 16_384              # the protocol's default, never raised
WINDOW = 1 << 18                # what the server may send ahead, per stream and per connection
TABLE = 4096                    # HPACK dynamic table for received headers (the protocol's default)
_MAX_INT = (1 << 31) - 1
_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

DATA, HEADERS, PRIORITY, RST_STREAM, SETTINGS, PUSH_PROMISE, PING, GOAWAY, WINDOW_UPDATE, CONTINUATION = range(10)
END_STREAM = ACK = 0x1
END_HEADERS, PADDED, HAS_PRIORITY = 0x4, 0x8, 0x20
ERRORS = ("NO_ERROR", "PROTOCOL_ERROR", "INTERNAL_ERROR", "FLOW_CONTROL_ERROR", "SETTINGS_TIMEOUT", "STREAM_CLOSED",
          "FRAME_SIZE_ERROR", "REFUSED_STREAM", "CANCEL", "COMPRESSION_ERROR", "CONNECT_ERROR", "ENHANCE_YOUR_CALM",
          "INADEQUATE_SECURITY", "HTTP_1_1_REQUIRED")
# Headers of one HTTP/1.1 connection: not allowed in HTTP/2 (RFC 9113, 8.2.2).
_HOP = frozenset({"host", "connection", "upgrade", "keep-alive", "proxy-connection", "transfer-encoding", "http2-settings"})


class H2Unavailable(Exception):
    """The target cannot be reached over HTTP/2; the text says why."""


class H2Error(Exception):
    """The server broke the protocol or one of our limits."""

    def __init__(self, text: str, code: str = "PROTOCOL_ERROR"):
        super().__init__(text)
        self.code = ERRORS.index(code)


def error_name(code: int) -> str:
    return ERRORS[code] if code < len(ERRORS) else f"error {code}"


# ── HPACK (RFC 7541) ─────────────────────────────────────────────────────────

STATIC = tuple((n.encode(), v.encode()) for n, _, v in (item.partition("=") for item in (
    ":authority|:method=GET|:method=POST|:path=/|:path=/index.html|:scheme=http|:scheme=https|:status=200|:status=204|"
    ":status=206|:status=304|:status=400|:status=404|:status=500|accept-charset|accept-encoding=gzip, deflate|"
    "accept-language|accept-ranges|accept|access-control-allow-origin|age|allow|authorization|cache-control|"
    "content-disposition|content-encoding|content-language|content-length|content-location|content-range|content-type|"
    "cookie|date|etag|expect|expires|from|host|if-match|if-modified-since|if-none-match|if-range|if-unmodified-since|"
    "last-modified|link|location|max-forwards|proxy-authenticate|proxy-authorization|range|referer|refresh|retry-after|"
    "server|set-cookie|strict-transport-security|transfer-encoding|user-agent|vary|via|www-authenticate").split("|")))
_STATIC_PAIR = {pair: i for i, pair in reversed(list(enumerate(STATIC, 1)))}
_STATIC_NAME = {pair[0]: i for i, pair in reversed(list(enumerate(STATIC, 1)))}

# Code lengths of the symbols 0 to 256 (256 = EOS), RFC 7541 Appendix B. The code is canonical:
# the lengths define it.
_HUFFMAN_LENGTHS = bytes.fromhex(
    "0d171c1c1c1c1c1c1c181e1c1c1e1c1c1c1c1c1c1c1c1e1c1c1c1c1c1c1c1c1c"
    "060a0a0c0d06080b0a0a080b080606060505050606060606060607080f060c0a"
    "0d06070707070707070707070707070707070707070707070807080d130d0e06"
    "0f050605060506060605070706060605060706050506070707"
    "07070f0b0e0d1c"
    "141614141616161716171717171718171818161718171717171516171617171816151416161717151716161815161717151516151716171714161616171616171a"
    "1a1413161716191a1a1a1b1b1a181913151a1b1b1a1b1815151a1a1c1b1b1b14181415161515171616191918181a171a1b1a1a1b1b1b1b1b1c1b1b1b1b1b1a1e")


def _huffman_table() -> dict:
    """``1`` followed by the code's bits -> symbol."""
    table, code, last = {}, 0, 0
    for length, symbol in sorted((n, s) for s, n in enumerate(_HUFFMAN_LENGTHS)):
        code <<= length - last
        table[1 << length | code] = symbol
        code, last = code + 1, length
    return table


_HUFFMAN = _huffman_table()


def huffman_decode(data: bytes) -> bytes:
    out, code = bytearray(), 1
    for byte in data:
        for shift in range(7, -1, -1):
            code = code << 1 | byte >> shift & 1
            symbol = _HUFFMAN.get(code)
            if symbol is not None:
                if symbol == 256:
                    raise H2Error("EOS inside a Huffman string", "COMPRESSION_ERROR")
                out.append(symbol)
                code = 1
    if code.bit_length() > 8 or code & code + 1:         # the padding is at most 7 bits, all ones
        raise H2Error("bad Huffman padding", "COMPRESSION_ERROR")
    return bytes(out)


def _integer(value: int, prefix: int, first: int = 0) -> bytes:
    limit = (1 << prefix) - 1
    if value < limit:
        return bytes((first | value,))
    out, value = bytearray((first | limit,)), value - limit
    while value > 127:
        out.append(value & 127 | 128)
        value >>= 7
    out.append(value)
    return bytes(out)


def hpack_encode(headers) -> bytes:
    """Header block for ``(name, value)`` byte pairs, independent of any table state."""
    out = bytearray()
    for name, value in headers:
        if index := _STATIC_PAIR.get((name, value)) if value else None:
            out += _integer(index, 7, 0x80)
            continue
        index = _STATIC_NAME.get(name, 0)
        out += _integer(index, 4, 0x10 if name[:1] != b":" and is_credential(name.decode("latin-1")) else 0)
        for text in (value,) if index else (name, value):
            out += _integer(len(text), 7) + text
    return bytes(out)


class HpackDecoder:
    """Decoder state of one connection. ``limit``: bytes of one decoded header list, counted as
    the RFC counts them (32 more per header)."""

    def __init__(self, max_size: int = TABLE, limit: int = MAX_HEAD):
        self.allowed = self.max_size = max_size
        self.limit, self.size, self.table = limit, 0, deque()

    def _integer(self, prefix: int) -> int:
        limit = (1 << prefix) - 1
        value, shift = self._byte() & limit, 0
        if value < limit:
            return value
        while True:
            byte = self._byte()
            value += (byte & 127) << shift
            shift += 7
            if byte < 128:
                return value
            if shift > 28:
                raise H2Error("oversized HPACK integer", "COMPRESSION_ERROR")

    def _byte(self) -> int:
        if self.pos >= len(self.data):
            raise H2Error("truncated header block", "COMPRESSION_ERROR")
        self.pos += 1
        return self.data[self.pos - 1]

    def _string(self) -> bytes:
        packed = self.pos < len(self.data) and self.data[self.pos] & 0x80
        length = self._integer(7)
        part = self.data[self.pos:self.pos + length]
        if len(part) < length:
            raise H2Error("truncated header block", "COMPRESSION_ERROR")
        self.pos += length
        return huffman_decode(part) if packed else part

    def _entry(self, index: int) -> tuple:
        if 1 <= index <= len(STATIC):
            return STATIC[index - 1]
        if 0 <= index - len(STATIC) - 1 < len(self.table):
            return self.table[index - len(STATIC) - 1]
        raise H2Error(f"HPACK index {index} does not exist", "COMPRESSION_ERROR")

    def _evict(self, room: int = 0) -> None:
        while self.table and self.size + room > self.max_size:
            name, value = self.table.pop()
            self.size -= len(name) + len(value) + 32

    def decode(self, data: bytes) -> list:
        self.data, self.pos = bytes(data), 0
        out, total = [], 0
        while self.pos < len(self.data):
            first = self.data[self.pos]
            if first & 0xE0 == 0x20:
                size = self._integer(5)
                if out or size > self.allowed:
                    raise H2Error("bad HPACK table size update", "COMPRESSION_ERROR")
                self.max_size = size
                self._evict()
                continue
            if first & 0x80:
                pair = self._entry(self._integer(7))
            else:
                index = self._integer(6 if first & 0x40 else 4)
                pair = (self._entry(index)[0] if index else self._string(), self._string())
            cost = len(pair[0]) + len(pair[1]) + 32
            if first & 0xC0 == 0x40:
                self._evict(cost)
                if cost <= self.max_size:
                    self.table.appendleft(pair)
                    self.size += cost
            out.append(pair)
            total += cost
            if total > self.limit:
                raise H2Error("oversized response header list", "ENHANCE_YOUR_CALM")
        return out


# ── one connection ───────────────────────────────────────────────────────────

def frame(kind: int, flags: int, stream: int, payload: bytes = b"") -> bytes:
    return len(payload).to_bytes(3, "big") + bytes((kind, flags)) + stream.to_bytes(4, "big") + payload


@dataclass
class Stream:
    id: int
    window: int                                     # bytes we may still send
    limit: int = MAX_BODY
    room: int = WINDOW                              # bytes the server may still send: always credited in time
    status: int = 0
    headers: list = field(default_factory=list)     # (name, value) text pairs
    trailers: list = field(default_factory=list)
    body: bytearray = field(default_factory=bytearray)
    done: bool = False
    truncated: bool = False
    error: str = ""
    ended: float = 0.0

    def finish(self, error: str = "") -> None:
        if not self.done:
            self.done, self.error, self.ended = True, error[:200], time.monotonic()


class H2Connection:
    """Client side of one connection on a connected socket. Not thread-safe: the caller sends
    and then calls :meth:`run` until what it waits for is there."""

    def __init__(self, sock, deadline: float, stop):
        self.sock, self.reader = sock, _Reader(sock, deadline, stop)
        self.streams: dict = {}
        self.settings: dict = {}            # id -> value, as announced by the server
        self.window, self.room = 65_535, WINDOW
        self.hpack = HpackDecoder()
        self.next_id, self.frames, self.pongs = 1, 0, 0
        self.closing = ""                   # what the server's GOAWAY said
        self._resize = False                # the server shrank our (unused) encoder table: say so once

    @property
    def max_streams(self) -> int:
        return self.settings.get(3, _MAX_INT)

    def _send(self, data: bytes) -> None:
        self.sock.settimeout(max(self.reader.deadline - time.monotonic(), 0.01))
        self.sock.sendall(data)

    def start(self) -> None:
        """Preface and settings, both ways."""
        mine = b"".join(k.to_bytes(2, "big") + v.to_bytes(4, "big") for k, v in ((2, 0), (4, WINDOW), (6, MAX_HEAD)))
        self._send(_PREFACE + frame(SETTINGS, 0, 0, mine)
                   + frame(WINDOW_UPDATE, 0, 0, (WINDOW - 65_535).to_bytes(4, "big")))
        self._need(5)
        if self.reader.buf.startswith(b"HTTP/"):
            raise H2Unavailable("the server answered in HTTP/1.x")
        if self.reader.buf[3] != SETTINGS or self.reader.buf[4] & ACK:
            raise H2Error("the server did not start with SETTINGS")
        self.step()

    def run(self, until) -> None:
        while not until():
            self.step()

    def ping(self) -> None:
        """Wait until the server has answered a PING: it has then read everything sent before."""
        want = self.pongs + 1
        self._send(frame(PING, 0, 0, os.urandom(8)))
        self.run(lambda: self.pongs >= want)

    def close(self, code: int = 0) -> None:
        with contextlib.suppress(OSError):
            self.sock.settimeout(1)
            self.sock.sendall(frame(GOAWAY, 0, 0, bytes(4) + code.to_bytes(4, "big")))

    # ── sending ──────────────────────────────────────────────────────────────

    def open(self, headers, *, end: bool, limit: int = MAX_BODY) -> Stream:
        """Start a request. ``end``: it has no body and is complete with its headers."""
        if self.closing:
            raise H2Error(self.closing)
        stream = Stream(self.next_id, self.settings.get(4, 65_535), limit)
        self.next_id += 2
        block = (b"\x20" if self._resize else b"") + hpack_encode(headers)
        self._resize = False
        parts = [block[i:i + MAX_FRAME] for i in range(0, len(block), MAX_FRAME)]
        wire = b"".join(frame(CONTINUATION if i else HEADERS, (END_STREAM if end and not i else 0)
                              | (END_HEADERS if i == len(parts) - 1 else 0), stream.id, part) for i, part in enumerate(parts))
        self.streams[stream.id] = stream
        self._send(wire)
        return stream

    def send_body(self, stream: Stream, data: bytes, *, end: bool) -> None:
        """Send ``data`` as the server's flow control allows; stops when the answer is already complete."""
        pos = 0
        while not stream.done and (pos < len(data) or end):
            size = min(len(data) - pos, self.window, stream.window, MAX_FRAME)
            if size <= 0 and pos < len(data):
                self.step()
                continue
            last = pos + size == len(data)
            self._send(self.body_frame(stream, data[pos:pos + size], end and last))
            pos += size
            if last:
                return

    def body_frame(self, stream: Stream, data: bytes, end: bool) -> bytes:
        self.window -= len(data)
        stream.window -= len(data)
        return frame(DATA, END_STREAM if end else 0, stream.id, data)

    def reset(self, stream: Stream, code: str, error: str = "") -> None:
        stream.finish(error)
        with contextlib.suppress(OSError):
            self._send(frame(RST_STREAM, 0, stream.id, ERRORS.index(code).to_bytes(4, "big")))

    # ── receiving ────────────────────────────────────────────────────────────

    def _need(self, count: int) -> None:
        while len(self.reader.buf) < count:
            self.reader._fill()

    def _frame(self) -> tuple:
        if time.monotonic() > self.reader.deadline:     # buffered frames must not outlive it either
            raise TimeoutError
        self.frames += 1
        if self.frames > MAX_FRAMES:
            raise H2Error("too many frames", "ENHANCE_YOUR_CALM")
        self._need(9)
        buf = self.reader.buf
        size = int.from_bytes(buf[:3], "big")
        kind, flags, stream = buf[3], buf[4], int.from_bytes(buf[5:9], "big") & _MAX_INT
        if size > MAX_FRAME:
            raise H2Error("oversized frame", "FRAME_SIZE_ERROR")
        self._need(9 + size)
        payload = bytes(buf[9:9 + size])
        del buf[:9 + size]
        return kind, flags, stream, payload

    def step(self) -> None:
        """Read and act on one frame."""
        kind, flags, sid, payload = self._frame()
        if kind in (DATA, HEADERS, PRIORITY, RST_STREAM, CONTINUATION) and (not sid or sid % 2 == 0 or sid >= self.next_id):
            raise H2Error("frame on a stream that was never opened")
        if kind in (SETTINGS, PING, GOAWAY) and sid:
            raise H2Error("connection frame on a stream")
        stream = self.streams.get(sid)
        if kind == DATA:
            self._on_data(stream, flags, payload)
        elif kind == HEADERS:
            self._on_headers(stream, flags, payload)
        elif kind == SETTINGS:
            self._on_settings(flags, payload)
        elif kind == PING:
            _size(payload, 8)
            if flags & ACK:
                self.pongs += 1
            else:
                self._send(frame(PING, ACK, 0, payload))
        elif kind == RST_STREAM:
            _size(payload, 4)
            stream.finish("stream reset by the server: " + error_name(int.from_bytes(payload, "big")))
        elif kind == GOAWAY:
            if len(payload) < 8:
                raise H2Error("short GOAWAY", "FRAME_SIZE_ERROR")
            last, code = int.from_bytes(payload[:4], "big") & _MAX_INT, int.from_bytes(payload[4:8], "big")
            self.closing = "connection closed by the server: " + error_name(code)
            for other in self.streams.values():
                if other.id > last:
                    other.finish(self.closing + ", request not processed")
        elif kind == WINDOW_UPDATE:
            _size(payload, 4)
            step = int.from_bytes(payload, "big") & _MAX_INT
            if not sid:
                self.window += step
            elif stream:
                stream.window += step
            if not step or max(self.window, stream.window if stream else 0) > _MAX_INT:
                raise H2Error("bad WINDOW_UPDATE", "FLOW_CONTROL_ERROR" if step else "PROTOCOL_ERROR")
        elif kind == PUSH_PROMISE:
            raise H2Error("server push although it is switched off")
        elif kind == CONTINUATION:
            raise H2Error("CONTINUATION without HEADERS")
        # PRIORITY and unknown types are ignored, as the RFC asks.

    def _on_settings(self, flags: int, payload: bytes) -> None:
        if flags & ACK:
            return
        if len(payload) % 6:
            raise H2Error("bad SETTINGS length", "FRAME_SIZE_ERROR")
        for i in range(0, len(payload), 6):
            key, value = int.from_bytes(payload[i:i + 2], "big"), int.from_bytes(payload[i + 2:i + 6], "big")
            if key == 4:
                if value > _MAX_INT:
                    raise H2Error("bad initial window", "FLOW_CONTROL_ERROR")
                for stream in self.streams.values():
                    stream.window += value - self.settings.get(4, 65_535)
            elif key == 1 and value < TABLE:
                self._resize = True
            if key <= 6:
                self.settings[key] = value
        self._send(frame(SETTINGS, ACK, 0))

    def _on_data(self, stream: Stream, flags: int, payload: bytes) -> None:
        size = len(payload)
        self.room -= size
        stream.room -= size
        if self.room < WINDOW // 2:
            self._send(frame(WINDOW_UPDATE, 0, 0, (WINDOW - self.room).to_bytes(4, "big")))
            self.room = WINDOW
        if stream.done:
            return
        if not stream.status:
            return self.reset(stream, "PROTOCOL_ERROR", "malformed response: body before the headers")
        data = _unpad(flags, payload)
        left = stream.limit - len(stream.body)
        stream.body += data[:left]
        if len(data) > left:
            stream.truncated = True
            return self.reset(stream, "CANCEL")
        if flags & END_STREAM:
            stream.finish()
        elif stream.room < WINDOW // 2:
            self._send(frame(WINDOW_UPDATE, 0, stream.id, (WINDOW - stream.room).to_bytes(4, "big")))
            stream.room = WINDOW

    def _on_headers(self, stream: Stream, flags: int, payload: bytes) -> None:
        block = bytearray(_unpad(flags, payload))
        if flags & HAS_PRIORITY:
            if len(block) < 5:
                raise H2Error("short HEADERS frame", "FRAME_SIZE_ERROR")
            del block[:5]
        ended = flags & END_HEADERS
        while not ended:
            kind, more, sid, payload = self._frame()
            if kind != CONTINUATION or sid != stream.id:
                raise H2Error("header block interrupted by another frame")
            block += payload
            if len(block) > MAX_HEAD:
                raise H2Error("oversized response header block", "ENHANCE_YOUR_CALM")
            ended = more & END_HEADERS
        # Decoded even for a stream nobody waits for: the table is shared by the connection.
        pairs = [(k.decode("latin-1").lower(), re.sub("[\r\n\0]", " ", v.decode("latin-1")).strip())
                 for k, v in self.hpack.decode(block)]
        if stream.done:
            return
        if stream.status:
            if not flags & END_STREAM:
                return self.reset(stream, "PROTOCOL_ERROR", "malformed response: a second header block")
            stream.trailers = [p for p in pairs if not p[0].startswith(":")]
            return stream.finish()
        status = [v for k, v in pairs if k == ":status"]
        if len(status) != 1 or not re.fullmatch(r"[1-9][0-9]{2}", status[0], re.A):
            return self.reset(stream, "PROTOCOL_ERROR", "malformed response: no valid :status")
        if status[0][0] == "1" and not flags & END_STREAM:
            return
        stream.status, stream.headers = int(status[0]), [p for p in pairs if not p[0].startswith(":")]
        if flags & END_STREAM:
            stream.finish()


def _size(payload: bytes, size: int) -> None:
    if len(payload) != size:
        raise H2Error("bad frame length", "FRAME_SIZE_ERROR")


def _unpad(flags: int, payload: bytes) -> bytes:
    if not flags & PADDED:
        return payload
    if not payload or payload[0] >= len(payload):
        raise H2Error("padding longer than the frame")
    return payload[1:len(payload) - payload[0]]


# ── the scoped sender ────────────────────────────────────────────────────────

@dataclass
class H2Resp(Resp):
    """A response with its trailers (lower-case names), which gRPC puts its status in."""

    trailers: dict = field(default_factory=dict)


def _joined(pairs) -> dict:
    out: dict = {}
    for name, value in pairs:
        out[name] = f"{out[name]}, {value}" if name in out else value
    return out


def _resp(stream: Stream, started: float) -> H2Resp:
    return H2Resp(ok=stream.status > 0 and not stream.error, status=stream.status, headers=_joined(stream.headers),
                  body=bytes(stream.body).decode("utf-8", "replace"), raw=bytes(stream.body),
                  elapsed_ms=max(int((stream.ended - started) * 1000), 0), error=stream.error, truncated=stream.truncated,
                  header_pairs=tuple(stream.headers), trailers=_joined(stream.trailers))


class H2Sender:
    """HTTP/2 through the gates of ``raw`` (``session.raw_send``). Keeps no per-request state."""

    def __init__(self, raw: RawSender):
        self.raw = copy.copy(raw)                   # same scope, client and header rules, own ALPN offer
        self.raw._tls = ssl.create_default_context()
        self.raw._tls.set_alpn_protocols(["h2", "http/1.1"])

    def _target(self, url: str):
        t = self.raw._target(url)
        if t.scheme == "http" and not (self.raw._private and not any(_public(ipaddress.ip_address(ip)) for ip in t.ips)):
            raise _Refused("HTTP/2 needs https (cleartext HTTP/2 is used for a local lab only)")
        return t

    def _headers(self, req: Req, t, body: bytes, identity: bool) -> list:
        lines = self.raw.head_lines(req, identity=identity)
        out = [(b":method", req.method.encode()), (b":scheme", t.scheme.encode()),
               (b":authority", urlsplit(t.url).netloc.encode()), (b":path", lines[0].split(b" ")[1])]
        for line in lines[1:]:
            name, _, value = line.partition(b":")
            name, value = name.lower(), value.strip()
            if name.decode() not in _HOP and (name != b"te" or value.lower() == b"trailers"):
                out.append((name, value))
        if body or req.method in ("POST", "PUT", "PATCH"):
            out.append((b"content-length", b"%d" % len(body)))
        if len(body) + sum(len(k) + len(v) for k, v in out) > MAX_REQUEST:
            raise ValueError("request too large")
        return out

    @contextlib.contextmanager
    def _connection(self, t):
        with self.raw._connect(t, self.raw.timeout) as sock:
            if t.scheme == "https" and sock.selected_alpn_protocol() != "h2":
                raise H2Unavailable("the server does not offer HTTP/2 (ALPN)")
            conn = H2Connection(sock, time.monotonic() + self.raw.timeout, self.raw.client.stop)
            code = 0
            try:
                conn.start()
                yield conn
            except H2Error as exc:
                code = exc.code
                raise
            finally:
                conn.close(code)

    def probe(self, url: str) -> dict:
        """Connect and exchange settings, without a request (counted as one all the same). Returns
        ``{"max_streams": n}``; raises :class:`H2Unavailable` when HTTP/2 cannot be used."""
        try:
            t = self._target(url)
            self.raw.client.admit(t.host)
            with self._connection(t) as conn:
                return {"max_streams": conn.max_streams}
        except _ERRORS as exc:
            raise H2Unavailable(_text(exc)) from None

    def request(self, req: Req, *, body: Optional[bytes] = None, identity: bool = True,
                timeout: Optional[float] = None, max_body: int = MAX_BODY) -> H2Resp:
        """One request on a fresh connection. ``body`` replaces ``req.body`` with raw bytes. A failure
        is a response with ``ok`` false and ``error``; only ``StopScan`` is raised."""
        data = req.body.encode("utf-8") if body is None else body
        try:
            t = self._target(req.url)
            headers = self._headers(req, t, data, identity)
        except (_Refused, ValueError) as exc:
            return H2Resp(blocked=getattr(exc, "blocked", True), error=str(exc))
        try:
            with self.raw.logins([_plain_req(t, headers, data)]) as answers:
                self.raw.client.admit(t.host)
                sent = self.raw.client._clock()
                answers.append(self._one(t, headers, data, timeout, max_body))
        except LoginHeld as exc:
            return H2Resp(blocked=True, error=str(exc))
        self.raw._account(t.host, answers[0], req, sent=sent)
        return answers[0]

    def _one(self, t, headers: list, data: bytes, timeout: Optional[float], max_body: int) -> H2Resp:
        stream, started = None, time.monotonic()
        try:
            with self._connection(t) as conn:
                started = time.monotonic()
                conn.reader.deadline = started + (timeout or self.raw.timeout)
                stream = conn.open(headers, end=not data, limit=max_body)
                try:
                    if data:
                        conn.send_body(stream, data, end=True)
                    conn.run(lambda: stream.done)
                except StopScan:
                    asked = _plain_req(t, headers, data)
                    self.raw.client.journal(Req(asked.url, asked.method), "sent, stopped before the answer")
                    raise
        except _ERRORS as exc:
            stream = stream or Stream(0, 0)
            stream.finish(_text(exc))
        return _resp(stream, started)

    def race_window(self, reqs: list, warmup: bool = True) -> list:
        """Single-packet race: every request goes out on its own stream of one connection, without
        its last byte (without a body: without the empty DATA frame that ends it). When the
        server has confirmed that it read all of that (PING), the missing frames leave in one write,
        small enough for one TLS record and one TCP segment, so network jitter cannot spread them.

        At most ``MAX_STREAMS`` requests, all to one origin. Answers come back in the order of ``reqs``;
        ``elapsed_ms`` counts from the release. ``warmup`` sends one GET for ``/`` on the same
        connection first. As in ``RawSender.race`` the whole group is admitted before it starts."""
        reqs = list(reqs)
        if not 1 <= len(reqs) <= MAX_STREAMS:
            raise ValueError(f"a race needs 1 to {MAX_STREAMS} requests")
        try:
            targets = {url: self._target(url) for url in dict.fromkeys(r.url for r in reqs)}
            t = targets[reqs[0].url]
            if any((o.scheme, o.authority) != (t.scheme, t.authority) for o in targets.values()):
                raise ValueError("a single-packet race needs one origin for all requests")
            bodies = [r.body.encode("utf-8") for r in reqs]
            heads = [self._headers(r, targets[r.url], b, True) for r, b in zip(reqs, bodies)]
            first = self._headers(Req(f"{t.scheme}://{t.authority}/"), t, b"", True) if warmup else None
        except (_Refused, ValueError) as exc:
            return [H2Resp(blocked=getattr(exc, "blocked", True), error=str(exc)) for _ in reqs]
        client = self.raw.client
        if client.remaining < len(reqs) + bool(warmup):
            raise StopScan(f"request budget too small for a group of {len(reqs)}")
        try:
            with self.raw.logins([_plain_req(targets[r.url], h, b) for r, h, b in zip(reqs, heads, bodies)]) as answers:
                answers += self._window(reqs, t, bodies, heads, first)
        except LoginHeld as exc:
            return [H2Resp(blocked=True, error=str(exc)) for _ in reqs]
        return answers

    def _window(self, reqs: list, t, bodies: list, heads: list, first) -> list:
        client, warmup = self.raw.client, first is not None
        for _ in range(len(reqs) + bool(warmup)):
            client.admit(t.host)
        streams, started, sent = [], time.monotonic(), client._clock()
        try:
            with self._connection(t) as conn:
                if conn.max_streams < len(reqs):
                    raise H2Unavailable(f"the server allows only {conn.max_streams} requests at once on a connection")
                if warmup:
                    early = conn.open(first, end=True)
                    conn.run(lambda: early.done)
                    if client.record is not None:
                        client.record(Req(f"{t.scheme}://{t.authority}/"), _resp(early, started))
                for head, body in zip(heads, bodies):
                    streams.append(conn.open(head, end=False))
                    conn.send_body(streams[-1], body[:-1], end=False)
                conn.ping()
                conn.run(lambda: conn.window >= len(reqs) and all(s.done or s.window > 0 for s in streams))
                if client.stop.wait(SETTLE):
                    raise StopScan("stopped")           # the requests stay incomplete and are dropped
                last = b"".join(conn.body_frame(s, b[-1:], True) for s, b in zip(streams, bodies) if not s.done)
                started = time.monotonic()
                conn.reader.deadline = started + self.raw.timeout
                conn._send(last)
                conn.run(lambda: all(s.done for s in streams))
        except StopScan:
            for r in reqs[:len(streams)]:
                client.journal(Req(r.url, r.method), "part of a group, stopped before its answer")
            raise
        except _ERRORS as exc:
            streams += [Stream(0, 0) for _ in reqs[len(streams):]]
            for s in streams:
                s.finish(_text(exc))
        out = [_resp(s, started) for s in streams]
        for r, resp in zip(reqs, out):
            self.raw._account(t.host, resp, r, sent=sent)
        return out


def _plain_req(t, headers: list, body: bytes) -> Req:
    """A request as it will be sent, for the login guard."""
    text = [(k.decode("latin-1"), v.decode("latin-1")) for k, v in headers]
    method, path = (next(v for k, v in text if k == name) for name in (":method", ":path"))
    return Req(f"{t.scheme}://{t.authority}{path}", method, tuple(p for p in text if p[0][:1] != ":"), body.decode("utf-8", "replace"))


_ERRORS = (_Refused, H2Unavailable, H2Error, EOFError, OSError)         # TimeoutError is an OSError


def _text(exc: Exception) -> str:
    if isinstance(exc, TimeoutError):
        return "timed out"
    if isinstance(exc, EOFError):
        return "connection closed"
    if isinstance(exc, H2Error):
        return f"HTTP/2 error: {exc}"
    return str(exc) if isinstance(exc, (_Refused, H2Unavailable, WrongScheme)) else f"{type(exc).__name__}: {exc}"[:200]
