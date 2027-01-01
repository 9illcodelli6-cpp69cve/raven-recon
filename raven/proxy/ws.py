"""Passive reader of WebSocket frames (RFC 6455): it is shown bytes that were already passed on, so
nothing it meets can delay, change or end the connection. Invalid framing only ends the recording."""
from __future__ import annotations

from typing import Callable

MAX_MESSAGE = 64 * 1024                 # bytes kept of one message


class Reader:
    """One direction. ``sink(kind, size, payload)`` gets each complete message, ``payload`` holding
    its first ``MAX_MESSAGE`` bytes; ``sink("invalid", 0, reason)`` comes once, after which bytes are ignored."""

    def __init__(self, masked: bool, sink: Callable[[str, int, bytes], None]):
        self._masked, self._sink = masked, sink
        self._buf = bytearray()
        self._inside = False            # a frame header was read, its payload not yet completely
        self._opcode, self._fin, self._left, self._mask, self._pos = 0, True, 0, b"", 0
        self._kind, self._size, self._data = "", 0, bytearray()      # the message its frames belong to
        self._control = bytearray()
        self.broken = False

    def feed(self, data: bytes) -> None:
        if self.broken:
            return
        self._buf += data
        try:
            while self._inside or self._header():
                self._payload()
                if self._left:
                    return
                self._inside = False
                self._end_of_frame()
        except ValueError as exc:
            self.broken = True
            self._buf.clear()
            self._sink("invalid", 0, str(exc).encode())

    def _header(self) -> bool:
        """Take one frame header from the buffer; False when it is not complete yet."""
        buf = self._buf
        if len(buf) < 2:
            return False
        fin, opcode, size, pos = bool(buf[0] & 128), buf[0] & 15, buf[1] & 127, 2
        if buf[0] & 0x70 or opcode not in (0, 1, 2, 8, 9, 10):
            raise ValueError("reserved bits or opcode")
        if bool(buf[1] & 128) != self._masked:
            raise ValueError("masking on the wrong side")
        if opcode >= 8 and (size > 125 or not fin):
            raise ValueError("oversized or fragmented control frame")
        if opcode in (1, 2) and self._kind or opcode == 0 and not self._kind:
            raise ValueError("fragments out of order")
        if size >= 126:
            pos = 4 if size == 126 else 10
            if len(buf) < pos:
                return False
            size = int.from_bytes(buf[2:pos], "big")
            if size >> 63:
                raise ValueError("impossible length")
        end = pos + 4 * self._masked
        if len(buf) < end:
            return False
        self._mask = bytes(buf[pos:end])
        del buf[:end]
        self._opcode, self._fin, self._left, self._pos, self._inside = opcode, fin, size, 0, True
        if opcode in (1, 2):
            self._kind, self._size, self._data = "text" if opcode == 1 else "binary", 0, bytearray()
        elif opcode >= 8:
            self._control = bytearray()
        return True

    def _payload(self) -> None:
        count = min(self._left, len(self._buf))
        keep, size = (self._control, 125) if self._opcode >= 8 else (self._data, MAX_MESSAGE)
        part = bytes(self._buf[:max(0, min(count, size - len(keep)))])
        if self._mask and part:
            shift = self._pos % 4
            key = (self._mask[shift:] + self._mask[:shift]) * (len(part) // 4 + 1)
            part = (int.from_bytes(part, "big") ^ int.from_bytes(key[:len(part)], "big")).to_bytes(len(part), "big")
        keep += part
        del self._buf[:count]
        self._left -= count
        self._pos += count
        if self._opcode < 8:
            self._size += count

    def _end_of_frame(self) -> None:
        if self._opcode == 8:
            self._sink("close", len(self._control), bytes(self._control))
        elif self._opcode < 8 and self._fin:
            self._sink(self._kind, self._size, bytes(self._data))
            self._kind, self._data = "", bytearray()
