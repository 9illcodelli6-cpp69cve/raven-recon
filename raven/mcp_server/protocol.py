"""JSON-RPC 2.0 over two byte streams, as the Model Context Protocol uses it (one message per line). No RAVEN imports.

Speaks the revisions that open with ``initialize``. Clients that know the 2026-07-28 revision probe with
``server/discover``; the plain "method not found" they get here tells them to fall back to ``initialize``.
2025-03-26 is left out on purpose: it obliges a server to accept batches.

Output is pure ASCII JSON: no character of a result can end a line early or fail to encode.
"""
from __future__ import annotations

import json
import threading
from dataclasses import dataclass, field
from typing import Any, BinaryIO, Callable, Optional

VERSIONS = ("2025-11-25", "2025-06-18", "2024-11-05")
MAX_LINE = 4 * 1024 * 1024
MAX_CALLS = 8                           # tool calls served at the same time
PARSE, INVALID, NO_METHOD, BAD_PARAMS = -32700, -32600, -32601, -32602


class RpcError(Exception):
    def __init__(self, code: int, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class Call:
    """One running ``tools/call``."""

    id: Any
    token: Any = None                   # progress token, when the client wants progress
    cancelled: threading.Event = field(default_factory=threading.Event)
    send: Optional[Callable[[dict], None]] = None
    _last: float = -1.0

    def progress(self, value: float, total: Optional[float] = None, message: str = "") -> None:
        """Only a value above the last one is sent: the protocol wants it to grow."""
        if self.token is None or self.cancelled.is_set() or value <= self._last:
            return
        self._last = value
        self.send({"jsonrpc": "2.0", "method": "notifications/progress", "params": {
            "progressToken": self.token, "progress": value, **({"total": total} if total else {}),
            **({"message": message} if message else {})}})


def _once(pairs: list) -> dict:
    out = dict(pairs)
    if len(out) != len(pairs):          # two readers could each see another value
        raise RpcError(INVALID, "a key is given twice")
    return out


def _constant(name: str):
    raise RpcError(INVALID, f"{name} is not JSON")


def _is_id(value: Any) -> bool:
    return type(value) is int or isinstance(value, str) and len(value) <= 200


class Server:
    """``handler`` has ``tools() -> list``, ``has(name) -> bool`` and ``call(name, arguments, Call) -> result dict``."""

    def __init__(self, source: BinaryIO, sink: BinaryIO, handler: Any, info: dict, instructions: str = ""):
        self._in, self._out, self.handler, self.info, self.instructions = source, sink, handler, info, instructions
        self.closed = threading.Event()         # input ended, output broke or the owner wants to stop
        self.capabilities: dict = {}            # the client's
        self.version = ""
        self._write_lock, self._lock = threading.Lock(), threading.Lock()
        self._calls: dict = {}
        self._asked: dict = {}                  # our request id -> [event, answer]
        self._number = 0

    # ── output ───────────────────────────────────────────────────────────────
    def _send(self, message: dict) -> None:
        data = json.dumps(message, separators=(",", ":"), allow_nan=False).encode("ascii") + b"\n"
        try:
            with self._write_lock:
                self._out.write(data)
                self._out.flush()
        except (OSError, ValueError):           # the client is gone
            self.closed.set()

    def _error(self, mid: Any, exc: RpcError) -> None:
        """A message whose id could not be read is answered without one: the protocol's ids are never null."""
        self._send({"jsonrpc": "2.0", **({} if mid is None else {"id": mid}), "error": {"code": exc.code, "message": str(exc)}})

    # ── input ────────────────────────────────────────────────────────────────
    def serve(self) -> None:
        """Read until the input ends or ``closed`` is set. Never blocks on a tool."""
        threading.Thread(target=self._read, name="mcp-reader", daemon=True).start()
        self.closed.wait()
        with self._lock:
            for call in self._calls.values():
                call.cancelled.set()
            for event, _ in self._asked.values():
                event.set()

    def _read(self) -> None:
        try:
            while not self.closed.is_set():
                line = self._in.readline(MAX_LINE + 1)
                if not line.endswith(b"\n"):
                    if len(line) <= MAX_LINE:
                        return                  # the end, or a message cut off by it
                    while line and not line.endswith(b"\n"):
                        line = self._in.readline(65536)
                    self._error(None, RpcError(INVALID, f"message longer than {MAX_LINE} bytes"))
                elif line.strip():
                    self._message(line)
        except (OSError, ValueError):
            pass
        finally:
            self.closed.set()

    def _message(self, line: bytes) -> None:
        mid = None
        try:
            try:
                msg = json.loads(line.decode("utf-8"), object_pairs_hook=_once, parse_constant=_constant)
            except RpcError:
                raise
            except (ValueError, RecursionError):
                raise RpcError(PARSE, "not valid JSON") from None
            if not isinstance(msg, dict):
                raise RpcError(INVALID, "a message must be one JSON object, batches are not supported")
            mid = msg.get("id") if _is_id(msg.get("id")) else None
            if msg.get("jsonrpc") != "2.0":
                raise RpcError(INVALID, 'jsonrpc must be "2.0"')
            if "method" not in msg and ("result" in msg or "error" in msg):
                return self._answered(mid, msg)
            method, params = msg.get("method"), msg.get("params", {})
            if not isinstance(method, str):
                raise RpcError(INVALID, "method must be a text")
            if "id" not in msg:
                return self._notified(method, params)
            if mid is None:
                raise RpcError(INVALID, "id must be a text or a whole number")
            if not isinstance(params, dict):
                raise RpcError(BAD_PARAMS, "params must be an object")
            self._request(mid, method, params)
        except RpcError as exc:
            self._error(mid, exc)

    def _request(self, mid: Any, method: str, params: dict) -> None:
        if method == "ping":
            result: dict = {}
        elif method == "initialize":
            result = self._initialize(params)
        elif method not in ("tools/list", "tools/call"):
            raise RpcError(NO_METHOD, "method not found")
        elif not self.version:
            raise RpcError(INVALID, "send initialize first")
        elif method == "tools/list":
            if params.get("cursor") is not None:
                raise RpcError(BAD_PARAMS, "unknown cursor: the list has one page")
            result = {"tools": self.handler.tools()}
        else:
            return self._call(mid, params)
        self._send({"jsonrpc": "2.0", "id": mid, "result": result})

    def _initialize(self, params: dict) -> dict:
        if self.version:
            raise RpcError(INVALID, "already initialized")
        asked, capabilities = params.get("protocolVersion"), params.get("capabilities")
        if not isinstance(asked, str) or not isinstance(capabilities, dict):
            raise RpcError(BAD_PARAMS, "protocolVersion and capabilities are required")
        self.version, self.capabilities = asked if asked in VERSIONS else VERSIONS[0], capabilities
        return {"protocolVersion": self.version, "capabilities": {"tools": {"listChanged": False}}, "serverInfo": self.info,
                "instructions": self.instructions}

    def _notified(self, method: str, params: Any) -> None:
        if method != "notifications/cancelled" or not isinstance(params, dict) or not _is_id(params.get("requestId")):
            return
        with self._lock:
            call = self._calls.get(params["requestId"])
        if call is not None:
            call.cancelled.set()

    # ── tool calls ───────────────────────────────────────────────────────────
    def _call(self, mid: Any, params: dict) -> None:
        name, arguments, meta = params.get("name"), params.get("arguments", {}), params.get("_meta", {})
        if not isinstance(name, str) or not isinstance(arguments, dict) or not isinstance(meta, dict):
            raise RpcError(BAD_PARAMS, "name must be a text, arguments and _meta objects")
        token = meta.get("progressToken")
        if token is not None and not _is_id(token):
            raise RpcError(BAD_PARAMS, "progressToken must be a text or a whole number")
        if not self.handler.has(name):
            raise RpcError(BAD_PARAMS, "unknown tool")
        call = Call(mid, token, send=self._send)
        with self._lock:
            if mid in self._calls:
                raise RpcError(INVALID, "a request with this id is still running")
            if len(self._calls) >= MAX_CALLS:
                raise RpcError(INVALID, f"more than {MAX_CALLS} calls at the same time")
            self._calls[mid] = call
        threading.Thread(target=self._run, args=(call, name, arguments), name="mcp-call", daemon=True).start()

    def _run(self, call: Call, name: str, arguments: dict) -> None:
        try:
            result = self.handler.call(name, arguments, call)
        except Exception as exc:                # its text may hold what a target wrote: only the kind is told
            result = {"content": [{"type": "text", "text": f"internal error ({type(exc).__name__})"}], "isError": True}
        with self._lock:
            del self._calls[call.id]
        if not call.cancelled.is_set():         # a cancelled request gets no answer
            self._send({"jsonrpc": "2.0", "id": call.id, "result": result})

    # ── our own requests ─────────────────────────────────────────────────────
    def request(self, method: str, params: dict, timeout: float, cancelled: threading.Event) -> Optional[dict]:
        """Ask the client. None when it refused, did not answer in time, or the work was cancelled."""
        with self._lock:
            self._number += 1
            mid = f"raven-{self._number}"
            row = self._asked[mid] = [threading.Event(), None]
        self._send({"jsonrpc": "2.0", "id": mid, "method": method, "params": params})
        waited = 0.0
        while not row[0].wait(0.1) and not cancelled.is_set() and not self.closed.is_set() and waited < timeout:
            waited += 0.1
        with self._lock:
            del self._asked[mid]
        if not row[0].is_set():
            self._send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": mid, "reason": "no longer needed"}})
        return row[1]

    def _answered(self, mid: Any, msg: dict) -> None:
        with self._lock:
            row = self._asked.get(mid)
            if row is not None and not row[0].is_set():
                row[1] = msg["result"] if isinstance(msg.get("result"), dict) and "error" not in msg else None
                row[0].set()
