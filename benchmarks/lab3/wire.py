"""A small asyncio HTTP/1.1 server. Handlers are plain functions Request -> Reply and run in threads, so a slow one blocks nobody."""
from __future__ import annotations

import asyncio, http, json, time, traceback
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from email.parser import BytesParser
from urllib.parse import parse_qsl, unquote

from benchmarks.loopback import only

LIMIT = 1 << 20


@dataclass
class Request:
    method: str
    target: str
    headers: dict[str, str]
    body: bytes
    origin: str = ""                       # http://127.0.0.1:PORT of this server
    who: dict | None = None                # set by the app

    def __post_init__(self):
        self.raw_path, _, self.raw_query = self.target.partition("?")
        self.parts = [unquote(p, errors="replace") for p in self.raw_path.split("/")[1:]]
        self.query = _first(parse_qsl(self.raw_query, keep_blank_values=True, errors="replace"))
        self.cookies = {}
        for item in self.headers.get("cookie", "").split(";"):
            name, eq, value = item.strip().partition("=")
            if eq: self.cookies.setdefault(name, value)
        self.kind = self.headers.get("content-type", "").split(";")[0].strip().lower()
        self.form, self.json, self.files = {}, None, {}
        if self.kind == "application/x-www-form-urlencoded":
            self.form = _first(parse_qsl(self.body.decode("utf-8", "replace"), keep_blank_values=True))
        elif self.kind == "application/json":
            try: self.json = json.loads(self.body)
            except ValueError: pass
        elif self.kind == "multipart/form-data":
            head = b"Content-Type: " + self.headers["content-type"].encode() + b"\r\n\r\n"
            for part in BytesParser().parsebytes(head + self.body).walk():
                name = part.get_param("name", header="content-disposition")
                if not name: continue
                data = part.get_payload(decode=True) or b""
                if part.get_filename() is None: self.form[name] = data.decode("utf-8", "replace")
                else: self.files[name] = (part.get_filename(), part.get_content_type(), data)

    @property
    def fields(self) -> dict:
        """The body of a write as a dict, whatever its encoding."""
        return self.json if isinstance(self.json, dict) else self.form


def _first(pairs):
    out = {}
    for k, v in pairs: out.setdefault(k, v)
    return out


@dataclass
class Reply:
    body: bytes = b""
    status: int = 200
    kind: str = "text/html; charset=utf-8"
    headers: list[tuple[str, str]] = field(default_factory=list)
    splittable: bool = False               # leave CR and LF in header values: one planted weakness needs that

    def wire(self, keep: bool, head_only: bool) -> bytes:
        lines = [("Server", "nginx"), ("Content-Type", self.kind), *self.headers, ("Content-Length", str(len(self.body))), ("Connection", "keep-alive" if keep else "close")]
        clean = (lambda v: v) if self.splittable else (lambda v: v.replace("\r", "").replace("\n", ""))
        try: phrase = http.HTTPStatus(self.status).phrase
        except ValueError: phrase = "Unknown"
        head = f"HTTP/1.1 {self.status} {phrase}\r\n" + "".join(f"{k}: {clean(str(v))}\r\n" for k, v in lines) + "\r\n"
        return head.encode("utf-8", "replace") + (b"" if head_only else self.body)


def data(obj, status=200, headers=(), kind="application/json") -> Reply:
    return Reply(json.dumps(obj).encode(), status, kind, list(headers))


def text(s: str, status=200, kind="text/plain; charset=utf-8", headers=()) -> Reply:
    return Reply(s.encode("utf-8", "replace"), status, kind, list(headers))


def see(where: str, status=302, headers=(), splittable=False) -> Reply:
    return Reply(b"", status, headers=[("Location", where), *headers], splittable=splittable)


class Server:
    """One app on one loopback port. `log` gets one JSON line per request."""
    def __init__(self, app, log=None, host="127.0.0.1", port=0):
        self.app, self.log, self.host, self.port = app, log, only(host), port
        self.pool = ThreadPoolExecutor(96)

    async def start(self):
        self.server = await asyncio.start_server(self.talk, self.host, self.port, backlog=256, limit=LIMIT)
        self.port = self.server.sockets[0].getsockname()[1]
        return self.port

    async def talk(self, reader, writer):
        try:
            while await self.turn(reader, writer): pass
        except (ConnectionError, asyncio.IncompleteReadError, TimeoutError):
            pass
        except (asyncio.LimitOverrunError, ValueError):                            # not HTTP: say so, as a real server does
            writer.write(Reply(b"400 Bad Request", 400, "text/plain").wire(False, False))
        finally:
            writer.close()

    async def turn(self, reader, writer) -> bool:
        head = (await reader.readuntil(b"\r\n\r\n")).decode("latin-1").split("\r\n")
        method, target, version = head[0].split(" ", 2)
        headers: dict[str, str] = {}
        for line in head[1:]:
            k, colon, v = line.partition(":")
            if colon: headers[k.strip().lower()] = (headers[k.strip().lower()] + "; " if k.strip().lower() in headers else "") + v.strip()
        if headers.get("expect", "").lower() == "100-continue": writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        if "transfer-encoding" in headers:
            if "content-length" in headers or headers["transfer-encoding"].lower() != "chunked": raise ValueError("ambiguous length")
            body = b""
            while size := int((await reader.readuntil(b"\r\n")).split(b";")[0], 16):
                body += (await reader.readexactly(size + 2))[:-2]
                if len(body) > LIMIT: return False
            await reader.readuntil(b"\r\n")
        else:
            body = await reader.readexactly(min(int(headers.get("content-length") or 0), LIMIT))
        if target.startswith("http://"): target = "/" + target.split("/", 3)[3] if target.count("/") > 2 else "/"
        began = time.monotonic()
        request = Request(method, target, headers, body, f"http://{self.host}:{self.port}")
        reply = await asyncio.get_running_loop().run_in_executor(self.pool, self.answer, request)
        if self.log:
            self.log.write(json.dumps([method, target, reply.status, round(time.monotonic() - began, 3), body[:400].decode("latin-1")]) + "\n")
        keep = headers.get("connection", "").lower() != "close" and version == "HTTP/1.1"
        writer.write(reply.wire(keep, method == "HEAD"))
        await writer.drain()
        return keep

    def answer(self, request) -> Reply:
        try:
            method = request.method
            if method == "HEAD": request.method = "GET"
            return self.app(request)
        except Exception:
            if self.log: self.log.write(json.dumps(["ERROR", request.target, traceback.format_exc()[-900:]]) + "\n")
            return data({"error": "internal error"}, 500)
        finally:
            request.method = method
