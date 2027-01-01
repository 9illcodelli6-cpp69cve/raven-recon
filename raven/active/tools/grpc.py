"""gRPC: list services through server reflection and see which read methods answer without a session.

1. Reflection (``grpc.reflection.v1``, then ``v1alpha``) is asked for the services, their methods and
   message fields: first without credentials, with your session only where that is refused.
2. Methods whose name reads like a lookup (Get, List, Search, Describe, Check ...) are called once
   with an empty message, without credentials and, when the session has any, once with them.
   Everything else (writes, unclear names, streams) is listed and never called, and so is a lookup
   whose name also holds an action (``GetOrCreateCart``, ``CheckOut``, ``GetNextJob``).
3. The gRPC status is shown as it came. ``NOT_FOUND`` or ``INVALID_ARGUMENT`` without a session means
   that the call was not refused for the missing session; it does not mean that data is exposed.

Findings: ``grpc.reflection`` (info), and ``grpc.unauthenticated_access``, always ``tentative``: a lead to
judge by hand. It needs a method that returned data twice without credentials, a random method of the
same service that does not, and a sign that the data is not public: filled fields such as e-mail,
balance or token, or a name such as ``AdminService`` or ``ListInvoices`` on a server that refuses anonymous
callers elsewhere. Field *names* are reported, never the values.

Transport: gRPC over HTTP/2 (``raven.active.h2``), or gRPC-Web in its text form over HTTP/1.1 where
that gets no gRPC answer. ``transport`` fixes one of them.

Requests: at most 8 to find reflection, 1 per 50 services (gRPC-Web: 1 per service) and up to 20
repeats, up to 3 rounds for imported files, 2 per called method, 2 per lead. Risk: safe.

Limits: nothing can be listed when reflection is off. An empty message reaches only methods that need
no argument, so silence here is not proof of access control. proto2 groups are not read. Streaming
methods, other accounts and object ids stay manual.
"""
from __future__ import annotations

import base64
import re
import secrets
import shlex
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import unquote, urlsplit

from ...analysis import clean
from ...importers.proto import decode_grpc_frames
from ...scope import canonical_url
from ...security.redaction import redact
from ..h2 import H2Sender
from ..http import Req, Resp, is_credential
from ..model import Finding
from ..session import Param, ToolResult
from .authz import _PRIVATE_WORDS, _words

NAME = "grpc"
HELP = "gRPC services through reflection, and which read methods answer without your session"
PARAMS = (
    Param("url", "origin of the gRPC server (https://api.example.com), with a path if it sits below one", required=True),
    Param("transport", "gRPC over HTTP/2, gRPC-Web over HTTP/1.1, or whichever answers", "choice", "auto",
          choices=("auto", "h2", "web")),
    Param("services", "only these services (full names, one per line)", "list"),
    Param("call", "call read-looking methods with an empty message", "bool", True),
    Param("max_methods", "how many methods to call (1 to 300)", "int", 60),
)

VERSIONS = ("v1", "v1alpha")
BATCH, RETRIES = 50, 20             # symbols per reflection stream; symbols asked again one by one
MAX_SERVICES, MAX_METHODS, MAX_MESSAGES, MAX_LEADS = 200, 3000, 20_000, 20
MAX_ANSWER, MAX_DESCRIPTORS = 256 * 1024, 4 * 1024 * 1024
MAX_SCHEMA = 8 * 1024 * 1024        # all file descriptors together
MAX_FIELDS = 250_000                # wire fields of one message
MAX_DEPTH = 12
_INFRA = re.compile(r"grpc\.(?:reflection|health)\.")
_NAME = re.compile(r"[A-Za-z_]\w{0,150}(?:\.[A-Za-z_]\w{0,150}){0,20}", re.A)
STATUS = ("OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND", "ALREADY_EXISTS",
          "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED",
          "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED")
_FROM_HTTP = {401: 16, 403: 7, 404: 12, 429: 8, 502: 14, 503: 14, 504: 14}
REFUSED, REACHED = frozenset({7, 16}), frozenset({3, 5, 9, 11})
TYPES = ("", "double", "float", "int64", "uint64", "int32", "fixed64", "fixed32", "bool", "string", "group", "message",
         "bytes", "uint32", "enum", "sfixed32", "sfixed64", "sint32", "sint64")

READ_WORDS = frozenset("get list search describe check find lookup query read fetch count show view exists has is".split())
# A lookup that also names one of these may change something: a cart is created, a job is taken, a code is sent.
ACTION_WORDS = frozenset(
    "create update delete remove set add insert put patch upsert save write send reset revoke issue generate renew refresh "
    "rotate acquire lease claim pop dequeue next take consume ack acknowledge lock unlock start stop cancel run execute exec "
    "apply approve reject pay charge transfer withdraw redeem use in out off clear purge flush publish register login logout "
    "sign mark upload import export token otp code password".split())
# Private on a person, ordinary on a shop or an article.
_WEAK = frozenset({"address", "street", "zip", "zipcode", "postcode", "phone", "mobile", "amount", "tax", "card", "subtotal"})
PRIVATE_FIELDS = _PRIVATE_WORDS - _WEAK
_PAGING = frozenset({"page", "next", "previous", "cursor", "sync", "continuation"})     # page_token is no secret
PRIVATE_NAMES = frozenset(
    "admin internal private user users account accounts customer customers member members employee employees order orders "
    "invoice invoices payment payments billing transaction transactions wallet balance audit log logs secret secrets config "
    "credential credentials session sessions permission permissions role roles patient patients tenant tenants".split())


# ── protobuf wire format ─────────────────────────────────────────────────────

def _varint(data: bytes, pos: int) -> tuple:
    value = shift = 0
    while True:
        if pos >= len(data) or shift > 63:
            raise ValueError("broken varint")
        byte = data[pos]
        value |= (byte & 127) << shift
        pos, shift = pos + 1, shift + 7
        if byte < 128:
            return value, pos


def wire_fields(data: bytes, strict: bool = True) -> list:
    """``(number, wire type, value)`` of one message: an int for varints, else bytes. Raises
    ``ValueError`` on broken data; with ``strict`` off it returns what came before the break."""
    out, pos = [], 0
    try:
        while pos < len(data):
            key, pos = _varint(data, pos)
            number, kind = key >> 3, key & 7
            if not number or kind not in (0, 1, 2, 5):
                raise ValueError("not a protobuf message this reader knows")
            if kind == 0:
                value, pos = _varint(data, pos)
            else:
                size = 8 if kind == 1 else 4
                if kind == 2:
                    size, pos = _varint(data, pos)
                value = data[pos:pos + size]
                if len(value) < size:
                    raise ValueError("truncated field")
                pos += size
            out.append((number, kind, value))
            if len(out) > MAX_FIELDS:
                raise ValueError("too many fields")
    except ValueError:
        if strict:
            raise
    return out


def _all(fields: list, number: int) -> list:
    return [v for n, kind, v in fields if n == number and kind == 2]


def _text(fields: list, number: int) -> str:
    return (_all(fields, number) or [b""])[-1].decode("utf-8", "replace")


def _int(fields: list, number: int) -> int:
    return next((v for n, kind, v in reversed(fields) if n == number and kind == 0), 0)


def _string(number: int, text: str) -> bytes:
    data, size = text.encode("utf-8"), bytearray()
    length = len(data)
    while length > 127:
        size.append(length & 127 | 128)
        length >>= 7
    return bytes((number << 3 | 2,)) + bytes(size) + bytes((length,)) + data


# ── descriptors ──────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Field:
    name: str
    number: int
    type: int
    type_name: str = ""         # full name of a message or enum
    repeated: bool = False

    def shown(self) -> str:
        kind = self.type_name or (TYPES[self.type] if self.type < len(TYPES) else "?")
        return f"{'repeated ' if self.repeated else ''}{kind} {self.name} = {self.number}"


@dataclass(frozen=True)
class Method:
    service: str
    name: str
    input: str = ""
    output: str = ""
    client_streaming: bool = False
    server_streaming: bool = False

    @property
    def full(self) -> str:
        return f"{self.service}/{self.name}"

    @property
    def kind(self) -> str:
        """``read`` is the only kind that is called."""
        if self.client_streaming or self.server_streaming:
            return "streaming"
        words = [w.lower() for w in re.findall(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+", self.name)]
        if words[:1] == ["batch"]:
            del words[0]
        return "read" if words and words[0] in READ_WORDS and not ACTION_WORDS & set(words[1:]) else "other"


@dataclass
class Schema:
    """What the server's file descriptors describe. Names that are not identifiers are dropped."""

    files: dict = field(default_factory=dict)           # file name -> names of its imports
    messages: dict = field(default_factory=dict)        # full name -> fields
    services: dict = field(default_factory=dict)        # full name -> methods
    notes: list = field(default_factory=list)
    size: int = 0

    def add(self, data: bytes) -> None:
        """Read one serialized FileDescriptorProto."""
        if self.size + len(data) > MAX_SCHEMA:
            self.notes.append("descriptors over the size limit were left out")
            return
        self.size += len(data)
        try:
            f = wire_fields(data)
            name, package = clean(_text(f, 1), 200), _text(f, 2)
            if name in self.files:
                return
            self.files[name] = [d.decode("utf-8", "replace")[:500] for d in _all(f, 3)][:200]
            for m in _all(f, 4):
                self._message(wire_fields(m), package, 0)
            for s in _all(f, 6):
                self._service(wire_fields(s), package)
        except ValueError as exc:
            self.notes.append(f"a file descriptor could not be read: {exc}")

    def _message(self, f: list, scope: str, depth: int) -> None:
        name = _join(scope, _text(f, 1))
        if not name or len(self.messages) >= MAX_MESSAGES:
            return
        fields = []
        for raw in _all(f, 2):
            one = wire_fields(raw)
            if _NAME.fullmatch(_text(one, 1)):
                type_name = _text(one, 6).lstrip(".")
                fields.append(Field(_text(one, 1), _int(one, 3), _int(one, 5),
                                    type_name if _NAME.fullmatch(type_name) else "", _int(one, 4) == 3))
        self.messages[name] = fields
        for nested in _all(f, 3) if depth < MAX_DEPTH else ():
            self._message(wire_fields(nested), name, depth + 1)

    def _service(self, f: list, scope: str) -> None:
        name = _join(scope, _text(f, 1))
        if not name or name in self.services:
            return
        methods = self.services[name] = []
        room = MAX_METHODS - sum(map(len, self.services.values()))
        for raw in _all(f, 2)[:max(room, 0)]:
            one = wire_fields(raw)
            types = [t if _NAME.fullmatch(t) else "" for t in (_text(one, n).lstrip(".") for n in (2, 3))]
            if re.fullmatch(r"[A-Za-z_]\w{0,150}", _text(one, 1), re.A):
                methods.append(Method(name, _text(one, 1), *types, bool(_int(one, 5)), bool(_int(one, 6))))

    def filled(self, data: bytes, type_name: str) -> list:
        """Dotted names of the fields of a message that carry a value."""
        found, budget = {}, [5000]

        def walk(data, type_name, path, depth):
            known = {f.number: f for f in self.messages.get(type_name, ())}
            for number, kind, value in wire_fields(data, strict=False):
                budget[0] -= 1
                f = known.get(number)
                if budget[0] < 0:
                    return
                if f is None or not value or kind and not any(value):
                    continue
                if f.type == 11 and kind == 2 and depth < MAX_DEPTH:
                    walk(value, f.type_name, [*path, f.name], depth + 1)
                else:
                    found[".".join([*path, f.name])] = True
        walk(data, type_name, [], 0)
        return list(found)[:200]


def _private(name: str) -> bool:
    words = _words(name)
    return not words & _PAGING and bool(words & PRIVATE_FIELDS or name.replace("_", "").lower() in PRIVATE_FIELDS)


def _join(scope: str, name: str) -> str:
    full = f"{scope}.{name}" if scope else name
    return full if _NAME.fullmatch(full) else ""


# ── calls ────────────────────────────────────────────────────────────────────

@dataclass
class Answer:
    status: Optional[int] = None        # gRPC status; None when there was none
    message: str = ""
    messages: list = field(default_factory=list)
    grpc: bool = False                  # the other side speaks gRPC
    error: str = ""                     # no usable answer: why
    cut: bool = False                   # longer than we read

    @property
    def data(self) -> bool:
        return any(self.messages) and (self.status == 0 or self.cut)

    def shown(self) -> str:
        if self.status is None and not self.cut:
            return f"no gRPC answer ({self.error})"
        name = "OK, cut" if self.cut else STATUS[self.status] if self.status < len(STATUS) else f"status {self.status}"
        if self.status or not self.message:
            size = sum(map(len, self.messages))
            return name + (f" ({self.message})" if self.message else f", {size} bytes" if not self.status else "")
        return name


class Channel:
    """Unary-style calls to one server: over HTTP/2 with ``sender``, else gRPC-Web through the session."""

    def __init__(self, session, base: str, sender: Optional[H2Sender] = None):
        self.session, self.base, self.sender = session, base, sender

    @property
    def label(self) -> str:
        return "gRPC over HTTP/2" if self.sender else "gRPC-Web over HTTP/1.1"

    def request(self, path: str, messages) -> Req:
        body = b"".join(b"\0" + len(m).to_bytes(4, "big") + m for m in messages)
        kind = "application/grpc" if self.sender else "application/grpc-web-text"
        headers = {"Content-Type": kind, "TE": "trailers"} if self.sender else {"Content-Type": kind, "Accept": kind, "X-Grpc-Web": "1"}
        return Req(f"{self.base}/{path}", "POST", headers, base64.b64encode(body).decode())

    def call(self, path: str, messages=(b"",), *, identity: bool = False, limit: int = MAX_ANSWER) -> Answer:
        req = self.request(path, messages)
        if self.sender:
            resp = self.sender.request(req.with_(body=""), body=base64.b64decode(req.body), identity=identity, max_body=limit)
        else:
            resp = self.session.send(req, identity=identity)
        answer = read_answer(resp)
        if answer.status == 8 and resp.status != 429:       # RESOURCE_EXHAUSTED: what 429 is in HTTP
            self.session.client.back_off((urlsplit(self.base).hostname or "").lower(), Resp(status=429, headers=resp.headers))
        return answer


def read_answer(resp: Resp) -> Answer:
    if not resp.ok:
        return Answer(error=clean(resp.error, 200))
    out, tail = Answer(cut=resp.truncated), {**resp.headers, **getattr(resp, "trailers", {})}
    out.grpc = resp.content_type.startswith("application/grpc") or "grpc-status" in tail
    if not out.grpc:
        return Answer(status=_FROM_HTTP.get(resp.status), error=f"HTTP {resp.status} {clean(resp.content_type, 60)}".strip())
    raw = resp.raw or resp.body
    try:
        for f in decode_grpc_frames(raw) if raw else ():
            if f.get("kind") == "trailers":
                tail.update(f.get("trailers") or {})
            elif "payload_b64" in f and "error" not in f:
                out.messages.append(base64.b64decode(f["payload_b64"]))
            elif out.cut and not out.messages and isinstance(raw, bytes) and raw[0] == 0:
                out.messages.append(raw[f["offset"] + 5:])
    except ValueError as exc:
        out.error = clean(exc, 200)
    status = tail.get("grpc-status", "").strip()
    if re.fullmatch(r"[0-9]{1,3}", status, re.A):
        out.status = int(status)
    elif resp.status != 200:
        out.status = _FROM_HTTP.get(resp.status)
    out.error = out.error or ("" if out.status is not None else "no grpc-status")
    out.message = clean(redact(unquote(tail.get("grpc-message", "")[:2000])), 160)
    return out


# ── the run ──────────────────────────────────────────────────────────────────

class _Run:
    def __init__(self, session, params):
        self.session, self.params = session, params
        url = canonical_url(params["url"]).split("?")[0].rstrip("/")
        self.url, self.host = url, urlsplit(url).netloc
        client = session.client
        self.has_session = any(is_credential(k) for k, _ in client.headers) and client.sends_credentials(url)
        self.channel: Optional[Channel] = None
        self.schema, self.names = Schema(), []
        self.version = ""
        self.open = False                       # reflection answered without credentials
        self.rows, self.leads, self.notes = [], [], []
        self.controls: dict = {}

    def channels(self):
        want = self.params["transport"]
        if want != "web" and self.session.raw_send is not None:
            yield Channel(self.session, self.url, H2Sender(self.session.raw_send))
        elif want == "h2":
            self.notes.append("gRPC over HTTP/2 is not available here (no raw sender)")
        if want != "h2":
            yield Channel(self.session, self.url)

    def reflect(self) -> bool:
        """Find the transport and the reflection version that answer, and list the services."""
        for channel in self.channels():
            for version in VERSIONS:
                for identity in (False, True) if self.has_session else (False,):
                    a = channel.call(_reflection(version), [_string(7, "*")], identity=identity)
                    if a.grpc:
                        self.channel = channel
                    self.notes.append(f"{channel.label}, reflection {version}, {'with' if identity else 'without'} session: {a.shown()}")
                    names = _listed(a)
                    if names is not None:
                        self.channel, self.version, self.open = channel, version, not identity
                        self.names = [n for n in dict.fromkeys(names) if _NAME.fullmatch(n)][:MAX_SERVICES]
                        return True
                    if a.status not in REFUSED:
                        break
                if not a.grpc and a.status is None:
                    break                       # no gRPC here at all: the other version cannot differ
            if self.channel:
                return False
        return False

    def describe(self) -> None:
        wanted = [n for n in self.names if not self.params["services"] or n in self.params["services"]]
        wanted = [n for n in wanted if not _INFRA.match(n)]
        first = BATCH if self.channel.sender else 1
        self._ask(4, wanted, first)
        if first > 1:                           # a server may end the stream at the first symbol it does not know
            self._ask(4, [n for n in wanted if n not in self.schema.services][:RETRIES], 1)
        for _ in range(3):
            have = self.schema.files
            missing = [d for d in dict.fromkeys(d for deps in have.values() for d in deps) if clean(d, 200) not in have]
            if not missing:
                break
            before = len(have)
            self._ask(3, missing[:BATCH], first)
            if len(have) == before:
                break
        undescribed = [n for n in wanted if n not in self.schema.services]
        if undescribed:
            self.notes.append("no description for: " + ", ".join(undescribed[:20]))
        if self.params["services"]:
            self.schema.services = {k: v for k, v in self.schema.services.items() if k in self.params["services"]}

    def _ask(self, number: int, names: list, size: int) -> None:
        for i in range(0, len(names), size):
            a = self.channel.call(_reflection(self.version), [_string(number, n) for n in names[i:i + size]],
                                  identity=not self.open, limit=MAX_DESCRIPTORS)
            for message in a.messages:
                for part in _all(wire_fields(message, strict=False), 4):
                    for data in _all(wire_fields(part, strict=False), 1):
                        self.schema.add(data)

    def methods(self, kind: str) -> list:
        return [m for s, ms in self.schema.services.items() if not _INFRA.match(s) for m in ms if m.kind == kind]

    def call_reads(self) -> None:
        reads, silent = self.methods("read"), 0
        most = self.params["max_methods"]
        if len(reads) > most:
            self.notes.append(f"{len(reads) - most} more read-looking methods were not called (max_methods)")
        for m in reads[:most]:
            anonymous = self.channel.call(m.full)
            own = self.channel.call(m.full, identity=True) if self.has_session else None
            self.rows.append((m, anonymous, own))
            silent = silent + 1 if anonymous.status is None and not anonymous.cut else 0
            if silent >= 5:
                self.notes.append("stopped calling: five methods in a row gave no gRPC answer")
                break
        refuses = any(a.status in REFUSED for _, a, _ in self.rows)
        for m, a, own in self.rows:
            if a.data and len(self.leads) < MAX_LEADS:
                self._judge(m, a, own, refuses)

    def _judge(self, m: Method, a: Answer, own: Optional[Answer], refuses: bool) -> None:
        fields = sorted({f for data in a.messages for f in self.schema.filled(data, m.output)
                         if _private(f.rpartition(".")[2])})
        named = sorted(_words(m.full) & PRIVATE_NAMES)
        if not fields and not (named and refuses):
            return
        if m.service not in self.controls:
            self.controls[m.service] = self.channel.call(f"{m.service}/Raven{secrets.token_hex(5)}")
        control = self.controls[m.service]
        if control.status in (0, None):
            self.notes.append(f"{m.full}: returns data without a session, but not judged: a method that does not exist should be "
                              f"refused and got {control.shown()}")
            return
        if not self.channel.call(m.full).data:
            self.notes.append(f"{m.full}: returned data without a session, but not when repeated")
            return
        self.leads.append((m, a, own, fields, named, control))

    # ── report ───────────────────────────────────────────────────────────────

    def grpcurl(self, m: Method) -> str:
        plain = "-plaintext " if self.url.startswith("http://") else ""
        port = "" if re.search(r":\d+$", self.host) else ":80" if plain else ":443"
        return f"grpcurl {plain}-d '{{}}' {shlex.quote(self.host + port)} {m.full}"

    def result(self) -> ToolResult:
        services = self.schema.services
        uncalled = self.methods("other") + self.methods("streaming")
        lines = list(self.notes)
        if self.version:
            lines.append(f"{self.channel.label}: reflection {self.version} lists {len(self.names)} services "
                         f"{'without credentials' if self.open else 'with your session only'}; "
                         f"{sum(map(len, services.values()))} methods described")
        elif self.channel:
            lines.append(f"{self.channel.label} answers, but reflection is off or refused: nothing to list")
        else:
            lines.append("no gRPC answer from this URL")
        for m, a, own in self.rows:
            lines.append(f"{m.full}: without session {a.shown()}" + (f"; with session {own.shown()}" if own else ""))
        if any(a.status in REACHED for _, a, _ in self.rows):
            lines.append("NOT_FOUND, INVALID_ARGUMENT and the like without a session: the call was not refused for the missing "
                         "session. Repeat it by hand with an id of your own account")
        if self.rows and not self.has_session:
            lines.append("no session for this host: only anonymous calls were made")
        if uncalled:
            lines.append(f"{len(uncalled)} methods listed and not called (writes, unclear names, streams): "
                         + ", ".join(m.full for m in uncalled[:50]) + (" ..." if len(uncalled) > 50 else ""))
        called = {m: (a, own) for m, a, own in self.rows}
        types = dict.fromkeys(t for ms in services.values() for m in ms for t in (m.input, m.output))
        data = {
            "transport": self.channel.label if self.channel else None, "reflection": self.version or None,
            "reflection_anonymous": self.open, "service_names": self.names, "notes": self.notes + self.schema.notes[:20],
            "services": {s: [{"method": m.name, "input": m.input, "output": m.output, "kind": m.kind, "called": m in called,
                              **({k: {"status": a.status, "answer": a.shown()} for k, a in zip(("anonymous", "session"), called[m]) if a}
                                 if m in called else {})} for m in ms] for s, ms in services.items()},
            "messages": {t: [f.shown() for f in self.schema.messages[t][:200]] for t in list(types)[:1000] if t in self.schema.messages}}
        urls = [f"{self.url}/{m.full}" for s, ms in services.items() if not _INFRA.match(s) for m in ms]
        return ToolResult(data=data, lines=lines + self.schema.notes[:5], findings=self.findings(), urls=urls)

    def findings(self) -> list:
        out = []
        if self.version:
            total = sum(map(len, self.schema.services.values()))
            out.append(Finding(
                check_id="grpc.reflection", title="gRPC server reflection is enabled", severity="info",
                confidence="firm" if total else "tentative", url=f"{self.url}/{_reflection(self.version)}", method="POST",
                evidence=f"{_reflection(self.version)} listed {len(self.names)} services and {total} methods "
                         f"{'without credentials' if self.open else 'with the session'}: {', '.join(self.names[:10])}",
                description="Reflection describes every service, method and message of the server. It is a map for a tester, "
                            "not a weakness by itself; some public APIs offer it on purpose.",
                remediation="Switch reflection off in production unless clients need it.", cwe="CWE-200",
                references=("https://grpc.io/docs/guides/reflection/",),
                detail={"services": self.names[:100], "anonymous": self.open, "transport": self.channel.label}))
        for m, a, own, fields, named, control in self.leads:
            why = f"filled fields: {', '.join(fields[:12])}" if fields else \
                f"its name ({', '.join(named)}), on a server that refuses anonymous callers elsewhere"
            own_text = "" if own is None else " Same answer with the session." if own.data and own.messages == a.messages \
                else f" With the session: {own.shown()}, a different answer."
            out.append(Finding(
                check_id="grpc.unauthenticated_access", title="gRPC method returns data without authentication (to verify)",
                severity="medium" if fields else "low", confidence="tentative", url=f"{self.url}/{m.full}", method="POST",
                evidence=f"{m.full} with an empty message and no credentials, twice: {a.shown()} ({m.output}). Looks non-public by "
                         f"{why}. A method that does not exist: {control.shown()}.{own_text}",
                request=None if self.channel.sender else self.channel.request(m.full, [b""]),
                description="The method answered a caller without a session. Whether the data is meant to be public cannot be seen "
                            "from outside: look at one answer by hand before reporting, and do not collect more.",
                remediation="Check the caller in an interceptor that covers every service and denies by default; allow public "
                            "methods one by one.",
                cwe="CWE-306", references=("https://grpc.io/docs/guides/auth/",
                                           "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"),
                detail={"reproduce": self.grpcurl(m), "private_fields": fields[:50], "private_words": named,
                        "response_type": m.output, "transport": self.channel.label}))
        return out


def _reflection(version: str) -> str:
    return f"grpc.reflection.{version}.ServerReflection/ServerReflectionInfo"


def _listed(a: Answer) -> Optional[list]:
    """Service names of a ``list_services`` answer, or None when it is not one."""
    for message in a.messages:
        for part in _all(wire_fields(message, strict=False), 6):
            return [_text(wire_fields(s, strict=False), 1) for s in _all(wire_fields(part, strict=False), 1)][:5000]
    return None


def run(session, params) -> ToolResult:
    if "://" not in params["url"]:
        raise ValueError("url must start with https:// (or http:// for a local lab)")
    if not 1 <= params["max_methods"] <= 300:
        raise ValueError("max_methods must be 1 to 300")
    state = _Run(session, params)
    if not session.client.allows(state.url):
        text = f"nothing sent: outside the engagement scope: {state.url}"[:300]
        return ToolResult(data={"ran": False, "reason": text}, lines=[text])
    session.partial = state.result
    if state.reflect():
        state.describe()
        if params["call"]:
            state.call_reads()
    return state.result()
