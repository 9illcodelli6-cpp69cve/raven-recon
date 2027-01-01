"""Test a live API against its own OpenAPI 3.x / Swagger 2 description.

Every documented operation gets one valid request built from the schema, then a bounded set of
requests that break one documented rule at a time (missing, wrong type, out of range, bad enum,
null, extra property, wrong content type). Ids returned by list and create operations are fed to
the operations that need them, so the tests reach real objects. Ideas: Schemathesis, RESTler,
42Crunch conformance scan, CATS.

Findings
* ``api.auth_not_enforced``   the description requires credentials, the server does not
* ``api.server_error``        one invalid input reproducibly causes a 5xx (valid twin does not)
* ``api.schema_mismatch``     a response carries sensitive properties the description leaves out
* ``api.undocumented_method`` GET answers with data on a path documented for other methods only
* ``api.validation_bypass``   one info line per run: documented constraints that are not enforced
Everything else (undeclared statuses, harmless mismatches) is only listed in ``data``.

Safety. Operations that write are skipped unless ``include_writes`` is set *and* the session
allows ``state_changing``. Even then PUT, PATCH and DELETE touch only objects this run created
itself, and operations whose name says delete/close/pay/send ... are left out. Undeclared methods
are probed with GET and OPTIONS only; others are read from the ``Allow`` header.

Cost per operation: normally 5-15 requests, at worst 28 (1 valid, 1 repeat, 4 authorization, 10
invalid, 12 to verify server errors), plus 3 per path and 1 per server. ``max_requests`` caps it.

Limits: ``pattern`` is not evaluated (the description is untrusted, its regex could hang us), cookie
parameters and API keys in the query are not sent, XML bodies are not generated.
"""
from __future__ import annotations

import json
import math
import re
import secrets
from dataclasses import dataclass, field, replace
from itertools import islice
from typing import Any, Iterator, Optional
from urllib.parse import urlencode, urljoin, urlsplit

from ...analyzers.error_leak import scan_errors
from ...analyzers.pii_scan import scan_pii
from ...importers import openapi as oas
from ...importers.base import ImportResult
from ..compare import Baseline
from ..http import CREDENTIAL_HEADERS, Req, Resp
from ..model import SEVERITIES, Finding
from ..session import Param, ToolResult
from .authz import without_secret

NAME = "apitest"
HELP = "test a live API against its OpenAPI/Swagger description"
PARAMS = (
    Param("spec", "OpenAPI 3.x or Swagger 2 document, JSON or YAML", kind="text", required=True, file=True),
    Param("base_url", "server to test when the document names none or another one"),
    Param("include_writes", "also test POST/PUT/PATCH/DELETE (needs state_changing); creates objects", kind="bool",
          default=False),
    Param("max_requests", "stop after this many requests", kind="int", default=500),
    Param("operations", "only operations whose 'METHOD /path' contains one of these texts", kind="list"),
)

MAX_CASES = 10                  # invalid requests per operation
MAX_ERROR_TRIES = 2             # 5xx cases verified per operation
MAX_LONG = 4096                 # longest string ever sent
_MISSING = oas._MISSING
_TESTED = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
_WRITES = frozenset({"POST", "PUT", "PATCH", "DELETE"})
# Names of actions that end a session, destroy things, move money or reach other people.
_NEVER = frozenset("logout signout delete remove destroy purge wipe reset revoke shutdown unsubscribe".split())
_NEVER_WRITE = _NEVER | frozenset("close cancel terminate deactivate disable pay charge refund transfer withdraw "
                                  "send notify invite".split())
_PUBLIC = frozenset("login signin signup register oauth health healthz ping openapi swagger".split())
_WRAPPERS = frozenset("data items results result content records list rows value payload response entries".split())
_GENERIC_KEYS = frozenset("status ok success message msg code version uptime time timestamp total count page pages limit "
                          "offset size perpage pagesize totalpages totalcount requestid traceid".split())
_SELF = frozenset("me self whoami userinfo profile account".split())      # the caller's own data
_USAGE = re.compile(r"\b(?:use|send|requires?|expects?|only|try)\b[^.\n]{0,40}\bPOST\b|\bmethod not\b", re.I)
_LEAKS = frozenset({"stack-trace", "database-error", "template-error", "debug-output"})
_FORMATS = {
    "date": r"\d{4}-\d\d-\d\d", "date-time": r"\d{4}-\d\d-\d\d[Tt ]\d\d:\d\d.{0,40}",
    "uuid": r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", "email": r"[^@\s]{1,200}@[^@\s]{1,200}",
    "ipv4": r"\d{1,3}(\.\d{1,3}){3}",
}
_REF_AUTH = "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"
_REF_PROP = "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"
_REF_CONF = "https://owasp.org/API-Security/editions/2023/en/0xa8-security-misconfiguration/"
_REF_INV = "https://owasp.org/API-Security/editions/2023/en/0xa9-improper-inventory-management/"


class _Done(Exception):
    """This tool's own end: request limit reached or the target stopped answering."""


def _norm(name: Any) -> str:
    return "".join(c for c in str(name)[:100].lower() if c.isalnum())


def _singular(word: str) -> str:
    word = _norm(word)
    if word.endswith("ies") and len(word) > 4:
        return word[:-3] + "y"
    return word[:-1] if word.endswith("s") and not word.endswith("ss") and len(word) > 2 else word


# ── where the API is ─────────────────────────────────────────────────────────

def located(spec: Any, url: str, allows=lambda url: True) -> tuple:
    """``(document, note)``: the description that was read at ``url``, with absolute server addresses.

    Relative servers and a missing Swagger host are relative to ``url``, as both standards say. Of several
    servers those that ``allows`` accepts stay. When it accepts none (a description often names ``localhost``
    or production), the document's own origin is used with the first server's path, and ``note`` says so."""
    doc, home, note = dict(oas.load_spec(spec)), urlsplit(url), []
    origin = f"{home.scheme}://{home.netloc}"

    def choose(found: list) -> list:
        good = [u for u in found if allows(u)]
        if found and not good:
            path = urlsplit(found[0]).path.rstrip("/")
            note.append(f"the description names {urlsplit(found[0]).netloc}, which may not be tested: "
                        f"{origin}{path or '/'} was tried instead")
            good = [origin + path]
        return good

    def servers(raw) -> list:
        found = []
        for s in raw[:20] if isinstance(raw, list) else ():
            if not isinstance(s, dict) or not isinstance(s.get("url"), str):
                continue
            known = s.get("variables") if isinstance(s.get("variables"), dict) else {}

            def value(m, known=known):
                v = known.get(m[1]) if isinstance(known.get(m[1]), dict) else {}
                first = v["enum"][0] if isinstance(v.get("enum"), list) and v["enum"] else ""
                return oas._text(v.get("default")) or oas._text(first) or m[0]
            text = oas._SERVER_VAR.sub(value, s["url"].strip()[:oas.MAX_PATH_CHARS])
            try:
                full = urljoin(url, text or "/")
            except ValueError:
                continue
            if "{" not in full and urlsplit(full).scheme in ("http", "https"):
                found.append(full)
        return found

    paths = doc.get("paths") if isinstance(doc.get("paths"), dict) else {}
    if oas._detect_version(doc)[0] == "swagger":
        host, base = doc.get("host"), doc.get("basePath")
        host = host.strip() if isinstance(host, str) and host.strip() else home.netloc
        base = "/" + base.strip().strip("/") if isinstance(base, str) else ""
        offered = [x for x in doc["schemes"] if x in ("https", "http")] if isinstance(doc.get("schemes"), list) else []
        offered.sort(key=lambda x: x != home.scheme)
        at = urlsplit(choose([f"{x}://{host}{base}" for x in offered or [home.scheme]])[0])
        doc.update(host=at.netloc, basePath=at.path or "/", schemes=[at.scheme])
        doc["paths"] = {p: {k: {a: b for a, b in v.items() if a != "schemes"} if isinstance(v, dict) else v for k, v in item.items()}
                        if isinstance(item, dict) else item for p, item in paths.items()}
        return doc, "; ".join(note)

    def own(node: dict) -> dict:
        """An operation or path with servers of its own. One that may not be tested stays as it is and is left out later."""
        found = servers(node.get("servers"))
        return {**node, "servers": [{"url": u} for u in sorted(found, key=lambda u: not allows(u))]} if found else node
    doc["servers"] = [{"url": u} for u in choose(servers(doc.get("servers"))) or [origin]]
    doc["paths"] = {p: own({k: own(v) if isinstance(v, dict) else v for k, v in item.items()}) if isinstance(item, dict) else item
                    for p, item in paths.items()}
    return doc, "; ".join(note)


# ── schemas ──────────────────────────────────────────────────────────────────

def flatten(ctx, schema, budget=None, depth=0) -> dict:
    """One plain schema to generate from: ``$ref`` resolved, allOf merged, first oneOf/anyOf option taken."""
    budget = budget or oas._Budget(300)
    schema, _ = oas._deref(ctx, schema)
    if not isinstance(schema, dict) or depth > 8 or not budget.spend():
        return {}
    out = {k: v for k, v in schema.items() if k not in ("allOf", "oneOf", "anyOf")}
    parts = list(schema["allOf"][:20]) if isinstance(schema.get("allOf"), list) else []
    for word in ("oneOf", "anyOf"):
        options = schema.get(word)
        if isinstance(options, list):
            parts += [o for o in options[:10] if not (isinstance(o, dict) and o.get("type") == "null")][:1]
            if any(isinstance(o, dict) and o.get("type") == "null" for o in options[:10]):
                out["nullable"] = True
    for part in parts:
        sub = flatten(ctx, part, budget, depth + 1)
        for key, value in sub.items():
            if key == "properties" and isinstance(out.get(key), dict) and isinstance(value, dict):
                out[key] = {**value, **out[key]}
            elif key == "required" and isinstance(out.get(key), list) and isinstance(value, list):
                out[key] = out[key] + value
            else:
                out.setdefault(key, value)
    return out


def _required(schema: dict) -> set:
    names = schema.get("required")          # Swagger 2 parameters carry a boolean here
    return {n for n in names if isinstance(n, str)} if isinstance(names, list) else set()


def _nullable(schema: dict) -> bool:
    kind, enum = schema.get("type"), schema.get("enum")
    return (schema.get("nullable") is True or schema.get("x-nullable") is True or kind == "null"
            or isinstance(kind, list) and "null" in kind or isinstance(enum, list) and None in enum)


def _num(value) -> Optional[float]:
    ok = isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and abs(value) < 2 ** 63
    return value if ok else None


def bounds(schema: dict) -> tuple:
    """(lowest, highest) allowed number; either may be None. Exclusive bounds become inclusive."""
    lo, hi = _num(schema.get("minimum")), _num(schema.get("maximum"))
    xlo, xhi = schema.get("exclusiveMinimum"), schema.get("exclusiveMaximum")
    step = 1 if oas._schema_type(schema) == "integer" else 0.5
    if xlo is True and lo is not None:
        lo += step
    elif _num(xlo) is not None:
        lo = xlo + step
    if xhi is True and hi is not None:
        hi -= step
    elif _num(xhi) is not None:
        hi = xhi - step
    return lo, hi


def _length(schema: dict, key: str) -> Optional[int]:
    value = schema.get(key)
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


def _type_ok(kind: str, value) -> bool:
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool) or isinstance(value, float) and value.is_integer()
    if kind == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    wanted = {"string": str, "boolean": bool, "array": list, "object": dict}.get(kind)
    return wanted is None or isinstance(value, wanted)


def validate(ctx, schema, value, path="$", *, response=False, budget=None, depth=0) -> list:
    """Why ``value`` breaks ``schema`` (short texts, empty = fine). The subset named in the module docstring."""
    budget = budget or oas._Budget(3000)
    schema, _ = oas._deref(ctx, schema)
    if not isinstance(schema, dict) or depth > 20 or not budget.spend():
        return []
    go = lambda s, v, p: validate(ctx, s, v, p, response=response, budget=budget, depth=depth + 1)
    errors: list = []
    if value is None:
        composed = any(isinstance(schema.get(w), list) for w in ("allOf", "oneOf", "anyOf"))
        if "type" in schema and not _nullable(schema) and not composed:
            return [f"{path}: null is not allowed"]
        return []
    for sub in schema["allOf"][:20] if isinstance(schema.get("allOf"), list) else ():
        errors += go(sub, value, path)
    for word in ("oneOf", "anyOf"):
        options = schema.get(word)
        if isinstance(options, list) and options:
            tried = [go(o, value, path) for o in options[:20]]
            if all(tried):
                errors += min(tried, key=len)[:3]
    kinds = schema.get("type")
    kinds = [k for k in kinds if isinstance(k, str)] if isinstance(kinds, list) else [kinds] if isinstance(kinds, str) else []
    if kinds and not any(_type_ok(k, value) for k in kinds):
        return errors + [f"{path}: {type(value).__name__} instead of {'/'.join(kinds)[:60]}"]
    enum = schema.get("enum")
    if isinstance(enum, list) and enum and value not in enum:
        errors.append(f"{path}: value outside the enum")
    if isinstance(value, str):
        low, high = _length(schema, "minLength"), _length(schema, "maxLength")
        if low is not None and len(value) < low or high is not None and len(value) > high:
            errors.append(f"{path}: length {len(value)} outside {low}..{high}")
        rx = _FORMATS.get(schema.get("format")) if isinstance(schema.get("format"), str) else None
        if rx and not re.fullmatch(rx, value[:500]):
            errors.append(f"{path}: not a {schema['format']}")
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        whole = oas._schema_type(schema) == "integer"
        lo, hi = bounds(schema) if whole else (_num(schema.get("minimum")), _num(schema.get("maximum")))
        if lo is not None and value < lo or hi is not None and value > hi:
            errors.append(f"{path}: outside the documented range")
    elif isinstance(value, list):
        if isinstance(schema.get("items"), dict):
            for i, item in enumerate(value[:20]):
                errors += go(schema["items"], item, f"{path}[{i}]")
    elif isinstance(value, dict):
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        for name in sorted(_required(schema) - set(value)):
            prop, _ = oas._deref(ctx, props.get(name))
            if not (isinstance(prop, dict) and prop.get("writeOnly" if response else "readOnly") is True):
                errors.append(f"{path}.{name}: missing")
        extra = schema.get("additionalProperties")
        for name, item in list(value.items())[:300]:
            if name in props:
                errors += go(props[name], item, f"{path}.{name}")
            elif extra is False:
                errors.append(f"{path}.{name}: additional property")
            elif isinstance(extra, dict):
                errors += go(extra, item, f"{path}.{name}")
    return errors


def undocumented(ctx, schemas: list, value, path="$", budget=None, depth=0) -> list:
    """(path, name, value) of properties no documented variant mentions.

    Stays silent where the document leaves the object open (additionalProperties, no property
    list, a polymorphic base type), because then an extra property is not a surprise.
    """
    budget = budget or oas._Budget(3000)
    leaves, todo = [], list(schemas)
    while todo and budget.spend():
        node, _ = oas._deref(ctx, todo.pop())
        if not isinstance(node, dict):
            continue
        branches = [s for w in ("allOf", "oneOf", "anyOf") if isinstance(node.get(w), list) for s in node[w][:20]]
        if "discriminator" in node and not branches:
            return []
        todo += branches
        leaves.append((node, bool(branches)))
    if depth > 12 or budget.left <= 0:
        return []
    if isinstance(value, list):
        items = [n["items"] for n, _ in leaves if isinstance(n.get("items"), dict)]
        found = [hit for v in value[:20] for hit in undocumented(ctx, items, v, path + "[]", budget, depth + 1)] if items else []
        return list({hit[0]: hit for hit in found}.values())
    if not isinstance(value, dict):
        return []
    props: dict = {}
    for node, composed in leaves:
        own = node.get("properties")
        if node.get("additionalProperties") not in (None, False) or "patternProperties" in node:
            return []
        if isinstance(own, dict):
            for name, sub in own.items():
                props.setdefault(name, []).append(sub)
        elif not composed and (not node or node.get("type") == "object"):
            return []
    out = []
    for name, item in list(value.items())[:300] if props else ():
        where = f"{path}.{name}"
        if name not in props:
            out.append((where, name, item))
            continue
        nodes = [oas._deref(ctx, s)[0] for s in props[name]]
        if all(isinstance(n, dict) and n.get("writeOnly") is True for n in nodes):
            out.append((where, name, item))
        else:
            out += undocumented(ctx, props[name], item, where, budget, depth + 1)
    return out


def sample(ctx, schema, name="", budget=None, depth=0) -> Any:
    """A value that satisfies ``schema``: documented example, default or enum first, then by type and limits."""
    budget = budget or oas._Budget(500)
    s = flatten(ctx, schema)
    kind = oas._schema_type(s)
    found, value = oas._explicit(ctx, s)
    if found and (value is not None or _nullable(s)):
        value = oas._clean(value, budget, 0, oas._is_sensitive_name(name))
        if not kind or not validate(ctx, s, value):
            return value
    if not budget.spend() or depth > 6:
        return [] if kind == "array" else {} if kind in ("object", "") else oas._typed_placeholder(s, kind)
    if kind == "object":
        props, need = s.get("properties") if isinstance(s.get("properties"), dict) else {}, _required(s)
        out = {}
        for key, sub in list(props.items())[:oas.MAX_PROPERTIES]:
            resolved = oas._deref(ctx, sub)[0]
            if isinstance(resolved, dict) and resolved.get("readOnly") is True or depth > 2 and key not in need:
                continue
            out[str(key)] = sample(ctx, sub, str(key), budget, depth + 1)
        return out
    if kind == "array":
        items = s.get("items")
        if not isinstance(items, dict):
            return []
        return [sample(ctx, items, name, budget, depth + 1) for _ in range(max(1, min(_length(s, "minItems") or 1, 5)))]
    value = oas._typed_placeholder(s, kind)
    if kind in ("integer", "number"):
        lo, hi = bounds(s)
        if lo is not None and value < lo or hi is not None and value > hi:
            value = (lo + hi) / 2 if kind == "number" and None not in (lo, hi) else lo if lo is not None else hi
        step = _num(s.get("multipleOf"))
        if step and step > 0:
            value = math.ceil(value / step) * step
        return math.ceil(value) if kind == "integer" else value
    if kind == "string":
        low, high = _length(s, "minLength") or 0, _length(s, "maxLength")
        value = value + "a" * (min(low, MAX_LONG) - len(value))
        return value[:high] if high else value
    return value


# ── operations and requests ──────────────────────────────────────────────────

@dataclass
class Op:
    method: str
    path: str                       # template
    base: str
    params: list                    # dicts: name, in, required, schema, explode
    media: str = ""                 # request content type, "" = no body
    body_schema: Any = None
    body_example: Any = _MISSING
    body_required: bool = False
    responses: dict = field(default_factory=dict)
    security: tuple = ()
    authenticated: bool = False
    words: frozenset = frozenset()
    skip: str = ""

    @property
    def label(self) -> str:
        return f"{self.method} {self.path}"


@dataclass(frozen=True)
class Inputs:
    """Values for one request. ``body`` is a JSON value or ``_MISSING``; ``media`` overrides the content type."""

    path: dict
    query: dict
    headers: dict
    body: Any = _MISSING
    media: str = ""

    def put(self, where: str, name: str, value) -> "Inputs":
        """Copy with one value changed; ``_MISSING`` removes it."""
        attr = {"header": "headers"}.get(where, where)
        new = dict(getattr(self, attr))
        new.pop(name, None) if value is _MISSING else new.__setitem__(name, value)
        return replace(self, **{attr: new})


@dataclass(frozen=True)
class Case:
    kind: str
    where: str
    name: str
    inputs: Inputs
    violation: bool                 # breaks a rule the document states

    @property
    def label(self) -> str:
        return f"{self.kind}: {self.where}{' ' + self.name if self.name else ''}"


class Api:
    """The parsed description: operations plus what is needed to build requests from them."""

    def __init__(self, spec: Any, base_url: str = ""):
        self.doc = oas.load_spec(spec)
        self.flavour, self.version = oas._detect_version(self.doc)
        self.result = ImportResult(source=oas.SOURCE)
        self.ctx = oas._Context(self.doc, self.result, self.flavour == "swagger")
        self.schemes = oas._security_schemes(self.ctx)
        self.override = oas._base_url_override(base_url or None)
        self.base_path = ""             # taken from the document although base_url names the host
        self.operations = list(islice(self._read(), oas.MAX_OPERATIONS))

    def _base(self, item: dict, operation: dict) -> str:
        ctx, doc = self.ctx, self.doc
        if ctx.is_v2:
            servers = oas._swagger_bases(ctx, doc, operation.get("schemes") or doc.get("schemes")) if doc.get("host") else []
            path = doc.get("basePath") if not servers else urlsplit(oas._first_usable(servers)).path
        else:
            raw = operation.get("servers") or item.get("servers") or doc.get("servers")
            servers = oas._server_urls(ctx, raw)
            path = servers[0][0] if servers and not servers[0][1] else urlsplit(oas._first_usable(servers)).path
        if not self.override:
            return oas._first_usable(servers)
        # The operator names the host; where the API is on it, the document knows, unless a path was given too.
        if isinstance(path, str) and path.startswith("/") and len(path) > 1 and not urlsplit(self.override).path:
            self.base_path = path[:200]
            return oas._usable_base(None, self.override + path) or self.override
        return self.override

    def _read(self) -> Iterator[Op]:
        ctx, paths = self.ctx, self.doc.get("paths")
        for path, raw in (paths.items() if isinstance(paths, dict) else ()):
            item, _ = oas._deref(ctx, raw)
            if not isinstance(path, str) or not path.startswith("/") or len(path) > oas.MAX_PATH_CHARS \
                    or not isinstance(item, dict):
                continue
            for verb in oas._METHODS:
                spec = item.get(verb)
                if isinstance(spec, dict):
                    yield self._operation(verb.upper(), path, item, spec)

    def _operation(self, method: str, path: str, item: dict, spec: dict) -> Op:
        ctx = self.ctx
        params = oas._merge_parameters(ctx, item.get("parameters"), spec.get("parameters"))
        alternatives, _, authenticated, _ = oas._security(spec, self.doc.get("security"))
        last = next((s for s in reversed(path.split("/")) if s and "{" not in s), "")
        words = oas._words(last) + oas._words(oas._text(spec.get("operationId")))
        responses = spec.get("responses")
        op = Op(method, path, self._base(item, spec), [], security=alternatives, authenticated=authenticated,
                words=frozenset(words),
                responses={str(k).upper(): v for k, v in responses.items()} if isinstance(responses, dict) else {})
        for p in params:
            where = p["in"].lower()
            if where in ("path", "query", "header"):
                explode = p.get("collectionFormat") == "multi" if ctx.is_v2 else p.get("explode") is not False
                op.params.append({"name": p["name"][:200], "in": where, "required": p.get("required") is True or where == "path",
                                  "schema": self._param_schema(p), "explode": explode})
        self._body(op, spec, params)
        if not op.base:
            op.skip = "no server URL in the document; pass base_url"
        elif method not in _TESTED:
            op.skip = f"{method} is not tested"
        elif op.media and oas._media_kind(op.media) not in ("json", "form", "multipart", "text"):
            op.skip = f"no body generator for {op.media[:60]}"
        return op

    def _param_schema(self, param: dict) -> dict:
        schema = flatten(self.ctx, oas._param_schema(self.ctx, param))
        found, value = oas._explicit(self.ctx, param)
        return {**schema, "example": value} if found else schema

    def _body(self, op: Op, spec: dict, params: list) -> None:
        ctx = self.ctx
        if not ctx.is_v2:
            body, _ = oas._deref(ctx, spec.get("requestBody"))
            content = body.get("content") if isinstance(body, dict) else None
            if isinstance(content, dict) and content:
                media_type = oas._pick_media([m for m in content if isinstance(m, str)])
                media, _ = oas._deref(ctx, content.get(media_type))
                media = media if isinstance(media, dict) else {}
                op.media, op.body_schema = media_type, media.get("schema")
                op.body_required = body.get("required") is True
                found, value = oas._explicit(ctx, {k: media[k] for k in ("example", "examples") if k in media})
                op.body_example = value if found else _MISSING
            return
        consumes = spec.get("consumes") or self.doc.get("consumes")
        consumes = [m for m in consumes if isinstance(m, str)] if isinstance(consumes, list) else []
        whole = next((p for p in params if p["in"].lower() == "body"), None)
        form = [p for p in params if p["in"].lower() == "formdata"]
        if whole:
            op.media, op.body_schema = oas._pick_media(consumes) or "application/json", whole.get("schema")
            op.body_required = whole.get("required") is True
        elif form:
            upload = any(p.get("type") == "file" for p in form) or consumes == ["multipart/form-data"]
            op.media = "multipart/form-data" if upload else "application/x-www-form-urlencoded"
            op.body_schema = {"type": "object", "properties": {p["name"]: p for p in form},
                              "required": [p["name"] for p in form if p.get("required") is True]}

    # -- building ------------------------------------------------------------
    def inputs(self, op: Op, link, hidden=frozenset()) -> Inputs:
        """Valid values for ``op``. ``link(name, where, op, schema)`` may supply a real id (or ``_MISSING``)."""
        got: dict = {"path": {}, "query": {}, "header": {}}
        for p in op.params:
            if p["in"] == "header" and (not p["required"] or p["name"].lower() in oas._IGNORED_HEADERS | hidden):
                continue
            value = link(p["name"], p["in"], op, p["schema"])
            got[p["in"]][p["name"]] = sample(self.ctx, p["schema"], p["name"]) if value is _MISSING else value
        body = _MISSING
        if op.media:
            body = sample(self.ctx, op.body_schema) if op.body_example is _MISSING else \
                oas._clean(op.body_example, oas._Budget(1000))
            if isinstance(body, dict):
                props = flatten(self.ctx, op.body_schema).get("properties")
                for name in body:
                    sub = flatten(self.ctx, props.get(name)) if isinstance(props, dict) else {}
                    value = link(name, "body", op, sub)
                    body[name] = body[name] if value is _MISSING else value
        return Inputs(got["path"], got["query"], got["header"], body)

    def build(self, op: Op, inp: Inputs) -> Req:
        url = op.base + oas._fill_path(op.path, {k: oas._to_text(v) for k, v in inp.path.items()}, self.ctx)
        explode = {p["name"]: p["explode"] for p in op.params if p["in"] == "query"}
        pairs = []
        for name, value in inp.query.items():
            if isinstance(value, list):
                texts = [oas._to_text(v) for v in value]
                pairs += [(name, t) for t in texts] if explode.get(name, True) else [(name, ",".join(texts))]
            elif isinstance(value, dict):
                pairs += [(f"{name}[{k}]", oas._to_text(v)) for k, v in value.items()]
            else:
                pairs.append((name, oas._to_text(value)))
        if pairs:
            url += ("&" if "?" in url else "?") + urlencode(pairs, errors="replace")
        headers = {k: re.sub(r"[^\x20-\x7e]", "", oas._to_text(v)) for k, v in inp.headers.items()
                   if oas._HEADER_NAME.fullmatch(k)}
        text = ""
        if inp.body is not _MISSING:
            kind, header = oas._media_kind(op.media), oas._safe_media_type(op.media)
            if kind == "json":
                text, header = oas._dump(inp.body, None), "application/json" if "*" in header else header
            elif kind in ("form", "multipart"):
                fields = oas._form_fields(self.ctx, flatten(self.ctx, op.body_schema), inp.body)
                if kind == "form":
                    text = urlencode([(n, v) for n, v, _ in fields], errors="replace")
                else:
                    text, header = oas._multipart(fields), f"multipart/form-data; boundary={oas._BOUNDARY}"
            else:
                text = oas._to_text(inp.body)
            headers["Content-Type"] = inp.media or header
        return Req(url, op.method, headers, text)

    def response_schema(self, op: Op, status: int) -> tuple:
        """(is the status documented, JSON schema or None)."""
        for key in (str(status), f"{status // 100}XX", "DEFAULT"):
            if key not in op.responses:
                continue
            node, _ = oas._deref(self.ctx, op.responses[key])
            node = node if isinstance(node, dict) else {}
            if self.ctx.is_v2:
                return True, node.get("schema")
            content = node.get("content") if isinstance(node.get("content"), dict) else {}
            media = next((m for t, m in content.items() if isinstance(t, str) and oas._media_kind(t) == "json"), None)
            return True, media.get("schema") if isinstance(media, dict) else None
        return False, None


def negative_cases(api: Api, op: Op, good: Inputs) -> list:
    """Up to ``MAX_CASES`` requests that each break one thing, spread over the kinds of mistakes."""
    groups: dict = {}
    ctx, json_body = api.ctx, op.media and oas._media_kind(op.media) == "json"

    def add(kind, where, name, value, violation=True):
        if where == "body":
            inputs = replace(good, body={k: v for k, v in {**good.body, name: value}.items() if v is not _MISSING})
        else:
            inputs = good.put(where, name, value)
        groups.setdefault(kind, []).append(Case(kind, where, name, inputs, violation))

    fields = [(p["in"], p["name"], p["schema"], p["required"]) for p in op.params
              if p["name"] in {"path": good.path, "query": good.query, "header": good.headers}[p["in"]]]
    if isinstance(good.body, dict):
        s = flatten(ctx, op.body_schema)
        props, need = s.get("properties") if isinstance(s.get("properties"), dict) else {}, _required(s)
        fields += [("body", n, flatten(ctx, props.get(n)), n in need) for n in good.body if n in props]
        if json_body:
            add("extra property", "body", "rv_extra", "rv", s.get("additionalProperties") is False)
    for where, name, s, required in fields:
        kind, native = oas._schema_type(s), where == "body" and json_body
        enum = isinstance(s.get("enum"), list) and bool(s["enum"])
        if required and where != "path":
            add("missing required", where, name, _MISSING)
        if enum and kind in ("", "string"):
            add("invalid enum", where, name, "rv_invalid")
        if native:
            wrong = {"string": ["rv"], "integer": "rv", "number": "rv", "boolean": "rv", "array": "rv", "object": "rv"}.get(kind)
        else:
            wrong = "rv" if kind in ("integer", "number", "boolean") or s.get("format") in _FORMATS else None
        if wrong is not None:
            add("wrong type", where, name, wrong)
        if native:
            add("null", where, name, None, bool(kind) and not _nullable(s))
        if kind in ("integer", "number"):
            lo, hi = bounds(s)
            if hi is not None or lo is None:
                add("out of range", where, name, math.floor(hi) + 1 if hi is not None else 2 ** 63,
                    hi is not None or s.get("format") in ("int32", "int64"))
            if lo is not None:
                add("out of range", where, name, math.ceil(lo) - 1)
        elif kind == "string" and not enum and s.get("format") not in _FORMATS:
            high, low = _length(s, "maxLength"), _length(s, "minLength")
            if high is None or high < MAX_LONG:
                add("too long", where, name, "a" * (1025 if high is None else high + 1), high is not None)
            if low and where != "path":
                add("too short", where, name, "a" * (min(low, MAX_LONG) - 1))
    if op.media and good.body is not _MISSING:
        if op.body_required:
            whole = Case("missing required", "body", "", replace(good, body=_MISSING), True)
            groups.setdefault("missing required", []).insert(0, whole)
        if json_body:
            groups["content type"] = [Case("content type", "body", "", replace(good, media="text/plain"), True)]
    out: list = []
    queues = [groups[k] for k in ("wrong type", "missing required", "out of range", "null", "invalid enum", "too long",
                                  "too short", "content type", "extra property") if k in groups]
    while len(out) < MAX_CASES and any(queues):
        out += [q.pop(0) for q in queues if q]
    return out[:MAX_CASES]


def minimal(api: Api, op: Op, inp: Inputs, keep: Case) -> Inputs:
    """``inp`` without the optional values that are not the one under test."""
    need = {(p["in"], p["name"]) for p in op.params if p["required"]} | {(keep.where, keep.name)}
    body = inp.body
    if isinstance(body, dict):
        wanted = _required(flatten(api.ctx, op.body_schema)) | ({keep.name} if keep.where == "body" else set())
        body = {k: v for k, v in body.items() if k in wanted}
    return replace(inp, query={k: v for k, v in inp.query.items() if ("query", k) in need},
                   headers={k: v for k, v in inp.headers.items() if ("header", k) in need}, body=body)


# ── reading responses ────────────────────────────────────────────────────────

def _json(resp: Resp) -> Any:
    if not resp.is_json or not resp.body.strip():
        return _MISSING
    try:
        return json.loads(resp.body)
    except (ValueError, RecursionError):
        return _MISSING


def accepted(resp: Resp) -> bool:
    """A real success: 2xx, not a web page, and not an error wrapped in a 200."""
    if not resp.ok or not 200 <= resp.status < 300 or resp.is_html:
        return False
    doc = _json(resp)
    return not (isinstance(doc, dict) and (doc.get("error") or doc.get("errors") or doc.get("success") is False
                                           or doc.get("ok") is False or doc.get("status") in ("error", "fail", "failed")))


def _leaves(node, name="", depth=0, left=None) -> Iterator[tuple]:
    left = left if left is not None else [500]
    left[0] -= 1
    if left[0] < 0 or depth > 20:
        return
    if isinstance(node, (dict, list)):
        for key, value in node.items() if isinstance(node, dict) else ((name, v) for v in node):
            yield from _leaves(value, key, depth + 1, left)
    else:
        yield name, node


def facts(resp: Resp) -> set:
    """The data a response holds: not a status, an empty list or paging numbers."""
    doc = _json(resp)
    if doc is _MISSING:
        text = resp.body.strip()
        return {text[:200]} if not resp.is_json and len(text) >= 20 else set()
    return {(str(k), str(v)[:200]) for k, v in _leaves(doc)
            if v not in (None, "", 0) and not isinstance(v, bool) and _norm(k) not in _GENERIC_KEYS}


def _shape(node, depth=0):
    if isinstance(node, dict) and depth < 8:
        return tuple(sorted((k, _shape(v, depth + 1)) for k, v in list(node.items())[:200]))
    return ("list", _shape(node[0], depth + 1)) if isinstance(node, list) and node and depth < 8 else type(node).__name__


def sensitivity(name: str, value, sent: str = "") -> str:
    """Severity of an undocumented property by its name and content; "" when it looks harmless."""
    best = ""
    for key, leaf in _leaves({name: value}):
        text = leaf if isinstance(leaf, str) else str(leaf) if isinstance(leaf, int) and not isinstance(leaf, bool) else ""
        if len(text) < 4 or not text.strip("*•xX.- ") or "redacted" in text.lower() or text in sent:
            continue                                    # empty, masked, or our own input coming back
        ranks = [best]
        if oas._is_sensitive_name(key) and len(text) >= 8 and " " not in text \
                and _norm(key) not in ("key", "signature", "cookie") and "csrf" not in _norm(key):
            ranks.append("medium")
        report = scan_pii(json.dumps({str(key): leaf}))
        if report.get("password") or report.get("password_hash"):
            ranks.append("high")
        ranks += [s.severity for s in report.to_signals() if s.confidence >= 0.5]
        best = max((r for r in ranks if r and r != "info"), key=SEVERITIES.index, default="")
    return best


def _leak_kinds(resp: Resp) -> dict:
    return {s.kind: s for s in scan_errors(resp.body[:200_000], status=resp.status, content_type=resp.content_type)
            if s.detail.get("category") in _LEAKS and s.confidence >= 0.6}


# ── the run ──────────────────────────────────────────────────────────────────

@dataclass
class ApiReport:
    findings: list = field(default_factory=list)
    seeds: list = field(default_factory=list)       # Req: valid requests the API accepted, ready for the scanner
    data: dict = field(default_factory=dict)
    lines: list = field(default_factory=list)


class _Runner:
    def __init__(self, session, api: Api, writes: bool, max_requests: int):
        self.session, self.api, self.writes = session, api, writes
        self.limit = min(max(1, max_requests), session.client.remaining)
        self.used = self.silent = 0
        self.findings: list = []
        self.open_reads: dict = {}          # base -> the finding that stands for all reads without personal data
        self.seeds: list = []
        self.pool: dict = {}            # (resource, property) -> values seen in responses
        self.created: dict = {}         # collection path template -> (path values, id) made by this run
        self.nowhere: dict = {}
        names = {str(s.get("name", "")).lower() for s in api.schemes.values() if s.get("in") == "header"}
        self.secret_headers = CREDENTIAL_HEADERS | names
        own = [(k, v) for k, v in session.client.headers if k.lower() in self.secret_headers]
        self.plain = [(k, v) for k, v in session.client.headers if k.lower() not in self.secret_headers]
        # Without credentials in the default headers, act as the first configured identity.
        self.creds = [] if own else list(next(iter(session.identities.values()), {}).items())
        self.signed_in = bool(own or self.creds)

    def send(self, req: Req, who: Optional[list] = None) -> Resp:
        """``who`` None = the operator; a list = no credentials except those headers."""
        if self.used >= self.limit:
            raise _Done(f"request limit reached ({self.limit})")
        self.used += 1
        for name, value in self.creds if who is None else (*self.plain, *who):
            req = req.with_header(name, value)
        resp = self.session.send(req, identity=who is None)
        self.silent = 0 if resp.ok or resp.blocked else self.silent + 1
        if self.silent >= 5:
            raise _Done("the target stopped answering")
        return resp

    def report(self, op_label: str, check: str, title: str, severity: str, confidence: str, req: Req, resp: Resp,
               evidence: str, **extra) -> None:
        self.findings.append(Finding(check, title, severity, confidence, req.url, evidence, method=req.method,
                                     point="operation", param=op_label, request=req, response=resp, **extra))

    # -- producer / consumer links ---------------------------------------------
    def learn(self, node, resource: str, depth=0) -> None:
        """Remember ids and other scalar properties of returned objects by resource name."""
        def add(res, prop, value):
            values = self.pool.setdefault((res, prop), [])
            if value not in values and len(values) < 10:
                values.append(value)
        scalar = lambda v: isinstance(v, int) and not isinstance(v, bool) and abs(v) < 2 ** 63 \
            or isinstance(v, str) and re.fullmatch(r"(?!\.+$)[\w.@:+=-]{1,100}", v)
        if isinstance(node, list):
            for item in node[:3]:
                add(resource, "id", item) if scalar(item) else self.learn(item, resource, depth + 1)
        elif isinstance(node, dict) and depth < 6:
            for key, value in list(node.items())[:60]:
                name, words = _norm(key), oas._words(key)
                if scalar(value):
                    add(resource, name, value)
                    if len(words) > 1 and words[-1] in oas._OBJECT_ID_WORDS:
                        add(_singular("".join(words[:-1])), words[-1], value)
                elif isinstance(value, (dict, list)):
                    same = name in _WRAPPERS or _singular(name) == resource
                    self.learn(value, resource if same else _singular(name), depth + 1)

    def link(self, name: str, where: str, op: Op, schema: dict) -> Any:
        """A value seen earlier that fits this parameter, or ``_MISSING``."""
        prop, words, segment, keys = _norm(name), oas._words(name), "", []
        owner = _singular("".join(words[:-1])) if words and words[-1] in oas._OBJECT_ID_WORDS else ""
        if where == "path":
            before = op.path.split("{" + name + "}")[0].split("/")
            segment = _singular(next((s for s in reversed(before) if s and "{" not in s), ""))
            keys = [(segment, prop)]
            if segment and prop.startswith(segment):
                keys.append((segment, prop[len(segment):] or "id"))
        if owner:
            keys += [(owner, words[-1]), (owner, "id")]
        if where == "path" and owner in ("", segment):
            keys.append((segment, "id"))
        for key in keys:
            for value in self.pool.get(key, ()):
                if not validate(self.api.ctx, schema, value):
                    return value
        return _MISSING

    def own_object(self, op: Op, good: Inputs) -> Optional[Inputs]:
        """Inputs aimed at an object this run created, for PUT/PATCH/DELETE ``/things/{id}``."""
        parent, _, last = op.path.rstrip("/").rpartition("/")
        made = self.created.get(parent)
        if not made or not re.fullmatch(r"\{[^{}]+\}", last):
            return None
        values, new_id = made[-1]
        return replace(good, path={**good.path, **values, last[1:-1]: new_id})

    def note_created(self, op: Op, inp: Inputs, doc, before: set) -> None:
        if isinstance(doc, dict):
            inner = [v for k, v in doc.items() if isinstance(v, dict) and _norm(k) in _WRAPPERS]
            doc = inner[0] if len(inner) == 1 else doc
            resource = _singular(op.path.rstrip("/").rsplit("/", 1)[-1])
            new_id = next((v for k, v in doc.items() if _norm(k) in ("id", resource + "id", "uuid")
                           and isinstance(v, (str, int)) and not isinstance(v, bool)), None)
            if new_id not in (None, "") and new_id not in before:      # an id seen earlier is somebody's object
                self.created.setdefault(op.path.rstrip("/"), []).append((inp.path, new_id))

    # -- checks ------------------------------------------------------------------
    def missing_page(self, op: Op) -> Resp:
        if op.base not in self.nowhere:
            self.nowhere[op.base] = self.send(Req(f"{op.base}/rv{secrets.token_hex(6)}"), who=[])
        return self.nowhere[op.base]

    def garbage(self, op: Op) -> list:
        """A credential of the documented kind that cannot be valid."""
        scheme = self.api.schemes.get(op.security[0][0], {}) if op.security else {}
        token = "rv" + secrets.token_hex(16)
        if scheme.get("type") == "apiKey" and scheme.get("in") in ("header", "cookie") and scheme.get("name"):
            return [(scheme["name"], token)] if scheme["in"] == "header" else [("Cookie", f"{scheme['name']}={token}")]
        return [("Authorization", f"Bearer {token}")]

    def check_auth(self, op: Op, row: dict, req: Req, resp: Resp) -> None:
        if not op.authenticated:
            row["auth"] = "not declared"
            return
        if op.words & _PUBLIC:
            row["auth"] = "not checked: sign-in or health operation"
            return
        anon = self.send(req, who=[]) if self.signed_in else resp
        if not accepted(anon) or not facts(anon):
            row["auth"] = "enforced" if anon.status in (401, 403) else f"no comparable anonymous answer (HTTP {anon.status})"
            return
        write, doc = req.state_changing, _json(resp)
        if write:                           # two creates never return equal data: compare the structure
            same = lambda r: r.status == resp.status and accepted(r) and doc is not _MISSING and _shape(_json(r)) == _shape(doc)
        else:
            second = self.send(req)
            base, constant = Baseline([resp, second]), facts(resp) & facts(second)
            same = lambda r: accepted(r) and bool(constant) and constant <= facts(r) and base.same(r)
        if not same(anon):
            row["auth"] = "anonymous answer differs from the authenticated one"
            return
        bogus = self.send(req, who=self.garbage(op))
        again = self.send(req, who=[])
        if not same(again) or same(self.missing_page(op)):
            row["auth"] = "not conclusive: unstable or catch-all answer"
            return
        ignored = same(bogus)
        # A signed or PIN-protected address is a sign-in of its own, as long as a wrong value and a missing one are refused.
        forged = without_secret(req)
        unsigned = next((i for i, r in enumerate(forged, 1) if same(self.send(r, who=[]))), 0)
        if forged and not unsigned:
            row["auth"] = "enforced by the secret in the address"
            return
        types = [t for t in scan_pii(anon.body).personal_types
                 if t.category in ("contact", "identity", "financial", "credentials") and t.confidence >= 0.5]
        personal = sorted({t.pii_type for t in types})
        # Anonymous is served but a wrong credential is refused: the server knows about sign-in and lets visitors in.
        optional = not write and not personal and self.signed_in and bogus.status in (401, 403)
        cached = re.search(r"\bhit\b", " ".join(anon.header(h) for h in ("x-cache", "cf-cache-status", "x-cache-status")), re.I) \
            or anon.header("age", "0") not in ("", "0")
        row["auth"] = "not enforced"
        # Nothing personal came back: the description may simply be wrong. That is one question for the whole API.
        plain = not write and not personal and not optional and not unsigned
        if plain and (first := self.open_reads.get(op.base)):
            more = first.detail["same_for"]
            more.append(op.label)
            first.evidence = first.evidence.partition(" The same holds for ")[0] + (
                f" The same holds for {len(more)} more: {', '.join(more[:12])}{' ...' if len(more) > 12 else ''}.")
            return
        self.report(
            op.label, "api.auth_not_enforced", "Operation answers without the credentials its description requires",
            "high" if write or any(t.category != "contact" for t in types) else "medium" if personal or unsigned else "info" if optional else "low",
            "tentative" if cached or not self.signed_in else "firm" if optional or plain else "confirmed", req, anon,
            f"{op.label} declares security ({', '.join(op.security[0])}). Anonymous request: HTTP {anon.status}, "
            + ("same answer as with the tester's credentials" if self.signed_in else "data returned (no tester credentials to compare with)")
            + f", repeated. Invalid credential: HTTP {bogus.status}" + (" with the same answer" if ignored else "") + "."
            + (f" Personal data types in the answer: {', '.join(personal)}." if personal else "" if write else
               " The secret in the address is not checked either: " + ("a wrong one of the same shape" if unsigned == 1 else "without it, the request")
               + " gets the same answer." if unsigned else
               " Nothing personal was recognised in the answer: it may be public on purpose and the description wrong.")
            + (" The answer came from a cache, so the origin may still check." if cached else ""),
            cwe="CWE-306", references=(_REF_AUTH,), steps=[] if write else [req.with_header(*self.garbage(op)[0])],
            remediation="Enforce the documented security requirement in the API itself, or document the operation as public.",
            detail={"credential_ignored": ignored, "personal_data": personal, **({"same_for": []} if plain else {})})
        if plain:
            self.open_reads[op.base] = self.findings[-1]

    def check_response(self, op: Op, row: dict, req: Req, resp: Resp) -> None:
        known, schema = self.api.response_schema(op, resp.status)
        doc = _json(resp)
        if not known or schema is None or doc is _MISSING or not accepted(resp):
            return
        row["schema_mismatch"] = validate(self.api.ctx, schema, doc, response=True)[:10]
        extra = undocumented(self.api.ctx, [schema], doc)
        row["undocumented_properties"] = [path[:120] for path, _, _ in extra][:30]
        sent = req.url + req.body
        risky = {path: sev for path, name, value in extra[:60] if (sev := sensitivity(name, value, sent))
                 and not (sev == "low" and op.words & _SELF)}
        if not risky:
            return
        repeat = _json(self.send(req))
        seen = {path for path, _, _ in undocumented(self.api.ctx, [schema], repeat)} if repeat is not _MISSING else set()
        risky = {path: sev for path, sev in risky.items() if path in seen}
        if risky:
            self.report(
                op.label, "api.schema_mismatch", "Response exposes sensitive properties missing from the API description",
                max(risky.values(), key=SEVERITIES.index), "firm", req, resp,
                f"HTTP {resp.status} contains properties the documented schema does not return: "
                + ", ".join(sorted(risky))[:500] + ". Seen again in a second request. Values withheld.",
                cwe="CWE-213", references=(_REF_PROP,), detail={"properties": risky},
                remediation="Return only documented properties: map to a response type instead of serialising the stored object.")

    def check_invalid(self, op: Op, row: dict, good: Inputs, valid: Resp) -> None:
        failing = []
        for case in negative_cases(self.api, op, good):
            resp = self.send(self.api.build(op, case.inputs))
            self.count(op, row, resp)
            row["cases"] += 1
            if 500 <= resp.status < 600 and resp.status not in (501, 503, 504):
                failing.append((case, resp))
            elif case.violation and accepted(resp) and accepted(valid):
                row["validation_bypass"].append(case.label)
        row["server_errors"] = [c.label for c, _ in failing]
        known = _leak_kinds(valid)
        failing = [(c, {k: s for k, s in _leak_kinds(r).items() if k not in known}) for c, r in failing]
        failing.sort(key=lambda t: not t[1])              # the ones that leak details first
        for case, _ in failing[:MAX_ERROR_TRIES]:
            if self.verify_error(op, good, case, known, row["server_errors"]):
                return

    def verify_error(self, op: Op, good: Inputs, case: Case, known: dict, all_cases: list) -> bool:
        crash = lambda r: 500 <= r.status < 600 and r.status not in (501, 503, 504)
        pairs = [(minimal(self.api, op, case.inputs, case), minimal(self.api, op, good, case)), (case.inputs, good)]
        for bad, fine in pairs if pairs[0] != pairs[1] else pairs[1:]:
            req, control = self.api.build(op, bad), self.api.build(op, fine)
            # bad, bad, good: a server that fails every other request cannot pass
            if not crash(self.send(req)) or not crash(resp := self.send(req)):
                continue
            calm = self.send(control)
            if not calm.ok or crash(calm):
                continue
            leaks = {k: s for k, s in _leak_kinds(resp).items() if k not in known}
            first = next(iter(leaks.values()), None)
            self.report(
                op.label, "api.server_error",
                "Invalid input causes a server error" + (" that leaks internals" if leaks else ""),
                "medium" if leaks else "low", "confirmed", req, resp,
                f"{case.label}: HTTP {resp.status}, three times. The same request with a valid value: HTTP {calm.status}."
                + (f" {first.title}: {first.evidence}" if first else ""),
                cwe="CWE-209" if leaks else "CWE-755", references=(_REF_CONF,), steps=[control],
                remediation="Validate input against the documented schema first, answer 4xx, and keep exception details in the server log.",
                detail={"case": case.label, "all_failing_cases": all_cases, "leaks": sorted(leaks)})
            return True
        return False

    def check_path(self, ops: list, row: dict) -> None:
        """Methods the server offers on a path but the description does not mention."""
        op, documented = ops[0], {o.method for o in ops}
        target = replace(op, method="GET", media="")
        good = self.api.inputs(target, self.link, self.secret_headers)
        req = self.api.build(target, Inputs(good.path, {}, {}))
        if "OPTIONS" not in documented:
            offered = {m.strip().upper() for m in self.send(req.with_(method="OPTIONS")).header("allow").split(",")}
            row["allow_undocumented"] = sorted(m for m in offered - documented - {"HEAD", "OPTIONS", ""} if m.isalpha())[:10]
        if "GET" in documented or any(o.words & _NEVER_WRITE for o in ops):
            return
        shadow = any(o.method == "GET" and re.fullmatch(re.sub(r"\\\{.*?\\\}", "[^/]+", re.escape(o.path)), op.path)
                     for o in self.api.operations)     # GET /users/{id} also answers /users/search
        if shadow:
            return
        self.undocumented_get(op, documented, req, row)

    def undocumented_get(self, op: Op, documented: set, req: Req, row: dict) -> None:
        first = self.send(req)
        if not accepted(first) or not facts(first) or _USAGE.search(first.body[:2000]):
            return
        second, nowhere = self.send(req), self.missing_page(op)
        if not accepted(second) or not facts(first) & facts(second) or Baseline([first, second]).same(nowhere):
            return
        row["undocumented_get"] = True
        self.report(f"GET {op.path}", "api.undocumented_method", "Undocumented GET method returns data", "low",
                    "firm" if accepted(nowhere) else "confirmed", req, first,
                    f"{op.path} is documented for {', '.join(sorted(documented))} only, yet GET answers HTTP {first.status} with data, "
                    f"twice. A path that does not exist: HTTP {nowhere.status}.",
                    cwe="CWE-1059", references=(_REF_INV,),
                    remediation="Route only the documented methods and answer 405 to the others, or document and review this one.")

    # -- one operation -------------------------------------------------------------
    def count(self, op: Op, row: dict, resp: Resp) -> None:
        row["statuses"][str(resp.status)] = row["statuses"].get(str(resp.status), 0) + 1
        if resp.ok and op.responses and not self.api.response_schema(op, resp.status)[0] \
                and resp.status not in row["undeclared_response"]:
            row["undeclared_response"].append(resp.status)

    def refuse(self, op: Op) -> str:
        """Why this operation must not be called, or ""."""
        if op.skip:
            return op.skip
        if op.method in _WRITES and not self.writes:
            return "may change data (include_writes and state_changing needed)"
        hit = op.words & (_NEVER_WRITE if op.method in _WRITES else _NEVER)
        if hit and op.method != "DELETE":           # DELETE has its own, stricter rule
            return f"left to the operator: the name says '{sorted(hit)[0]}'"
        return "" if self.session.client.allows(op.base + "/") else "outside the engagement scope"

    def run_operation(self, op: Op, row: dict) -> None:
        good = self.api.inputs(op, self.link, self.secret_headers)
        if op.method in ("PUT", "PATCH", "DELETE"):
            good = self.own_object(op, good)
            if good is None:
                row["reason"] = "only objects created by this run are changed, and there is none for this path"
                return
        req = self.api.build(op, good)
        resource = _singular(next((s for s in reversed(op.path.split("/")) if s and "{" not in s), ""))
        before = {v for (res, _), values in self.pool.items() if res == resource for v in values}
        resp = self.send(req)
        row.update(status="tested" if resp.ok else "no answer", valid_status=resp.status)
        if not resp.ok:
            row["reason"] = resp.error[:200]
            return
        self.count(op, row, resp)
        ok = accepted(resp)
        if ok:
            self.seeds.append(req)
            doc = _json(resp)
            if doc is not _MISSING:
                if op.method == "POST":
                    self.note_created(op, good, doc, before)
                if op.method != "DELETE":
                    self.learn(doc, resource)
        if op.method in ("DELETE", "HEAD"):
            return
        if ok:
            self.check_response(op, row, req, resp)
        if ok and op.method in ("GET", "POST"):
            self.check_auth(op, row, req, resp)
        elif op.authenticated and resp.status in (401, 403):
            row["auth"] = "rejected the tester's request" if self.signed_in else "enforced"
        if resp.status in (401, 403, 405, 429) or resp.status >= 500 or resp.status == 404 and not good.path:
            row["reason"] = f"no invalid requests sent: the valid one got HTTP {resp.status}"
            return
        self.check_invalid(op, row, good, resp)


def again(session, spec: Any, finding: Finding, *, base_url: str = "", max_requests: int = 30) -> tuple:
    """``(verdict, reason)`` for a finding of this tool: its own request is sent again through the check that made
    it, with fresh controls. Verdicts as in ``proof.verify``. A write is not repeated."""
    api, req = Api(spec, base_url), finding.request
    run = _Runner(session, api, False, max_requests)
    path = finding.param.partition(" ")[2]
    ops = [o for o in api.operations if o.path == path and req is not None and req.url.startswith(o.base)]
    op = next((o for o in ops if o.label == finding.param), ops[0] if ops else None)
    if op is None or req.state_changing:
        return "cannot_confirm", "a write is not repeated: confirm it by hand" if op else "the description no longer names this operation"
    row = {"auth": "", "undocumented_properties": [], "statuses": {}, "undeclared_response": []}
    try:
        if finding.check_id == "api.server_error" and finding.steps:
            crash = lambda r: 500 <= r.status < 600 and r.status not in (501, 503, 504)
            got = [run.send(r) for r in (req, finding.steps[0], req)]
            shown = crash(got[0]) and crash(got[2]) and got[1].ok and not crash(got[1])
            return ("reproduced" if shown else "not_reproduced" if all(r.ok for r in got) else "cannot_confirm",
                    "the invalid input answered HTTP {}, the valid one HTTP {}, the invalid one HTTP {}".format(*(r.status for r in got)))
        if finding.check_id == "api.undocumented_method":
            run.undocumented_get(op, {o.method for o in ops}, req, row)
        elif finding.check_id in ("api.auth_not_enforced", "api.schema_mismatch"):
            resp = run.send(req)
            if not accepted(resp):
                return "not_reproduced" if resp.status in (401, 403, 404) else "cannot_confirm", f"the request now answers HTTP {resp.status}"
            (run.check_auth if finding.check_id == "api.auth_not_enforced" else run.check_response)(op, row, req, resp)
        else:
            return "cannot_confirm", "this finding has no second run"
    except _Done as exc:
        return "cannot_confirm", str(exc)
    if any(f.check_id == finding.check_id for f in run.findings):
        return "reproduced", f"shown again with fresh controls ({run.used} requests)"
    return ("not_reproduced" if row["auth"] in ("", "enforced") else "cannot_confirm",
            f"authorization is now: {row['auth']}" if row["auth"] else "the second run did not show it")


def _order(op: Op) -> tuple:
    """Producers first: lists, creates, reads by id, changes, deletes."""
    depth = op.path.count("{")
    return ({"POST": 1, "PUT": 3, "PATCH": 3, "DELETE": 4}.get(op.method, 2 if depth else 0), depth)


def _tally(texts) -> dict:
    """text -> how often, most frequent first, empty texts left out."""
    texts = [t for t in texts if t]
    return dict(sorted(((t, texts.count(t)) for t in dict.fromkeys(texts)), key=lambda t: -t[1])[:8])


def run_api_tests(session, spec: Any, *, base_url: str = "", include_writes: bool = False, max_requests: int = 500,
                  operations=()) -> ApiReport:
    """Run the whole test. ``ApiReport.seeds`` holds the valid requests (without credentials) for the scanner.

    Raises ``ValueError`` for an unusable description; ``StopScan`` passes through.
    """
    api = Api(spec, base_url)
    writes = include_writes and session.allows_risk("state_changing")
    run = _Runner(session, api, writes, max_requests)
    chosen = [o for o in api.operations if not operations or any(t in o.label for t in operations)]
    rows = {id(o): {"operation": o.label, "status": "skipped", "reason": "", "valid_status": 0, "cases": 0, "statuses": {},
                    "auth": "", "undeclared_response": [], "schema_mismatch": [], "undocumented_properties": [],
                    "validation_bypass": [], "server_errors": []} for o in chosen}
    paths: dict = {}
    stopped = ""
    session.partial = lambda: ToolResult(
        data={"operations": list(rows.values())}, findings=list(run.findings),
        lines=[f"{sum(r['status'] == 'tested' for r in rows.values())} of {len(rows)} operations tested"])
    try:
        for op in sorted(chosen, key=_order):
            row = rows[id(op)]
            row["reason"] = run.refuse(op)
            if not row["reason"]:
                session.log(f"testing {op.label}")
                run.run_operation(op, row)
        for op in chosen:
            if op.base and session.client.allows(op.base + "/"):
                paths.setdefault((op.base, op.path), op)
        for key, op in paths.items():
            # the whole document decides what is documented, not the operator's filter
            run.check_path([o for o in api.operations if (o.base, o.path) == key], rows[id(op)])
    except _Done as exc:
        stopped = str(exc)
        for op in chosen:
            row = rows[id(op)]
            if row["status"] == "skipped" and not row["reason"]:
                row["reason"] = f"not reached: {stopped}"

    table = list(rows.values())
    bypass = {r["operation"]: r["validation_bypass"] for r in table if r["validation_bypass"]}
    if bypass:
        total = sum(map(len, bypass.values()))
        where = next(o for o in chosen if o.label in bypass)
        run.findings.append(Finding(
            "api.validation_bypass", "Documented input constraints are not enforced", "info", "firm", where.base + "/",
            f"{total} invalid requests on {len(bypass)} operations were accepted like the valid one, e.g. "
            + "; ".join(f"{k} ({v[0]})" for k, v in list(bypass.items())[:3]), method=where.method, cwe="CWE-20",
            references=(_REF_CONF,), remediation="Validate requests against the published schema.", detail={"operations": bypass}))
    tested = [r for r in table if r["status"] == "tested"]
    documented = {(o.label, code) for o in chosen for code in o.responses if code.isdigit()}
    seen = {(r["operation"], code) for r in table for code in r["statuses"]}
    info = api.doc.get("info") if isinstance(api.doc.get("info"), dict) else {}
    data = {
        "api": {"title": oas._text(info.get("title")), "version": oas._text(info.get("version"), 60),
                "format": f"{api.flavour} {api.version}", "servers": sorted({o.base for o in chosen if o.base})},
        "operations": table,
        "coverage": {"operations": len(table), "tested": len(tested),
                     "valid_accepted": sum(200 <= r["valid_status"] < 300 for r in table),
                     "documented_statuses": len(documented), "documented_statuses_seen": len(documented & seen),
                     "invalid_requests": sum(r["cases"] for r in table), "requests": run.used},
        "validation_bypass": bypass,
        "created": [{"collection": k, "ids": [str(i)[:100] for _, i in v]} for k, v in run.created.items()],
        "credentials_used": run.signed_in, "stopped": stopped, "warnings": list(api.result.warnings)[:50],
        "seeds": [{"method": r.method, "url": r.url, "headers": r.redacted_headers(), "body": r.body} for r in run.seeds],
    }
    c = data["coverage"]
    lines = [f"{c['tested']} of {c['operations']} operations tested, {c['valid_accepted']} accepted the valid request, "
             f"{c['invalid_requests']} invalid requests, {run.used} requests in total"]
    lines += [f"{f.severity}/{f.confidence}: {f.title}, {f.param}" for f in sorted(run.findings, key=lambda f: f.rank)[:10]]
    if api.base_path:
        lines.append(f"base path {api.base_path} taken from the description (add a path to base_url to override it)")
    lines += [f"not tested, {n} operation(s): {why}" for why, n in
              _tally(r["reason"] or r["status"] for r in table if r["status"] != "tested").items()]
    for why, n in _tally(r["reason"] for r in tested).items():
        lines.append(f"only partly tested, {n} operation(s): {why}")
    if tested and all(r["valid_status"] == 404 for r in tested):
        lines.append("every valid request got HTTP 404: check base_url, or the description does not belong to this server")
    lines += [f"authorization, {n} operation(s): {what}" for what, n in _tally(r["auth"] for r in tested).items()]
    if include_writes and not writes:
        lines.append("include_writes was ignored: this session does not allow state_changing requests")
    if not run.signed_in and any(o.authenticated for o in chosen):
        lines.append("no credentials configured: protected operations were only tested anonymously")
    if data["created"]:
        lines.append("objects were created on the target and may remain: see data.created (repeated creates are not all listed)")
    if stopped:
        lines.append(f"stopped early: {stopped}")
    for r in table:
        notes = [f"{k.replace('_', ' ')}: {', '.join(map(str, r[k][:4]))}" for k in
                 ("server_errors", "validation_bypass", "undeclared_response", "undocumented_properties") if r[k]]
        if r.get("allow_undocumented"):
            notes.append("undocumented methods in Allow: " + ", ".join(r["allow_undocumented"]))
        if notes and len(lines) < 60:
            lines.append(f"{r['operation']}: " + "; ".join(notes))
    lines += [f"reproduce {f.check_id} ({f.param}), " + ("without credentials" if f.check_id == "api.auth_not_enforced" or not run.signed_in
              else "with your session added") + f": {f.request.to_curl()}" for f in run.findings[:10] if f.request]
    return ApiReport(run.findings, run.seeds, data, lines)


def run(session, params: dict) -> ToolResult:
    rep = run_api_tests(session, params["spec"], base_url=params.get("base_url") or "",
                        include_writes=bool(params.get("include_writes")), max_requests=params.get("max_requests") or 500,
                        operations=params.get("operations") or ())
    return ToolResult(data=rep.data, lines=rep.lines, findings=rep.findings,
                      urls=list(dict.fromkeys(r.url for r in rep.seeds if r.method == "GET")))
