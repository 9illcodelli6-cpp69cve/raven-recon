"""Findings, insertion points and the check contract."""
from __future__ import annotations

import functools
import re
import string
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional
from urllib.parse import quote, unquote, unquote_plus, urlsplit, urlunsplit

from ..analysis import family
from ..security.redaction import redact
from .http import Req, Resp
from .points import (_json_paths, embedded_json, graphql_slots, is_graphql, json_path_label, json_set,  # noqa: F401
                     json_slots, kept, multipart_slots, xml_slots)

SEVERITIES = ("info", "low", "medium", "high", "critical")
CONFIDENCES = ("tentative", "firm", "confirmed")
RISKS = ("safe", "intrusive", "state_changing")
SCOPES = ("host", "request", "point")


@dataclass(frozen=True)
class CheckInfo:
    """Static description of a check.

    ``scope``: "host" runs once per origin, "request" once per request, "point" once per
    insertion point. ``risk``: "safe" (default run), "intrusive" (noisy or unusual traffic,
    opt-in) or "state_changing" (may write data, opt-in). ``model``: the public tool whose
    technique it covers, for the documentation.
    """

    id: str
    title: str
    scope: str = "point"
    severity: str = "medium"
    risk: str = "safe"
    cwe: str = ""
    tags: tuple = ()
    model: str = ""
    needs_oob: bool = False
    remediation: str = ""
    references: tuple = ()
    exclusive: bool = False             # measures time: nothing else may be in flight

    def __post_init__(self):
        if self.scope not in SCOPES or self.risk not in RISKS or self.severity not in SEVERITIES:
            raise ValueError(f"invalid check info: {self.id}")
        if not re.fullmatch(r"[a-z0-9]+(?:[._-][a-z0-9]+)*", self.id):
            raise ValueError(f"invalid check id: {self.id!r}")


@dataclass
class Finding:
    """One candidate vulnerability with the evidence needed to reproduce it.

    ``confidence``: "tentative" = one indicator, needs a human; "firm" = indicator plus a
    clean control request; "confirmed" = the effect was reproduced (repeat + control), or an
    out-of-band interaction carrying our token arrived.
    """

    check_id: str
    title: str
    severity: str
    confidence: str
    url: str
    evidence: str
    method: str = "GET"
    param: str = ""
    point: str = ""                     # insertion point kind
    request: Optional[Req] = None       # the request that shows the issue
    response: Optional[Resp] = None
    description: str = ""
    remediation: str = ""
    cwe: str = ""
    references: tuple = ()
    steps: list = field(default_factory=list)   # extra Reqs (controls, other identities)
    detail: dict = field(default_factory=dict)  # JSON-able
    origin: dict = field(default_factory=dict)  # JSON-able: what a re-run needs (``proof.record``)

    def __post_init__(self):
        if self.severity not in SEVERITIES or self.confidence not in CONFIDENCES:
            raise ValueError("invalid severity or confidence")
        self.evidence = redact(" ".join(str(self.evidence)[:20_000].split())[:5000])[:1200]   # bounded before the regexes
        self.url = str(self.url)
        if self.response is not None and "exchange" not in self.detail:
            from .evidence import attach
            attach(self)

    def key(self) -> tuple:
        """Duplicates: same check, same endpoint family, same parameter, and the same kind of access:
        reading an object and changing it are two issues."""
        u = urlsplit(self.url)
        base = urlunsplit((u.scheme, u.netloc, u.path, "", ""))
        try:
            base = family(base)
        except ValueError:
            pass
        access = Req("", self.method)
        return (self.check_id, base, access.method if access.state_changing else "read", self.point, self.param)

    @property
    def rank(self) -> tuple:
        return (-SEVERITIES.index(self.severity), -CONFIDENCES.index(self.confidence), self.check_id, self.url)

    def to_dict(self) -> dict:
        return {
            "check_id": self.check_id, "title": self.title, "severity": self.severity,
            "confidence": self.confidence, "url": self.url, "method": self.method,
            "param": self.param, "point": self.point, "evidence": self.evidence,
            "description": self.description, "remediation": self.remediation, "cwe": self.cwe,
            "references": list(self.references), "detail": self.detail,
            "request": self.request.to_dict() if self.request else None,
            "response": {"status": self.response.status, "content_type": self.response.content_type,
                         "bytes": len(self.response.body)} if self.response else None,
            "reproduce": [r.to_curl() for r in ([self.request] if self.request else []) + list(self.steps)],
            "origin": self.origin,
        }


# ── insertion points ─────────────────────────────────────────────────────────

@dataclass(frozen=True)
class InsertionPoint:
    """A place in a request where input goes. ``build(payload)`` returns a full request;
    the payload is encoded for the place it goes to (URL, form, JSON ...) by ``build``, and the
    original value gives back the original request, byte for byte."""

    request: Req
    kind: str          # query | form | json | cookie | header | path | graphql | multipart | xml | name
    name: str
    value: str
    _make: Callable[[str], Req]
    inside: str = ""                # how the value is packed into the place ``kind`` names: "json", "base64 json" ...
    raw: Any = field(default=None, compare=False)                   # the JSON value, when ``put`` is there
    put: Optional[Callable[[Any], Req]] = field(default=None, compare=False, repr=False)  # takes any JSON value

    def build(self, payload: str) -> Req:
        return self.request if payload == self.value else self._make(payload)

    def append(self, suffix: str) -> Req:
        """Original value followed by ``suffix``."""
        return self.build(self.value + suffix)

    def label(self) -> str:
        return f"{self.kind}:{self.name}"


class Points(list):
    """Insertion points, the most promising first. ``cut`` holds the ones beyond the limit and ``unlisted``
    counts the inputs that were never listed (long JSON lists, huge documents)."""

    cut: tuple = ()
    unlisted: int = 0

    @property
    def left_out(self) -> int:
        return len(self.cut) + self.unlisted


_SAFE = "-._~"


def _enc(text: str) -> str:
    return quote(text, safe=_SAFE)


def encode_pairs(pairs) -> str:
    return "&".join(f"{quote(k, safe=_SAFE + '[]')}={_enc(v)}" for k, v in pairs)


def _pairs(text: str) -> Iterable[tuple]:
    """``(name, value, rebuild)`` of ``a=1&b=2``. The other pairs keep their spelling."""
    parts = text.split("&")
    for i, part in enumerate(parts):
        if part:
            name, _, raw = part.partition("=")
            value = unquote_plus(raw)
            yield unquote_plus(name), value, lambda p, i=i, name=name, raw=raw, value=value: "&".join(
                [*parts[:i], f"{name}={kept(raw, value, p, _enc)}", *parts[i + 1:]])


def _query_points(req: Req) -> Iterable[InsertionPoint]:
    u = urlsplit(req.url)
    for name, value, put in _pairs(u.query):
        yield InsertionPoint(req, "query", name, value, lambda p, put=put: req.with_(
            url=urlunsplit((u.scheme, u.netloc, u.path, put(p), ""))))


def _form_points(req: Req) -> Iterable[InsertionPoint]:
    for name, value, put in _pairs(req.body):
        yield InsertionPoint(req, "form", name, value, lambda p, put=put: req.with_(body=put(p)))


def _body_points(req: Req, kind: str, slots: Iterable) -> Iterable[InsertionPoint]:
    for s in slots:
        def make(v, s=s):
            return req.with_(body=s.put(v))
        yield InsertionPoint(req, kind, s.name, s.value, make, raw=s.raw, put=make if s.typed else None)


def _cookie_points(req: Req) -> Iterable[InsertionPoint]:
    parts = [part.strip() for k, v in req.headers if k.lower() == "cookie" for part in v.split(";") if part.strip()]
    for i, part in enumerate(parts):
        name, eq, raw = part.partition("=")
        if not eq or re.search(r"sess|sid|token|auth|jwt|csrf|xsrf", name, re.I):
            continue                     # tampering with the session only logs the tester out
        value = unquote(raw)
        # A cookie that holds JSON or base64 as it is goes to a reader that does not decode percent signs.
        safe = re.sub(r'[";,\\%]', "", string.punctuation) if "%" not in raw and _enc(raw) != raw else _SAFE

        def make(p, i=i, name=name, raw=raw, value=value, safe=safe):
            new = f"{name}={kept(raw, value, p, lambda t: quote(t, safe=safe))}"
            return req.with_header("Cookie", "; ".join([*parts[:i], new, *parts[i + 1:]]))
        yield InsertionPoint(req, "cookie", name, value, make)


PROBE_HEADERS = ("User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host")


def _header_points(req: Req) -> Iterable[InsertionPoint]:
    for name in PROBE_HEADERS:
        yield InsertionPoint(req, "header", name, req.header(name),
                             lambda p, name=name: req.with_header(name, re.sub(r"[\r\n\x00]", "", p)))


_URL_IN_PATH = re.compile(r"(?<=/)https?(?::/{1,2}|%3a(?:%2f|/){1,2})[^/]", re.I)
MAX_WORDS = 2
# Word-like segments are usually names of routes. They are values after a collection ("/users/alice").
_COLLECTION = re.compile(r"[a-z][\w-]*[^s\W]s|category|tag|topic|user|member|author|product|item|brand|shop|store|team|group|"
                         r"org|project|page|article|post|file|folder|lang|locale|country|city|u|t", re.I)
_FIXED_DIR = re.compile(r"wp-\w+|assets|images|fonts|css|js|styles|scripts|settings|plugins|themes|modules|includes|status|statics|"
                        r"access|process|address|business|docs|tools|options|preferences|analytics|metrics|details", re.I)
_ACTION = re.compile(r"new|add|create|edit|update|delete|remove|save|search|find|list|all|index|view|show|me|self|current|log-?in|"
                     r"log-?out|sign-?(?:in|up|out)|register|settings|config|admin|api|export|import|upload|download|count|stats|"
                     r"bulk|batch|latest|recent|popular|status|health|metadata|schema|graphql|rest|ajax|feed|rss|default|home", re.I)


def _path_points(req: Req, words: bool = False) -> Iterable[InsertionPoint]:
    """A URL inside the path, and path segments that look like values (ids, slugs with digits, file names);
    with ``words`` instead up to ``MAX_WORDS`` plain words that stand where a value belongs."""
    u = urlsplit(req.url)
    url = _URL_IN_PATH.search(u.path)
    head, raw = (u.path[:url.start()], u.path[url.start():]) if url else (u.path, "")

    def point(name, raw, before, after, encode=_enc):
        value = unquote(raw)
        return InsertionPoint(req, "path", name, value, lambda p: req.with_(url=urlunsplit(
            (u.scheme, u.netloc, before + kept(raw, value, p, encode) + after, u.query, ""))))

    if raw and not words:
        plain = ":" in raw[:7]           # "/out/https://host/x", not "/out/https%3A%2F%2Fhost"
        yield point("url", raw, head, "", lambda t: quote(t, safe=_SAFE + (":/@" if plain else "")))
    segments, found = head.split("/"), 0
    for i, seg in enumerate(segments):
        if not seg or re.fullmatch(r"v\d+", seg):
            continue
        if words:
            before = segments[i - 1]
            if found == MAX_WORDS or not re.fullmatch(r"[A-Za-z][A-Za-z_~%-]{1,80}", seg) or _ACTION.fullmatch(seg) \
                    or not _COLLECTION.fullmatch(before) or _FIXED_DIR.fullmatch(before):
                continue
            found += 1
        elif not re.search(r"\d|\.|@", seg):
            continue
        yield point(f"segment{i}", seg, "/".join(segments[:i]) + "/", "/".join(["", *segments[i + 1:]]) + raw)


def name_points(req: Req) -> Iterable[InsertionPoint]:
    """One more parameter whose *name* is the payload. Not among ``insertion_points``: it would cost every check
    its requests, and few can find anything there."""
    u = urlsplit(req.url)
    if req.body and _is_form(req):
        yield InsertionPoint(req, "name", "form", "", lambda p: req.with_(body=f"{req.body}&{_enc(p)}=1"))
    elif not req.body:
        yield InsertionPoint(req, "name", "query", "", lambda p: req.with_(
            url=urlunsplit((u.scheme, u.netloc, u.path, (u.query + "&" if u.query else "") + _enc(p) + "=1", ""))))


def _is_form(req: Req) -> bool:
    ct = req.content_type
    return ct == "application/x-www-form-urlencoded" or not ct and "=" in req.body and req.body[:1] not in "{[<"


def _is_json(req: Req) -> bool:
    return req.content_type.endswith("json") or req.body.lstrip()[:1] in ("{", "[")


def request_points(req: Req) -> list:
    """The plain inputs in the order of the request (query, form or JSON body, path, cookies). Nothing is
    unpacked, ranked or cut, so an index still names the same input after another one was replaced."""
    out = list(_query_points(req))
    if req.body and _is_form(req):
        out += _form_points(req)
    elif req.body and _is_json(req):
        out += _body_points(req, "json", json_slots(req.body)[0])
    return [*out, *_path_points(req), *_cookie_points(req)]


def _unpacked(p: InsertionPoint) -> tuple:
    """``(points, more)`` of the values inside the value of ``p``."""
    if p.kind != "xml" and is_graphql(p.value):
        how, (slots, more) = "graphql", graphql_slots(p.value)
        return [InsertionPoint(p.request, "graphql", s.name, s.value, lambda v, s=s: p._make(s.put(v)), how) for s in slots], more
    how, slots, more = embedded_json(p.value)
    out = []
    for s in slots:
        def make(v, s=s):
            return p._make(s.put(v))
        out.append(InsertionPoint(p.request, p.kind, p.name + ("" if s.name[:1] == "[" else ".") + s.name, s.value,
                                  make, how, s.raw, make))
    return out, more


_NOISE = re.compile(r"utm_\w+|[gf]bclid|gclid|msclkid|_g(?:a|id|at|cl)\w*|_fbp|_hj\w*|ajs_\w+|optimizely\w*|amplitude\w*|"
                    r"cookie_?consent|.*(?:csrf|xsrf|nonce|captcha|requestverificationtoken).*|__viewstate\w*|__eventvalidation|"
                    r"_|cb|_?ts|timestamp|cache_?bust(?:er)?", re.I)


def _rank(p: InsertionPoint, seen: set) -> int:
    """Lower is better. What an application computes with comes first, then what is rarely read."""
    if _NOISE.fullmatch(p.name):
        return 6
    if p.kind == "header":
        return 4
    shape = (p.kind, re.sub(r"\[\d+\]", "[]", p.name))
    again = shape in seen                # the next element of a list, or the same name once more
    seen.add(shape)
    if p.kind == "cookie":
        return 4 if again else 3
    if p.value in ("true", "false", "null") and p.kind != "path" or p.kind == "path" and re.search(r"\.[a-z]{2,5}$", p.value):
        return 2
    return 2 if again else 1


def insertion_points(req: Req, *, headers: bool = False, limit: int = 60) -> Points:
    """Every place in ``req`` a payload can go, the best first. ``headers=True`` adds common headers.
    ``Points.left_out`` says how many more there are."""
    found, more = request_points(req), 0
    if any(p.kind == "query" and is_graphql(p.value) and re.search(r"\bmutation\b", p.value) for p in found):
        out = Points()                   # a GET that changes data is not one to send forty times
        out.unlisted = len(found)
        return out
    if req.body and not _is_form(req):
        if _is_json(req):
            more = json_slots(req.body)[1]
        else:
            kind, (slots, more) = (("multipart", multipart_slots(req.body, req.header("content-type")))
                                   if req.content_type == "multipart/form-data" else
                                   ("graphql", graphql_slots(req.body)) if req.content_type == "application/graphql" else
                                   ("xml", xml_slots(req.body)) if req.body.lstrip()[:1] == "<" else ("", ([], 0)))
            found += _body_points(req, kind, slots)
    if headers:
        found += _header_points(req)
    ranked, seen = [], set()
    for p in found:
        if p.kind in ("path", "header"):
            inner, n = [], 0
        else:
            inner, n = _unpacked(p)
        more += n
        document = is_graphql(p.value)   # a payload in its place is only a syntax error
        ranked += [] if document else [(_rank(p, seen) + (2 if inner else 0), p)]
        ranked += [(_rank(q, seen), q) for q in inner]
    ranked += [(5, p) for p in _path_points(req, words=True)]
    ranked.sort(key=lambda t: t[0])
    out = Points(p for _, p in ranked[:limit])
    out.cut, out.unlisted = tuple(p for _, p in ranked[limit:]), more
    return out


def body_shape(req: Req) -> tuple:
    """Names of the inputs in the body (and of the fields asked for in GraphQL), without their values:
    two requests with the same shape exercise the same code."""
    texts = [req.body, *(p.value for p in _query_points(req)), *(s.value for s in json_slots(req.body)[0])]
    fields = tuple(" ".join(re.findall(r'[_A-Za-z]\w*|[{}]', re.sub(r'"(?:[^"\\]|\\.)*"|#[^\n]*', "", t)))
                   for t in texts if is_graphql(t))
    points = insertion_points(req.with_(url="http://x/", headers=tuple(h for h in req.headers if h[0].lower() == "content-type")),
                              limit=500) if req.body else ()
    return (*fields, *sorted({f"{p.kind}:{p.name}" for p in points if not p.inside or p.kind == "graphql"}))


# ── check contract ───────────────────────────────────────────────────────────

def _recorded(scope: str, fn):
    """``fn`` whose findings also carry the call that made them, so that it can be repeated."""
    def stamp(found, ctx, target, rest):
        if isinstance(found, Finding):
            from .proof import record
            found.origin = record(scope, target, rest[0] if rest else None, ctx) or found.origin
            if rest and found.response is not None:          # now with the answer to the original request
                from .evidence import attach
                attach(found, baseline=(target, rest[0]), point=target if scope == "point" else None)
        return found

    @functools.wraps(fn)
    def run(self, ctx, target, *rest):
        out = fn(self, ctx, target, *rest)
        return (stamp(f, ctx, target, rest) for f in out or ())
    return run


class Check:
    """Base class. A subclass sets ``info`` and implements the method for its scope.

    Methods yield (or return an iterable of) :class:`Finding`. They may raise ``StopScan``
    (never catch it) and should let other exceptions escape: the engine records them.
    """

    info: CheckInfo

    def __init_subclass__(cls, **kw):
        super().__init_subclass__(**kw)
        for scope in SCOPES:
            if f"run_{scope}" in cls.__dict__:
                setattr(cls, f"run_{scope}", _recorded(scope, cls.__dict__[f"run_{scope}"]))

    def run_host(self, ctx, base_url: str) -> Iterable[Finding]:
        return ()

    def run_request(self, ctx, req: Req, baseline: Resp) -> Iterable[Finding]:
        return ()

    def run_point(self, ctx, point: InsertionPoint, baseline: Resp) -> Iterable[Finding]:
        return ()

    def finding(self, *, url: str, evidence: str, confidence: str, point: InsertionPoint = None,
                request: Req = None, response: Resp = None, severity: str = "", title: str = "",
                **extra) -> Finding:
        """Finding pre-filled from ``info`` and the insertion point."""
        i = self.info
        if point:                        # blind findings are reported later, not by the call
            from .proof import record
            extra.setdefault("origin", record("point", point))
            if getattr(point, "inside", ""):
                extra["detail"] = {**extra.get("detail", {}), "packed_as": point.inside}
        return Finding(
            check_id=i.id, title=title or i.title, severity=severity or i.severity, confidence=confidence,
            url=url, evidence=evidence, method=(request.method if request else "GET"),
            param=point.name if point else extra.pop("param", ""), point=point.kind if point else extra.pop("point_kind", ""),
            request=request, response=response, cwe=extra.pop("cwe", i.cwe),
            remediation=extra.pop("remediation", i.remediation),
            references=tuple(extra.pop("references", i.references)), **extra)
