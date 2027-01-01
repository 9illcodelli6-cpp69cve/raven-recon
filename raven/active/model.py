"""Findings, insertion points and the check contract."""
from __future__ import annotations

import functools
import json
import re
from dataclasses import dataclass, field
from itertools import islice
from typing import Callable, Iterable, Optional
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from ..analysis import family
from ..security.redaction import redact
from .http import Req, Resp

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
        """Duplicates: same check, same endpoint family, same parameter."""
        u = urlsplit(self.url)
        base = urlunsplit((u.scheme, u.netloc, u.path, "", ""))
        try:
            base = family(base)
        except ValueError:
            pass
        return (self.check_id, base, self.point, self.param)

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
    the payload is encoded for the place it goes to (URL, form, JSON ...) by ``build``."""

    request: Req
    kind: str          # query | form | json | cookie | header | path | graphql | multipart
    name: str
    value: str
    _make: Callable[[str], Req]

    def build(self, payload: str) -> Req:
        return self._make(payload)

    def append(self, suffix: str) -> Req:
        """Original value followed by ``suffix``."""
        return self._make(self.value + suffix)

    def label(self) -> str:
        return f"{self.kind}:{self.name}"


_SAFE = "-._~"


def encode_pairs(pairs) -> str:
    return "&".join(f"{quote(k, safe=_SAFE + '[]')}={quote(v, safe=_SAFE)}" for k, v in pairs)


def _swap(pairs, index, value):
    out = list(pairs)
    out[index] = (out[index][0], value)
    return out


def _query_points(req: Req) -> Iterable[InsertionPoint]:
    u = urlsplit(req.url)
    pairs = parse_qsl(u.query, keep_blank_values=True)
    for i, (name, value) in enumerate(pairs):
        def make(p, i=i):
            return req.with_(url=urlunsplit((u.scheme, u.netloc, u.path, encode_pairs(_swap(pairs, i, p)), "")))
        yield InsertionPoint(req, "query", name, value, make)


def _form_points(req: Req) -> Iterable[InsertionPoint]:
    pairs = parse_qsl(req.body, keep_blank_values=True)
    for i, (name, value) in enumerate(pairs):
        yield InsertionPoint(req, "form", name, value,
                             lambda p, i=i: req.with_(body=encode_pairs(_swap(pairs, i, p))))


def _json_paths(node, path=()):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _json_paths(v, path + (k,))
    elif isinstance(node, list):
        for i, v in enumerate(node[:5]):
            yield from _json_paths(v, path + (i,))
    else:
        yield path, node


def json_set(doc, path, value):
    """Deep copy of ``doc`` with the leaf at ``path`` replaced (any JSON value)."""
    if not path:
        return value
    head, rest = path[0], path[1:]
    if isinstance(doc, dict):
        return {k: (json_set(v, rest, value) if k == head else v) for k, v in doc.items()}
    return [json_set(v, rest, value) if i == head else v for i, v in enumerate(doc)]


def json_path_label(path) -> str:
    return "".join(f"[{p}]" if isinstance(p, int) else ("." if i else "") + str(p) for i, p in enumerate(path))


def _json_points(req: Req) -> Iterable[InsertionPoint]:
    try:
        doc = json.loads(req.body)
        leaves = list(islice(_json_paths(doc), 500))
    except (ValueError, RecursionError):
        return
    for path, value in leaves:
        if not path:
            continue
        text = value if isinstance(value, str) else json.dumps(value)
        yield InsertionPoint(
            req, "json", json_path_label(path), text,
            lambda p, path=path: req.with_(body=json.dumps(json_set(doc, path, p), ensure_ascii=False)))


def _cookie_points(req: Req) -> Iterable[InsertionPoint]:
    raw = req.header("cookie")
    pairs = [tuple(part.strip().split("=", 1)) for part in raw.split(";") if "=" in part]
    for i, (name, value) in enumerate(pairs):
        if re.search(r"sess|sid|token|auth|jwt|csrf|xsrf", name, re.I):
            continue                     # tampering with the session only logs the tester out
        yield InsertionPoint(req, "cookie", name, value, lambda p, i=i: req.with_header(
            "Cookie", "; ".join(f"{k}={quote(v, safe=_SAFE) if j == i else v}"
                                for j, (k, v) in enumerate(_swap(pairs, i, p)))))


PROBE_HEADERS = ("User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host")


def _header_points(req: Req) -> Iterable[InsertionPoint]:
    for name in PROBE_HEADERS:
        yield InsertionPoint(req, "header", name, req.header(name),
                             lambda p, name=name: req.with_header(name, re.sub(r"[\r\n\x00]", "", p)))


def _path_points(req: Req) -> Iterable[InsertionPoint]:
    """Path segments that look like values (ids, slugs with digits, file names)."""
    u = urlsplit(req.url)
    segments = u.path.split("/")
    for i, seg in enumerate(segments):
        if not seg or not re.search(r"\d|\.|@", seg) or re.fullmatch(r"v\d+", seg):
            continue
        def make(p, i=i):
            new = list(segments)
            new[i] = quote(p, safe=_SAFE)
            return req.with_(url=urlunsplit((u.scheme, u.netloc, "/".join(new), u.query, "")))
        yield InsertionPoint(req, "path", f"segment{i}", seg, make)


def insertion_points(req: Req, *, headers: bool = False, limit: int = 60) -> list:
    """Every place in ``req`` a payload can go. ``headers=True`` adds common headers."""
    out = list(_query_points(req))
    ct = req.content_type
    if req.body:
        if ct == "application/x-www-form-urlencoded" or (not ct and "=" in req.body and req.body[:1] not in "{["):
            out += _form_points(req)
        elif ct.endswith("json") or req.body.lstrip()[:1] in ("{", "["):
            out += _json_points(req)
    out += _path_points(req)
    out += _cookie_points(req)
    if headers:
        out += _header_points(req)
    return out[:limit]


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
        return Finding(
            check_id=i.id, title=title or i.title, severity=severity or i.severity, confidence=confidence,
            url=url, evidence=evidence, method=(request.method if request else "GET"),
            param=point.name if point else extra.pop("param", ""), point=point.kind if point else extra.pop("point_kind", ""),
            request=request, response=response, cwe=extra.pop("cwe", i.cwe),
            remediation=extra.pop("remediation", i.remediation),
            references=tuple(extra.pop("references", i.references)), **extra)
