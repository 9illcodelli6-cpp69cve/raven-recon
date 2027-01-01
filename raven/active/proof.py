"""Proof capsules: what it takes to run one check again, and the verdict of running it again.

``capsule`` turns a finding (live, or from a saved scan) into a small JSON document: the check, the
insertion point, the *original* request, the shape of its normal answer and the evidence. Secrets are
never stored: header names are listed in ``needs``, and a request that carried a secret in its URL or
body says so in ``omitted`` and is completed with ``request=`` when it is verified.

``sha256`` covers the canonical JSON. It notices a damaged or casually edited file. It is **not a
signature**: whoever edits a capsule on purpose can compute it again, so treat a capsule from
somebody else like any other request they ask you to send.

``verify`` lets the check, not the earlier result, decide. Each round uses a fresh session state, a
fresh baseline and the check's own random markers and controls:

* ``reproduced``      every round shows the issue at firm or confirmed level,
* ``not_reproduced``  every round is silent *and* the endpoint answered as it did before,
* ``cannot_confirm``  anything else, with the reason: login page, refusal, rate limit, changed answer,
  no answer, missing session, risk class not allowed, some rounds only, a blind check without callback.

Requests per round: 2 for the baseline, what the check sends (1 to 25 for most; a check that asks a host for a
list of paths asks for the one of the finding only), never more than ``MAX_ROUND`` through the client plus the check's own raw
requests, at most 23), 1 to see that the endpoint still answers.

A finding made by a tool (authz, apitest, graphql ...) has no check to run again. Its capsule holds the
recorded exchange (``raven.active.evidence``) instead, and ``verify`` repeats exactly those requests through the
session: comparison requests and proof, at most 8 requests a round. The verdict then only says that the same answer
came back or not, and a refusal (403) never counts as gone.

Limits: a filter that answers a probe with an ordinary-looking page is taken for the endpoint. A
silent check means that *this* check no longer finds it, not that the flaw is gone.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, unquote_plus, urlsplit, urlunsplit

from ..security.redaction import redact
from . import registry, repro
from .compare import lines, normalise
from .engine import origin_of
from .evidence import as_request, check_exchange, writes
from .http import Req, Resp, StopScan, is_credential
from .model import CONFIDENCES, SCOPES, SEVERITIES, Finding, InsertionPoint, insertion_points
from .tools.authz import _cred_field, strip_credentials

VERSION = 1
MAX_ROUNDS = 5
MAX_ROUND = 150                 # requests of one round through the client
MAX_ITEMS = 500                 # findings or capsules read from one file
MAX_BODY = 64_000
MAX_CAPSULE = 400_000           # characters of one capsule
SKETCH = 32                     # line hashes kept of a baseline page
OOB_WAIT = 10.0
OTHER_REQUEST = "the request given is not the one in the capsule"
VERDICTS = ("reproduced", "not_reproduced", "cannot_confirm")
_HOP = frozenset({"host", "content-length", "connection", "transfer-encoding", "accept-encoding", "expect", "te",
                  "trailer", "upgrade-insecure-requests", "keep-alive", "proxy-connection"})
_OVERRIDES = frozenset({"x-http-method-override", "x-http-method", "x-method-override"})
# A refusal is the normal answer of a repaired endpoint for these; for others it is a filter in the way.
_REFUSAL_IS_NORMAL = ("access.", "apiver.", "cors.", "csrf.", "jwt.", "oauth.", "storage.", "ws.")
_LOGIN_URL = re.compile(r"(?:log|sign)[-_]?(?:in|on)\b|/(?:sso|saml|auth|cas)(?:[/?]|$)", re.I)
_PASSWORD = re.compile(r"<input[^>]{1,300}type\s{0,3}=\s{0,3}[\"']?password", re.I)


# ── recording ────────────────────────────────────────────────────────────────

def _login(resp: Resp) -> bool:
    if 300 <= resp.status < 400:
        return bool(_LOGIN_URL.search(resp.header("location")[:2000]))
    return bool(_PASSWORD.search(resp.body[:200_000]))


def _hashes(resp: Resp) -> set:
    text = re.sub(r"\d+", "#", normalise(resp.body))
    return {hashlib.sha256(ln.encode("utf-8", "replace")).hexdigest()[:10] for ln in set(lines(text))}


def _place(resp: Resp) -> str:
    """Where a redirect leads: host and path, without values."""
    try:
        u = urlsplit(resp.header("location")[:4000])
    except ValueError:
        return "?"
    return redact(re.sub(r"\d+", "#", normalise(u.netloc + u.path)))[:200]


def shape(resp: Resp) -> dict:
    """What is remembered of a normal answer: no content, only hashes of some of its lines."""
    return {"status": resp.status, "content_type": resp.content_type[:100], "location": _place(resp),
            "login": _login(resp), "sketch": sorted(_hashes(resp))[:SKETCH]}


def _unpacked_secrets(req: Req) -> Req:
    """``req`` without the credentials ``strip_credentials`` does not see: in XML, multipart and GraphQL bodies and
    in JSON packed into a parameter."""
    for _ in range(50):
        for p in insertion_points(req, limit=2000):
            if p.value and (p.inside or p.kind in ("multipart", "xml", "graphql")):
                name = [w for w in re.split(r"[./@\[\]]+", p.name) if w and not w.isdigit()][-1:]
                if name and _cred_field(name[0], p.value):
                    req = p.build("")
                    break
        else:
            return req
    return req.with_(body="", url=urlunsplit((*urlsplit(req.url)[:3], "", "")))


def _stored(req: Req) -> dict:
    """``req`` without secrets, and the names of what was left out."""
    clean = strip_credentials(req)
    if not req.content_type and req.body[:1] not in "{[<" and "=" in req.body:      # a form without its type
        clean = clean.with_(body=strip_credentials(req.with_header("Content-Type", "application/x-www-form-urlencoded")).body)
    clean = _unpacked_secrets(clean)
    kept = [(k, v) for k, v in clean.headers if not is_credential(k) and k.lower() not in _HOP]
    headers = [(k, v) for k, v in kept if redact(f"{k}: {v}") == f"{k}: {v}"]
    names = {k.lower() for k, _ in headers}
    gone = sorted({k for k, _ in req.headers if k.lower() not in names | _HOP
                   and (is_credential(k) or k.lower() not in ("range", "if-none-match", "if-modified-since"))})
    omitted = []
    url, body = redact(clean.url), redact(clean.body[:MAX_BODY + 1])
    if url != urlunsplit((*urlsplit(req.url)[:4], "")):
        omitted.append("url")
    if body != req.body:
        omitted.append("body")
        body = body if len(req.body) <= MAX_BODY else ""
    return {"method": req.method, "url": url, "headers": [list(p) for p in headers], "body": body,
            "omitted": omitted, "secret_headers": gone}


def _place_of(point: InsertionPoint) -> dict:
    """Kind, name and which one of several points with that name."""
    mark = "ravenpoint"
    built = point.build(mark)
    for i, p in enumerate(_points(point.request, point.kind, point.name)):
        if p.build(mark) == built:
            return {"kind": point.kind, "name": point.name, "index": i}
    return {}


def _points(req: Req, kind: str, name: str) -> list:
    return [p for p in insertion_points(req, headers=True, limit=2000) if p.kind == kind and p.name == name]


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def record(scope: str, target, baseline: Optional[Resp] = None, ctx=None) -> dict:
    """What a finding must remember of the call that made it (``Finding.origin``). ``target`` is what the
    check was called with. Never raises: a finding without a record is still a finding, so {} then."""
    try:
        point = _place_of(target) if scope == "point" else None
        req = Req(target) if scope == "host" else target.request if scope == "point" else target
        request = _stored(req)
        client = getattr(ctx, "client", None)
        own = [k for k, _ in getattr(client, "headers", ()) if is_credential(k)]
        return {"scope": scope, "request": request, "point": point,
                "needs": sorted({k.lower() for k in (*own, *request["secret_headers"])}),
                "allowed": list(getattr(ctx, "allow_risk", ("safe",))),
                "baseline": shape(baseline) if baseline is not None else None, "at": _now()}
    except Exception:
        return {}


# ── capsules ─────────────────────────────────────────────────────────────────

def digest(capsule: dict) -> str:
    """sha256 over the canonical JSON of everything but ``sha256`` itself."""
    body = {k: v for k, v in capsule.items() if k != "sha256"}
    try:
        text = json.dumps(body, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValueError(f"not a capsule ({type(exc).__name__})") from None
    if len(text) > MAX_CAPSULE:
        raise ValueError("the capsule is too large")
    return hashlib.sha256(text.encode()).hexdigest()


def capsule(finding, request: Optional[Req] = None, identity_labels: Iterable[str] = ()) -> dict:
    """JSON-serialisable proof of one finding: a :class:`Finding`, its ``to_dict()`` form, or a finding
    in a saved scan.

    ``request``: the original request (without the payload), needed only when the finding does not
    hold it (made by a tool, or saved by an older version). ``identity_labels``: the operator's other
    test accounts that the run used. Credentials are never stored. ``sha256`` protects against
    accident, not against intent: it is a checksum, **not a signature**. Raises ``ValueError``."""
    data = finding.to_dict() if isinstance(finding, Finding) else finding
    if not isinstance(data, dict) or not isinstance(data.get("check_id"), str):
        raise ValueError("not a finding")
    origin = data.get("origin")
    exchange = data["detail"].get("exchange") if isinstance(data.get("detail"), dict) else None
    if request is None and not origin and isinstance(exchange, dict):
        return _exchange_capsule(data, check_exchange(exchange))
    if request is not None:
        check = registry.load().get(data["check_id"])
        scope = check.info.scope if check else "request"
        origin = record(scope, _locate(request, data) if scope == "point" else request.url if scope == "host" else request)
    if not isinstance(origin, dict) or not origin:
        raise ValueError("the finding does not hold the original request (made by a tool, or saved by an older version)")
    text = {k: redact((data.get(k) if isinstance(data.get(k), str) else "")[:n])
            for k, n in (("title", 300), ("param", 200), ("url", 8192), ("evidence", 1200))}
    shown = text["url"]
    text["url"] = _stored(Req(shown))["url"]
    for _, value in parse_qsl(urlsplit(shown).query):
        if len(value) >= 6 and value not in unquote_plus(text["url"]):      # a secret the evidence may quote
            text["evidence"] = text["evidence"].replace(value, "[REDACTED]")
    out = {"capsule": VERSION, "check_id": data["check_id"], "severity": data.get("severity"),
           "confidence": data.get("confidence"), **text, "point_kind": str(data.get("point") or "")[:40],
           **{k: origin.get(k) for k in ("scope", "request", "point", "needs", "allowed", "baseline", "at")},
           "identities": sorted({str(i) for i in identity_labels})}
    out["sha256"] = digest(out)
    return check_capsule(json.loads(json.dumps(out)))


def _exchange_capsule(data: dict, exchange: dict) -> dict:
    """The recorded requests themselves, for a finding that no check can repeat."""
    if exchange["no_replay"]:
        raise ValueError(f"made by a tool: run that tool again. Its record cannot be replayed: {exchange['no_replay']}")
    step = lambda s: {"who": s["who"], "request": s["request"], "response": s["response"] and {k: s["response"][k] for k in repro.RECORD}}
    short = {**{k: exchange[k] for k in ("v", "at", "origin", "accounts", "signs", "writes", "no_replay")}, **step(exchange),
             "compare": [{"role": c["role"], **step(c)} for c in exchange["compare"]]}
    url = _stored(Req(str(data.get("url"))))["url"]
    url = url if origin_of(url) == exchange["origin"] + "/" else exchange["request"]["url"]
    out = {"capsule": VERSION, "scope": "exchange", "check_id": data["check_id"][:100], "severity": data.get("severity"),
           "confidence": data.get("confidence"),
           **{k: redact(str(data.get(k) or "")[:n]) for k, n in (("title", 300), ("param", 200), ("evidence", 1200))},
           "point_kind": str(data.get("point") or "")[:40], "url": url, "at": exchange["at"],
           "identities": sorted(k for k in exchange["accounts"] if k != "session"), "exchange": short}
    out["sha256"] = digest(out)
    return check_capsule(json.loads(json.dumps(out)))


def _locate(request: Req, data: dict) -> InsertionPoint:
    found = _points(request, str(data.get("point")), str(data.get("param")))
    if not found:
        raise ValueError(f"the request has no input {data.get('point')}:{data.get('param')}"[:200])
    return found[0]


def _strings(value, most: int, size: int) -> bool:
    return isinstance(value, list) and len(value) <= most and all(isinstance(v, str) and len(v) <= size for v in value)


def _text(value, size: int) -> bool:
    return isinstance(value, str) and len(value) <= size


def check_capsule(obj: Any) -> dict:
    """``obj`` when it is a well-formed capsule that was not changed. Raises ``ValueError``."""
    def need(ok, what):
        if not ok:
            raise ValueError(f"not a usable capsule: {what}")

    need(isinstance(obj, dict) and type(obj.get("capsule")) is int, "no capsule version")
    need(obj["capsule"] == VERSION, "unknown version")
    need(_text(obj.get("sha256"), 64) and digest(obj) == obj["sha256"], "it was changed after it was made (checksum)")
    need(_text(obj.get("check_id"), 100) and obj.get("scope") in (*SCOPES, "exchange"), "check")
    need(obj.get("severity") in SEVERITIES and obj.get("confidence") in CONFIDENCES, "severity or confidence")
    need(all(_text(obj.get(k), 8192) for k in ("title", "param", "url", "evidence", "point_kind", "at")), "text fields")
    if obj["scope"] == "exchange":
        need(_strings(obj.get("identities"), 20, 200), "lists")
        need(origin_of(obj["url"]) == check_exchange(obj.get("exchange"))["origin"] + "/", "URL")
        return obj
    need(_strings(obj.get("needs"), 50, 200) and _strings(obj.get("allowed"), 5, 40)
         and _strings(obj.get("identities"), 20, 200), "lists")

    r = obj.get("request")
    need(isinstance(r, dict) and _text(r.get("method"), 20) and re.fullmatch(r"[A-Z]+", r["method"]), "request method")
    need(_text(r.get("url"), 8192) and re.match(r"https?://[^\s/?#@\\]+(?:[/?#]|$)", r["url"]), "request URL")
    try:
        need(not re.search(r"[\x00-\x20\x7f]", r["url"]) and urlsplit(r["url"]).port != 0, "request URL")
    except ValueError:
        need(False, "request URL")
    need(_text(r.get("body"), MAX_BODY) and _strings(r.get("omitted"), 2, 10) and _strings(r.get("secret_headers"), 50, 200),
         "request")
    headers = r.get("headers")
    need(isinstance(headers, list) and len(headers) <= 100 and all(_strings(h, 2, 8192) and len(h) == 2 for h in headers),
         "headers")
    for name, value in headers:
        need(re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,200}", name) and not re.search(r"[\r\n\0]", value), "header")
        need(not is_credential(name) and name.lower() not in _HOP, "it sets a credential or connection header")

    p, b = obj.get("point"), obj.get("baseline")
    need(p is None if obj["scope"] != "point" else isinstance(p, dict) and _text(p.get("kind"), 40)
         and _text(p.get("name"), 2000) and type(p.get("index")) is int and 0 <= p["index"] < 2000, "insertion point")
    need(b is None or isinstance(b, dict) and type(b.get("status")) is int and type(b.get("login")) is bool
         and _text(b.get("content_type"), 200) and _text(b.get("location"), 400) and _strings(b.get("sketch"), SKETCH, 10),
         "baseline")
    return obj


def requests(obj: Any) -> list:
    """The stored requests that ``verify`` starts from, for whoever has to judge or show them first. Raises ``ValueError``."""
    cap = check_capsule(obj)
    if cap["scope"] == "exchange":
        return [as_request(s["request"]) for s in (cap["exchange"], *cap["exchange"]["compare"])]
    r = cap["request"]
    return [Req(r["url"], r["method"], tuple(map(tuple, r["headers"])), r["body"])]


@dataclass
class Item:
    """One entry of a file: a capsule, or why there is none."""

    label: str
    capsule: Optional[dict] = None
    error: str = ""


def entries(text: str) -> list:
    """The findings or capsules in a capsule, a list of them, ``{"capsules": [...]}`` or a saved scan.
    Raises ``ValueError`` when the text is none of these."""
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError):
        try:                                     # findings.jsonl of a hunt that was killed: a finding per line
            doc = [json.loads(line) for line in text.splitlines()[:-1 if text[-1:] != "\n" else None]]
        except (ValueError, RecursionError):
            doc = None
        if not doc:
            raise ValueError("the file is not JSON") from None
    if isinstance(doc, dict) and isinstance(doc.get("result"), dict):       # a job saved by the app
        doc = doc["result"]
    if isinstance(doc, dict) and isinstance(doc.get("data"), dict) and doc["data"].get("capsules"):  # this tool's output
        doc = doc["data"]
    if isinstance(doc, dict):
        doc = [doc] if "capsule" in doc or "check_id" in doc else doc.get("capsules") or doc.get("findings")
    if not isinstance(doc, list):
        raise ValueError("no capsule and no scan findings in the file")
    return doc


def load(text: str) -> tuple:
    """``(items, left_out)``: what ``entries`` finds, as capsules."""
    doc = entries(text)
    items, seen = [], set()
    for entry in doc[:MAX_ITEMS]:
        label = str(entry.get("check_id"))[:100] if isinstance(entry, dict) else "?"
        try:
            got = check_capsule(entry) if isinstance(entry, dict) and "capsule" in entry else capsule(entry)
        except ValueError as exc:
            items.append(Item(label, error=str(exc)))
            continue
        if got["sha256"] not in seen:
            seen.add(got["sha256"])
            items.append(Item(label, got))
    return items, max(0, len(doc) - MAX_ITEMS)


# ── verification ─────────────────────────────────────────────────────────────

@dataclass
class Verdict:
    verdict: str                                    # see VERDICTS
    reason: str
    capsule: dict = field(default_factory=dict)
    rounds: list = field(default_factory=list)      # JSON-able: what each round saw
    requests: int = 0
    finding: Optional[Finding] = None               # the new one, when reproduced
    at: str = field(default_factory=_now)

    def to_dict(self) -> dict:
        c = self.capsule if isinstance(self.capsule, dict) else {}
        return {"verdict": self.verdict, "reason": self.reason, "check_id": c.get("check_id"), "severity": c.get("severity"),
                "url": c.get("url"), "param": c.get("param"), "point": c.get("point"), "point_kind": c.get("point_kind"),
                "scope": c.get("scope"), "first_seen": c.get("at"),
                "capsule_sha256": c.get("sha256"), "rounds": self.rounds, "requests": self.requests, "at": self.at}


class _TooMany(StopScan):
    """One round used up its own request limit."""


class _Fresh:
    """The session's client under a new identity, for one round: same gates, but checks that remember
    per client what they have handled start again, and the exchanges of the round are kept."""

    def __init__(self, client):
        self._client, self.seen = client, []

    def __getattr__(self, name):
        return getattr(self._client, name)

    def send(self, req: Req, **kw) -> Resp:
        if len(self.seen) >= MAX_ROUND:
            raise _TooMany(f"the check wanted more than {MAX_ROUND} requests in one round")
        resp = self._client.send(req, **kw)
        self.seen.append((resp.ok, resp.status, resp.error))
        return resp


def _drift(now: Resp, was: Optional[dict], scope: str, normal_refusal: bool) -> tuple:
    """``(fatal, doubt)``: why this answer is not the endpoint's normal one. With ``fatal`` the check is
    not run; with ``doubt`` its silence proves nothing."""
    if now.status in (429, 503) and (not was or was["status"] != now.status):
        return f"the endpoint answers {now.status} (rate limit or unavailable)", ""
    if _login(now) and not (was and was["login"]):
        return ("", "the start page is a login page") if scope == "host" and not was else \
            ("the endpoint answers with a login page: is the session still valid?", "")
    if not was:
        if now.status >= 500 or now.status >= 400 and scope != "host" and not (normal_refusal and now.status in (401, 403)):
            return f"the endpoint answers {now.status} and no earlier answer is known", ""
        return "", f"the start page answers {now.status}" if now.status in (401, 403, 407) else ""
    if now.status != was["status"]:
        return f"the normal answer changed: status {was['status']} -> {now.status}", ""
    if now.content_type != was["content_type"]:
        return f"the normal answer changed: type {was['content_type'] or 'none'} -> {now.content_type or 'none'}"[:200], ""
    if _place(now) != was["location"]:
        return "the normal answer changed: it redirects elsewhere", ""
    if was["sketch"] and len(_hashes(now).intersection(was["sketch"])) < 0.3 * len(was["sketch"]):
        return "", "the normal page is not the one it was (most of its lines are new)"
    return "", ""


def _refusal(session, cap: dict, check, request: Optional[Req]) -> tuple:
    """``(reason, request to send)``: everything that can be decided before sending."""
    r = cap["request"]
    if check is None:
        return "made by a tool or an unknown check: run that tool again", None
    info = check.info
    if info.scope != cap["scope"]:
        return "the check works differently in this version", None
    if not session.client.allows(r["url"]):
        return "refused: outside the engagement scope", None
    if not session.allows_risk(info.risk):
        return f"needs the risk class {info.risk}, which is not allowed in this session", None
    writes = Req(r["url"], r["method"]).state_changing or any(k.lower() in _OVERRIDES for k, _ in r["headers"])
    if writes and not session.allows_risk("state_changing"):
        return "the request may change data: allow state_changing to repeat it", None
    if info.needs_oob and not session.oob.enabled:
        return "needs an out-of-band server", None
    missing = [i for i in cap["identities"] if i not in session.identities]
    if missing:
        return "missing test account: " + ", ".join(missing[:5]), None
    if request is not None:
        if {**_stored(request), "headers": 0, "secret_headers": 0} != {**r, "headers": 0, "secret_headers": 0}:
            return OTHER_REQUEST, None
        req = request.with_(headers=tuple(p for p in request.headers if p[0].lower() not in _HOP))
    elif r["omitted"]:
        return f"the original held a secret or too much data in its {' and '.join(r['omitted'])}, which is not stored: " \
               "give the original request", None
    else:
        req = Req(r["url"], r["method"], tuple(map(tuple, r["headers"])), r["body"])
    default = {k.lower(): (k, v) for k, v in session.client.headers}
    have = default.keys() | {k.lower() for k, _ in req.headers}
    missing = [n for n in cap["needs"] if n.lower() not in have]
    if missing:
        return "missing session: give your own " + ", ".join(missing[:8]), None
    if cap["needs"] and not session.client.sends_credentials(req.url) and any(n.lower() in default for n in cap["needs"]):
        return "missing session: its headers are not sent to this host, name the host in the scope", None
    for name in r["secret_headers"]:     # where the original request had them
        if not req.header(name) and name.lower() in default:
            req = req.with_header(*default[name.lower()])
    return "", req


def _matches(cap: dict, f: Finding) -> bool:
    if f.check_id != cap["check_id"]:
        return False
    if cap["scope"] == "point":          # the check ran on that one point
        return True
    return (f.param, f.point) == (cap["param"], cap["point_kind"]) \
        and (urlsplit(f.url).path or "/") == (urlsplit(cap["url"]).path or "/")


def _callbacks(session, mine: dict, wait: float) -> list:
    """Findings of this round whose out-of-band name was contacted."""
    deadline = time.monotonic() + wait
    while mine:
        hits = [h for h in session.oob.poll() if h.token in mine]
        if hits:
            f = mine[hits[0].token]
            f.confidence = "confirmed"
            f.detail["interactions"] = [{"protocol": h.protocol, "remote": h.remote, "at": h.at} for h in hits[:10]]
            return [f]
        left = deadline - time.monotonic()
        if left <= 0:
            break
        if session.client.stop.wait(min(left, 1.0)):
            raise StopScan("stopped")
    return []


def _round(session, cap: dict, check, req: Req) -> tuple:
    """``(row, finding)``. ``row["problem"]`` says why silence in this round proves nothing."""
    client, notes = _Fresh(session.client), []
    before, scope, info = session.client.sent, cap["scope"], check.info
    ctx = replace(session, client=client, log=notes.append, notes=[], partial=None, _baselines=OrderedDict(), _lock=threading.Lock(),
                  only_path=urlsplit(cap["url"]).path if scope == "host" else "")
    calm = info.id.startswith(_REFUSAL_IS_NORMAL)
    row = {"level": "", "problem": "", "evidence": "", "request": None, "response": None}
    shown: list = []
    start = Req(origin_of(req.url)) if scope == "host" else req

    def done(problem="", finding=None):
        row["problem"] = problem[:400]
        row["requests"] = session.client.sent - before
        row["statuses"] = dict(Counter(str(s) if ok else "no answer" for ok, s, _ in client.seen))
        return row, finding

    try:
        base = ctx.baseline(start)
        if base is None:
            return done("no answer from the endpoint: " + redact(client.seen[-1][2] or "unknown error")[:200])
        now = base.samples[0]
        row["baseline"] = {"status": now.status, "bytes": len(now.body)}
        fatal, doubt = _drift(now, cap["baseline"], scope, calm)
        if fatal:
            return done(fatal)
        sent, handles = len(client.seen), set(session.oob.handles)
        if scope == "host":
            found = list(check.run_host(ctx, start.url))
        elif scope == "request":
            found = list(check.run_request(ctx, req, now))
        else:
            points = _points(req, cap["point"]["kind"], cap["point"]["name"])
            if cap["point"]["index"] >= len(points):
                return done("the request no longer has this insertion point")
            found = list(check.run_point(ctx, points[cap["point"]["index"]], now))
        if info.needs_oob:
            mine = {t: h.finding for t, h in list(session.oob.handles.items())
                    if t not in handles and isinstance(h.finding, Finding) and _matches(cap, h.finding)}
            found = _callbacks(session, mine, OOB_WAIT)
        shown = sorted((f for f in found if _matches(cap, f)), key=lambda f: -CONFIDENCES.index(f.confidence))
        if not shown:
            after = ctx.send(start)
    except _TooMany as exc:
        return done(str(exc))
    except StopScan:
        raise
    except Exception as exc:             # the engine records a failing check too; its silence means nothing
        return done(f"the check failed: {type(exc).__name__}: {redact(exc)}")
    if shown:
        f = shown[0]
        row.update(level=f.confidence, evidence=f.evidence, request=f.request.to_dict() if f.request else None,
                   response={"status": f.response.status, "bytes": len(f.response.body)} if f.response else None)
        return done(finding=f)

    probes = client.seen[sent:-1]
    lost = [e for ok, _, e in probes if not ok]
    refused = Counter(s for ok, s, _ in probes if ok and s != now.status
                      and (s in (429, 503) or s in (403, 406) and scope != "host" and not calm))
    missing = [r for r in cap["allowed"] if not session.allows_risk(r)]
    if any("decoy" in f.detail for f in found):
        return done("the host now answers like a honeypot")
    if scope == "request" and any(f.check_id == info.id for f in found):
        return done("the check reports the issue, but at another input of this request")
    if lost:
        return done(f"{len(lost)} of {len(probes)} probes got no answer: {redact(lost[0])[:160]}")
    if refused:
        return done("probes were refused (" + ", ".join(f"{n} x {s}" for s, n in refused.items())
                    + "): a filter or rate limit may hide the issue")
    if not after.ok or after.status != now.status or _login(after) != _login(now):
        return done("the endpoint stopped answering normally during the check")
    if notes:
        return done("the check could not decide: " + redact(notes[0])[:200])
    if missing:
        return done(f"the first run was allowed {', '.join(missing)}, this one is not")
    if info.needs_oob:
        return done(f"no callback within {OOB_WAIT:g} s: a blind check that stays silent proves nothing")
    return done(doubt)


def _replay(session, cap: dict, rounds: int) -> Verdict:
    """The recorded requests once more, sent as the accounts of this session."""
    x, out, before = cap["exchange"], Verdict("cannot_confirm", "", cap), session.client.sent
    steps = [x, *x["compare"]]
    for s in steps:
        req = as_request(s["request"])
        if not session.client.allows(req.url):
            out.reason = "refused: outside the engagement scope"
        elif writes(req) and not session.allows_risk("state_changing"):
            out.reason = "the request may change data: allow state_changing to repeat it"
        elif s["who"] in x["accounts"] and not _holds(session, s["who"], x["accounts"][s["who"]]):
            names = ", ".join(x["accounts"][s["who"]][:8])
            out.reason = f"missing session: give your own {names}" if s["who"] == "session" else f"missing test account: {s['who']} ({names})"
        elif s["who"] in x["accounts"] and not session.client.sends_credentials(req.url):
            out.reason = "missing session: its headers are not sent to this host, name the host in the scope"
        if out.reason:
            return out

    def send(s):
        req = as_request(s["request"])
        for name, value in session.identities.get(s["who"], {}).items():
            req = req.with_header(name, value)
        resp = session.client.send(req, identity=s["who"] == "session")
        answers.append(resp)
        return {"status": resp.status if resp.ok else 0, "headers": [list(h) for h in resp.header_pairs or resp.headers.items()],
                "body": resp.body, "error": redact(resp.error)[:200]}

    answers: list = []
    answer, reason, rows = repro.judge.decide(x, send, rounds)
    out.verdict = {"reproduced": "reproduced", "not reproduced": "not_reproduced"}.get(answer, "cannot_confirm")
    out.reason, out.requests = f"{reason} (exact replay of the recorded requests)"[:400], session.client.sent - before
    out.rounds = [{"level": "", "problem": "" if out.verdict != "cannot_confirm" else reason[:400], "exchanges": rows}]
    if out.verdict == "reproduced":
        shown = next(r for r, row in zip(answers[::-1], rows[::-1]) if row["request"] == "proof")
        out.finding = Finding(cap["check_id"], cap["title"], cap["severity"], min(cap["confidence"], "firm", key=CONFIDENCES.index), cap["url"],
                              cap["evidence"], method=x["request"]["method"], param=cap["param"], point=cap["point_kind"],
                              request=as_request(x["request"]), response=shown,
                              detail={"verified": {"replayed": rounds, "first_seen": cap["at"], "capsule_sha256": cap["sha256"]}})
    return out


def _holds(session, who: str, names: list) -> bool:
    own = session.client.headers if who == "session" else tuple(session.identities.get(who, {}).items())
    have = {k.lower() for k, _ in own}
    return all(n.lower() in have for n in names) or who == "session" and session.login is not None


def verify(session, capsule: dict, rounds: int = 2, request: Optional[Req] = None) -> Verdict:
    """Run the capsule's check again, on its insertion point only, ``rounds`` times (1 to 5).

    ``request``: the complete original request, for a capsule whose request was stored without a
    secret. Lets ``StopScan`` pass; everything about the capsule itself ends in ``cannot_confirm``."""
    if type(rounds) is not int or not 1 <= rounds <= MAX_ROUNDS:
        raise ValueError(f"rounds must be 1 to {MAX_ROUNDS}")
    try:
        cap = check_capsule(capsule)
    except ValueError as exc:
        return Verdict("cannot_confirm", str(exc))
    if cap["scope"] == "exchange":
        return _replay(session, cap, rounds)
    check = registry.load().get(cap["check_id"])
    reason, req = _refusal(session, cap, check, request)
    if reason:
        return Verdict("cannot_confirm", reason, cap)
    out, levels, finding = Verdict("cannot_confirm", "", cap), [], None
    for _ in range(rounds):
        row, got = _round(session, cap, check, req)
        out.rounds.append(row)
        out.requests += row["requests"]
        levels.append(row["level"])
        finding = got or finding
        if row["problem"] or row["level"] == "tentative" or len(set(map(bool, levels))) > 1:
            break                        # no later round can change this
    seen, ran = sum(map(bool, levels)), len(levels)
    if seen and seen < ran:
        out.reason = f"flaky: shown in {seen} of {ran} rounds" + (f" ({row['problem']})" if row["problem"] else "")
    elif row["problem"]:
        out.reason = row["problem"]
    elif "tentative" in levels:
        out.reason = "the check shows it only as tentative: look at it by hand"
    elif seen:
        out.verdict, out.finding = "reproduced", finding
        out.reason = f"shown in {ran} of {ran} rounds ({', '.join(levels)})"
        finding.detail["verified"] = {"rounds": ran, "first_seen": cap["at"], "capsule_sha256": cap["sha256"]}
    else:
        out.verdict = "not_reproduced"
        out.reason = f"the check was silent in {ran} of {ran} rounds and the endpoint answered " + (
            "as it did before" if cap["baseline"] else "normally")
    return out
