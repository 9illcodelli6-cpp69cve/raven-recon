"""What a finding keeps of the exchanges that prove it: ``Finding.detail["exchange"]``.

``attach`` runs when a finding is made. The client leaves on every response the request exactly as it went
out (``Resp.via``) and the thread's last exchanges, so checks and tools need no code for this. Kept are the
proof and up to ``MAX_COMPARE`` comparison requests: the *baseline* (the original request), *control* requests
(they must not show the issue) and a *reference* (the owner's own view of the data, which does show it).

Of each answer: status, head, a bounded excerpt (around the proof), length and sha256 of the whole body, and
short hashes of its lines. The body itself is not kept. Everything is redacted before it is stored:

* session headers are only named, with the account they belong to; their values are blanked wherever else they stand,
* an excerpt is *veiled*: markup, field names, and words that the tester's own request or the finding's evidence holds
  stay readable, every other word becomes ``*``. The page belongs to somebody, often to somebody else, and a finding
  is copied into reports, JSON files and prompts. Whoever needs the plain page runs the script or opens the URL.

``signs`` is what the proof answer has and no comparison answer has. Where nothing does (time delays, blind
checks, answers that were not sent by the client), ``no_replay`` says why the record cannot be replayed.

Limits: a line hash can confirm a guess of a short value. JSON field names are taken for names, also where an API
uses data as keys and the key looks like an identifier.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from itertools import islice
from typing import Optional
from urllib.parse import parse_qsl, quote, unquote_plus, urlsplit

from ..analysis import family
from ..scope import canonical_url
from ..security.redaction import MASK, redact
from .http import _SECRET_NAME, Req, Resp, is_credential
from .repro import judge

VERSION = 1
MAX_COMPARE = 4
EXCERPT, SMALL = 2000, 600              # characters kept of the proof and of a comparison answer
MAX_BODY, MAX_URL, MAX_HEADERS, MAX_VALUE = 64_000, 8192, 50, 1000
MAX_MARKS, MAX_OUTLINE = 12, 24
WHO = re.compile(r"[^\x00-\x1f\x7f]{1,60}")
_HEX = re.compile(r"[0-9a-f]{12}")
_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]{1,200}")
_ORIGIN = re.compile(r"https?://[^\s/?#@\\]+")
_SHOWN = frozenset({"www-authenticate"})                     # credential-like names whose values are evidence
# Response headers that change by themselves or only describe the transfer.
_MOVING = frozenset({"date", "expires", "last-modified", "etag", "age", "content-length", "set-cookie", "content-type", "via", "nel",
                     "report-to", "server-timing", "content-security-policy", "transfer-encoding", "connection", "keep-alive",
                     "content-encoding", "x-runtime", "x-response-time", "cf-ray", "traceparent"})
_MOVING_PART = re.compile(r"request-?id|trace|correlation|ratelimit|rate-limit|retry-after", re.I)
_SILENT = re.compile(r"[._](?:time|timing|oob|oob_headers|blind|external_file)$")
_PAIR = re.compile(r"((?:token|secret|session|csrf|xsrf|passw|api[_-]?key|jwt|nonce|signature)[\w-]{0,20}"
                   r"(?:[\"']?\s{0,3}(?:=|:|%3D)\s{0,3}[\"']?|[\"']\s{1,3}(?:content|value)\s?=\s?[\"']))([^\s\"'&<>,;]{6,})", re.I)
_MOVING_TOKEN = re.compile(r"(?=[A-Za-z_-]{0,40}\d)[A-Za-z0-9_-]{8,}|\d+")
_WORD = re.compile(r"[^\W_]+")
# Kept: tag names, attribute names and JSON keys that look like identifiers.
_VEIL = re.compile(r"(?P<keep></?[a-z][\w:-]{0,40}|(?<=[\s\"'])[a-z][\w:-]{0,40}(?=\s?=\s?[\"'])|\"[a-z_][\w-]{0,39}\"(?=\s?:))|[^\W_]+", re.I)
_PLAIN = frozenset("error errors message code status true false null none not found denied forbidden unauthorized login the and for with this "
                   "bad invalid missing request response http https html json www".split())
_PUBLIC = frozenset({"server", "date", "content-type", "content-length", "content-encoding", "transfer-encoding", "connection", "vary", "age",
                     "cache-control", "expires", "last-modified", "x-cache", "cf-cache-status", "allow", "www-authenticate", "refresh",
                     "strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "x-powered-by",
                     "referrer-policy", "permissions-policy", "x-xss-protection", "retry-after"})
_PEM = re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----(?:(?!-----BEGIN ).)*?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|\Z)", re.S)
_CONTROL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
OVERRIDES = frozenset({"x-http-method-override", "x-http-method", "x-method-override"})


# ── redaction ────────────────────────────────────────────────────────────────

class _Mask:
    """Blanks the values of every session these exchanges were sent with or were given, and veils page text."""

    def __init__(self, client, answers, f=None, asked=()):
        said = " ".join([f.title, f.param, f.evidence, f.check_id] if f else []) + " " + " ".join(
            unquote_plus(r.url) + " " + unquote_plus(r.body) + " " + " ".join(v for k, v in r.headers if not is_credential(k)) for r in asked)
        self.words = _PLAIN | {w.lower() for w in _WORD.findall(said)}
        found: set = set()
        reqs = [r.via.sent for r in answers if r.via]
        for name, value in [*getattr(client, "headers", ()), *(h for r in reqs for h in r.headers),
                            *(h for a in getattr(client, "accounts", {}).values() for h in a.items())]:
            if is_credential(name) or name.lower().startswith("x-") and value in getattr(client, "secrets", ()):
                found |= self._parts(name, value)
        for resp in answers:
            for cookie in resp.header_all("set-cookie"):
                found |= self._parts("cookie", cookie.split(";")[0])
        hosts = " ".join(_root(r.url) for r in reqs)           # X-Custom-IP-Authorization: 127.0.0.1 is no secret
        self.values = sorted((v for v in found if v not in hosts), key=len, reverse=True)

    @staticmethod
    def _parts(name: str, value: str) -> set:
        parts = [value, value.partition(" ")[2]]
        if name.lower() == "cookie":
            parts = [value]
            for pair in value.split(";"):
                key, _, v = pair.partition("=")
                if len(v.strip()) >= 12 or _SECRET_NAME.search(key) or re.search(r"sid|sess|auth|id$", key, re.I):
                    parts.append(v.strip())
        parts += [f(p) for p in parts for f in (lambda t: quote(t, safe=""), unquote_plus)]
        return {p for p in parts if len(p) >= 6}

    def known(self, text: str) -> str:
        for value in self.values:
            if value in text:
                text = text.replace(value, MASK)
        return text

    def text(self, text: str) -> str:
        return _PAIR.sub(lambda m: m[1] + MASK, redact(self.known(text)))

    def veil(self, text: str) -> str:
        def word(m):
            return m[0] if m["keep"] or len(m[0]) < 3 or m[0].lower() in self.words else "*" * len(m[0])
        return MASK.join(_VEIL.sub(word, part) for part in self.text(text).split(MASK))


def _head(resp: Resp, mask: _Mask) -> list:
    out = []
    for name, value in list(resp.header_pairs or resp.headers.items())[:MAX_HEADERS]:
        if name.lower() == "set-cookie":
            first, sep, rest = value.partition(";")
            value = first.partition("=")[0] + "=" + MASK + sep + mask.text(rest)
        elif is_credential(name) and name.lower() not in _SHOWN:
            value = MASK
        open_ = name.lower() in _PUBLIC or name.lower().startswith("access-control-") or name.lower() == "set-cookie"
        out.append([str(name)[:200], (mask.text if open_ else mask.veil)(value[:MAX_VALUE])])
    return out


def _page(resp: Resp) -> str:
    """The body without private keys, which a window or a split into lines would tear apart."""
    return _PEM.sub(MASK, resp.body) if "PRIVATE KEY-----" in resp.body else resp.body


def _excerpt(text: str, at: int, size: int, mask: _Mask) -> tuple:
    """``(excerpt, offset)``. It starts at the border of a field, so that no value is cut off from its name."""
    start = 0 if at < size else at - size // 2
    if start:
        low = max(0, start - 4096)
        start = max([low, *(i for c in "\n<{,;&" if (i := text.rfind(c, low, start)) >= 0)])
    return mask.veil(text[start:start + size + 4096])[:size], start


def _view(resp: Resp) -> dict:
    """A response as the judge reads it."""
    return {"status": resp.status, "headers": [list(h) for h in resp.header_pairs or resp.headers.items()], "body": resp.body}


def _answer(resp: Resp, mask: _Mask, size: int = SMALL, at: int = 0) -> dict:
    data = resp.raw or resp.body.encode("utf-8", "replace")
    page = _page(resp)
    excerpt, offset = _excerpt(page, at, size, mask)
    return {"status": resp.status, "headers": _head(resp, mask), "type": resp.content_type[:100],
            "location": judge.mark(judge.place(_view(resp))) if resp.header("location") else "", "length": len(data), "sha256": hashlib.sha256(data).hexdigest(), "cut": bool(resp.truncated),
            "excerpt": excerpt, "offset": offset, "login": judge.login(_view(resp)), "wall": bool(judge.WALL.search(resp.body[:5000])),
            "cached": resp.header("age", "0") not in ("", "0"), "outline": sorted(judge.outline(mask.known(page[:200_000])))[:MAX_OUTLINE]}


# ── who sent it, and what is stored of the request ───────────────────────────

def _who(sent: Req, client) -> str:
    """The account a request was sent as: a label, "session", "anonymous", or "other" for a credential that is
    not one of the operator's (a forged token, a garbage key)."""
    def holds(headers):
        return bool(headers) and all(sent.header(k) == v for k, v in headers)

    creds = [(k, v) for k, v in sent.headers if is_credential(k)]
    own = [(k, v) for k, v in getattr(client, "headers", ()) if is_credential(k)]
    if holds(own):
        return "session"
    for label, headers in getattr(client, "accounts", {}).items():
        if holds(list(headers.items())):
            return label if WHO.fullmatch(label) and label not in ("session", "anonymous", "other") else "other"
    return "anonymous" if not creds else "session" if getattr(client, "keeper", None) is not None else "other"


def writes(req: Req) -> bool:
    """May this request change data? A GraphQL or other query sent with POST is a read only when it says so."""
    if any(k.lower() in OVERRIDES for k, _ in req.headers):
        return True
    query = dict(parse_qsl(urlsplit(req.url).query, keep_blank_values=True)).get("query", "")
    if re.match(r"\s*mutation\b", query):
        return True
    if not req.state_changing:
        return False
    if req.method == "POST" and not any(c in req.body for c in "\0") and req.content_type in ("application/json", "text/plain",
                                                                                          "application/graphql-response+json"):
        try:
            doc = json.loads(req.body)
        except (ValueError, RecursionError):
            return True
        ops = doc if isinstance(doc, list) else [doc]
        return not (ops and all(isinstance(o, dict) and isinstance(o.get("query"), str) and
                                re.match(r"\s*(?:\{|query\b|fragment\b)", o["query"])
                                and not re.search(r"\b(?:mutation|subscription)\b", o["query"]) for o in ops))
    return True


def _request(sent: Req, who: str, client, mask: _Mask) -> tuple:
    """``(stored request, names of its session headers, why it is incomplete)``"""
    from .proof import _HOP, _stored
    own = {k.lower(): v for k, v in getattr(client, "accounts", {}).get(who, {}).items()}
    needs = [k for k, v in sent.headers if k.lower() not in _HOP and (is_credential(k) or own.get(k.lower()) == v)]
    try:
        sent = sent.with_(url=canonical_url(sent.url))           # as the sender puts it on the wire
    except (ValueError, UnicodeError):
        pass
    left = {n.lower() for n in needs}
    kept = _stored(sent.with_(headers=tuple(h for h in sent.headers if h[0].lower() not in left)))
    asks = [[k, v] for k, v in sent.headers if k.lower() in ("range", "if-range", "if-none-match", "if-modified-since")]
    headers = [[k, v] for k, v in [*kept["headers"], *asks] if mask.known(v) == v and _NAME.fullmatch(k) and not re.search(r"[\r\n\0]", v)]
    url, body = mask.known(kept["url"]), mask.known(kept["body"])
    lost = [k for k, _ in sent.headers if k.lower() not in {h[0].lower() for h in headers} | left | _HOP]
    gaps = [*(["URL"] if "url" in kept["omitted"] or url != kept["url"] else []),
            *(["body"] if "body" in kept["omitted"] or body != kept["body"] else []), *(["headers"] if lost else [])]
    return {"method": kept["method"], "url": url[:MAX_URL], "headers": headers[:MAX_HEADERS], "body": body}, needs, \
        f"its {' and '.join(gaps)} held a secret or too much data, which is not stored" if gaps else ""


# ── choosing the comparison requests ─────────────────────────────────────────

def _same_request(a: Req, b: Req) -> bool:
    def url(u):
        try:
            return canonical_url(u)
        except (ValueError, UnicodeError):
            return u
    return a.method == b.method and a.body == b.body and url(a.url) == url(b.url)


def _family(url: str) -> str:
    try:
        return family(url.split("?")[0])
    except ValueError:
        return url


def _root(url: str) -> str:
    u = urlsplit(url)
    return f"{u.scheme}://{u.netloc}"


def _heads(resp: Resp) -> set:
    return {(k.lower(), judge.VOLATILE.sub("#", v.strip())) for k, v in resp.header_pairs or resp.headers.items()
            if k.lower() not in _MOVING and not _MOVING_PART.search(k)}


def _differs(proof: Resp, other: Resp) -> bool:
    """Does the proof hold anything that the other answer lacks?"""
    return proof.status != other.status or proof.header("location") != other.header("location") \
        or bool(_heads(proof) - _heads(other)) or bool(_new(_pieces(proof.body), [other])[0])


def _alike(proof: Resp, other: Resp) -> bool:
    """The same answer, but for numbers and random tokens."""
    fresh, weak = _new(_pieces(proof.body), [other])
    return proof.status == other.status and (weak or not fresh)


def _pieces(text: str) -> dict:
    return {judge.mark(p): p for p in judge.pieces(text)}


def _new(pieces: dict, others) -> tuple:
    """``(pieces no other answer has, weak)``. Those that differ in a number or a random token only are left out
    unless nothing else is left (weak)."""
    seen = [p for o in others for p in judge.pieces(o.body)]
    marks, forms = {judge.mark(p) for p in seen}, {_MOVING_TOKEN.sub("#", p) for p in seen}
    fresh = {m: p for m, p in pieces.items() if m not in marks}
    solid = {m: p for m, p in fresh.items() if _MOVING_TOKEN.sub("#", p) not in forms}
    return solid or fresh, not solid


def _tokens(req: Req) -> set:
    text = unquote_plus(req.url) + " " + unquote_plus(req.body) + " " + " ".join(v for k, v in req.headers if not is_credential(k))
    return set(re.findall(r"\w{4,}", text))


def _again(f, proof: Resp, other: Resp, compared: Optional[Req]) -> bool:
    """Is ``other`` the same demonstration with another marker? Such a step is neither a control nor a reference."""
    if f.point not in _INPUT or proof.status != other.status:
        return False

    def forms(resp, than):
        words = _tokens(resp.via.sent) - _tokens(compared or than.via.sent)
        rx = re.compile("|".join(map(re.escape, sorted(words, key=len, reverse=True))) or r"(?!)")
        parts = [*judge.pieces(resp.body), *(f"{k.lower()}: {unquote_plus(v)}" for k, v in resp.headers.items())]
        return {rx.sub("\0", p) for p in parts if rx.search(p)}
    mine = forms(proof, other)
    return mine <= forms(other, proof) if mine else not _differs(proof, other)


def _signs(f, proof: Resp, others: list, same: list, compared: Optional[Req], mask: _Mask) -> dict:
    """What sets the proof apart. ``others``: answers that do not show it; ``same``: answers that do."""
    page = _page(proof)
    fresh, weak = _new(_pieces(page), others)
    for other in map(_pieces, (r.body for r in same)):
        fresh = {m: p for m, p in fresh.items() if m in other} or fresh
    fresh = {m: p for m, p in islice(fresh.items(), 2000) if mask.text(p) == p}        # a leaked secret leaves no trace, not even a hash
    evidence = f.evidence
    given = _tokens(proof.via.sent) - (_tokens(compared) if compared else set()) if f.point in _INPUT else set()
    quoted = _quotes(evidence)
    tied = {m: p for m, p in fresh.items() if any(t in p for t in given) or " ".join(p.split()) in evidence or any(q in p for q in quoted)}
    lines = tied if tied and f.point in _INPUT else {**tied, **fresh}
    lines = dict(list(lines.items())[:MAX_MARKS])

    known = set().union(*map(_heads, others)) if others else set()
    new = sorted(h for h in _heads(proof) - known if (mask.text if h[0] in _PUBLIC or h[0].startswith("access-control-") else mask.veil)(h[1]) == h[1] and len(h[1]) <= MAX_VALUE and _NAME.fullmatch(h[0])
                 and not is_credential(h[0]) and not _CONTROL.search(h[1]) and all(h in _heads(s) for s in same))
    forms = {(k, _MOVING_TOKEN.sub("#", v)) for k, v in known}
    linked = [h for h in new if any(t in unquote_plus(h[1]) for t in given)]
    headers = (linked or new)[:8]
    if linked and not tied:
        lines = {}                       # the header is the proof, the page around it is not
    status = proof.status not in {o.status for o in others}
    plain = []                           # readable text for curl and grep: nothing of the page that would be veiled
    for p in lines.values():
        shown = [p] if mask.veil(p) == p else [t for t in re.split(r"\*{3,}", mask.veil(p)) if MASK not in t and any(g in t for g in given)]
        plain += [t for t in map(str.strip, shown) if 6 <= len(t) <= 300 and t.isprintable() and t in page and not any(t in o.body for o in others)][:1]
    return {"status": proof.status, "headers": [list(h) for h in headers], "marks": sorted(lines), "text": plain[:3],
            "loose": not tied and not linked and (                # may be something that changes by itself
                writes(proof.via.sent) or weak and bool(lines) and not headers
                or proof.is_html and not status and not same and all((k, _MOVING_TOKEN.sub("#", v)) in forms for k, v in headers)),
            "_any": bool(lines or headers or status and (proof.status < 400 or proof.status == 500))}


_INPUT = frozenset({"query", "form", "json", "cookie", "header", "path", "graphql", "multipart"})


def _harmless(point) -> Optional[Req]:
    """The same input with an ordinary value, as a control for a check that kept none."""
    try:
        req = point.build("7" if str(point.value).isdigit() and point.value != "7" else "ravencontrol")
    except Exception:
        return None
    return None if writes(req) else req


def attach(f, *, baseline: Optional[tuple] = None, point=None) -> None:
    """Put the exchange behind finding ``f`` into ``f.detail["exchange"]``. ``baseline``: (request, response) of
    the original request. Never raises: a finding without a record is still a finding."""
    try:
        got = _exchange(f, baseline, point)
    except Exception as exc:
        got = {"v": VERSION, "error": f"the exchange was not kept ({type(exc).__name__})"}
    if got:
        f.detail["exchange"] = got


def _exchange(f, baseline, point) -> Optional[dict]:
    proof = f.response
    if not isinstance(proof, Resp) or not proof.ok:
        return None
    if proof.via is None:                # raw sockets, HTTP/2, a browser
        mask = _Mask(None, [proof], f, [f.request] if f.request else [])
        req = f.request or Req(f.url, f.method if f.method.isalpha() else "GET")
        stored, _, _ = _request(req, "other", None, mask)
        return {"v": VERSION, "at": _now(), "origin": _root(stored["url"]), "who": "other", "request": stored, "accounts": {},
                "response": _answer(proof, mask, EXCERPT), "compare": [], "writes": writes(req), "signs": _NO_SIGNS | {"status": proof.status},
                "no_replay": "it was not sent as an ordinary HTTP/1.1 request"}
    sent, client = proof.via.sent, proof.via.tape.client
    proof = next((r for r in proof.via.tape.seen if r.via is proof.via), proof)      # a check may hand over a trimmed copy
    seen = [r for r in proof.via.tape.seen if r is not proof and r.via and r.ok and _root(r.via.sent.url) == _root(sent.url)]
    me = _who(sent, client)
    if me == "other" and (baseline and baseline[1].via and _creds(baseline[1].via.sent) == _creds(sent) or any(
            _creds(r.via.sent) == _creds(sent) and _family(r.via.sent.url) != _family(sent.url) for r in seen)):
        me = "session"                   # brought by the capture itself: a forged token is used at one place only
    chosen: list = []                    # (role, who, Req as sent, Resp or None)

    def who(r):
        label = _who(r.via.sent, client)
        return "session" if label == "other" and me == "session" and _creds(r.via.sent) == _creds(sent) else label

    repeats = [r for r in seen if _same_request(r.via.sent, sent) and who(r) == me and _alike(proof, r)]
    if baseline and baseline[1].ok and baseline[1].via and _root(baseline[1].via.sent.url) == _root(sent.url):
        role = "baseline" if _differs(proof, baseline[1]) else "reference"
        chosen.append((role, who(baseline[1]), baseline[1].via.sent, baseline[1]))
    compared = chosen[0][2] if chosen else None
    names = f.detail.get("steps") if isinstance(f.detail.get("steps"), list) else []
    for i, step in enumerate(f.steps[:3]):
        named = str(names[i + 1]) if i + 1 < len(names) else ""
        hits = [r for r in reversed(seen) if _same_request(r.via.sent, step) and not any(r is c[3] for c in chosen)]
        if _same_request(step, sent):
            hits = [r for r in hits if who(r) != me and (_alike(proof, r) or named.startswith("reference") and r.status == proof.status)]
        if not hits or _again(f, proof, hits[0], compared):
            continue
        role = "reference" if named.startswith("reference") else "control" if _differs(proof, hits[0]) else ""
        if role or who(hits[0]) != me:
            chosen.append((role or "reference", who(hits[0]), hits[0].via.sent, hits[0]))
    if not any(role == "control" for role, *_ in chosen):
        harmless = _harmless(point) if point is not None and chosen else None
        if harmless is not None:
            chosen.append(("control", me, client.prepare(harmless) if me == "session" else harmless, None))
    if not any(r is not None and role != "reference" for role, _, _, r in chosen):
        near = [r for r in reversed(seen) if who(r) != "other" and not writes(r.via.sent) and _differs(proof, r)
                and not _again(f, proof, r, compared)]
        mine = _pieces(proof.body).keys()        # of several the one least like the proof: it must outlive a repair
        near.sort(key=lambda r: (_family(r.via.sent.url) != _family(sent.url), who(r) != me, r.status >= 400 > proof.status,
                                 len(mine & _pieces(r.body).keys())))
        chosen += [("control", who(r), r.via.sent, r) for r in near[:1]]
    chosen = [c for c in chosen if c[1] != "other"][:MAX_COMPARE]

    answers = [proof, *(c[3] for c in chosen if c[3] is not None)]
    mask = _Mask(client, [*answers, *repeats], f, [sent, *(c[2] for c in chosen)])
    others = [r for role, _, _, r in chosen if role != "reference" and r is not None]
    same = [*repeats[:2], *(r for role, _, _, r in chosen if role == "reference")]
    compared = compared or next((q for _, _, q, r in chosen if r is not None), None)
    signs = _signs(f, proof, others, same, compared, mask)
    any_sign = signs.pop("_any")
    page = _page(proof)
    at = next((i for t in [*signs["text"], *_quotes(f.evidence), str(f.param)] if t and (i := page.find(t)) >= 0), 0)
    request, needs, gap = _request(sent, me, client, mask)
    accounts, compare = {me: needs} if needs else {}, []
    for role, label, req, resp in chosen:
        stored, names, hole = _request(req, label, client, mask)
        if hole:
            continue
        if role == "reference":          # it must carry the same signs, or it cannot vouch for them
            if judge.shows(signs, _view(resp)) != "yes":
                continue
        if names:
            accounts[label] = list(dict.fromkeys([*accounts.get(label, []), *names]))
        compare.append({"role": role, "who": label, "request": stored, "response": _answer(resp, mask) if resp is not None else None})
    why = (f"the proof request cannot be repeated from the record: {gap}" if gap else
           "the proof uses a credential that is none of your accounts (forged, or issued by the server), which is not stored" if me == "other" else
           "a timing or blind check: the answer itself proves nothing" if _SILENT.search(f.check_id) else
           "no comparison request was recorded" if not any(c["response"] and c["role"] != "reference" for c in compare) else
           "nothing in the recorded answer sets it apart from the comparison answers" if not any_sign or judge.shows(signs, _view(proof)) != "yes" else
           "")
    return {"v": VERSION, "at": _now(), "origin": _root(request["url"]), "who": me, "request": request,
            "response": _answer(proof, mask, EXCERPT, at), "compare": compare, "accounts": accounts,
            "writes": writes(sent) or any(writes(c[2]) for c in chosen), "signs": signs, "no_replay": why}


_NO_SIGNS = {"status": 0, "headers": [], "marks": [], "text": [], "loose": False}


def _creds(req: Req) -> list:
    return sorted((k.lower(), v) for k, v in req.headers if is_credential(k))


def _quotes(evidence: str) -> list:
    return re.findall(r"['\"`]([^'\"`]{4,200})['\"`]", evidence)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ── reading one back ─────────────────────────────────────────────────────────

def check_exchange(x) -> dict:
    """``x`` when it is a well-formed exchange (it may come from a file). Raises ``ValueError``."""
    from .proof import _HOP

    def need(ok, what):
        if not ok:
            raise ValueError(f"not a usable exchange: {what}")

    def text(v, size):
        return isinstance(v, str) and len(v) <= size

    def texts(v, most, size):
        return isinstance(v, list) and len(v) <= most and all(text(i, size) for i in v)

    def pairs(v, most):
        return isinstance(v, list) and len(v) <= most and all(isinstance(h, (list, tuple)) and len(h) == 2 and text(h[0], 200)
                                                              and text(h[1], MAX_URL) for h in v)

    def request(r):
        need(isinstance(r, dict) and text(r.get("method"), 20) and re.fullmatch(r"[A-Z]+", r["method"]), "request method")
        need(text(r.get("url"), MAX_URL) and not re.search(r"[\x00-\x20\x7f\\]", r["url"]) and _ORIGIN.match(r["url"])
             and _root(r["url"]) == x["origin"], "a request to another host than the recorded one")
        need(text(r.get("body"), MAX_BODY) and pairs(r.get("headers"), MAX_HEADERS), "request")
        for name, value in r["headers"]:
            need(_NAME.fullmatch(name) and not re.search(r"[\r\n\0]", value), "header")
            need(not is_credential(name) and name.lower() not in _HOP, "it sets a credential or connection header")

    def response(r):
        need(isinstance(r, dict) and type(r.get("status")) is int and 0 <= r["status"] <= 999 and text(r.get("type"), 200), "response")
        need(text(r.get("location"), 12), "response")
        need(all(type(r.get(k)) is bool for k in ("login", "wall", "cached")) and texts(r.get("outline"), MAX_OUTLINE, 12), "response")

    need(isinstance(x, dict) and x.get("v") == VERSION, x.get("error") or "version" if isinstance(x, dict) else "no record")
    need(text(x.get("origin"), 300) and _ORIGIN.fullmatch(x["origin"]) and text(x.get("at"), 40) and text(x.get("no_replay"), 400)
         and type(x.get("writes")) is bool and text(x.get("who"), 60), "fields")
    accounts, s, compare = x.get("accounts"), x.get("signs"), x.get("compare")
    need(isinstance(accounts, dict) and len(accounts) <= 6 and all(WHO.fullmatch(k) and texts(v, 30, 200) and v
         and all(_NAME.fullmatch(n) for n in v) for k, v in accounts.items()), "accounts")
    need(isinstance(s, dict) and type(s.get("status")) is int and type(s.get("loose")) is bool and pairs(s.get("headers"), 8)
         and texts(s.get("marks"), MAX_MARKS, 12) and all(map(_HEX.fullmatch, s["marks"])) and texts(s.get("text"), 3, 300), "signs")
    need(all(t.isprintable() for t in s["text"]) and all(_NAME.fullmatch(k) and not _CONTROL.search(v) for k, v in s["headers"]), "signs")
    request(x.get("request"))
    response(x.get("response"))
    need(isinstance(compare, list) and len(compare) <= MAX_COMPARE, "comparison requests")
    for c in compare:
        need(isinstance(c, dict) and c.get("role") in ("baseline", "control", "reference") and text(c.get("who"), 60), "comparison request")
        request(c.get("request"))
        if c.get("response") is not None:
            response(c["response"])
        need(c["response"] is not None or c["role"] == "control", "comparison answer")
    need(x["no_replay"] or all(w == "anonymous" or w in accounts or w == "session" for w in (x["who"], *(c["who"] for c in compare))),
         "an account without its header names")
    return x


def as_request(stored: dict) -> Req:
    return Req(stored["url"], stored["method"], tuple(map(tuple, stored["headers"])), stored["body"])


def raw_text(step: dict) -> tuple:
    """``(request, response)`` of a stored step as HTTP text, for a report or the evidence pack."""
    r, a = step["request"], step["response"]
    u = urlsplit(r["url"])
    target = (u.path or "/") + (f"?{u.query}" if u.query else "")
    out = "\n".join([f"{r['method']} {target} HTTP/1.1", f"Host: {u.netloc}", *(f"{k}: {v}" for k, v in r["headers"])]) + "\n\n" + r["body"]
    if a is None:
        return out, ""
    note = f"[{a['length']} bytes, sha256 {a['sha256']}; excerpt from character {a['offset']}]"
    return out, "\n".join([f"HTTP/1.1 {a['status']}", *(f"{k}: {v}" for k, v in a["headers"])]) + f"\n\n{note}\n{a['excerpt']}"
