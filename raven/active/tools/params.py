"""Hidden parameter discovery: which unlinked query, form, JSON, header or cookie names does an endpoint react to?

Method: learn how the endpoint answers random unknown parameters, then send many candidate names per
request (each with its own unique random value), and split the groups that answer differently until single
names remain. Every request of a run carries the same number of parameters (random ones fill the gaps), so a
page that echoes its query string or counts its parameters looks the same each time. A name is reported only
after two or three more requests with fresh values showed the effect again and a random name of the same
shape did not.

Names come from the page itself first (form fields, query names in links, JSON keys, script identifiers), then
from ``wordlist`` or, without one, the built-in list, then snake/camel/kebab variants. Names that read like an
action ("delete", "logout") are left out unless state_changing is allowed. Header and cookie runs add a random
cache-busting query parameter so that a shared cache never stores a probed page for others.

Requests: 6 to 12 to learn the endpoint, one per group of up to 100 names (one per name if the endpoint rejects
unknown parameters), two more for typed values, then per reacting name about 2*log2(group) to isolate and 3 to 6 to verify. ``max_requests``
(default 400) is a hard cap on all of it; hitting it returns the results so far. ``names`` = ``likely`` is the short
look, about 10 requests where nothing is found: the page's own names, those met most often and every debug switch.
``rest`` are the others, for a second run.

Names that say whose data is wanted (``user_id``, ``account_id``, ``tenant_id``, ``X-User-Id``) ignore a random text, so
they are also tried with an id of your other test account: one you give (``other_ids``), one from its token, or one that
only that account was given in this run. A finding needs values of that account in account A's answer, twice, and not
for a random id of the same shape, nor for an anonymous caller. GET only; at most 40 requests. No id is guessed.
"""
from __future__ import annotations

import html
import json
import random
import re
import string
from collections import deque
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

from ...analyzers.param_miner import Param as SeenParam, classify_param
from ...analyzers.reflection_map import find_reflections
from ...analyzers.wordlist_builder import WordSource, collect_words, variants
from ...security.redaction import redact
from ..compare import MAX_COMPARE, lines as _lines, normalise
from ..gqlread import overrides
from ..http import Req, Resp, StopScan
from ..idledger import noun
from ..login import Identity
from ..model import Finding, encode_pairs
from ..session import Param, ToolResult
from .crawl import dangerous

NAME = "params"
HELP = "Find hidden parameters, headers and cookies an endpoint reacts to"
WHERE = ("query", "form", "json", "header", "cookie")
PARAMS = (
    Param("url", "Endpoint to test (existing query parameters are kept)", required=True),
    Param("method", "HTTP method; POST and PUT need state_changing allowed", kind="choice", default="GET",
          choices=("GET", "POST", "PUT")),
    Param("body_format", "Where the names go", kind="choice", default="query", choices=WHERE),
    Param("body", "Base request body the names are added to", kind="text"),
    Param("wordlist", "Own list of names, one per line (replaces the built-in list)", kind="text", file=True),
    Param("names", "Which built-in names: all, only the likely ones (a short look), or the rest of them", kind="choice", default="all",
          choices=("all", "likely", "rest")),
    Param("max_requests", "Hard cap on requests", kind="int", default=400),
    Param("other_ids", "Ids of your other test account, tried in names such as user_id (needs --identity)", kind="list"),
    Param("whose", "Try names such as user_id with an id of the other account", kind="bool", default=True),
)

LIKELY = 60                      # of the built-in names, which are sorted by how often they are met
GROUP = {"query": 90, "form": 100, "json": 100, "header": 30, "cookie": 40}        # names per request
CHARS = {"query": 2000, "form": 6000, "json": 6000, "header": 3000, "cookie": 2500}
MAX_WORDS = 20_000
MAX_PAGE_WORDS = 800
TOO_LONG = (413, 414, 431)

# Never mined as headers: they frame or negotiate the message itself, or carry the tester's session.
_FIXED_HEADERS = frozenset("""
accept accept-charset accept-encoding accept-language authorization connection content-encoding content-length
content-type cookie expect host if-match if-modified-since if-none-match if-range if-unmodified-since keep-alive
proxy-authorization proxy-connection range te trailer transfer-encoding upgrade user-agent via
""".split())
_VOLATILE_HEADERS = re.compile(r"age|date|expires|etag|last-modified|retry-after|via|server-timing|content-length|"
                               r"connection|keep-alive|transfer-encoding|nel|report-to|(x-)?cache.*|cf-.*|x-amz.*|"
                               r"x-request.*|x-served.*|x-timer|x-runtime|(x-)?ratelimit.*|x-rate.*")
_ACTIONS = frozenset("""
logout logoff signout delete del remove destroy drop truncate purge flush reset wipe erase clear uninstall reinstall
shutdown reboot restart kill unsubscribe cancel disable deactivate revoke
""".split())
# "method", "_method", "add-to-cart": some applications act on them in a plain GET. "include_deleted" only shows more.
_switches = lambda name: "deleted" not in name.lower() and dangerous(f"/?{quote(name)}=x1")  # noqa: E731
_SWITCH = re.compile(r"(?:^|_)(?:is|has|show|with|include|no|enable|debug|dbg|test|testing|trace|verbose|admin|dev|internal|"
                     r"preview|beta|staging|sandbox|draft|profile|profiler|profiling|explain|raw|full|pretty|nocache|"
                     r"mobile|print|expand|all|embed|feature|flag|bypass|source|diagnostics?|demo|mock|hidden)(?:_|$)")
_NUMBER = re.compile(r"(?:^|_)(?:page|limit|offset|size|count|per|skip|take|start|rows|depth|level|version|v)(?:_|$)")
_WHO = ("user", "account", "customer", "member", "owner", "uid", "profile", "person", "employee", "patient", "student", "sub", "subscriber")
_GROUP = ("tenant", "org", "organization", "organisation", "company", "workspace", "team")
_WHOSE = ("user_id", "userId", "uid", "user", "account_id", "accountId", "account", "customer_id", "customerId", "owner_id", "ownerId",
          "member_id", "profile_id", "tenant_id", "tenantId", "org_id", "orgId", "organization_id", "company_id", "workspace_id", "team_id")
_WHOSE_HEADERS = ("X-User-Id", "X-User", "X-Account-Id", "X-Customer-Id", "X-Tenant-Id", "X-Org-Id", "X-Organization-Id", "X-Workspace-Id")
OVERRIDE_REQUESTS = 40
_DEBUG = re.compile(r"(?:^|_)(?:x?debug(?:ger|ging)?|dbg|trace|verbose|profil(?:e|er|ing)|explain|diagnostics?|stack"
                    r"|stacktrace)(?:_|$)")
# A firewall that dislikes the word "cmd" makes any page "react" to it.
_BLOCK_PAGE = re.compile(r"captcha|verify (?:that )?you are (?:a )?human|(?:request|access|you)(?: \w{1,12}){0,3} (?:blocked|denied)|"
                         r"web application firewall|attention required|security (?:rule|check|policy)|incident id|support id", re.I)
_LINK_NAME = re.compile(r"[?&]([A-Za-z_][\w.\[\]-]{0,40})=")
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,80}")
_OTHER_NAME = re.compile(r"[^\s\x00-\x1f\x7f=;,&?#\"<>\\]{1,80}")

_FOLLOW_UP = {
    "debug-toggle": "compare the switched page with the normal one for internal data or extra functions",
    "server-side-request": "run the SSRF checks on it (out-of-band server)",
    "redirect": "run the open-redirect check on it",
    "file-path": "run the path-traversal and file-inclusion checks on it",
    "template": "run the template-injection checks on it",
    "sql-filter": "run the SQL/NoSQL injection checks on it",
    "object-reference": "test object access with two of your own accounts (IDOR)",
    "mass-assignment": "check whether your own account may set this field at all",
    "secret-in-url": "check how the endpoint validates this credential-like value",
}


class _Halt(Exception):
    """End this run early and keep what was found (our own limit, not the operator's stop)."""


class _TooLong(Exception):
    pass


class _NoAnswer(Exception):
    pass


def fresh_value() -> str:
    return random.choice("ghjkmnpqrstvwxyz") + "".join(random.choices(string.ascii_lowercase + string.digits, k=9))


def _unique(value) -> bool:
    """A random value of ours, in contrast to a typed one such as 1 or true."""
    return isinstance(value, str) and len(value) >= 8


def _shown(value) -> str:
    return "random" if _unique(value) else str(value).lower()


def _fresh_name() -> str:
    return "zq" + "".join(random.choices(string.ascii_lowercase, k=5))


def _twin(name: str) -> str:
    """Random name with the shape of ``name`` (letters for letters, digits for digits), never a short real one."""
    swap = {**{c: string.ascii_lowercase for c in string.ascii_lowercase},
            **{c: string.ascii_uppercase for c in string.ascii_uppercase}, **{c: string.digits for c in string.digits}}
    out = "".join(random.choice(swap[c]) if c in swap else c for c in name)
    return out if sum(c in swap for c in out) >= 5 else out + "".join(random.choices(string.ascii_lowercase, k=5))


def _snake(name: str) -> str:
    return (variants(name, styles=("snake",)) or [name.lower()])[0]


# ── building requests ────────────────────────────────────────────────────────

def with_params(req: Req, where: str, pairs) -> Req:
    """``req`` with extra ``(name, value)`` pairs in the given place."""
    pairs = list(pairs)
    if where == "query":
        u = urlsplit(req.url)
        query = "&".join(x for x in (u.query, encode_pairs((k, str(v)) for k, v in pairs)) if x)
        return req.with_(url=urlunsplit((u.scheme, u.netloc, u.path, query, "")))
    if where == "form":
        out = req.with_(body="&".join(x for x in (req.body, encode_pairs((k, str(v)) for k, v in pairs)) if x))
        return out if req.content_type else out.with_header("Content-Type", "application/x-www-form-urlencoded")
    if where == "json":
        try:
            doc = json.loads(req.body or "{}")
        except (ValueError, RecursionError):
            doc = None
        if not isinstance(doc, dict):
            raise ValueError("body must be a JSON object to add keys to")
        out = req.with_(body=json.dumps({**doc, **dict(pairs)}, ensure_ascii=False))
        return out if req.content_type else out.with_header("Content-Type", "application/json")
    if where == "header":
        for k, v in pairs:
            req = req.with_header(k, str(v))
        return req
    cookies = [c for c in (req.header("cookie"), *(f"{k}={v}" for k, v in pairs)) if c]
    return req.with_header("Cookie", "; ".join(cookies)) if cookies else req


def _present(session, req: Req, where: str) -> set:
    """Names the base request already carries in this place."""
    if where == "header":
        return set(_FIXED_HEADERS) | {k.lower() for k, _ in (*req.headers, *session.client.headers)}
    if where == "json":
        return set(json.loads(req.body or "{}"))
    if where == "cookie":
        return {c.split("=", 1)[0].strip() for c in req.header("cookie").split(";")}
    return {k for k, _ in parse_qsl(urlsplit(req.url).query if where == "query" else req.body, keep_blank_values=True)}


# ── comparing answers ────────────────────────────────────────────────────────

@dataclass
class _Probe:
    resp: Resp
    pairs: list          # the names under test
    pads: list           # random fillers
    values: list         # every unique random value that was sent, lower case

    def __post_init__(self):
        self.haystack = (self.resp.body + "\n" + "\n".join(self.resp.headers.values())).lower()

    @property
    def names(self) -> list:
        return [n for n, _ in (*self.pairs, *self.pads)]


class _Control:
    """What the endpoint does with parameters it does not know. Grows with every harmless request that
    turned out different, so pages with random or alternating content stop looking interesting."""

    def __init__(self):
        self.statuses, self.types, self.headers, self.places = set(), set(), set(), set()
        self.stable, self.seen, self.counts = None, set(), set()
        self.surprises = 0           # samples that brought lines never seen before
        self.echo = 0                # how often a random value comes back anyway
        self.echo_names = False

    def _body(self, p: _Probe) -> list:
        """Stable-form lines without those that only repeat what was sent."""
        text = p.resp.body[:MAX_COMPARE]
        if p.resp.is_json:
            try:                     # one line per key, however the server formats it
                text = json.dumps(json.loads(p.resp.body), indent=0, ensure_ascii=False)
            except (ValueError, RecursionError):
                pass
        sent = [v for v in p.values if v in p.haystack]
        lines = [ln for ln in _lines(normalise(text)) if not sent or not any(v in ln.lower() for v in sent)]
        if self.echo_names:
            word = re.compile(r"(?<!\w)(?:" + "|".join(re.escape(n) for n in p.names) + r")(?!\w)", re.I)
            lines = [ln for ln in lines if ln in self.seen or not word.search(ln)]
        return lines

    def _place(self, p: _Probe) -> str:
        loc = p.resp.header("location")
        sent = [v for v in p.values if v in loc.lower()]
        if sent or (self.echo_names and any(n in loc for n in p.names)):
            loc = loc.split("?")[0]
        for v in sent:
            loc = re.sub(re.escape(v), "{value}", loc, flags=re.I)
        return normalise(loc)

    def _usual_place(self, place: str) -> bool:
        """Whether harmless requests were sent there. A part that is new in every answer (a one-time code) does not count."""
        def parts(text):
            u = urlsplit(text)
            return {("host", 0): u.netloc, **{("path", i): v for i, v in enumerate(u.path.split("/"))},
                    **{("query", k): v for k, v in parse_qsl(u.query, keep_blank_values=True)}}
        new = parts(place)
        known = [p for p in map(parts, self.places) if p.keys() == new.keys()]
        moving = {k for k in new if len(seen := {p[k] for p in known}) > 1 and (k[0] == "query" or min(map(len, seen)) >= 12)}
        return any(all(k in moving or p[k] == new[k] for k in new) for p in known)

    @staticmethod
    def _headers(p: _Probe) -> set:
        return {h for h in p.resp.headers if not _VOLATILE_HEADERS.fullmatch(h)}

    def learn(self, p: _Probe) -> None:
        low = p.haystack
        self.echo = max([self.echo, *(low.count(v) for v in p.values)])
        self.echo_names |= any(re.search(rf"(?<!\w){re.escape(n.lower())}(?!\w)", low) for n, _ in p.pads)
        lines = self._body(p)
        if self.stable is not None and set(lines) - self.seen:
            self.surprises += 1
        self.stable = set(lines) if self.stable is None else self.stable & set(lines)
        self.seen |= set(lines)
        self.counts.add(len(lines))
        self.statuses.add(p.resp.status)
        self.types.add(p.resp.content_type)
        self.headers |= self._headers(p)
        self.places.add(self._place(p))

    def learn_noise(self, p: _Probe) -> None:
        if p.resp.status in self.statuses:
            lines = self._body(p)
            self.surprises += bool(set(lines) - self.seen)
            self.stable &= set(lines)
            self.seen |= set(lines)
            self.counts.add(len(lines))

    def echoes(self, p: _Probe, value) -> bool:
        """``value`` comes back more often than a random parameter's value does."""
        return _unique(value) and p.haystack.count(value.lower()) > self.echo

    def changes(self, p: _Probe) -> dict:
        """{kind: detail} of everything a harmless request never showed."""
        r, out = p.resp, {}
        if r.status not in self.statuses:
            out["status"] = f"{'/'.join(map(str, sorted(self.statuses)))} -> {r.status}"
        place = self._place(p)
        if not self._usual_place(place):
            out["location"] = redact(f"redirect target {place or '(none)'}")[:200]
        if r.content_type not in self.types:
            out["content_type"] = f"{'/'.join(sorted(self.types))} -> {r.content_type}"
        extra = sorted(self._headers(p) - self.headers)
        if extra:
            out["header"] = "new response header " + ", ".join(extra[:5])
        lines = self._body(p)
        have, random_page = set(lines), self.surprises >= 2
        new = [] if random_page else [ln for ln in lines if ln not in self.seen]
        missing = self.stable - have
        recount = not self.echo_names and len(lines) not in self.counts and (not random_page or len(self.counts) == 1)
        if new or missing or recount:
            out["content"] = f"{len(new)} new and {len(missing)} missing lines" + (
                f", {len(lines)} lines instead of {min(self.counts)}" if recount else "") + (
                f"; new: {redact(new[0])[:120]}" if new else "")
        return out


# ── the miner ────────────────────────────────────────────────────────────────

class _Miner:
    def __init__(self, session, req: Req, where: str, limit: int):
        self.session, self.where, self.limit = session, where, limit
        if where == "cookie" and not req.header("cookie"):   # ours would replace the session cookie
            mine_ = next((v for k, v in session.client.headers if k.lower() == "cookie"), None)
            req = req.with_header("Cookie", mine_) if mine_ else req
        self.req = with_params(req, where, []) if where in ("form", "json") else req     # sets the content type
        self.sent = 0
        self.size, self.chars = GROUP[where], CHARS[where]
        if where == "query":
            self.chars = max(self.chars - len(req.url), 200)
        self.strict = False
        self.control = _Control()
        self.found: dict = {}
        self.notes: list = []
        self.stopped = ""
        self.left: list = []         # names not tested when the operator stopped the run

    def _fetch(self, req: Req, unique=()) -> tuple:
        """Two tries on a dropped connection or a 429."""
        busted = list(unique)
        if self.where in ("header", "cookie"):
            busted.append(fresh_value())
            req = with_params(req, "query", [("rvncb", busted[-1])])
        for _ in range(2):
            if self.sent >= self.limit:
                raise _Halt(f"request limit reached ({self.limit})")
            self.sent += 1
            resp = self.session.send(req)
            if resp.blocked:
                raise _Halt(resp.error or "request refused")
            if resp.ok and resp.status != 429:
                return resp, busted
        if resp.status == 429:
            raise _Halt("the target is rate limiting (429)")
        raise _NoAnswer(resp.error)

    def probe(self, pairs, size: int = 0) -> _Probe:
        pads = [(_fresh_name(), fresh_value()) for _ in range((size or self.size) - len(pairs))]
        sent = [v for _, v in (*pairs, *pads) if _unique(v)]
        resp, unique = self._fetch(with_params(self.req, self.where, [*pairs, *pads]), sent)
        return _Probe(resp, list(pairs), pads, unique)

    def calibrate(self, first: bool = True, seen: Optional[Resp] = None) -> None:
        """``seen``: an answer to the unchanged request that the caller has already."""
        full = None
        if first:
            plain = [_Probe(seen, [], [], [])] if seen else []
            plain += [_Probe(r, [], [], u) for r, u in (self._fetch(self.req) for _ in range(2 - len(plain)))]
            one, ref = self.probe([], 1), _Control()
            for p in plain:
                ref.learn(p)
            diff = ref.changes(one)
            kept = len(ref.stable & set(ref._body(one))) / max(len(ref.stable), 1)
            self.strict = bool({"status", "content_type"} & set(diff)) or (
                bool(ref.stable) and kept < 0.5 and not any(v in one.haystack for v in one.values))
            self.size = 1 if self.strict else self.size
            full = one if self.size == 1 else None
            while self.size > 1:
                try:
                    full = self.probe([])
                    if full.resp.status == one.resp.status:
                        break
                except _NoAnswer:
                    pass
                self.size, self.chars, full = self.size // 3 or 1, max(self.chars // 3, 200), None
        self.control = _Control()
        for p in filter(None, [full]):
            self.control.learn(p)
        for _ in range(2 if full else 3):
            self.control.learn(self.probe([]))

    def _twins(self, pairs):
        """Harmless counterpart of ``pairs``. Differences it shows are learned as normal behaviour; a new status
        is returned instead (the endpoint objects to the shape of the name, not to the name)."""
        p = self.probe([(_twin(n), fresh_value() if _unique(v) else v) for n, v in pairs])
        if p.resp.status not in self.control.statuses:
            if p.resp.status in TOO_LONG and len(pairs) > 1:
                raise _TooLong
            if self.probe([]).resp.status not in self.control.statuses:
                raise _Halt(f"the target now answers {p.resp.status} to harmless requests too")
            return p.resp.status
        if self.control.changes(p) or any(self.control.echoes(p, v) for _, v in p.pairs):
            self.control.learn(p)
        return None

    def explore(self, names, value_of, top: bool = True, implied: bool = False) -> bool:
        """Find the names in this group that matter. ``implied``: the change is known to come from this half."""
        if implied and len(names) == 1:
            self.verify(names, value_of)
            return True
        if not implied:
            p = self.probe([(n, value_of(n)) for n in names])
            hits = [n for n, v in p.pairs if self.control.echoes(p, v)]
            if hits:
                self.verify(hits, value_of)
            if not self.control.changes(p):
                return False
            if hits:                                  # may have caused the change and hidden the others
                rest = [n for n in names if n not in hits]
                if rest:
                    self.explore(rest, value_of, top)
                return True
            if len(names) == 1:
                self.verify(names, value_of, p)
                return True
            if top:
                self._twins(p.pairs)
                if not self.control.changes(p):
                    return False
        half = len(names) // 2
        left = self.explore(names[:half], value_of, False)
        self.explore(names[half:], value_of, False, implied=not left)
        return True

    def verify(self, names, value_of, seen: _Probe = None) -> None:
        """Real names and random twins in turn, always with fresh values: record what every real request showed."""
        def real():
            return self.probe([(n, value_of(n)) for n in names])

        def shared():                # judged again after every twin, because twins teach the control
            return {k: d for k, d in self.control.changes(b).items()
                    if all(k in self.control.changes(p) for p in proof)}
        a = real()
        refused = self._twins(a.pairs)
        b = real()
        proof = [a]
        common = shared()
        if common and len(names) == 1:
            refused = self._twins(a.pairs) or refused
            common = shared()
            if set(common) == {"content"}:            # the one sign an alternating page can fake
                proof.append(real())
                refused = self._twins(a.pairs) or refused
                common = shared()
        second = dict(b.pairs)
        echoed = [n for n, v in a.pairs if self.control.echoes(a, v) and self.control.echoes(b, second[n])]
        if refused and refused == b.resp.status:
            return
        if common and len(names) > 1 and len(echoed) <= 8:    # which of them also changes the page?
            for n in echoed:
                self.verify([n], value_of)
            return
        if len(names) == 1 and (common or echoed):
            self._record(names[0], b, common, bool(echoed))
        else:
            for n in echoed:
                self._record(n, b, {}, True)
        if not common and not echoed:
            for p in (seen, *proof, b):
                if p is not None and self.control.changes(p):
                    self.control.learn_noise(p)

    def _record(self, name: str, p: _Probe, changes: dict, echoed: bool) -> None:
        value = dict(p.pairs)[name]
        req = with_params(self.req, self.where, [(name, value)])
        row = self.found.setdefault(name, {
            "name": name, "where": self.where, "reasons": [], "reflected_in": [], "status": p.resp.status,
            "value": _shown(value), "confidence": "confirmed"})
        if changes and not any(r["kind"] != "reflected" for r in row["reasons"]):
            row["value"], row["status"], row["_req"], row["_resp"] = _shown(value), p.resp.status, req, p.resp
        row.setdefault("_req", req), row.setdefault("_resp", p.resp)
        if echoed:
            found = find_reflections({"probe": value}, p.resp.body, p.resp.headers, p.resp.content_type or None)
            row["reflected_in"] = list(dict.fromkeys(h.context_label for h in found.hits))[:5]
            changes = {"reflected": "value comes back in " + (", ".join(row["reflected_in"]) or "the response"), **changes}
        have = {r["kind"] for r in row["reasons"]}
        row["reasons"] += [{"kind": k, "detail": d} for k, d in changes.items() if k not in have]
        row["classes"] = classify_param(SeenParam(name, self.where))
        first = row["_resp"]
        row["blocked"] = not row["reflected_in"] and first.status not in self.control.statuses and first.status in (403, 406, 501) \
            or bool(any(r["kind"] in ("content", "status") for r in row["reasons"]) and not row["reflected_in"]
                    and _BLOCK_PAGE.search(first.body[:20_000]) and not any(_BLOCK_PAGE.search(ln) for ln in self.control.seen))
        row["confidence"] = "tentative" if row["blocked"] else "confirmed"
        row["follow_up"] = "probably a firewall or filter that refuses the word, not a parameter: compare the two answers by hand" \
            if row["blocked"] else _follow_up(row)
        row["example"] = row["_req"].to_curl()
        self.session.log(f"{self.where} parameter {name}: {', '.join(r['kind'] for r in row['reasons'])}")

    def run(self, names, value_of) -> list:
        """Work through ``names`` in groups. Returns the names that could not be tested."""
        queue, lost = deque(names), []
        group: list = []
        try:
            while queue:
                group, used = [], 0
                while queue and len(group) < self.size:
                    cost = len(quote(queue[0])) + 13
                    # every free slot will hold a 20-character filler
                    if group and used + cost + 20 * (self.size - len(group) - 1) > self.chars:
                        break
                    used += cost
                    group.append(queue.popleft())
                try:
                    self.explore(group, value_of)
                except _TooLong:
                    queue.extendleft(reversed(group))
                    group = []
                    self.size, self.chars = self.size // 2 or 1, max(self.chars * 2 // 3, 200)
                    self.calibrate(first=False)
                except _NoAnswer:
                    self.probe([])                    # a second silence ends the run
                    lost += group
                    self.notes.append(f"no answer to a group of {len(group)} names, not split further: "
                                      + ", ".join(group[:8]))
                group = []
        except (_Halt, _NoAnswer) as exc:
            self.stopped = str(exc) or "the target stopped answering"
            lost += [*group, *queue]
        except StopScan:
            self.left = [*lost, *group, *queue]
            raise
        return lost


def _follow_up(row: dict) -> str:
    kinds = {r["kind"] for r in row["reasons"]}
    todo = []
    if any(c.startswith("response-header (location") for c in row["reflected_in"]):
        todo.append("run the open-redirect check on it")
    elif "reflected" in kinds:
        todo.append("run the XSS checks on it (" + (row["reflected_in"][0] if row["reflected_in"] else "reflected") + ")")
    if row["status"] >= 500:
        todo.append("run the injection checks on it: an unexpected value causes a server error")
    todo += [_FOLLOW_UP[c] for c in row["classes"] if c in _FOLLOW_UP]
    return "; ".join(list(dict.fromkeys(todo))[:3]) or "add it to the request and scan that request"


def mine(session, req: Req, words, where: str = "query", max_requests: int = 400, seen: Optional[Resp] = None) -> dict:
    """Test ``words`` as parameter names of ``req``. Reusable core of the tool. ``seen``: an answer to ``req`` itself, if there is one.

    Returns a dict: ``params`` (one row per confirmed name; the private keys ``_req``/``_resp`` hold the proof),
    ``baseline_status``, ``strict``, ``group``, ``tested``, ``untested``, ``requests``, ``stopped``, ``notes``.
    ``StopScan`` is not caught. Raises ``ValueError`` for a request that may change data without permission.
    """
    if where not in WHERE:
        raise ValueError("where must be one of " + ", ".join(WHERE))
    if req.state_changing and not session.allows_risk("state_changing"):
        raise ValueError(f"{req.method} may change data: allow state_changing")
    limit = min(int(max_requests), session.client.remaining)   # partial results instead of a StopScan
    if limit < 1:
        raise ValueError("max_requests must be positive")
    m = _Miner(session, req, where, limit)
    valid = _HEADER_NAME if where == "header" else _OTHER_NAME
    known, names, actions = _present(session, m.req, where), [], 0
    may_act = session.allows_risk("state_changing")
    for w in words:
        w = str(w).strip()
        key = w.lower() if where == "header" else w
        if not valid.fullmatch(w) or key in known:
            continue
        known.add(key)
        if not may_act and (_ACTIONS & set(_snake(w).split("_")) or (overrides(w) if where == "header" else _switches(w))):
            actions += 1
            continue
        names.append(w)
        if len(names) >= MAX_WORDS:
            break
    if actions:
        m.notes.append(f"{actions} names that read like an action were left out (allow state_changing to test them)")
    lost = m.left = names

    def summary() -> dict:
        return {"params": list(m.found.values()), "where": where, "baseline_status": sorted(m.control.statuses), "strict": m.strict,
                "group": m.size, "tested": len(names) - len(lost), "untested": len(lost), "requests": m.sent,
                "stopped": m.stopped, "notes": m.notes}

    def so_far() -> ToolResult:
        nonlocal lost
        lost, m.stopped = m.left, "by the operator or the request budget"
        return _result(req.url, req.method, summary())
    session.partial = so_far
    try:
        m.calibrate(seen=seen)
    except (_Halt, _NoAnswer) as exc:
        m.stopped = str(exc) or "the target does not answer"
    else:
        lost = m.left = m.run(names, lambda n: fresh_value())
        switches = [n for n in names if _SWITCH.search(_snake(n))]
        is_switch = set(switches)
        numbers = [n for n in names if _NUMBER.search(_snake(n)) and n not in is_switch]
        true = "true" if where != "json" else True
        for subset, value, told in (((*switches, *numbers), lambda n: 1 if n in is_switch else 2, "1 and 2"), (switches, lambda n: true, "true")):
            todo = [n for n in subset if all(r["kind"] == "reflected" for r in m.found.get(n, {"reasons": []})["reasons"])]
            if todo and not m.stopped and m.run(todo, value):
                m.notes.append(f"typed values ({told}) were not tried on every name")
    return summary()


# ── word sources ─────────────────────────────────────────────────────────────

def page_words(resp: Resp, url: str = "") -> list:
    """Names the page itself uses: link queries and form fields first, then JSON keys and script identifiers."""
    text = html.unescape(resp.body[:1_000_000])
    out = []
    for m in _LINK_NAME.finditer(text):
        out.append(m.group(1))
        if len(out) >= 2000:
            break
    sources = []
    if resp.is_json:
        sources.append(WordSource("json", resp.body, url))
    elif resp.is_html:
        sources.append(WordSource("html", resp.body, url))
        low, at = resp.body.lower(), 0
        for _ in range(50):
            at = low.find("<script", at)
            end = low.find("</script", at) if at >= 0 else -1
            if end < 0:
                break
            sources.append(WordSource("js", resp.body[at + 7:end], url))
            at = end
    elif "javascript" in resp.content_type:
        sources.append(WordSource("js", resp.body, url))
    stats = [s for s in collect_words(sources).entries.values()
             if s.kinds & {"param", "form_field", "json_key", "js_ident"}]
    stats.sort(key=lambda s: (0 if s.kinds & {"param", "form_field"} else 1 if "json_key" in s.kinds else 2,
                              -s.count, s.word))
    return list(dict.fromkeys([*out, *(s.word for s in stats)]))[:MAX_PAGE_WORDS]


def candidate_words(where: str, page=(), custom: str = "", names: str = "all") -> list:
    """Page names, then the operator's or the built-in list, then style variants of names with several parts. ``names``: which
    part of the built-in list, ``likely`` or ``rest`` (that one without the names of the page)."""
    from .. import wordlists
    if custom.strip():
        base = [w for w in (ln.strip() for ln in custom.splitlines()) if w and not w.startswith("#")]
    else:
        base = list(wordlists.headers() if where == "header" else wordlists.params())
        if names != "all":
            likely = {*base[:LIKELY], *(w for w in base if _SWITCH.search(_snake(w)))}
            base, page = ([w for w in base if w in likely], page) if names == "likely" else ([w for w in base if w not in likely], ())
    if where == "header":
        return list(dict.fromkeys(base))                     # case-insensitive, no styles
    words = [*page, *base]
    styled = [v for w in words if "_" in (s := _snake(w)) and s.count("_") < 4
              for v in variants(w, styles=("snake", "camel", "kebab"))]
    return list(dict.fromkeys([*words, *styled]))[:MAX_WORDS]


# ── names that say whose data is wanted ──────────────────────────────────────

def override(session, req: Req, where: str, words=(), other_ids=(), limit: int = OVERRIDE_REQUESTS) -> dict:
    """Does a hidden ``user_id``-like name make ``req`` answer account A with the other account's data?

    Returns ``{"rows": [...], "findings": [...], "requests": n, "notes": [...]}``."""
    from .authz import ANON, OWNER, _claims, _common, _trivial, id_kind, look, private_kinds, random_id, strip_credentials
    out = {"rows": [], "findings": [], "requests": 0, "notes": []}
    if req.method != "GET" or where not in ("query", "header"):
        return out
    label = next(iter(session.identities), "")
    if not label:
        out["notes"].append("names such as user_id were not tried with an id of another account: give one with --identity")
        return out
    who = session.identities[label]
    who = who if isinstance(who, Identity) else Identity(who)

    def ask(names=(), value="", sender=OWNER):
        if out["requests"] >= min(limit, OVERRIDE_REQUESTS) or session.client.remaining < 1:
            raise _Halt
        out["requests"] += 1
        # A token of account A in the address (?token=, ?csrf_token=) must not travel with B's session, nor anonymously.
        made = with_params(req if sender == OWNER else strip_credentials(req), where, [(n, value) for n in names])
        if where == "header":                            # no shared cache may keep such a page
            made = with_params(made, "query", [("rvncb", fresh_value())])
        return look(who.send(session.client, made) if sender == label else session.send(made, identity=sender == OWNER)), made

    present = _present(session, req, where)
    names = [n for n in dict.fromkeys([*(_WHOSE_HEADERS if where == "header" else _WHOSE),
                                       *(w for w in words if noun(w) in _WHO + _GROUP and re.search(r"(?i)id$", w))])
             if (n.lower() if where == "header" else n) not in present][:60]
    try:
        theirs = _common(ask(sender=label)[0], ask(sender=label)[0])
        mine = ask()[0]
        seen = set(mine.leaves) | set(ask()[0].leaves)
        for who_, view in ((OWNER, mine), (label, theirs)):
            if view.ok:
                session.ledger.learn(who_, req, view.resp)
        if theirs.kind != "content" or not mine.ok:
            out["notes"].append(f"names such as user_id were not tried with an id of {label!r}: {urlsplit(req.url).path} gives "
                                + (f"{label!r} no normal answer ({theirs.resp.status})" if mine.ok else f"account A none ({mine.resp.status})"))
            return out
        only = {v for v, keys in theirs.leaves.items() if v not in seen and not all(_trivial(k.split(".")[-1], v) for k in keys)}
        claims, known = sorted(_claims(who.headers_for(req.url).items())), session.ledger.owned_only(label)
        ids = {group: list(dict.fromkeys([*other_ids, *(claims if group is _WHO else ()), *(k.value for k in known if k.noun in group)]))[:3]
               for group in (_WHO, _GROUP)}
        if not only or not any(ids.values()):
            out["notes"].append(f"names such as user_id were not tried: " + (f"no id of {label!r} is known (other_ids)" if only else
                                f"{label!r} gets nothing here that account A does not"))
            return out

        def hits(view, value) -> set:
            return {v for v in only if value not in v and v in view.leaves} if view.kind == "content" else set()

        def split(group, value):
            view, _ = ask(group, value)
            if not hits(view, value):
                if view.ok or len(group) == 1 or mine.resp.status == view.resp.status:
                    return
            elif len(group) == 1:
                prove(group[0], value)
                return
            half = (len(group) + 1) // 2
            split(group[:half], value), split(group[half:], value)

        def prove(name, value):
            control = ask([name], random_id(value))[0]
            view, made = ask([name], value)
            got = hits(view, value) - set(control.leaves)
            if not got or any(r["name"] == name for r in out["rows"]):
                return
            anon = ask([name], value, ANON)[0]
            if got <= set(anon.leaves):
                out["notes"].append(f"{name} selects whose data is shown, but anonymous callers may use it too: looks public")
                return
            private, strong = private_kinds(view, got)
            fields = sorted({k.split(".")[-1] for v in got for k in view.leaves[v] if k})[:6]
            why = (f"{name}=<id of {label!r}> returns {len(got)} value(s) that only {label!r} gets here" + (f" (fields: {', '.join(fields)})" if fields else "")
                   + f"; a random id of the same shape does not (status {control.resp.status})")
            out["rows"].append({"name": name, "where": where, "reasons": [{"kind": "identity", "detail": why}], "reflected_in": [], "status": view.resp.status,
                                "value": f"id of {label}", "confidence": "confirmed", "classes": ["object-reference"], "blocked": False,
                                "follow_up": "compare with the same request without the parameter, then report it", "example": made.to_curl(),
                                "_req": made, "_resp": view.resp})
            out["findings"].append(Finding(
                check_id="params.identity_override", title=f"Hidden parameter '{name}' shows account A the data of another account",
                severity="high" if private else "medium", confidence="confirmed" if private else "firm", url=made.url, method="GET", param=name, point=where,
                request=made, response=view.resp, cwe="CWE-639", evidence=why + f". Private data: {', '.join(private) or 'none recognised'}. Same result when repeated; "
                f"an anonymous caller with the same parameter: status {anon.resp.status}.",
                description="The endpoint takes the account from an unlinked request parameter instead of from the session."
                            + ("" if private else " No private field was recognised: check that this is not a filter on public data."),
                remediation="Take the account from the session on the server. Where an administrator may choose another one, check the role first.",
                references=("https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",),
                steps=[with_params(req, where, [(name, random_id(value))])], detail={"victim": label, "attacker": OWNER, "private": private, "fields": fields}))

        for group, values in ids.items():
            part = [n for n in names if noun(n) in group]
            for value in values:
                if part and not any(r["name"] in part for r in out["rows"]) and id_kind(value):
                    split(part, value)
    except _Halt:
        out["notes"].append("names such as user_id: not every one was tried with an id of another account (request limit)")
    return out


def _findings(result: dict) -> list:
    out = []
    for row in result["params"]:
        why = [r for r in row["reasons"] if r["kind"] != "reflected"]
        if not why or row["blocked"] or not _DEBUG.search(_snake(row["name"])):
            continue
        out.append(Finding(
            check_id="params.debug_switch", title=f"Debug parameter '{row['name']}' changes the response",
            severity="info", confidence="firm", url=row["_req"].url, method=row["_req"].method, param=row["name"],
            point=row["where"], request=row["_req"], response=row["_resp"], cwe="CWE-489",
            evidence=f"{row['name']} ({row['value']}): " + "; ".join(r["detail"] for r in why)
                     + ". Repeated with the same result; a random name of the same shape changes nothing.",
            description="The endpoint reacts to an unlinked debug or trace switch. Whether it exposes anything "
                        "sensitive has to be judged by comparing both pages.",
            remediation="Remove debug switches from production builds or bind them to an authenticated admin role.",
            references=("https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_"
                        "Testing/02-Configuration_and_Deployment_Management_Testing/02-Test_Application_Platform_Configuration",)))
    return out


def run(session, params: dict) -> ToolResult:
    where, method, url = params["body_format"], params["method"], params["url"]
    if where in ("form", "json") and method == "GET":
        raise ValueError(f"body_format {where} needs method POST or PUT")
    if params["max_requests"] < 20:
        raise ValueError("max_requests must be at least 20")
    req = Req(url, method, body=params["body"] or "")
    if method != "GET" and not session.allows_risk("state_changing"):
        return ToolResult(data={"params": [], "stopped": "not run"},
                          lines=[f"Not run: {method} may change data on the target (allow state_changing to test it)."])
    if req.body and where not in ("form", "json"):
        req = req.with_header("Content-Type", "application/json" if req.body.lstrip()[:1] in "{["
                              else "application/x-www-form-urlencoded")
    with_params(req, where, [])                              # refuse an unusable body before any traffic
    first = session.send(req if method == "GET" else Req(url))
    if first.blocked:
        raise ValueError(f"{url}: {first.error}")
    words = candidate_words(where, page_words(first, url) if first.ok else (), params["wordlist"] or "", params.get("names") or "all")
    whose = override(session, req, where, words, params["other_ids"] or (), params["max_requests"] // 3) if params.get("whose", True) \
        else {"rows": [], "findings": [], "requests": 0, "notes": []}
    seen = first if method == "GET" and where == "query" and first.ok and first.status != 429 else None
    try:
        result = mine(session, req, words, where, max(1, params["max_requests"] - 1 - whose["requests"]), seen)
    except StopScan:
        rest = session.partial                               # the other account's ids were tried before: keep what they showed
        session.partial = lambda: _with_override(rest(), whose) if rest else ToolResult(findings=whose["findings"])
        raise
    result["requests"] += 1
    return _with_override(_result(url, method, result), whose)


def _with_override(result: ToolResult, whose: dict) -> ToolResult:
    rows = [{k: v for k, v in row.items() if not k.startswith("_")} for row in whose["rows"]]
    names = {row["name"] for row in rows}
    if isinstance(result.data, dict):
        result.data["params"] = rows + [r for r in result.data.get("params", ()) if r["name"] not in names]
        result.data["requests"] = result.data.get("requests", 0) + whose["requests"]
        result.data["notes"] = [*result.data.get("notes", ()), *whose["notes"]]
    result.findings = [*whose["findings"], *result.findings]
    result.lines = [*(f"{r['name']}: {r['reasons'][0]['detail']}" for r in rows), *result.lines, *("note: " + n for n in whose["notes"])]
    return result


def _result(url: str, method: str, result: dict) -> ToolResult:
    """What ``mine`` found, in the shape a tool returns."""
    where, findings = result["where"], _findings(result)
    real = [row for row in result["params"] if not row["blocked"]]
    urls = [row["_req"].url for row in real if where == "query" and method == "GET"][:50]
    rows = [{k: v for k, v in row.items() if not k.startswith("_")} for row in result["params"]]
    data = {"url": url, "method": method, **result, "params": rows}
    lines = [f"{len(real)} {where} names found, {result['tested']} tested in {result['requests']} requests"]
    for row in sorted(rows, key=lambda row: row["blocked"]):
        lines.append(("refused word: " if row["blocked"] else "") + f"{row['name']} (value: {row['value']}): "
                     + "; ".join(r["detail"] for r in row["reasons"]))
        lines.append(f"    next: {row['follow_up']}")
        lines.append(f"    check by hand, then again with a made-up name: {row['example']}")
    if result["baseline_status"] and not all(200 <= s < 300 for s in result["baseline_status"]):
        lines.append(f"note: harmless requests are answered with {result['baseline_status']}; check the base request")
    if result["strict"]:
        lines.append("note: the endpoint rejects unknown parameters, so names were tested one by one")
    if result["stopped"]:
        lines.append(f"stopped early: {result['stopped']}; {result['untested']} names not tested")
    lines += ["note: " + n for n in result["notes"]]
    return ToolResult(data=data, lines=lines, findings=findings, urls=urls)
