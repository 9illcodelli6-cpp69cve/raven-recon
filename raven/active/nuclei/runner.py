"""Runs loaded templates against one or more base URLs through a RAVEN session.

Requests go through ``session.client`` only (scope, budget, rate). Identical GET requests of different
templates are sent once. Redirects are followed here, hop by hop and only inside the scope. A match is
reported only if a random sibling path of the matched URL does not match as well.
"""
from __future__ import annotations

import http.client
import json
import re
import secrets
import time
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import quote, urljoin, urlsplit

from ...reqlab.variables import _compile_json_expression
from ...security.redaction import redact
from ..http import Req, Resp
from ..model import Finding
from ..session import Session
from .dsl import DslError, render, text_of
from .loader import READ_METHODS, Block, Extractor, Matcher, Spec, Template

MAX_REQUESTS = 200             # per template and target
MAX_CACHE = 30_000_000         # characters of cached pages
MAX_FAILURES = 8               # unanswered requests in a row before a target is given up
MAX_PENDING = 500              # matches waiting for an out-of-band interaction
OOB_WAIT = 10.0

_REFLECTED = re.compile(r"(?:^|[\n,])\s*([!#$%&'*+.^_`|~0-9A-Za-z-]{1,200})=([^;,\r\n]{0,4000})")


class Exhausted(Exception):
    """Request budget used up or the operator stopped: finish with what there is."""


class TargetDown(Exception):
    """The target stopped answering."""


@dataclass
class Hit:
    names: list
    extracted: dict
    weak: bool                       # only a status code spoke for it


@dataclass
class Target:
    """Variables nuclei derives from the input URL. Query and fragment are dropped."""

    url: str

    def __post_init__(self):
        u = urlsplit(self.url)
        if u.scheme not in ("http", "https") or not u.hostname:
            raise ValueError(f"not an http(s) URL: {self.url}")
        self.root = f"{u.scheme}://{u.netloc}"
        self.path = u.path.rstrip("/")
        self.names = (u.netloc.lower(), u.hostname.lower())
        self.env = {"BaseURL": self.root + self.path, "RootURL": self.root, "Hostname": u.netloc, "Host": u.hostname,
                    "FQDN": u.hostname, "Port": str(u.port or (443 if u.scheme == "https" else 80)),
                    "Path": self.path, "File": self.path.rsplit("/", 1)[-1], "Scheme": u.scheme}


def event(resp: Resp) -> dict:
    """Response as the variables matchers use (``status_code``, ``body``, ``all_headers``, ``server`` ...)."""
    named = [("-".join(p.capitalize() for p in k.split("-")), v) for k, v in sorted(resp.headers.items())]
    head = "".join(f"{k}: {v}\r\n" for k, v in named)
    line = f"HTTP/1.1 {resp.status} {http.client.responses.get(resp.status, '')}".rstrip()
    size = len(resp.body.encode("utf-8", "replace"))
    return {**{k.lower().replace("-", "_"): v for k, v in named},
            "status_code": resp.status, "body": resp.body, "all_headers": f"{line}\r\n{head}",
            "header": f"{line}\r\n{head}",
            "response": f"{line}\r\n{head}\r\n{resp.body}", "content_length": size,
            "content_type": resp.header("content-type"), "location": resp.header("location"),
            "duration": resp.elapsed_ms / 1000}


_BUILTIN = frozenset(event(Resp()))


def view(own: dict, past: dict, ev: dict) -> dict:
    """All variables after a response. A response header must not replace one of the template's own."""
    return {**ev, **past, **own, **{k: ev[k] for k in _BUILTIN if k in ev}}


def clean_url(url: str) -> str:
    """Encode what may not appear in a URL and leave everything else as the template wrote it."""
    return "".join(c if "!" <= c <= "~" and c != "\\" else quote(c, safe="") for c in url.strip())


def build(spec: Spec, env: dict, target: Target) -> Req:
    """Render one request. DslError: a value is missing or the request cannot be sent faithfully."""
    if spec.raw:
        head, _, body = render(spec.raw, env).replace("\r\n", "\n").partition("\n\n")
        first, *rows = head.split("\n")
        m = re.fullmatch(r"(\S+)\s+(.*?)(?:\s+HTTP/[\d.]+)?\s*", first)
        if not m:
            raise DslError("bad raw request line")
        method, url = m.group(1), m.group(2)
        headers = []
        for row in filter(str.strip, rows):
            name, colon, value = row.partition(":")
            if not colon:
                raise DslError("bad raw header line")
            headers.append((name.strip(), value.strip()))
        body = body.rstrip("\n")
        if any("multipart/" in v.lower() for k, v in headers if k.lower() == "content-type"):
            body = body.replace("\n", "\r\n") + "\r\n"
        if not re.match(r"https?://", url, re.I):
            base = target.root if "{{Path}}" in spec.raw.split("\n", 1)[0] else target.env["BaseURL"]
            url = base + ("" if url.startswith("/") else "/") + url
    else:
        method, url, body = render(spec.method, env), render(spec.path, env), render(spec.body, env)
        headers = [(render(k, env), render(v, env)) for k, v in spec.headers.items()]
        if url.startswith("/"):
            url = target.env["BaseURL"] + url
    if not re.fullmatch(r"[A-Za-z]{1,20}", method) or method.upper() == "CONNECT":
        raise DslError("unusable request method")
    kept = []
    for name, value in headers:
        low = name.lower()
        if re.search(r"[\r\n\0]", name + value) or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise DslError("header cannot be sent")
        if low == "host":
            if value.lower() not in target.names:
                raise DslError("needs a custom Host header")
        elif low not in ("content-length", "connection", "accept-encoding"):     # the sender reads plain bodies
            kept.append((name, value))
    return Req(clean_url(url), method, tuple(kept), body)


# ── matching ─────────────────────────────────────────────────────────────────

def _part(env: dict, part: str) -> Optional[str]:
    value = env.get(part)
    return None if value is None else text_of(value)


def match_one(m: Matcher, env: dict) -> bool:
    """One matcher. What cannot be evaluated never matches, not even a negative matcher."""
    fold = str.lower if m.fold else str
    checks = []
    if m.kind == "dsl":
        for expr in m.values:
            try:
                value = expr.eval(env)
            except DslError:
                if m.all or m.negative:
                    raise
                value = False
            if not isinstance(value, bool):
                raise DslError("matcher expression is not a condition")
            checks.append(value)
            if value != m.all:
                break
    elif m.kind == "status":
        checks = [env.get(m.part if m.part.startswith("status_code") else "status_code") == v for v in m.values]
    else:
        text = _part(env, m.part)
        if text is None:
            return False
        if m.kind == "size":
            size = len(text.encode("utf-8", "replace"))
            checks = [size == v for v in m.values]
        elif m.kind == "regex":
            for rx in m.values:
                found, complete = rx.search(text)
                if found is None and not complete:
                    return False
                checks.append(found is not None)
        else:                                     # word, binary
            text = fold(text)
            for word in m.values:
                word = fold(render(word, env))
                if not word:
                    return False
                checks.append(word in text)
    return (all if m.all else any)(checks) != m.negative


def extract(e: Extractor, env: dict) -> list:
    out: list = []
    if e.kind == "dsl":
        for expr in e.values:
            try:
                out.append(text_of(expr.eval(env)))
            except DslError:
                pass
        return [v for v in out if v]
    if e.kind == "kval":
        cookies = dict(_REFLECTED.findall(text_of(env.get("set_cookie", ""))))
        cookies = {k.lower().replace("-", "_"): v for k, v in cookies.items()}
        return [text_of(env[k]) if k in env else cookies[k] for k in e.values if k in env or k in cookies]
    text = _part(env, e.part) or ""
    if e.kind == "json":
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            return []
        for path in e.values:
            try:
                found, _ = _compile_json_expression(path)(doc)
            except ValueError:
                continue
            out += [v if isinstance(v, str) else json.dumps(v) for v in found[:50] if v is not None]
        return out
    for rx in e.values:
        out += rx.findall(text, e.group)
    return list(dict.fromkeys(v for v in out if v))


def evaluate(block: Block, env: dict) -> Optional[Hit]:
    """Apply matchers and output extractors. None: nothing to report."""
    matched: list = []
    for m in block.matchers:
        try:
            ok = match_one(m, env)
        except DslError:
            ok = False
        if ok:
            matched.append(m)
        elif block.all_matchers:
            return None
    extracted = {}
    for i, e in enumerate(block.extractors):
        if not e.internal and (matched or not block.matchers):
            values = extract(e, env)
            if values:
                extracted[e.name or f"{e.kind}{i + 1}"] = [redact(v[:200]) for v in values[:10]]
    if not [m for m in matched if not m.internal] and not (extracted and not block.matchers):
        return None
    return Hit([m.name or m.kind for m in matched if not m.internal], extracted,
               bool(matched) and all(m.status_only for m in matched))


# ── running ──────────────────────────────────────────────────────────────────

@dataclass
class RunState:
    """What one template run on one target carries from request to request."""

    env: dict
    cookies: dict = field(default_factory=dict)
    own: dict = field(default_factory=dict)      # env plus the current payloads
    past: dict = field(default_factory=dict)     # variables of earlier responses: body_1, status_code_2 ...
    seen: set = field(default_factory=set)       # GETs this run already used: ask again, the page may have changed
    fresh: bool = False                          # something may have changed on the server: bypass the cache
    sent: int = 0


class Runner:
    def __init__(self, session: Session):
        self.session, self.client = session, session.client
        self.findings: list = []
        self.generic: list = []                  # matches a random path showed as well
        self.skipped: Counter = Counter()        # reason -> templates, decided while running
        self.cache_hits = self.sent = 0
        self._cache: OrderedDict = OrderedDict()
        self._cached_chars = 0
        self._failures = 0
        self._pending: dict = {}                 # OOB token -> [(template, block, env, request, response)]
        self._random = secrets.token_hex(6)

    def new_target(self) -> None:
        self._failures = 0

    # -- traffic ------------------------------------------------------------

    def _send(self, req: Req) -> Resp:
        # Checked here so that a used-up budget ends the run with its results instead of a StopScan.
        if self.client.stop.is_set() or self.client.remaining <= 0:
            raise Exhausted
        self.sent += 1
        resp = self.client.send(req)
        if resp.ok:
            self._failures = 0
        elif not resp.blocked:
            self._failures += 1
            if self._failures >= MAX_FAILURES:
                raise TargetDown
        return resp

    def fetch(self, req: Req, state: RunState) -> tuple:
        """(response, its event), from the cache when another template already asked for the same page."""
        key = (req.method, req.url, tuple(sorted((k.lower(), v) for k, v in req.headers)))
        shared = req.method == "GET" and not req.body and not state.fresh and key not in state.seen
        state.seen.add(key)
        state.fresh = state.fresh or req.method not in READ_METHODS
        if shared and key in self._cache:
            self.cache_hits += 1
            self._cache.move_to_end(key)
            return self._cache[key]
        state.sent += 1
        resp = self._send(req)
        result = (resp, event(resp))
        if shared and resp.ok:
            self._cache[key] = result
            self._cached_chars += len(resp.body)
            while self._cached_chars > MAX_CACHE:
                _, (old, _ev) = self._cache.popitem(last=False)
                self._cached_chars -= len(old.body)
        return result

    def _with_cookies(self, req: Req, state: RunState) -> Req:
        if not state.cookies:
            return req
        # A Cookie header on the request replaces the operator's session cookie, so carry that along.
        own = req.header("cookie") or next((v for k, v in self.client.headers if k.lower() == "cookie"), "")
        names = {p.split("=", 1)[0].strip() for p in own.split(";") if "=" in p}
        extra = [f"{k}={v}" for k, v in state.cookies.items() if k not in names]
        return req.with_header("Cookie", "; ".join([own] * bool(own) + extra)) if extra else req

    def exchange(self, req: Req, block: Block, state: RunState) -> tuple:
        """Send ``req`` and follow redirects if the template asks for it: (last request, response, event)."""
        for hop in range(block.redirects + 1):
            actual = self._with_cookies(req, state) if block.cookies else req
            resp, ev = self.fetch(actual, state)
            if block.cookies:
                state.cookies.update(list(_REFLECTED.findall("\n".join(resp.header_all("set-cookie"))))[:20])
            where = resp.header("location")
            if hop == block.redirects or resp.status not in (301, 302, 303, 307, 308) or not where:
                break
            try:
                url = clean_url(urljoin(req.url, where)).split("#")[0]
                same = urlsplit(url).netloc.lower() == urlsplit(req.url).netloc.lower()
            except ValueError:
                break
            if not self.client.allows(url) or (block.same_host and not same) or state.sent >= MAX_REQUESTS:
                break
            keep = resp.status in (307, 308)
            req = Req(url, req.method if keep or req.method == "HEAD" else "GET",
                      req.headers if same else (), req.body if keep and same else "")
            if not same:
                state.cookies.clear()
        return actual, resp, ev

    # -- one template on one target -----------------------------------------

    def run(self, t: Template, target: Target) -> Optional[Finding]:
        """The template's first match on ``target``, if any. Also appended to ``findings``."""
        state = RunState({**target.env, "randstr": secrets.token_hex(6)})
        handle = self.session.oob.new(label=t.id) if t.uses_oob else None
        if handle:
            state.env["interactsh-url"] = handle.host
        elif t.uses_oob:
            raise DslError("needs an out-of-band server")
        for name in {n for s in self._texts(t) for n in re.findall(r"\b(?:randstr|interactsh-url)_\d+", s)}:
            state.env[name] = secrets.token_hex(6) if name.startswith("randstr") else handle.host
        for name, value in t.variables.items():
            state.env[name] = render(value, state.env)
        answered, problem = False, None
        for block in t.blocks:
            for payloads in block.combinations():
                own, past, last = dict(state.env), {}, None
                state.own, state.past = own, past
                for name, value in payloads.items():
                    own[name] = render(value, own)
                env = own
                for i, spec in enumerate(block.specs, 1):
                    if state.sent >= MAX_REQUESTS:
                        raise DslError(f"more than {MAX_REQUESTS} requests")
                    try:
                        req = build(spec, env, target)
                    except DslError as exc:
                        problem = exc
                        continue
                    if req.method not in READ_METHODS and not self.session.allows_risk("state_changing"):
                        raise DslError("needs state_changing")
                    req, resp, ev = self.exchange(req, block, state)
                    if not resp.ok:
                        problem = DslError("request outside the scope" if resp.blocked else "no response")
                        continue
                    answered, last = True, (req, resp)
                    past.update({f"{k}_{i}": v for k, v in ev.items()})
                    env = view(own, past, ev)
                    for e in block.extractors:
                        if e.internal and e.name:
                            got = extract(e, env)
                            if got:
                                env[e.name] = own[e.name] = state.env[e.name] = got[0][:10_000]
                    if not block.together:
                        found = self._judge(t, block, env, spec, req, resp, target, state, handle)
                        if found:
                            return found
                if block.together and last:
                    found = self._judge(t, block, env, None, *last, target, state, handle)
                    if found:
                        return found
        if not answered and problem:
            raise problem
        return None

    @staticmethod
    def _texts(t: Template):
        yield from t.variables.values()
        for b in t.blocks:
            for s in b.specs:
                yield from (s.path, s.raw, s.body, *s.headers.values())
            for values in b.payloads.values():
                yield from values
            for m in b.matchers:
                yield from (v if isinstance(v, str) else getattr(v, "text", "") for v in m.values)

    def _judge(self, t, block, env, spec, req, resp, target, state, handle) -> Optional[Finding]:
        if block.oob and handle:
            if len(self._pending) < MAX_PENDING:
                self._pending.setdefault(handle.token, []).append((t, block, env, req, resp))
            return None
        hit = evaluate(block, env)
        if hit is None:
            return None
        if spec is not None and self._generic(block, hit, req, target, state):
            self.generic.append({"id": t.id, "url": req.url[:500]})
            return None
        return self._report(t, hit, req, resp, "tentative" if hit.weak else "firm")

    def _generic(self, block: Block, hit: Hit, req: Req, target: Target, state: RunState) -> bool:
        """Does a random file next to the matched one match too (for the start page: the page without the
        query)? Then the match says nothing about the requested URL."""
        u = urlsplit(req.url)
        folder, _, leaf = u.path.rpartition("/")
        if req.method not in ("GET", "HEAD"):
            return False
        if u.path.rstrip("/") == target.path or not u.path.strip("/"):
            return bool(u.query) and self._matches_too(req.with_(url=req.url.split("?")[0]), block, hit, state)
        dot = re.search(r"\.[A-Za-z0-9]{1,6}$", leaf)
        # A trailing slash means the last folder is what was asked for.
        folder = folder if leaf else folder.rpartition("/")[0]
        control = req.with_(url=f"{u.scheme}://{u.netloc}{folder}/{self._random}{dot.group(0) if dot else ''}"
                                + ("" if leaf else "/"))
        return self._matches_too(control, block, hit, state)

    def _matches_too(self, control: Req, block: Block, hit: Hit, state: RunState) -> bool:
        # A state of its own: the same control page may come from the cache every time.
        other = RunState({}, dict(state.cookies), fresh=state.fresh)
        _, resp, ev = self.exchange(control, block, other)
        state.sent += other.sent
        again = evaluate(block, view(state.own, state.past, ev)) if resp.ok else None
        return again is not None and (bool(block.matchers) or again.extracted == hit.extracted)

    def _report(self, t: Template, hit: Hit, req: Req, resp: Resp, confidence: str, extra: str = "") -> Finding:
        said = [f"HTTP {resp.status}", "matched: " + ", ".join(dict.fromkeys(hit.names)) if hit.names else ""]
        said += [f"{k}: {', '.join(v[:3])}"[:200] for k, v in hit.extracted.items()]
        finding = Finding(
            check_id=f"template.{t.id}", title=t.name, severity=t.severity, confidence=confidence, url=req.url,
            evidence="; ".join(x for x in (*said, extra) if x), method=req.method, request=req, response=resp,
            description=t.description, remediation=t.remediation, cwe=t.cwe, references=t.references,
            detail={"template": t.id, "file": t.path, "tags": list(t.tags), "cve": t.cve,
                    "matchers": hit.names, "extracted": hit.extracted})
        self.findings.append(finding)
        self.session.log(f"[{t.severity}/{confidence}] {t.name} {req.url}")
        return finding

    # -- out of band ----------------------------------------------------------

    def collect_oob(self) -> None:
        """Evaluate the templates that wait for an interaction with their own random host name."""
        deadline = time.monotonic() + OOB_WAIT
        while self._pending:
            for hit in self.session.oob.poll():
                for t, block, env, req, resp in self._pending.get(hit.token, ()):
                    found = evaluate(block, {**env, "interactsh_protocol": hit.protocol,
                                             "interactsh_request": hit.raw, "interactsh_ip": hit.remote})
                    if found:
                        self._report(t, found, req, resp, "confirmed", f"{hit.protocol} interaction received")
                        del self._pending[hit.token]
                        break
            left = deadline - time.monotonic()
            if left <= 0 or self.client.stop.wait(min(left, 1.0)):
                return
