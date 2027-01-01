"""Access rules that stop ``/admin`` but not another spelling of it.

``access.bypass_403`` runs only on requests answered with 401 or 403. A front end (proxy, CDN,
servlet filter) often decides on the text of the path while the application behind it decides on the
normalised path, so a different spelling, or a header that overrides the path or the client address,
can reach the page. This check tries one spelling at a time and stops at the first proven one.

A 200 is not proof. The page must have real content, must not be the home page, the "not found"
page, the original refusal, a login form or a refusal sent with status 200; the same trick on a
random sibling name must not give that page; two repeats must give it again; and the original
request must still be refused afterwards. Pages are compared without the address that was asked for,
in any spelling, because "not found" pages like to repeat it. Header tricks carry a unique query
parameter so that a shared cache cannot store the answer for other visitors, and are left out when
the cache visibly ignores the query string.

Only spellings that survive RAVEN's sender are used. ``canonical_url`` keeps the path as written
(``//``, ``/./``, ``;``, ``%2e``, ``%2f``, ``%09`` all reach the wire) but drops an empty query
(``/admin?``) and the fragment (``/admin#``); raw spaces and backslashes are refused. Those
variants are left out. HEAD is tried as an alternative verb; OPTIONS is not, because servers answer
it with 200 by design. POST is tried only when ``state_changing`` is allowed, PUT/PATCH/DELETE never.

Requests, worst case: 2 reference pages, 14 path spellings, 1 cache test, 3 header probes and 1 verb (21,
or 22 with POST) when nothing is found; a proven bypass adds 4 (up to 6 more to name the address header),
and the check gives up after 3 candidates that fail the proof. When the whole host is refused only the
cache test and the 3 header probes are sent.
"""
from __future__ import annotations

import html
import re
import secrets
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import unquote, urlsplit, urlunsplit

from ..compare import normalise, similarity
from ..http import Req, Resp
from ..model import Check, CheckInfo
from ..registry import register
from .redirect import from_cache

SAME_PAGE = 0.9
MAX_FAILED_PROOFS = 3
IP_HEADERS = ("X-Forwarded-For", "X-Real-IP", "X-Custom-IP-Authorization", "X-Client-IP", "X-Originating-IP",
              "True-Client-IP")
URL_HEADERS = ("X-Original-URL", "X-Rewrite-URL")
_REFUSAL = re.compile(r"access (?:is )?denied|forbidden|not authori[sz]ed|unauthori[sz]ed|permission denied|"
                      r"(?:log|sign)[ -]?in (?:to|required|first)|please (?:log|sign)[ -]?in|request blocked|captcha", re.I)
_LOGIN = re.compile(r"<input[^>]{1,300}type\s{0,3}=\s{0,3}[\"']?password", re.I)
_TITLE = re.compile(r"<title[^>]{0,100}>([^<]{1,120})", re.I)


def _encode_first(name: str) -> str:
    return f"%{ord(name[0]):02x}{name[1:]}" if name and name[0].isascii() and name[0].isalnum() else ""


# name, (directory with trailing slash, last segment) -> path or "" when it does not apply
PATH_TRICKS = (
    ("trailing slash", lambda d, n: f"{d}{n}/"),
    ("doubled slash", lambda d, n: f"{d}/{n}"),
    ("'/./' segment", lambda d, n: f"{d}./{n}"),
    ("encoded dot segment", lambda d, n: f"{d}%2e/{n}"),
    ("';' after the name", lambda d, n: f"{d}{n};/"),
    ("';' segment", lambda d, n: f"{d};/{n}"),
    ("'..;' segment", lambda d, n: f"{d}x/..;/{n}"),
    ("upper case", lambda d, n: f"{d}{n.upper()}" if n.upper() != n else ""),
    ("encoded letter", lambda d, n: f"{d}{_encode_first(n)}" if _encode_first(n) else ""),
    ("trailing %20", lambda d, n: f"{d}{n}%20"),
    ("trailing %09", lambda d, n: f"{d}{n}%09"),
    ("trailing encoded slash", lambda d, n: f"{d}{n}%2f"),
    (".json suffix", lambda d, n: f"{d}{n}.json" if "." not in n else ""),
)


@dataclass(frozen=True)
class Trick:
    """``apply(name)`` builds the request for the target's last path segment or any sibling name."""

    label: str
    kind: str                                    # path | query | header | verb
    apply: Callable[[str], Optional[Req]]


def _cache_proof(req: Req) -> Req:
    u = urlsplit(req.url)
    extra = f"rv{secrets.token_hex(4)}=1"
    return req.with_(url=urlunsplit((u.scheme, u.netloc, u.path, f"{u.query}&{extra}" if u.query else extra, "")))


def split_path(path: str) -> tuple:
    """("/a/", "admin") for "/a/admin" and "/a/admin/"."""
    head, _, name = path.rstrip("/").rpartition("/")
    return head + "/", name


def tricks(req: Req, *, post: bool = False, headers_only: bool = False) -> list:
    """Every variant of ``req``, cheapest and most common causes first."""
    u = urlsplit(req.url)
    directory, last = split_path(u.path)

    def at(path):
        return req.with_(url=urlunsplit((u.scheme, u.netloc, path, u.query, "")))

    def original(name):                          # keeps the trailing slash of the real request
        return directory + name + ("/" if name and u.path.endswith("/") else "")

    def path_trick(make):
        def apply(name):
            path = make(directory, name)
            return at(path) if path and path != u.path else None
        return apply

    def override(header):
        return lambda name: _cache_proof(at("/")).with_header(header, original(name))

    def local(name):
        out = _cache_proof(at(original(name)))
        for h in IP_HEADERS:
            out = out.with_header(h, "127.0.0.1")
        return out

    paths = [Trick(f"path variant: {label}", "path", path_trick(make)) for label, make in PATH_TRICKS] if last else []
    if u.path.endswith("/") and last:            # the slash variant of "/admin/" is "/admin"
        paths[0] = Trick("path variant: no trailing slash", "path", lambda name: at(directory + name))
    if last:                                     # a rule on the exact request line, query included
        paths.append(Trick("path variant: added query parameter", "query", lambda name: _cache_proof(at(original(name)))))
    heads = [Trick("client address headers set to 127.0.0.1", "header", local)]
    if last:
        heads = [Trick(f"{h} header", "header", override(h)) for h in URL_HEADERS] + heads
    verbs = [Trick("POST instead of GET", "verb", lambda name: at(original(name)).with_(method="POST"))] \
        if post and req.method == "GET" and last else []
    return heads if headers_only else paths + heads + verbs


def page_text(req: Req, resp: Resp, name: str) -> str:
    """The body in lower case, without the address ``req`` asked for, however it is spelled there."""
    u = urlsplit(req.url)
    asked = {name, u.path, u.query, f"{u.path}?{u.query}", u.path.strip("/"), split_path(u.path)[1],
             *(req.header(h) for h in URL_HEADERS)}
    forms = {f(v).lower() for v in asked | {unquote(v) for v in asked} for f in (str, html.escape)}
    return normalise(resp.body.lower(), [v for v in forms if len(v) > 2])


def _alike(a: str, b: str) -> bool:
    return similarity(a, b) >= SAME_PAGE


def has_content(resp: Resp) -> bool:
    """A 2xx page with something on it that is neither a login form nor a polite refusal."""
    if not resp.ok or not 200 <= resp.status < 300:
        return False
    head = resp.body[:100_000]
    text = re.sub(r"<[^>]{0,500}>", " ", head).strip()
    return len(text) >= 15 and not _LOGIN.search(head) and not (len(text) < 2000 and _REFUSAL.search(text))


@register
class Bypass403(Check):
    info = CheckInfo(
        id="access.bypass_403", title="Access restriction bypassed", scope="request", severity="high", cwe="CWE-863",
        tags=("access-control",), model="nomore403, 403fuzzer, byp4xx",
        remediation="Enforce authorization in the application on the normalised path and the signed-in user, not in a "
                    "proxy rule on the raw path. Drop X-Original-URL, X-Rewrite-URL and client-address headers from clients.",
        references=("https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/"
                    "05-Authorization_Testing/02-Testing_for_Bypassing_Authorization_Schema",
                    "https://portswigger.net/web-security/access-control",
                    "https://www.rfc-editor.org/rfc/rfc3986#section-6"))

    def run_request(self, ctx, req, baseline):
        changes_state = ctx.allows_risk("state_changing")
        if baseline.status not in (401, 403) or (req.method not in ("GET", "HEAD") and not changes_state):
            return
        if req.method == "HEAD":
            req = req.with_(method="GET")        # without a body nothing can be compared
        learned = ctx.baseline(req)
        if learned is None or any(s.status not in (401, 403) for s in learned.samples):
            return
        refusal = learned.samples[0]
        u = urlsplit(req.url)
        directory, last = split_path(u.path)
        ghost = "r" + secrets.token_hex(5)
        plain = Req(req.url, headers=req.headers)     # references are always plain GETs
        root = plain.with_(url=f"{u.scheme}://{u.netloc}/")
        nowhere = plain.with_(url=f"{u.scheme}://{u.netloc}{directory}{ghost}")
        home = ctx.send(root) if u.path not in ("", "/") else refusal
        missing = ctx.send(nowhere)
        refs = (refusal, home, missing)
        known = [page_text(r, resp, name) for r, resp, name in
                 ((req, refusal, last), (root, home, ""), (nowhere, missing, ghost)) if resp.ok]
        # The same refusal everywhere is a block on the client, not a rule about this path.
        blanket = len(known) == 3 and all(r.status == refusal.status and _alike(text, known[0])
                                          for r, text in zip((home, missing), known[1:]))

        def granted(request, resp):
            """Text of the page when ``resp`` is neither a refusal nor one of the known pages, else ""."""
            text = page_text(request, resp, last) if has_content(resp) else ""
            return "" if any(_alike(text, k) for k in known) else text

        failed, cache_ok = 0, None
        for trick in tricks(req, post=changes_state, headers_only=blanket):
            probe = trick.apply(last)
            if probe is None:
                continue
            if trick.kind == "header":
                if cache_ok is None:             # "/" was just fetched, so a cache that ignores the query has it
                    cache_ok = not from_cache(ctx.send(_cache_proof(root)))
                if not cache_ok:
                    continue
            resp = ctx.send(probe)
            text = granted(probe, resp)
            if not text:
                continue
            finding = self._prove(ctx, req, trick, probe, resp, text, granted, refusal, last)
            if finding:
                yield finding
                return
            failed += 1
            if failed == MAX_FAILED_PROOFS:      # odd paths get some other live page here
                return
        if not blanket and last and req.method == "GET":
            yield from self._head(ctx, req, refs, directory, ghost)

    def _prove(self, ctx, req, trick, probe, resp, text, granted, refusal, last):
        other_name = "r" + secrets.token_hex(5)
        control_req = trick.apply(other_name)
        control = ctx.send(control_req)
        any_name = 200 <= control.status < 300
        if not control.ok or (any_name and _alike(page_text(control_req, control, other_name), text)):
            return None
        for _ in range(2):
            request = trick.apply(last)
            again = granted(request, ctx.send(request))
            if not again or not _alike(again, text):
                return None
        # Same query parameter as the header probes, no trick: must still be refused.
        after = ctx.send(req if trick.kind == "query" else _cache_proof(req))
        if after.status not in (401, 403):
            return None
        label, detail = trick.label, {"technique": trick.label, "status": resp.status, "bytes": len(resp.body)}
        if trick.label.startswith("client address"):
            name = next((h for h in IP_HEADERS if granted(req, ctx.send(_cache_proof(req).with_header(h, "127.0.0.1")))), "")
            if name:
                label = f"{name}: 127.0.0.1"
                probe, detail["header"] = _cache_proof(req).with_header(name, "127.0.0.1"), name
        title = _TITLE.search(resp.body[:20_000])
        # "/users.json" may be a public resource of its own, not the page behind the rule.
        # A site that answers 200 for every name may just have found something for this one.
        sure = not trick.label.endswith(".json suffix") and not any_name
        return self.finding(
            url=req.url, request=probe, response=resp, title=f"{self.info.title} ({label})",
            severity="high" if sure else "medium", confidence="confirmed" if sure else "firm",
            evidence=f"{req.method} {urlsplit(req.url).path or '/'} -> {refusal.status}; with {label} -> {resp.status}, {len(resp.body)} bytes"
                     + (f", title {' '.join(title.group(1).split())!r}" if title else "")
                     + f". Same page on two repeats; the same trick on a random sibling name -> {control.status} and not this page; "
                       "the plain request is still refused. Different from the home, not-found and refusal pages.",
            steps=[req, control_req], detail=detail)

    def _head(self, ctx, req, refs, directory, ghost):
        """A rule written for GET only: HEAD passes. There is no body to judge, so the bar is the length."""
        probe = req.with_(method="HEAD")

        def size(r):
            return r.header("content-length") if r.ok and r.status == 200 else ""
        first = ctx.send(probe)
        known = {r.header("content-length") for r in refs}
        if not size(first) or size(first) == "0" or size(first) in known:
            return
        u = urlsplit(req.url)
        control_req = probe.with_(url=f"{u.scheme}://{u.netloc}{directory}{ghost}")
        control = ctx.send(control_req)
        if control.ok and not size(control) and size(ctx.send(probe)) == size(first) and ctx.send(req).status in (401, 403):
            yield self.finding(
                url=req.url, request=probe, response=first, severity="low", confidence="firm",
                title="Access restriction does not cover HEAD",
                evidence=f"GET -> {refs[0].status}, HEAD -> 200 with Content-Length {size(first)}, twice; HEAD on a random sibling -> "
                         f"{control.status}. The page itself was not shown, so check by hand what else the rule misses.",
                steps=[req, control_req], detail={"technique": "HEAD"})
