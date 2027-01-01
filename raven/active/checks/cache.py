"""Web cache poisoning through unkeyed input, and web cache deception.

Why this cannot reach other visitors
------------------------------------
Poisoning means storing a changed page where others would receive it, so these checks only ever
store something under a URL nobody else requests:

* Every request carries a random, unused query parameter (the *cache buster*). Before the first
  probe it is proved to be part of the cache key: one busted URL is served from cache, a second
  one is not, and the first still is. If that cannot be shown, no probe is sent.
* Poisoning probes are sent without the operator's session, with random words under the reserved
  ``.example`` domain as values, never with markup or a working host. A stored entry holds no
  personal data, cannot be guessed, and simply expires.
* The deception check stores the operator's *own* page under an unguessable file name and then
  asks for it anonymously. The one variant whose random name sits in the query string is used
  only after that query is proved to be part of the key; otherwise the page could be stored
  under its normal address.

Proof
-----
Poisoning: the same busted URL *without* the input is answered from cache and still shows its
effect, an untouched busted URL does not, and both repeat with new random values (three times when
the only effect is a 5xx status, which an unstable origin also produces). Deception: the
anonymous request receives lines that only the session gets, while a sibling URL the session
never opened does not show them; repeated.

Cost per request (host behind a cache): poisoning shares 3 to 5 requests to establish the key;
``unkeyed_header`` then needs 5 (21 in total in the worst case, 27 when a 5xx has to be proved), ``unkeyed_param`` 1 (17 worst
case). Without cache headers in the response: 0. ``deception``: about 9, 16 in the worst case.

Limits: caches that announce neither ``Age`` nor a hit/miss header are not poisoning-tested, and
neither are caches that ignore the query string. Path-traversal variants of deception
(``/static/..%2faccount``) are left out because their cache entry would not be unique. A cache that
decides by extension on the raw path but cuts the key at ``;`` or a decoded ``?`` *and* drops the query
cannot be recognised beforehand: there the deception check would store the operator's page (never
anyone else's) under its normal address.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from ...analyzers.cache_analysis import cache_state
from ..http import Req, Resp
from ..model import Check, CheckInfo
from ..registry import register
from .cors_probe import (
    add_query,
    page_lines,
    private_lines,
    send_anonymous,
    session_headers,
    tag,
)

# Header -> value; {m} is a random marker. Sent together once, then one by one if reflected.
REFLECTED_HEADERS = {
    "X-Forwarded-Host": "{m}.example", "X-Host": "{m}.example", "X-Forwarded-Server": "{m}.example",
    "X-HTTP-Host-Override": "{m}.example", "X-Original-Host": "{m}.example", "Forwarded": "host={m}.example",
    "X-Forwarded-Prefix": "/{m}",
}
# These change what the server does, so each goes alone. A scheme override often answers with a
# redirect built from X-Forwarded-Host, hence the pair.
BEHAVIOUR_HEADERS = (
    {"X-Forwarded-Scheme": "http", "X-Forwarded-Host": "{m}.example"},
    {"X-Forwarded-Proto": "http", "X-Forwarded-Host": "{m}.example"},
    {"X-Original-URL": "/{m}"},
    {"X-Rewrite-URL": "/{m}"},
)
# Tracking parameters that caches are commonly told to ignore.
TRACKING_PARAMS = ("utm_source", "gclid", "fbclid", "utm_content", "utm_medium", "utm_campaign", "utm_term", "msclkid")
MAX_REFLECTED_HEADERS = 2
MAX_REFLECTED_PARAMS = 4
DECEPTION_SUFFIXES = ("/", ";", "%2F", "%0A", "%3F")

_REFS = ("https://portswigger.net/web-security/web-cache-poisoning", "https://www.rfc-editor.org/rfc/rfc9111")


def is_hit(resp: Resp) -> bool:
    """True when the response says a cache answered."""
    state = cache_state(resp.headers).state
    if state != "unknown":
        return state == "hit"
    return any("cache" in k and k != "cache-control" and re.search(r"\bhit\b", v[:200], re.I)
               for k, v in resp.headers.items())


def announces_cache(resp: Resp) -> bool:
    return any(k in ("age", "x-varnish") or ("cache" in k and k != "cache-control") for k in resp.headers)


def prove_key(ctx, bust):
    """An ordinary, uncached response, or None unless ``bust(random)`` URLs are cached *and* kept apart."""
    one, two = bust(tag()), bust(tag())
    first = send_anonymous(ctx, one)
    if not first.ok or first.status >= 400 or is_hit(first):
        return None
    if not any(is_hit(send_anonymous(ctx, one)) for _ in range(2)):
        return None
    other = send_anonymous(ctx, two)
    if other.status != first.status or is_hit(other) or not is_hit(send_anonymous(ctx, one)):
        return None
    return other


class _Poisoning(Check):
    """Shared by both poisoning checks: the safe ground and the proof."""

    def control(self, ctx, req: Req):
        """Result of :func:`prove_key` for ``req``, computed once per scan."""
        if req.method != "GET":
            return None
        base = ctx.baseline(req)
        if base is None or not any(announces_cache(s) for s in base.samples):
            return None
        memo = ctx.__dict__.setdefault("_cache_controls", {})
        if req not in memo:
            memo[req] = prove_key(ctx, lambda b: self.clean(req, b))
        return memo[req]

    @staticmethod
    def clean(req: Req, buster: str) -> Req:
        return add_query(req, f"rvncb={buster}")

    def effect(self, resp: Resp, marker: str, control: Resp) -> str:
        """How the input shows in ``resp``: "marker", "status" or ""."""
        if marker in resp.body or any(marker in v for v in resp.headers.values()):
            return "marker"
        changed = resp.ok and resp.status != control.status and resp.status not in (429, 503)
        return "status" if changed else ""

    def round(self, ctx, req, control, dirty):
        """Store once, fetch without the input. Returns (probe, plain request, answer, effect) or None."""
        marker = tag()
        plain = self.clean(req, tag())
        probe = dirty(plain, marker)
        seen = send_anonymous(ctx, probe)
        if is_hit(seen) or not self.effect(seen, marker, control):
            return None
        stored = send_anonymous(ctx, plain)
        how = self.effect(stored, marker, control)
        return (probe, plain, stored, how, marker) if how and is_hit(stored) else None

    def prove(self, ctx, req, control, dirty):
        proof = self.round(ctx, req, control, dirty)
        if proof is None:
            return None
        for _ in range(3 if proof[3] == "status" and proof[2].status >= 500 else 1):
            fresh = send_anonymous(ctx, self.clean(req, tag()))
            if not fresh.ok or self.effect(fresh, proof[4], control):
                return None
            proof = self.round(ctx, req, control, dirty)
            if proof is None:
                return None
        return proof

    def report(self, req, control, proof, label, kind):
        probe, plain, stored, how, marker = proof
        in_url = re.search(rf"//{marker}\.example", stored.body + " " + stored.header("location"))
        shown = f"the value sent as {label} ({marker})" if how == "marker" else \
            f"status {stored.status} instead of {control.status}"
        return self.finding(
            url=req.url, severity="high" if in_url else "medium", confidence="confirmed", param=label, point_kind=kind,
            request=probe, response=stored, steps=[plain], title=f"{self.info.title}: {label}",
            evidence=f"After one request with {label}, the same URL without it was served from cache and shows {shown}; "
                     "an untouched URL does not; reproduced with a second random value and URL",
            description="The input changes the response but is not part of the cache key, so one request decides what "
                        "every visitor of that URL receives until the entry expires. Tested only on random, "
                        "otherwise unused URLs."
                        + (" The value lands in a URL (link, script or redirect target)." if in_url else ""),
            detail={"effect": how, "in_url": bool(in_url), "stored_status": stored.status})


@register
class UnkeyedHeader(_Poisoning):
    info = CheckInfo(
        id="cache.unkeyed_header", title="Web cache poisoning through an unkeyed header", scope="request",
        severity="high", risk="intrusive", cwe="CWE-349", tags=("cache", "headers"),
        model="Param Miner, Web Cache Vulnerability Scanner, toxicache",
        remediation="Drop forwarding and URL-override headers at the edge, do not build responses from them, or add "
                    "them to the cache key (Vary).",
        references=_REFS)

    def run_request(self, ctx, req, baseline):
        control = self.control(ctx, req)
        if control is None:
            return
        for headers in self._candidates(ctx, req):
            def dirty(plain, marker, headers=headers):
                for name, value in headers.items():
                    plain = plain.with_header(name, value.format(m=marker))
                return plain
            proof = self.prove(ctx, req, control, dirty)
            if proof:
                yield self.report(req, control, proof, " + ".join(headers), "header")
                return

    def _candidates(self, ctx, req):
        marks = {name: tag() for name in REFLECTED_HEADERS}
        probe = self.clean(req, tag())
        for name, value in REFLECTED_HEADERS.items():
            probe = probe.with_header(name, value.format(m=marks[name]))
        resp = send_anonymous(ctx, probe)
        text = resp.body + "\n".join(resp.headers.values())
        names = [n for n, m in marks.items() if m in text]
        if not names and resp.status >= 400:           # the bundle itself was refused: try the usual one alone
            names = ["X-Forwarded-Host"]
        for name in names[:MAX_REFLECTED_HEADERS]:
            yield {name: REFLECTED_HEADERS[name]}
        yield from BEHAVIOUR_HEADERS


@register
class UnkeyedParam(_Poisoning):
    info = CheckInfo(
        id="cache.unkeyed_param", title="Web cache poisoning through an unkeyed query parameter", scope="request",
        severity="medium", risk="intrusive", cwe="CWE-349", tags=("cache",),
        model="Param Miner, Web Cache Vulnerability Scanner, toxicache",
        remediation="Strip ignored parameters before the request reaches the application, or keep them in the cache "
                    "key. Do not reflect them in the page.",
        references=_REFS)

    def run_request(self, ctx, req, baseline):
        control = self.control(ctx, req)
        if control is None:
            return
        marks = {name: tag() for name in TRACKING_PARAMS}
        resp = send_anonymous(ctx, add_query(self.clean(req, tag()), "&".join(f"{n}={m}" for n, m in marks.items())))
        text = resp.body + "\n".join(resp.headers.values())
        for name in [n for n, m in marks.items() if m in text][:MAX_REFLECTED_PARAMS]:
            proof = self.prove(ctx, req, control, lambda plain, m, name=name: add_query(plain, f"{name}={m}"))
            if proof:
                yield self.report(req, control, proof, name, "query")
                return


# What is worth having even in the frame around every page: a mail address, a token for the session's requests.
_TELLING = re.compile(r"[\w.+-]+@[\w-]+\.\w|csrf|xsrf|token", re.I)


@register
class CacheDeception(Check):
    info = CheckInfo(
        id="cache.deception", title="Web cache deception: a private page is stored under a static-looking URL",
        scope="request", severity="high", risk="intrusive", cwe="CWE-524", tags=("cache", "access"),
        model="Param Miner, Web Cache Vulnerability Scanner, Burp Suite",
        remediation="Send Cache-Control: no-store, private on personal pages and make the cache obey it instead of "
                    "caching by file extension. Answer 404 for unknown path suffixes, and parse URLs alike in "
                    "cache and application.",
        references=("https://portswigger.net/web-security/web-cache-deception", _REFS[1]))

    @staticmethod
    def variant(req: Req, suffix: str, name: str) -> Req:
        if suffix == "?":
            return add_query(req, name)
        u = urlsplit(req.url)
        path = (u.path or "/").rstrip("/") if suffix == "/" else (u.path or "/")
        return req.with_(url=urlunsplit((u.scheme, u.netloc, path + suffix + name, u.query, "")))

    def run_request(self, ctx, req, baseline):
        session = session_headers(ctx, req)
        if req.method != "GET" or not session:
            return
        anonymous = send_anonymous(ctx, req)
        if not anonymous.ok or anonymous.status == 429 or anonymous.status >= 500:
            return
        private = private_lines(ctx.baseline(req), anonymous)
        if not private:
            return
        for suffix in (*DECEPTION_SUFFIXES, "?"):
            def url(suffix=suffix):
                return self.variant(req, suffix, tag() + ".css")
            if suffix == "?" and prove_key(ctx, lambda b: self.variant(req, "?", b + ".css")) is None:
                return
            first = self._fetch(ctx, url(), private)
            if first is None:                          # the application does not serve the page here
                continue
            # Every variant ends in .css: if the page came back here and was not stored, a cache rule
            # by extension is not at work and the other spellings add nothing.
            _, lines, leaked, _ = first
            if not leaked & lines:
                return
            secret = lines - page_lines(send_anonymous(ctx, url()))
            if not secret or not secret <= leaked:
                return
            again = self._fetch(ctx, url(), secret)
            if again is None or not again[1] <= again[2]:
                return
            if not _TELLING.search("\n".join(again[1])):        # a menu for signed-in visitors is on every page and tells nothing
                nowhere = ctx.send(req.with_(url=urlunsplit((*urlsplit(req.url)[:2], "/" + tag(), "", ""))))
                if again[1] <= page_lines(nowhere):
                    return
            yield self.finding(
                url=req.url, confidence="confirmed", response=again[3],
                request=again[0].with_(headers=tuple((k, "<session>") for k in session)),
                steps=[again[0].with_(headers=())], param=suffix, point_kind="path",
                evidence=f"GET {urlsplit(again[0].url).path[-120:]} opened with the session, then without any credential: "
                         f"the anonymous answer holds {len(again[1])} line(s) shown only to the session"
                         f"{' (cache reports a hit)' if is_hit(again[3]) else ''}; a sibling URL the session never "
                         "opened does not; repeated with a new name",
                description="Someone who makes a logged-in victim open such a link can then fetch the victim's page "
                            "from the cache. Tested with the operator's own page under random file names only.",
                detail={"suffix": suffix, "private_lines": len(again[1])})
            return

    @staticmethod
    def _fetch(ctx, target: Req, private: set):
        """Open ``target`` with the session, then anonymously.

        (target, private lines the session got, lines the stranger got, stranger's response), or
        None when the session itself does not get private content there."""
        mine = ctx.send(target)
        lines = private & page_lines(mine)
        if not 200 <= mine.status < 300 or not lines:
            return None
        other = send_anonymous(ctx, target)
        cached = is_hit(other) or other.body == mine.body
        return target, lines, page_lines(other) if cached else set(), other
