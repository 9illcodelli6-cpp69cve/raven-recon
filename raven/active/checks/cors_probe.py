"""CORS misconfiguration: which foreign origins does the endpoint trust, and does it matter?

Sends the same request with a few ``Origin`` values (an unrelated site, ``null``, names that
only look like the target) and reads the two headers a browser acts on. The origins come from
:func:`raven.analyzers.cors.plan_cors_probes`; they are header text only, nothing contacts them.

Severity follows impact, not the header alone:

* credentials allowed and the page shows the session something an anonymous visitor does not see: high
* credentials allowed, no session supplied, so sensitivity is unknown: medium
* credentials allowed but the page is public (also a static file, or a redirect or error page), or the
  session is a token the browser never attaches by itself (bearer, API key): low
* no credentials: not reported. Like ``Access-Control-Allow-Origin: *`` it only opens what anyone
  can fetch directly.

Every GET probe carries a throw-away query parameter, so neither a cached answer misleads us
nor does our origin end up in a cache entry that real visitors use; when a cache visibly ignores
the query string the check stops. For a request that may change data only its ``OPTIONS`` preflight
is sent, never the request itself.

Cost: 1 request on a ``*`` or unreachable endpoint, 7 without a finding, 9 worst case (1 more when
the page comes from a cache).
Not reported: trust in any subdomain of the target (usually intended).
"""
from __future__ import annotations

import secrets
from urllib.parse import urlsplit, urlunsplit

from ...analyzers.cors import plan_cors_probes
from ..compare import Baseline, lines as _lines, normalise
from ..http import CREDENTIAL_HEADERS, Req, Resp
from ..model import Check, CheckInfo
from ..registry import register
from .redirect import from_cache

SESSION_HEADERS = CREDENTIAL_HEADERS - {"x-csrf-token", "x-xsrf-token"}


# ── who sees this page? (also used by cache.py) ──────────────────────────────

def tag() -> str:
    """Unique marker; starts with a letter and survives lower-casing."""
    return "rvn" + secrets.token_hex(6)


def add_query(req: Req, text: str) -> Req:
    """``req`` with ``text`` appended to its query, the rest of the URL untouched."""
    u = urlsplit(req.url)
    return req.with_(url=urlunsplit((u.scheme, u.netloc, u.path or "/", f"{u.query}&{text}" if u.query else text, "")))


def session_headers(ctx, req: Req) -> dict:
    """Session-bearing headers this request would carry: lower-case name -> value."""
    return {k.lower(): v for k, v in (*ctx.client.headers, *req.headers) if k.lower() in SESSION_HEADERS and v}


def send_anonymous(ctx, req: Req) -> Resp:
    """Send without any credential but with the operator's other headers (program tags ...)."""
    kept = {k.lower(): (k, v) for k, v in (*ctx.client.headers, *req.headers) if k.lower() not in CREDENTIAL_HEADERS}
    return ctx.send(req.with_(headers=tuple(kept.values())), identity=False)


def page_lines(resp: Resp) -> set:
    return set(_lines(normalise(resp.body)))


def private_lines(base: Baseline, anonymous: Resp) -> set:
    """Stable content of the session's page that an anonymous visitor does not get."""
    if not 200 <= base.status < 300:
        return set()
    return {ln for ln in base.stable - page_lines(anonymous) if len(ln) > 3}


# ── the check ────────────────────────────────────────────────────────────────

_WHAT = {
    "arbitrary-origin": "any origin is trusted",
    "null-origin": "the null origin is trusted (any site can send it from a sandboxed frame)",
    "prefix-confusion": "origins that merely start with the trusted name are trusted",
    "prefix-confusion-host": "origins that merely start with the trusted name are trusted",
    "suffix-confusion": "origins that merely end with the trusted name are trusted",
    "unescaped-dot": "an unescaped dot in the allowlist pattern matches any character",
    "http-downgrade": "the plaintext http origin of an https site is trusted",
}
_PUBLIC_TYPE = ("text/css", "application/javascript", "text/javascript", "application/wasm", "image/", "font/", "video/", "audio/")
_LOWER = {"high": "medium", "medium": "low", "low": "info"}


def _policy(resp: Resp) -> tuple:
    return resp.header("access-control-allow-origin").strip(), resp.header("access-control-allow-credentials").strip()


@register
class CorsMisconfig(Check):
    info = CheckInfo(
        id="cors.misconfig", title="CORS policy trusts a foreign origin", scope="request", severity="high",
        risk="safe", cwe="CWE-942", tags=("cors", "misconfig"), model="CORScanner, Corsy, Burp Suite",
        remediation="Compare Origin with an exact allowlist of full origins (scheme, host, port), never by prefix, "
                    "suffix or pattern. Do not allow null. Send Access-Control-Allow-Credentials only to those "
                    "origins, and add Vary: Origin.",
        references=("https://portswigger.net/web-security/cors",
                    "https://fetch.spec.whatwg.org/#http-cors-protocol",
                    "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/"
                    "11-Client-side_Testing/07-Testing_Cross_Origin_Resource_Sharing"))

    def _ask(self, ctx, req: Req, origin: str) -> tuple:
        """(request, response, allow-origin, allow-credentials) for one Origin value."""
        if req.state_changing:
            probe = Req(req.url, "OPTIONS", {"Origin": origin, "Access-Control-Request-Method": req.method})
            resp = send_anonymous(ctx, probe)          # browsers send preflights without credentials
            if not 200 <= resp.status < 300:           # ... and ignore the policy of a failed one
                return probe, resp, "", ""
        else:
            probe = add_query(req, f"rvncb={tag()}").with_header("Origin", origin)
            resp = ctx.send(probe)
        return (probe, resp, *_policy(resp))

    def _impact(self, ctx, req: Req, seen: Resp) -> tuple:
        if not req.state_changing and (seen.content_type.startswith(_PUBLIC_TYPE)
                                       or not (200 <= seen.status < 300 or seen.status in (401, 403))):
            return "low", "credentials are allowed but this answer holds no visitor data (static file, redirect or error)"
        session = session_headers(ctx, req)
        if not session or req.state_changing:
            return "medium", "credentials are allowed; whether the response is sensitive was not tested"
        anon = send_anonymous(ctx, req)
        if not anon.ok or anon.status == 429 or anon.status >= 500:
            return "medium", "credentials are allowed; the anonymous comparison failed"
        if not private_lines(ctx.baseline(req), anon):
            return "low", "credentials are allowed but an anonymous visitor gets the same content"
        if "cookie" in session or session.get("authorization", "").lower().startswith("basic "):
            return "high", "credentials are allowed and the response differs from the anonymous one (session data)"
        return "low", "credentials are allowed, but the session is a token that browsers do not attach by themselves"

    def run_request(self, ctx, req, baseline):
        learned = None if req.state_changing else ctx.baseline(req)
        if learned and any(map(from_cache, learned.samples)) and from_cache(ctx.send(add_query(req, f"rvncb={tag()}"))):
            return                                     # the query is not in the cache key
        control = f"https://{tag()}.attacker.example"
        probes = [("arbitrary-origin", control)]
        probes += [(p["id"], p["origin"]) for p in plan_cors_probes(req.url)
                   if p["id"] in _WHAT and p["id"] != "arbitrary-origin"]
        best, unrelated = None, ("", "")
        for kind, origin in probes:
            sent, resp, allow, creds = self._ask(ctx, req, origin)
            if kind == "arbitrary-origin":
                unrelated = (allow, creds)
                if allow == "*" or not resp.ok:
                    return
            if allow.lower() == origin.lower() and creds == "true":     # exactly this spelling counts
                best = (kind, origin)
                break
        if best is None:
            return
        kind, origin = best
        if kind == "arbitrary-origin":                 # a second unrelated name rules out a fixed value
            origin = f"https://{tag()}.attacker.example"
        sent, resp, allow, again = self._ask(ctx, req, origin)
        if allow.lower() != origin.lower() or again != "true":
            return
        severity, why = self._impact(ctx, req, resp)
        if kind == "http-downgrade":
            severity = _LOWER[severity]
        against = "a second random origin is echoed as well" if kind == "arbitrary-origin" else \
            f"control origin {control} gets Access-Control-Allow-Origin: {unrelated[0][:80] or '(none)'}"
        yield self.finding(
            url=req.url, severity=severity, confidence="confirmed", request=sent, response=resp,
            title=f"CORS: {_WHAT[kind]}", param="Origin", point_kind="header",
            evidence=f"Origin: {origin} -> Access-Control-Allow-Origin: {allow}, "
                     f"Access-Control-Allow-Credentials: true; repeated; {against}; {why}",
            description="A page on such an origin can read this response in a visitor's browser. With cookies this "
                        "also depends on their SameSite attribute, which is not visible here."
                        + (" Measured on the OPTIONS preflight; the request itself was not sent." if req.state_changing else ""),
            detail={"bypass": kind, "origin": origin, "credentials": True})
