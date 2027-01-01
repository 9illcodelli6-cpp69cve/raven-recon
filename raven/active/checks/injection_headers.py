"""Input that ends up in response headers, and request headers that end up in links.

``crlf.header`` (insertion points) and ``crlf.path`` (requests answered with a redirect): a line break
followed by a uniquely named header is sent, as CRLF, as LF, as the UTF-8 characters U+560D U+560A
(cut to CR LF by code that keeps the low byte), and percent-encoded twice. Proof is that header in the
*parsed* response headers. The same text without a line break must not create it.
Requests: crlf.header 1 per point, or at most 6 when the value reaches a header; crlf.path 0 when the
page is not a redirect, else at most 5.

``host.reflection``: headers that override the host name (``X-Forwarded-Host``, ``Forwarded`` ...) get random
hosts under the reserved ``.example`` TLD. Reported only when one becomes the host of a URL the page
uses (``Location``, canonical link, form action, script ...), not when it is printed as text. RAVEN's
senders always set ``Host`` themselves, so a changed ``Host`` header itself cannot be tested here, and
mail (password reset) is outside what a response shows. Every request carries its own random query
parameter so that no shared cache entry can be poisoned; when the cache visibly ignores the query
string the check stops before it sends an override header. Requests: 2, at most 6.
"""
from __future__ import annotations

import re
from urllib.parse import urlsplit, urlunsplit

from ...analyzers.redirects import parse_location
from ..http import Resp
from ..model import Check, CheckInfo
from ..registry import register
from .redirect import MAX_HTML, REDIRECT_STATUSES, cache_busted, parse_page, refresh_url, token

# (label, for InsertionPoint.build, already encoded for a URL path)
BREAKS = (("CR LF", "\r\n", "%0d%0a"), ("LF", "\n", "%0a"), ("U+560D U+560A", "\u560d\u560a", "%E5%98%8D%E5%98%8A"),
          ("double-encoded CR LF", "%0d%0a", "%250d%250a"))


def _injected(resp: Resp, mark: str) -> bool:
    return resp.ok and resp.header(f"x-{mark}").startswith(mark)


class _Crlf(Check):
    """``build(text, i)`` returns a request with break ``i`` (None = a space) and then ``text``."""

    def probe(self, ctx, build, url, always, **where):
        for i, (label, *_) in enumerate(BREAKS):
            mark = token()
            req = build(mark, i)
            resp = ctx.send(req)
            if _injected(resp, mark):
                control_mark, again = token(), token()
                control = build(control_mark, None)
                if _injected(ctx.send(control), control_mark) or not _injected(ctx.send(build(again, i)), again):
                    return
                yield self.finding(
                    url=url, request=req, response=resp, steps=[control], confidence="confirmed",
                    evidence=f"A line break ({label}) in the input created the response header 'X-{mark}: {mark}'. "
                             "Repeated with a new name; without the line break no header appears.",
                    detail={"break": label}, **where)
                return
            if not always and not any(mark in v.lower() for v in resp.headers.values()):
                return


_CRLF = dict(severity="medium", cwe="CWE-113", tags=("injection", "headers"), model="crlfuzz",
             remediation="Reject or strip CR and LF (after all decoding) in every value written to a response header; "
                         "use the framework's header and redirect functions. In nginx use $request_uri, not $uri, in redirects.",
             references=("https://owasp.org/www-community/vulnerabilities/CRLF_Injection",
                         "https://portswigger.net/kb/issues/00200200_http-response-header-injection"))


@register
class CrlfHeader(_Crlf):
    info = CheckInfo("crlf.header", "HTTP response header injection (CRLF)", **_CRLF)

    def run_point(self, ctx, point, baseline):
        if point.kind in ("header", "cookie"):
            return                                   # not something an attacker sets for a victim
        known = len(point.value) > 2 and any(point.value in v for v in baseline.headers.values())

        def build(mark, i):
            return point.append((" " if i is None else BREAKS[i][1]) + f"X-{mark}: {mark}")
        yield from self.probe(ctx, build, point.request.url, known, point=point)


@register
class CrlfPath(_Crlf):
    info = CheckInfo("crlf.path", "HTTP response header injection (CRLF) through the path", scope="request", **_CRLF)

    def run_request(self, ctx, req, baseline):
        if baseline.status not in REDIRECT_STATUSES:
            return
        u = urlsplit(req.url)

        def build(mark, i):
            path = (u.path or "/") + ("%20" if i is None else BREAKS[i][2]) + f"X-{mark}:%20{mark}"
            return req.with_(url=urlunsplit((u.scheme, u.netloc, path, u.query, "")))
        # A path the site does not know may stop redirecting, so the first answer decides.
        yield from self.probe(ctx, build, req.url, False, param="path", point_kind="path")


OVERRIDES = (("X-Forwarded-Host", "{}"), ("X-Host", "{}"), ("X-Original-Host", "{}"), ("X-Forwarded-Server", "{}"),
             ("X-HTTP-Host-Override", "{}"), ("Forwarded", "host={}"))
_SENSITIVE = re.compile(r"reset|passw|token|verif|confirm|activat|invit|oauth|sso|login|signin", re.I)
_STRONG = re.compile(r"Location|Refresh|meta refresh|script|form|iframe|base|canonical|stylesheet|og:url", re.I)


def host_uses(url: str, resp: Resp, host: str) -> list:
    """``(where, value)`` for every URL in ``resp`` whose host is ``host``."""
    found = [("Location header", resp.header("location")), ("Refresh header", refresh_url(resp.header("refresh"))),
             ("Link header", resp.header("link").partition("<")[2].partition(">")[0])]
    body = resp.body[:MAX_HTML]
    if host in body.lower():
        as_url = re.compile(r"(?:https?:)?\\?/\\?/" + re.escape(host) + r"(?![\w.-])[^\s\"'<>]{0,200}", re.I)
        if resp.is_html:
            page = parse_page(body)
            found += page.links + [("meta refresh", refresh_url(v)) for v in page.refresh]
            found += [("script text", m[0].replace("\\/", "/")) for s in page.scripts for m in as_url.finditer(s)]
        else:
            found += [(resp.content_type or "body", m[0].replace("\\/", "/")) for m in as_url.finditer(body)]
    return [(where, v) for where, v in found if v and host in v.lower() and parse_location(url, v).host == host]


def _from_cache(resp: Resp) -> bool:
    marks = " ".join(resp.header(h) for h in ("x-cache", "cf-cache-status", "x-cache-status", "x-proxy-cache", "x-varnish-cache"))
    return bool(re.search(r"(?<![a-z])hit(?![a-z])", marks, re.I)) or resp.header("age").strip().strip("0").isdigit()


@register
class HostReflection(Check):
    info = CheckInfo(
        "host.reflection", "Links built from a client-supplied host header", scope="request", severity="medium",
        cwe="CWE-644", tags=("headers", "host"), model="Burp, headi",
        remediation="Build absolute URLs from a configured host name. Accept X-Forwarded-Host and similar headers only from "
                    "your own proxy, which must overwrite what the client sent, and compare them with a list of valid hosts.",
        references=("https://portswigger.net/web-security/host-header",
                    "https://owasp.org/www-project-web-security-testing-guide/stable/4-Web_Application_Security_Testing/"
                    "07-Input_Validation_Testing/17-Testing_for_Host_Header_Injection"))

    def run_request(self, ctx, req, baseline):
        if req.method != "GET":
            return
        first = ctx.send(cache_busted(req))
        if not first.ok or _from_cache(first):
            return                                   # a never-seen URL served from cache: the query is not in the key
        # All headers at once, each with its own host: the host that comes back names the header.
        probe, resp, hits = self._send(ctx, req, OVERRIDES)
        if not hits and first.status < 400 and (not resp.ok or resp.status >= 400):
            for single in (OVERRIDES[0], OVERRIDES[-1]):        # the combination was refused
                probe, resp, hits = self._send(ctx, req, [single])
                if hits:
                    break
        if not hits:
            return
        (name, form), uses = max(hits, key=lambda h: any(_STRONG.search(w) for w, _ in h[1]))
        alone, shown, again = self._send(ctx, req, [(name, form)])
        # A page that prints every request header as links is not trusting this one.
        control, _, echoed = self._send(ctx, req, [(f"X-{token()}", form)])
        where = {w for w, _ in uses} & {w for _, found in again for w, _ in found}
        if not where or echoed:
            return
        uses = [(w, v) for w, v in again[0][1] if w in where]
        serious = [(w, v) for w, v in uses if _STRONG.search(w) or _SENSITIVE.search(v)]
        place, value = (serious or uses)[0]
        yield self.finding(
            url=req.url, param=name, point_kind="header", request=alone, response=shown, steps=[control],
            severity="medium" if serious else "low", confidence="confirmed",
            evidence=f"The host sent in {name} is used in {place}: {value[:160]!r}. Repeated with a new host; "
                     "the same value in an unknown header is not used.",
            description="Impact needs a second step: a shared cache that stores this answer, or a mail built the same way.",
            detail={"header": name, "uses": [{"where": w, "value": v[:200]} for w, v in uses[:10]],
                    "also": sorted({h[0][0] for h in hits} - {name})})

    @staticmethod
    def _send(ctx, req, headers):
        """``(request, response, [((name, form), uses), ...])`` for overrides with a fresh host each."""
        probe, hosts = cache_busted(req), []
        for name, form in headers:
            host = f"{token()}.example"
            probe = probe.with_header(name, form.format(host))
            hosts.append(((name, form), host))
        resp = ctx.send(probe)
        hits = [(h, host_uses(req.url, resp, host)) for h, host in hosts] if resp.ok else []
        return probe, resp, [(h, uses) for h, uses in hits if uses]
