"""Server-side request forgery: does the server fetch a URL we name?

``ssrf.oob`` gives every URL- or host-taking point an address on the operator's out-of-band server;
an interaction with that address confirms the finding at the end of the scan. ``ssrf.oob_headers``
does the same for request headers that proxies, analytics and link checkers are known to fetch or
resolve, all in one request per endpoint.

``ssrf.inband`` needs no extra server. Two kinds of evidence:

* *content*: the point is set to the target's own ``robots.txt`` or home page, and text that only
  that resource has shows up in the answer, but not for a random path that does not exist;
* *error*: a random ``.invalid`` host (RFC 2606, never resolves) produces a resolver or connection
  error of an HTTP library, and the target's own URL does not.

Only the operator's server, the target's own origin and ``.invalid`` are ever named. Internal
addresses and cloud metadata services are deliberately not probed: what the server can reach is
impact, and testing that is the operator's decision under the programme's rules.

On a page whose content changes by itself (rotating teasers), one match can be chance, so the content
test is then repeated until chance is ruled out.

When the value already names another host, that host is probably on an allow-list. Checks that only
compare text are then tried with it: as userinfo (``http://cdn.site@ours/``) and, out of band, as the
first labels of our name (``http://cdn.site.ours/``). The allowed host itself is not contacted by either.

Requests per point (only points that look like a URL or host by name or value): oob 2, or 3 or 4 when the
value names a host; inband at most 8 (18 to prove a hit on a page that changes by itself), twice that when
the value names another host and the plain forms show nothing; plus 2 per origin to learn the reference
content. oob_headers: 2 per request; its probe is not sent when a cache ignores the query string,
because the answer could then be stored for other visitors.
"""
from __future__ import annotations

import html
import re
from urllib.parse import urlsplit

from ...analyzers.ssrf_surface import URL_NAME_KEYWORDS
from ..http import Req
from ..model import Check, CheckInfo
from ..registry import register
from .redirect import cache_busted, from_cache, name_words, token

_REMEDIATION = ("Fetch only from an allowlist of hosts; resolve the name once, refuse private, loopback and link-local "
                "addresses, connect to the checked address, and do not follow redirects without checking again.")
_REFERENCES = (
    "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html",
    "https://portswigger.net/web-security/ssrf")

MIN_MATCHES = 6          # matching texts times repeats wanted on a page that changes by itself

_HOST_WORDS = {"host", "hostname", "domain", "server", "upstream"}
_URL_VALUE = re.compile(r"(?:https?:)?//[^\s/]", re.I)
_HOST_VALUE = re.compile(r"(?=[^\s]{0,80}[a-z])[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,6}(?::\d{1,5})?", re.I)

# Texts of resolvers and HTTP libraries, not words a form validator would use.
_ERRORS = (
    ("name resolution", re.compile(
        r"getaddrinfo|ENOTFOUND|could ?n[o']t resolve (?:host|proxy|')|could not resolve|name or service not known|"
        r"nodename nor servname|temporary failure in name resolution|no address associated with hostname|"
        r"UnknownHostException|no such host|remote name could not be resolved|failed to resolve|"
        r"name does not resolve|NXDOMAIN", re.I)),
    ("connection", re.compile(
        r"ECONNREFUSED|ECONNRESET|EHOSTUNREACH|connection refused|no route to host|failed to open stream|"
        r"max retries exceeded with url|failed to connect to|unable to connect to the remote server", re.I)),
)


def takes_url(point) -> str:
    """``"url"``, ``"host"`` or ``""``: what the point seems to expect."""
    if point.kind == "header":
        return ""
    if _URL_VALUE.match(point.value):
        return "url"
    words = name_words(point.name)
    if words & _HOST_WORDS and "/" not in point.value:
        return "host"
    return "url" if words & URL_NAME_KEYWORDS else ""


def named_site(value: str) -> tuple:
    """``(scheme, host with port, host, path and query)`` of a URL or bare host in ``value``, else ``()``."""
    bare = bool(_HOST_VALUE.fullmatch(value))
    if not bare and not _URL_VALUE.match(value):
        return ()
    try:
        u = urlsplit("//" + value if bare else value)
        host, port = u.hostname or "", f":{u.port}" if u.port else ""
    except ValueError:
        return ()
    if not _HOST_VALUE.fullmatch(host):          # an IPv6 or odd name cannot be a label of another name
        return ()
    return u.scheme or "http", host + port, host, (u.path or "/") + (f"?{u.query}" if u.query else "")


def fetch_error(body: str) -> tuple:
    """``(family, text)`` of the first library error in ``body``, else ``()``."""
    for family, pattern in _ERRORS:
        m = pattern.search(body)
        if m:
            return family, m[0]
    return ()


def _plain(body: str) -> str:
    """Undo the encodings a fetched page usually gets when it is embedded in HTML or JSON."""
    return " ".join(html.unescape(body.replace("\\/", "/")).split())


def distinctive(body: str, robots: bool) -> list:
    """Strings that identify a resource: robots.txt rules, or the title and longer texts of a page."""
    body = body[:200_000]
    if robots:
        found = [ln for ln in body.splitlines() if re.match(r"\s{0,4}(?:dis)?allow\s{0,4}:|\s{0,4}(?:sitemap|#)", ln, re.I)]
        found = [ln for ln in found if len(ln.strip()) >= 14]
    else:
        found = re.findall(r"<title[^>]{0,100}>([^<]{8,200})<", body, re.I) + re.findall(r">([^<>{}]{24,200})<", body)
    texts = dict.fromkeys(_plain(t) for t in found)
    return [t for t in texts if len(t) >= 8][:12]


@register
class SsrfInband(Check):
    info = CheckInfo(
        "ssrf.inband", "Server-side request forgery", severity="high", cwe="CWE-918", tags=("ssrf", "injection"),
        model="SSRFmap, Burp", remediation=_REMEDIATION, references=_REFERENCES)

    def run_point(self, ctx, point, baseline):
        kind = takes_url(point)
        if not kind:
            return
        found = list(self._probe(ctx, point, baseline, kind))
        named = named_site(point.value)
        if not found and named and named[2] != urlsplit(point.request.url).hostname:
            found = list(self._probe(ctx, point, baseline, kind, named[1] + "@"))
        yield from found

    def _probe(self, ctx, point, baseline, kind, allowed=""):
        """``allowed``: userinfo put before every host, for checks that only read the start of the value."""
        u = urlsplit(point.request.url)
        origin = f"{u.scheme}://{allowed}{u.netloc}/"
        passes = (f" The host was written after '{allowed}', so a check that only compares the start of the value with the "
                  "allowed host lets it through.") if allowed else ""

        def own(path):
            # The server usually completes a host ("http://" + host + "/status"); the open query swallows the rest.
            return point.build((f"{allowed}{u.netloc}/" if kind == "host" else origin) + f"{path}?{token()}=")

        def dead():
            name = f"{allowed}{token()}.invalid"
            return point.build(name if kind == "host" else f"http://{name}/")

        bad_req = dead()
        bad = ctx.send(bad_req)
        error = fetch_error(bad.body) if bad.ok else ()
        failed_before = bool(error and fetch_error(baseline.body))    # a dummy value in the request fails too
        seen = _plain(baseline.body) + " " + _plain(bad.body)
        controls = []

        content = None
        for path in ("robots.txt", ""):
            needles = [n for n in self._reference(ctx, origin, path) if n not in seen]
            if not needles and (path or controls or not error):
                continue                 # nothing to recognise, and the error has its control (or there is none)
            req = own(path)
            resp = ctx.send(req)
            controls.append(resp)
            text = _plain(resp.body)
            matched = [n for n in needles if n in text]
            if matched:
                content = (path, matched, req, resp)
                break

        # The error must depend on the host: our own URL has to get past that stage.
        if error:
            own_error = [fetch_error(r.body) for r in controls if r.ok]
            if not own_error or any(e and e[0] == error[0] for e in own_error):
                error = ()
        if error:
            again = ctx.send(dead())
            second = fetch_error(again.body) if again.ok else ()
            error = error if second and second[0] == error[0] else ()
        if error and failed_before:          # nothing but our own URL ever worked: ask for that twice more
            tries = [ctx.send(own("")) for _ in range(2)]
            if not all(r.ok and not fetch_error(r.body) for r in tries):
                error = ()

        if content:
            path, matched, req, resp = content
            control, needle = own(token()), matched[0]
            learned = ctx.baseline(point.request)
            rounds = -(-MIN_MATCHES // len(matched)) if learned and learned.noisy else 1

            def holds():
                missing = ctx.send(own(token()))
                if not missing.ok or any(n in _plain(missing.body) for n in matched):
                    return False
                again = _plain(ctx.send(own(path)).body)
                return all(n in again for n in matched)
            if all(holds() for _ in range(rounds)):
                proof = (f"Set to the site's own {'/' + path}, the response contains that resource's text {needle[:100]!r}; "
                         "a random path and the original request do not. Repeated.")
                proof += (f" A nonexistent host gives {error[1]!r}, so other hosts are not refused." if error else
                          " Whether hosts other than the site itself are accepted is not established.") + passes
                yield self.finding(url=point.request.url, point=point, request=req, response=resp, steps=[control],
                                   severity="high" if error else "medium", confidence="confirmed", evidence=proof,
                                   title="Server-side request forgery (response returned)",
                                   detail={"proof": "content", "resource": "/" + path, "any_host": bool(error), "allow_list_bypass": allowed})
                return
        if error:
            yield self.finding(
                url=point.request.url, point=point, request=bad_req, response=bad, steps=[own("")],
                severity="medium", confidence="confirmed", title="Server looks up or connects to a host taken from the request",
                evidence=f"A random .invalid host gives the {error[0]} error {error[1]!r}; the site's own URL does not. "
                         "Repeated with a second host." + passes,
                detail={"proof": "error", "family": error[0], "allow_list_bypass": allowed})

    @staticmethod
    def _reference(ctx, origin, path) -> list:
        base = ctx.baseline(Req(origin + path), samples=1)       # cached for the session
        if base is None or base.status != 200 or (path and base.samples[0].is_html):
            return []
        return distinctive(base.samples[0].body, robots=bool(path))


@register
class SsrfOob(Check):
    info = CheckInfo(
        "ssrf.oob", "Server-side request forgery (out-of-band)", severity="high", cwe="CWE-918", needs_oob=True,
        tags=("ssrf", "injection", "oob"), model="Burp Collaborator, nuclei", remediation=_REMEDIATION,
        references=_REFERENCES)

    def run_point(self, ctx, point, baseline):
        kind = takes_url(point)
        if not kind:
            return ()
        # The later forms pass checks that only compare text with an allowed host: the one the value names, or the site's.
        named, site = named_site(point.value), urlsplit(point.request.url).hostname
        scheme, netloc, host, rest = named or ("http", site, "", "/")
        if kind == "host":
            forms = [lambda h: h.host, lambda h: h.url]
            if named:
                forms += [lambda h: f"{host}.{h.host}", lambda h: f"{netloc}@{h.host}"]
        else:
            forms = [lambda h: h.url, lambda h: f"{scheme}://{netloc}@{h.host}{rest}"]
            if named:                            # the path stays too: some checks want an image or the usual folder
                forms.append(lambda h: f"{scheme}://{host}.{h.host}{rest}")
                if host != site:
                    forms.append(lambda h: f"http://{site}@{h.host}/")
        for form in forms:
            handle = ctx.oob.new()
            if handle is None:
                return ()
            req = point.build(form(handle))
            handle.finding = self.finding(
                url=point.request.url, point=point, request=req, confidence="tentative",
                evidence=f"The server contacted {handle.host}, a name sent only in {point.label()}. An HTTP interaction "
                         "proves a fetch; DNS alone proves that the name was resolved.")
            handle.label = f"{self.info.id} {point.label()}"
            ctx.send(req)
        return ()


FETCHED_HEADERS = (
    ("Referer", "{url}"), ("X-Wap-Profile", "{url}wap.xml"), ("X-Forwarded-Host", "{host}"), ("X-Forwarded-For", "{host}"),
    ("True-Client-IP", "{host}"), ("X-Client-IP", "{host}"), ("Forwarded", "for={host};host={host}"), ("From", "root@{host}"),
)


@register
class SsrfOobHeaders(Check):
    info = CheckInfo(
        "ssrf.oob_headers", "Server contacts a host named in a request header", scope="request", severity="medium",
        cwe="CWE-918", needs_oob=True, tags=("ssrf", "oob"), model="Collaborator Everywhere",
        remediation="Do not resolve or fetch addresses taken from request headers; accept forwarding headers only "
                    "from your own proxies.",
        references=_REFERENCES)

    def run_request(self, ctx, req, baseline):
        if req.method not in ("GET", "HEAD"):
            return ()
        if from_cache(ctx.send(cache_busted(req))):
            return ()                    # the query is not in the cache key: the answer could reach others
        probe, handles = cache_busted(req), []
        for name, form in FETCHED_HEADERS:
            handle = ctx.oob.new(label=f"{self.info.id} {name}")
            if handle is None:
                return ()
            probe = probe.with_header(name, form.format(url=handle.url, host=handle.host))
            handles.append((name, handle))
        for name, handle in handles:
            handle.finding = self.finding(
                url=req.url, param=name, point_kind="header", request=probe, confidence="tentative",
                evidence=f"The server side contacted {handle.host}, a name sent only in the {name} header. DNS alone can "
                         "come from log analysis; an HTTP request means the address was fetched.")
        ctx.send(probe)
        return ()
