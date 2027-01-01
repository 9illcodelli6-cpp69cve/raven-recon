"""Open redirect: does a parameter decide which host the browser goes to next?

``redirect.open`` puts a random host under the reserved ``.example`` TLD (RFC 2606, it never
resolves) into a point and looks at the four places that make a browser navigate: the
``Location`` header of a 3xx, the ``Refresh`` header, ``<meta http-equiv=refresh>`` and a literal
``location = "..."`` in a script. The value found there is resolved the way a browser does it
(``raven.analyzers.redirects.parse_location``), and only a target whose *host* is our host counts:
``/login?next=//x.example`` stays on the site and is not reported. Nothing is ever followed.

When the plain URL is refused, variants that validators and browsers read differently are tried:
``//``, ``/\\``, ``///``, a tab, a scheme without slashes, a backslash before ``@``, and the site's own
name as userinfo, host prefix or URL suffix. A target that accepts ``javascript:`` is rated by the
sink: script execution in a script, hardly exploitable in a header (browsers ignore it there).

Not covered: ``endswith("site.com")`` host checks, because the host that passes them
(``evilsite.com``) cannot be a reserved name; redirects built by JavaScript at run time.

Requests per point: 1 when the parameter has nothing to do with redirects, 4 when it is named
like one but the page ignores it, 15 in the worst case.
"""
from __future__ import annotations

import re
import secrets
import threading
from html.parser import HTMLParser
from urllib.parse import urlsplit

from ...analyzers.open_redirect import REDIRECT_NAME_KEYWORDS
from ...analyzers.redirects import parse_location
from ..http import Req, Resp
from ..model import Check, CheckInfo
from ..registry import register

REDIRECT_STATUSES = (301, 302, 303, 307, 308)
MAX_HTML = 300_000
MAX_SINKS = 50

_URLISH = re.compile(r"\s{0,4}(?:https?:|[/\\]|%2f)", re.I)
_LOCATION_JS = re.compile(
    r"(?<![\w$.])(?<!var )(?<!let )(?<!const )(?:(?:window|document|self|top|parent|globalThis)\s{0,4}\.\s{0,4}){0,2}"
    r"location(?:\.href\s{0,4}=|\s{0,4}=|\.(?:assign|replace)\s{0,4}\()\s{0,4}"
    r"(?:\"((?:[^\"\\\r\n]|\\.){1,600})\"|'((?:[^'\\\r\n]|\\.){1,600})')(\s{0,4}\+)?")
_JS_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2})|(.))")
_JS_CONTROL = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v"}


def token() -> str:
    """Unique per probe, a valid host label."""
    return "rvn" + secrets.token_hex(5)


def cache_busted(req: Req) -> Req:
    """Same request with a random extra query parameter, so its answer gets its own cache entry."""
    head = req.url.partition("#")[0]
    return req.with_(url=f"{head}{'&' if '?' in head else '?'}{token()}=1")


def from_cache(resp: Resp) -> bool:
    """The response says that a shared cache answered. On a URL made by :func:`cache_busted`, which
    nobody can have asked for before, that means the cache ignores the query string."""
    marks = " ".join(resp.header(h) for h in ("x-cache", "cf-cache-status", "x-cache-status", "x-proxy-cache", "x-varnish-cache"))
    return bool(re.search(r"(?<![a-z])hit(?![a-z])", marks, re.I)) or resp.header("age").strip().strip("0").isdigit()


_claims = threading.Lock()


def claim(ctx, what: str, origin: str, items, most: int) -> list:
    """The ``items`` nobody asked for yet in this session, at most ``most`` per origin over the whole scan."""
    with _claims:                        # checks run in parallel, and Session is unhashable: keep it on the object
        taken = ctx.__dict__.setdefault("_claimed", {}).setdefault((what, origin), set())
        new = [i for i in dict.fromkeys(items) if i not in taken][:max(0, most - len(taken))]
        taken.update(new)
    return new


def name_words(name: str) -> set:
    """``returnUrl`` / ``return_url`` / ``a.b[0]`` -> lower-case words, plus the joined name."""
    words = re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", name[:128])
    return {w.lower() for w in words} | {"".join(words).lower()}


def _unescape_js(text: str) -> str:
    return _JS_ESCAPE.sub(lambda m: chr(int(m[1] or m[2], 16)) if m[1] or m[2] else _JS_CONTROL.get(m[3], m[3]), text)


class _Page(HTMLParser):
    """Attribute URLs, meta refresh values and script text; comments and text are ignored."""

    INERT = ("textarea", "title", "template", "noscript", "xmp", "iframe", "noembed", "noframes")

    def __init__(self):
        super().__init__()
        self.refresh, self.scripts, self.links = [], [], []
        self._script, self._inert = False, ""

    def handle_starttag(self, tag, attrs):
        if self._inert:
            return
        a = {k: v or "" for k, v in reversed(attrs)}      # the first duplicate wins, as in browsers
        if tag in self.INERT:
            self._inert = tag
        elif tag == "script":
            self._script = a.get("type", "").split(";")[0].strip().lower() in (
                "", "module", "text/javascript", "application/javascript")
        if tag == "meta":
            if a.get("http-equiv", "").strip().lower() == "refresh":
                self.refresh.append(a.get("content", ""))
            else:
                self.links.append(("meta " + (a.get("property") or a.get("name") or "?")[:40], a.get("content", "")))
        label = tag + (f" rel={a['rel'][:30].lower()}" if a.get("rel") else "")
        for key in ("href", "src", "action", "formaction"):
            if a.get(key):
                self.links.append((label, a[key]))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)        # "<script/>" opens a script in HTML

    def handle_endtag(self, tag):
        if tag == self._inert:
            self._inert = ""
        if tag == "script":
            self._script = False

    def handle_data(self, data):
        if self._script and not self._inert:
            self.scripts.append(data)


def parse_page(body: str) -> _Page:
    page = _Page()
    page.feed(body[:MAX_HTML])
    page.close()
    return page


def refresh_url(value: str) -> str:
    """URL of a ``Refresh`` value: ``0; url=/next``."""
    m = re.match(r"\s*[\d.]*\s*[;,]?\s*(?:url\s*=\s*)?(.*)", value[:4096], re.I | re.S)
    url = m[1].strip()
    if url[:1] in ("'", '"'):
        url = url[1:].split(url[0], 1)[0]
    return url


def _script_locations(script: str, needle: str):
    """Literals assigned to ``location`` that contain ``needle``; commented-out code is skipped."""
    pos = script.lower().find(needle)
    for _ in range(MAX_SINKS):
        if pos < 0:
            return
        start = max(0, pos - 400)
        for m in _LOCATION_JS.finditer(script, start, pos + 400):
            head = script[:m.start()]
            commented = head.rpartition("\n")[2].lstrip().startswith("//") or head.rfind("/*") > head.rfind("*/")
            value = _unescape_js(m[1] or m[2])
            # "https://host" + x may still become another host; "https://host/" + x may not.
            if m.start() < pos < m.end() and not commented and (not m[3] or "/" in value.lower().partition(needle)[2]
                                                                or value.lower().startswith("javascript:")):
                yield value
        pos = script.lower().find(needle, pos + len(needle))


def navigations(resp: Resp, needle: str) -> list:
    """``(mechanism, raw target)`` for every automatic navigation in ``resp`` that mentions ``needle``."""
    out = []
    needle = needle.lower()
    if resp.status in REDIRECT_STATUSES:
        out.append(("Location header", resp.header("location")))
    out.append(("Refresh header", refresh_url(resp.header("refresh"))))
    if resp.is_html and needle in resp.body[:MAX_HTML].lower():
        page = parse_page(resp.body)
        out += [("meta refresh", refresh_url(v)) for v in page.refresh[:MAX_SINKS]]
        for script in page.scripts:
            out += [("script", v) for v in _script_locations(script, needle)]
    return [(how, raw) for how, raw in out if needle in raw.lower()]


def external(base_url: str, resp: Resp, host: str) -> tuple:
    """``(mechanism, raw)`` when a browser would land on ``host``, else ``()``."""
    for how, raw in navigations(resp, host):
        t = parse_location(base_url, raw)
        if t.is_http and (t.host == host or t.host.endswith("." + host)):
            return how, raw
    return ()


def scripted(base_url: str, resp: Resp, mark: str) -> tuple:
    """``(mechanism, raw)`` when the navigation target is our ``javascript:`` URL."""
    for how, raw in navigations(resp, mark):
        if parse_location(base_url, raw).scheme == "javascript":
            return how, raw
    return ()


# Ordered by how often they work. m = our host, h = the site's host, other = the scheme the page does NOT use:
# "https:host" is a relative path on an https page but an absolute URL on an http one.
VARIANTS = (
    ("absolute URL", lambda m, h, other: f"https://{m}/"),
    ("scheme-relative //", lambda m, h, other: f"//{m}/"),
    ("site name as userinfo", lambda m, h, other: f"https://{h}@{m}/"),
    ("site name as host prefix", lambda m, h, other: f"https://{h}.{m}/"),
    ("slash backslash", lambda m, h, other: f"/\\{m}/"),
    ("site name as URL suffix", lambda m, h, other: f"https://{m}/?https://{h}"),
    ("three slashes", lambda m, h, other: f"///{m}/"),
    ("tab between slashes", lambda m, h, other: f"/\t/{m}/"),
    ("backslash before @", lambda m, h, other: f"https://{m}\\@{h}/"),
    ("scheme without slashes", lambda m, h, other: f"{other}:{m}/"),
    ("@ after a fixed host", lambda m, h, other: f"@{m}/"),
)


@register
class OpenRedirect(Check):
    info = CheckInfo(
        "redirect.open", "Open redirect", severity="medium", cwe="CWE-601", tags=("redirect", "injection"),
        model="Oralyzer, OpenRedireX, Burp",
        remediation="Redirect only to paths built by the application, or map a short key to a fixed list of targets. "
                    "If a URL must be accepted, parse it with the same rules browsers use and compare scheme and full host.",
        references=(
            "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
            "https://portswigger.net/kb/issues/00500100_open-redirection-reflected",
            "https://url.spec.whatwg.org/#url-parsing"))

    def run_point(self, ctx, point, baseline):
        if point.kind not in ("query", "form", "json", "path"):
            return                       # a victim's cookies and headers are not the attacker's to set
        url = point.request.url
        u = urlsplit(url)
        site, other = u.hostname or "", "http" if u.scheme == "https" else "https"
        likely = bool(name_words(point.name) & REDIRECT_NAME_KEYWORDS) or bool(_URLISH.match(point.value)) or (
            len(point.value) > 2 and point.value in baseline.header("location"))
        reacts = False
        http = point.value.lower().startswith("http://")          # the page may insist on the scheme it uses
        for i, (label, form) in enumerate(VARIANTS):
            def make(*names, form=form):
                text = form(*names)
                return "http" + text[5:] if http and text.startswith("https://") else text
            mark = token()
            host = f"{mark}.example"
            req = point.build(make(host, site, other))
            resp = ctx.send(req)
            hit = external(url, resp, host)
            if hit:
                yield from self._prove(ctx, point, label, lambda m: make(f"{m}.example", site, other),
                                       lambda r, m: external(url, r, f"{m}.example"), mark, req, resp, hit)
                return
            likely = likely or mark in resp.header("location").lower()
            if not likely:
                return
            reacts = reacts or resp.ok and (resp.status in REDIRECT_STATUSES or resp.status != baseline.status
                                            or mark in resp.body.lower() or bool(resp.header("refresh")))
            if i == 3 and not reacts:
                return
        yield from self._javascript(ctx, point)

    def _javascript(self, ctx, point):
        mark = token()
        req = point.build(_js(mark))
        resp = ctx.send(req)
        hit = scripted(point.request.url, resp, mark)
        if hit:
            yield from self._prove(ctx, point, "javascript: URL", _js,
                                   lambda r, m: scripted(point.request.url, r, m), mark, req, resp, hit)

    def _prove(self, ctx, point, label, payload, test, first, req, resp, hit):
        """Repeat with a new marker; a local path must not lead to either marker (a remembered target would)."""
        mark = token()
        again = test(ctx.send(point.build(payload(mark))), mark)
        control = point.build(f"/{token()}")
        plain = ctx.send(control)
        if not again or not plain.ok or test(plain, first) or test(plain, mark):
            return
        how, raw = hit
        is_js = payload is _js
        if how == "script" and not is_js:
            # Same sink, much worse outcome when the scheme is not checked: report that instead.
            worse = list(self._javascript(ctx, point))
            if worse:
                yield from worse
                return
        extra = {"severity": "low" if point.kind in ("form", "json") else "medium"}
        if is_js and how == "script":
            extra = {"severity": "high", "cwe": "CWE-79", "title": "Redirect target accepts javascript: (cross-site scripting)"}
        elif is_js:
            extra = {"severity": "low", "title": "Redirect target accepts javascript:",
                     "description": "Browsers do not follow javascript: here; other clients may."}
        yield self.finding(
            url=point.request.url, point=point, request=req, response=resp, steps=[control],
            # A script literal is read, not executed, so that sink stays one step below proof.
            confidence="firm" if how == "script" else "confirmed",
            evidence=f"{how} target became {raw[:200]!r} ({label}); repeated with a new marker, "
                     f"and a local path did not lead there",
            detail={"mechanism": how, "variant": label, "target": raw[:300]}, **extra)


def _js(mark: str) -> str:
    return f"javascript:void(0)//{mark}"
