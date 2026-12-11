"""Passive technology fingerprinting from one already-captured HTTP response.

Purpose
    Turn the response headers, cookie names, HTML/JSON body and (optionally) the
    request URL of a single captured exchange into an inventory of the software
    that most likely produced it: web server, framework, language, CMS, CDN,
    JavaScript libraries, analytics, cloud platform, exposed admin and database
    interfaces, authentication products and API gateways.

How it works
    ``RULES`` is a hand-written, data-only rule set. Every rule lists bounded
    regular expressions per evidence source (header value, cookie name, meta
    generator, script/stylesheet URL, body text, request URL). Each matching
    pattern contributes a confidence; several independent matches are combined
    with a noisy-or, so two weak hints rank above one weak hint and below one
    strong one. A pattern may capture the software version in the ``version``
    group.

Limits
    * Offline and pure: nothing is fetched, resolved, executed or written.
    * One response only. A technology that leaves no trace in this response is
      not reported, and a marker can be spoofed or stripped by the target, so
      every result is an inventory hint, never proof.
    * The body is cut to the first 512 KB before any pattern runs; tag and
      attribute extraction is regex based and tolerant, not an HTML parser.
    * Only cookie *names* are inspected. Cookie values never reach evidence.
    * ``fingerprint`` reports direct observations. Call ``implied`` to add what
      follows from them (Laravel implies PHP, Next.js implies React and Node.js).
    * ``to_signals`` produces review priorities ("X observed"), never verdicts.
"""
from __future__ import annotations

import heapq
import re
from dataclasses import dataclass, field
from itertools import islice
from typing import Any, Iterable, Mapping, Optional

from .base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CATEGORIES",
    "MAX_BODY_CHARS",
    "Pattern",
    "Rule",
    "RULES",
    "Technology",
    "fingerprint",
    "implied",
    "to_signals",
]

ANALYZER = "tech_fingerprint"

CATEGORIES = (
    "web-server",
    "framework",
    "language",
    "cms",
    "cdn",
    "js-library",
    "analytics",
    "cloud",
    "database-ui",
    "auth",
    "api-gateway",
    "ecommerce",
    "other",
)
_CATEGORY_RANK = {name: rank for rank, name in enumerate(CATEGORIES)}

# Review markers a rule may carry; they raise the review priority in to_signals.
REVIEW_KINDS = ("", "admin-ui", "debug")

MAX_BODY_CHARS = 512 * 1024
_MAX_HEADERS = 200
_MAX_HEADER_BLOCK_CHARS = 64 * 1024
_MAX_HEADER_NAME_CHARS = 128
_MAX_HEADER_VALUE_CHARS = 4096
_MAX_VALUES_PER_HEADER = 20
_MAX_COOKIES = 100
_MAX_COOKIE_NAME_CHARS = 128
_MAX_URL_CHARS = 2048
_MAX_TAGS = 4000
_MAX_ASSET_URLS = 1500
_MAX_ASSET_CHARS = 256 * 1024
_MAX_GENERATORS = 20
_MAX_EVIDENCE_ITEMS = 6
_EVIDENCE_CHARS = 120
_EXCERPT_CHARS = 80
_MAX_NAME_CHARS = 80
_MAX_VERSION_CHARS = 32
_IMPLIED_FACTOR = 0.9
_MAX_CONFIDENCE = 0.99

# Default confidence of one matching pattern, by evidence source.
_SOURCE_CONFIDENCE = {
    "header": 0.9,
    "cookie": 0.8,
    "meta": 0.95,
    "script": 0.8,
    "body": 0.75,
    "url": 0.5,
}

# "<V>" inside a rule pattern expands to this version capture group.
_VERSION_GROUP = (
    r"(?P<version>\d{1,4}(?:\.\d{1,8}){0,4}"
    r"(?:-(?:alpha|beta|rc|dev|pre|snapshot)(?:[.-]?\d{1,3})?(?![a-z]))?)"
)
_VERSION_OK = re.compile(r"\d[\w.+\-]{0,31}\Z")

_REFERENCES = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/01-Information_Gathering/"
    "08-Fingerprint_Web_Application_Framework",
)

# Categories where a disclosed version is worth a second look (server side).
_VERSION_REVIEW_CATEGORIES = frozenset(
    {"web-server", "framework", "language", "cms", "database-ui", "auth",
     "api-gateway", "ecommerce", "other"}
)

_UPPER_TO_LOWER = {code: code + 32 for code in range(ord("A"), ord("Z") + 1)}


def _lower(text: str) -> str:
    """Lower-case ``text`` without changing its length.

    Offsets found in the lowered text are reused on the original, so the two
    must stay aligned; ``str.lower`` can lengthen a few non-ASCII characters.
    """
    lowered = text.lower()
    if len(lowered) != len(text):
        lowered = text.translate(_UPPER_TO_LOWER)
    return lowered


def _required_literal(regex: str) -> str:
    """Longest literal run every match of ``regex`` must contain ("" if unknown).

    Used as a cheap substring pre-check before the regex runs. The scan is
    deliberately conservative: only characters outside every group and class
    count, a quantified character is dropped, and a top-level alternation
    yields no literal at all.
    """
    best = run = ""
    depth = 0
    in_class = False
    index = 0
    size = len(regex)
    while index < size:
        char = regex[index]
        index += 1
        if char == "\\":
            escaped = regex[index:index + 1]
            index += 1
            if depth or in_class:
                continue
            if escaped.isalnum() or not escaped:
                best, run = max(best, run, key=len), ""
            else:
                run += escaped
            continue
        if in_class:
            in_class = char != "]"
            continue
        if char == "[":
            in_class = True
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            continue
        elif depth:
            continue
        elif char == "|":
            return ""
        elif char in "?{":
            run = run[:-1]
            if char == "{":
                index = regex.find("}", index) + 1 or size
        elif char not in "^$.":
            run += char
            continue
        best, run = max(best, run, key=len), ""
    best = max(best, run, key=len)
    return best if len(best) >= 3 else ""


@dataclass(frozen=True)
class Pattern:
    """One bounded regular expression of a rule.

    The expression is written in lower case and is searched in ASCII-lowered
    text. An empty expression on a header pattern means "header is present".
    """

    source: str                   # header | cookie | meta | script | body | url
    regex: str
    confidence: float
    header: str = ""              # lower-case header name (header patterns only)
    compiled: Optional[re.Pattern] = field(default=None, init=False, repr=False, compare=False)
    literal: str = field(default="", init=False, repr=False, compare=False)

    def __post_init__(self):
        if self.source not in _SOURCE_CONFIDENCE:
            raise ValueError(f"unknown pattern source: {self.source!r}")
        if not 0.0 < float(self.confidence) <= 1.0:
            raise ValueError("pattern confidence must be in (0.0, 1.0]")
        if self.source == "header" and not self.header:
            raise ValueError("header patterns need a header name")
        if not self.regex and self.source != "header":
            raise ValueError("only header patterns may be presence-only")
        if self.regex:
            object.__setattr__(self, "compiled", re.compile(self.regex))
            object.__setattr__(self, "literal", _required_literal(self.regex))


def _patterns(source: str, specs: Any) -> tuple:
    """Normalise the short rule notation into ``Pattern`` objects."""
    result = []
    for spec in specs:
        if isinstance(spec, Pattern):
            result.append(spec)
            continue
        header = ""
        confidence = _SOURCE_CONFIDENCE[source]
        if source == "header":
            header, regex = str(spec[0]).lower(), spec[1]
            if len(spec) > 2:
                confidence = spec[2]
        elif isinstance(spec, str):
            regex = spec
        else:
            regex, confidence = spec[0], spec[1]
        result.append(Pattern(source, regex.replace("<V>", _VERSION_GROUP), float(confidence), header))
    return tuple(result)


@dataclass(frozen=True)
class Rule:
    """How one technology is recognised.

    Pattern notation (normalised to ``Pattern`` objects on construction):

    * ``headers``: ``(name, regex)`` or ``(name, regex, confidence)``; an empty
      regex matches when the header is present.
    * ``cookies``: regex matched from the start of a lower-cased cookie name.
    * ``meta``: regex searched in ``<meta name="generator">`` content.
    * ``scripts``: regex searched in ``<script src>`` / ``<link href>`` URLs.
    * ``body``: regex searched in the first 512 KB of the body.
    * ``url``: regex searched in the request URL.

    Everything except ``headers`` is ``regex`` or ``(regex, confidence)``.
    ``<V>`` in a regex expands to the ``version`` capture group. All regexes are
    lower case and use bounded quantifiers only.
    """

    name: str
    category: str
    headers: tuple = ()
    cookies: tuple = ()
    meta: tuple = ()
    scripts: tuple = ()
    body: tuple = ()
    url: tuple = ()
    implies: tuple = ()
    review: str = ""              # "", "admin-ui" or "debug"

    def __post_init__(self):
        if not self.name or self.category not in _CATEGORY_RANK:
            raise ValueError(f"invalid rule: {self.name!r} / {self.category!r}")
        if self.review not in REVIEW_KINDS:
            raise ValueError(f"invalid review kind: {self.review!r}")
        object.__setattr__(self, "headers", _patterns("header", self.headers))
        object.__setattr__(self, "cookies", _patterns("cookie", self.cookies))
        object.__setattr__(self, "meta", _patterns("meta", self.meta))
        object.__setattr__(self, "scripts", _patterns("script", self.scripts))
        object.__setattr__(self, "body", _patterns("body", self.body))
        object.__setattr__(self, "url", _patterns("url", self.url))
        object.__setattr__(self, "implies", tuple(self.implies))

    @property
    def patterns(self) -> tuple:
        return self.headers + self.cookies + self.meta + self.scripts + self.body + self.url


@dataclass
class Technology:
    """One technology observed in (or implied by) a response."""

    name: str
    category: str
    version: Optional[str] = None
    confidence: float = 0.5
    evidence: list = field(default_factory=list)

    def __post_init__(self):
        self.name = clip(self.name, _MAX_NAME_CHARS)
        if not self.name:
            raise ValueError("technology name is required")
        if self.category not in _CATEGORY_RANK:
            raise ValueError(f"category must be one of {CATEGORIES}")
        if isinstance(self.confidence, bool) or not isinstance(self.confidence, (int, float)):
            raise ValueError("confidence must be a number between 0.0 and 1.0")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
        self.confidence = float(self.confidence)
        version = clip(self.version, _MAX_VERSION_CHARS) if self.version is not None else ""
        self.version = version or None
        if isinstance(self.evidence, (str, bytes)):
            self.evidence = [self.evidence]
        items = self.evidence if isinstance(self.evidence, Iterable) else ()
        self.evidence = [
            clip(bound(item, _EVIDENCE_CHARS * 4), _EVIDENCE_CHARS)
            for item in islice(items, _MAX_EVIDENCE_ITEMS)
        ]

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "version": self.version,
            "confidence": round(self.confidence, 3),
            "evidence": list(self.evidence),
        }


# --------------------------------------------------------------------------- #
# Rule set. Written for this project from the public, observable behaviour of
# each product (its own headers, cookie names, markup and asset paths).
# --------------------------------------------------------------------------- #

_NB = r"(?<![a-z0-9])"            # "not inside a longer word" guard for file names

RULES: tuple = (
    # ----------------------------------------------------------- web servers
    Rule("nginx", "web-server",
         headers=(("server", r"^nginx(?:/<V>)?"),),
         body=((r"<center>nginx(?:/<V>)?</center>", 0.85),)),
    Rule("OpenResty", "web-server",
         headers=(("server", r"^openresty(?:/<V>)?"),),
         body=((r"<center>openresty(?:/<V>)?</center>", 0.85),),
         implies=("nginx",)),
    Rule("Tengine", "web-server",
         headers=(("server", r"^tengine(?:/<V>)?"),),
         implies=("nginx",)),
    Rule("Apache HTTP Server", "web-server",
         headers=(("server", r"^apache(?:/<V>)?(?![\w-]| tomcat)"),),
         body=((r"<address>apache(?:/<V>)?[^<]{0,80} server at ", 0.85),)),
    Rule("Microsoft IIS", "web-server",
         headers=(("server", r"^microsoft-iis(?:/<V>)?"),),
         body=((r"<title>iis windows server</title>", 0.85),
               (r"<title>iis \d{1,2}\.\d detailed error", 0.85))),
    Rule("Microsoft HTTPAPI", "web-server",
         headers=(("server", r"^microsoft-httpapi(?:/<V>)?"),)),
    Rule("Caddy", "web-server",
         headers=(("server", r"^caddy\b"),)),
    Rule("Envoy", "web-server",
         headers=(("server", r"^envoy\b"),
                  ("x-envoy-upstream-service-time", ""),
                  ("x-envoy-decorator-operation", ""))),
    Rule("Kestrel", "web-server",
         headers=(("server", r"^kestrel\b"),),
         implies=("ASP.NET",)),
    Rule("gunicorn", "web-server",
         headers=(("server", r"^gunicorn(?:/<V>)?"),),
         implies=("Python",)),
    Rule("Uvicorn", "web-server",
         headers=(("server", r"^uvicorn\b"),),
         implies=("Python",)),
    Rule("Hypercorn", "web-server",
         headers=(("server", r"^hypercorn\b"),),
         implies=("Python",)),
    Rule("Waitress", "web-server",
         headers=(("server", r"^waitress\b"),),
         implies=("Python",)),
    Rule("Tornado", "web-server",
         headers=(("server", r"^tornadoserver(?:/<V>)?"),),
         implies=("Python",)),
    Rule("Werkzeug", "web-server",
         headers=(("server", r"\bwerkzeug(?:/<V>)?"),),
         implies=("Python",), review="debug"),
    Rule("Apache Tomcat", "web-server",
         headers=(("server", r"^apache-coyote\b", 0.85),
                  ("server", r"^apache tomcat(?:/<V>)?")),
         body=(r"<h3>apache tomcat/<V></h3>",
               r"<title>apache tomcat/<V>",
               (r"<title>http status \d{3} [^<]{0,80}</title>", 0.6)),
         implies=("Java",)),
    Rule("Jetty", "web-server",
         headers=(("server", r"^jetty(?:\(<V>)?"),),
         body=(r"powered by jetty://(?: <V>)?",),
         implies=("Java",)),
    Rule("Undertow", "web-server",
         headers=(("x-powered-by", r"\bundertow(?:/<V>)?"),
                  ("server", r"^undertow\b")),
         implies=("Java",)),
    Rule("WildFly", "web-server",
         headers=(("server", r"\b(?:wildfly|jboss-eap)(?:/<V>)?"),
                  ("x-powered-by", r"\bjboss")),
         implies=("Java",)),
    Rule("GlassFish", "web-server",
         headers=(("server", r"\bglassfish(?: server)?(?: open source edition)?(?: {1,2}<V>)?"),),
         implies=("Java",)),
    Rule("Oracle WebLogic", "web-server",
         headers=(("server", r"\bweblogic(?: server)?(?: <V>)?"),),
         body=((r"<title>error 404--not found</title>", 0.6),),
         implies=("Java",)),
    Rule("IBM WebSphere", "web-server",
         headers=(("server", r"\bwebsphere application server(?:/<V>)?"),),
         implies=("Java",)),
    Rule("LiteSpeed", "web-server",
         headers=(("server", r"^litespeed\b"),
                  ("x-litespeed-cache", ""))),
    Rule("lighttpd", "web-server",
         headers=(("server", r"^lighttpd(?:/<V>)?"),)),
    Rule("Cowboy", "web-server",
         headers=(("server", r"^cowboy$"),)),
    Rule("Phusion Passenger", "web-server",
         headers=(("server", r"\bphusion[ _]passenger"),
                  ("x-powered-by", r"\bphusion[ _]passenger"))),
    Rule("WEBrick", "web-server",
         headers=(("server", r"^webrick(?:/<V>)?"),),
         implies=("Ruby",)),
    Rule("HAProxy", "web-server",
         body=(r"<title>statistics report for haproxy",
               (r"no server is available to handle this request", 0.6))),
    Rule("Squid", "web-server",
         headers=(("server", r"^squid(?:/<V>)?"),
                  ("x-squid-error", ""),
                  ("via", r"\(squid(?:/<V>)?\)", 0.8))),
    Rule("Apache Traffic Server", "web-server",
         headers=(("server", r"^ats(?:/<V>)?$"),
                  ("via", r"\bapachetrafficserver(?:/<V>)?", 0.85))),

    # ------------------------------------------------------------- languages
    Rule("PHP", "language",
         headers=(("x-powered-by", r"\bphp(?:/<V>)?"),
                  ("server", r"\bphp/<V>")),
         cookies=(r"phpsessid$",),
         url=((r"\.php(?:$|[?/#])", 0.7),)),
    Rule("Java", "language",
         headers=(("x-powered-by", r"\b(?:servlet|jsp)/\d", 0.85),),
         cookies=((r"jsessionid$", 0.75),),
         body=((r";jsessionid=[0-9a-f]{16}", 0.7),),
         url=((r"\.(?:jsp|jspx|do|action)(?:$|[?;/#])", 0.6),
              (r";jsessionid=", 0.7))),
    Rule("Python", "language",
         headers=(("server", r"\bc?python/<V>"),)),
    Rule("Ruby", "language",
         headers=(("server", r"\bruby/<V>"),)),
    Rule("Node.js", "language",
         headers=(("x-powered-by", r"^node(?:\.js)?\b", 0.8),)),
    Rule("Perl", "language",
         headers=(("server", r"\b(?:mod_perl|perl)/v?<V>"),)),
    Rule("Classic ASP", "language",
         cookies=(r"aspsessionid[a-z]{8}$",),
         url=((r"\.asp(?:$|[?#])", 0.6),)),
    Rule("Adobe ColdFusion", "language",
         cookies=((r"cfid$", 0.6), (r"cftoken$", 0.7), r"cfglobals$"),
         url=((r"\.cf[mc](?:$|[?/#])", 0.7),)),

    # ------------------------------------------------------------ frameworks
    Rule("ASP.NET", "framework",
         headers=(("x-aspnet-version", r"^<V>"),
                  ("x-powered-by", r"\basp\.net\b")),
         cookies=(r"asp\.net_sessionid$", r"\.aspnetcore\.", r"\.aspxauth",
                  (r"__requestverificationtoken", 0.7)),
         body=(r"""name=["']__viewstate["']""",
               r"""name=["']__eventvalidation["']""",
               (r"/webresource\.axd\?d=", 0.85)),
         url=((r"\.as[hpm]x(?:$|[?/#])", 0.7),)),
    Rule("ASP.NET MVC", "framework",
         headers=(("x-aspnetmvc-version", r"^<V>"),),
         implies=("ASP.NET",)),
    Rule("ASP.NET error page", "framework",
         body=(r"<title>[^<]{0,120}</title>[^<]{0,400}<h1>server error in '",
               r"<b>version information:</b>(?:&nbsp;| )microsoft \.net framework version:",
               (r"\[httpexception[^\]]{0,80}\]", 0.6)),
         implies=("ASP.NET",), review="debug"),
    Rule("Blazor", "framework",
         scripts=(r"_framework/blazor\.(?:webassembly|server|web)\.js",),
         implies=("ASP.NET",)),
    Rule("Telerik UI for ASP.NET AJAX", "framework",
         body=(r"telerik\.web\.ui\.webresource\.axd",
               r"telerik\.web\.ui,(?:\+|%20| )version(?:%3d|=)<V>"),
         implies=("ASP.NET",)),
    Rule("Express", "framework",
         headers=(("x-powered-by", r"^express\b"),),
         cookies=((r"connect\.sid$", 0.7),),
         body=((r"<pre>cannot (?:get|post|put|patch|delete|options) /", 0.65),),
         implies=("Node.js",)),
    Rule("Next.js", "framework",
         headers=(("x-powered-by", r"^next\.js(?: <V>)?"),
                  ("x-nextjs-cache", ""),
                  ("x-nextjs-matched-path", ""),
                  ("x-nextjs-prerender", "")),
         body=(r"""id=["']__next_data__["']""",
               (r"/_next/static/", 0.85),
               (r"self\.__next_f\b", 0.85),
               (r"""<div id=["']__next["']""", 0.6)),
         implies=("React", "Node.js")),
    Rule("Nuxt", "framework",
         body=(r"window\.__nuxt__",
               (r"""id=["']__nuxt(?:_data__)?["']""", 0.85),
               (r"""["'=(]/_nuxt/""", 0.85)),
         implies=("Vue.js", "Node.js")),
    Rule("Gatsby", "framework",
         meta=(r"^gatsby(?: <V>)?",),
         body=((r"""id=["']___gatsby["']""", 0.9),),
         implies=("React",)),
    Rule("Remix", "framework",
         body=((r"window\.__remixcontext\b", 0.9),),
         implies=("React", "Node.js")),
    Rule("Astro", "framework",
         meta=(r"^astro(?: v?<V>)?",),
         body=((r"<astro-island\b", 0.9),)),
    Rule("SvelteKit", "framework",
         body=((r"__sveltekit_[a-z0-9]{3,12}\b", 0.9),
               (r"/_app/immutable/", 0.85),
               (r"data-sveltekit-(?:preload-data|reload|noscroll)", 0.85)),
         implies=("Svelte",)),
    Rule("Laravel", "framework",
         cookies=(r"laravel_session$", (r"xsrf-token$", 0.3), r"laravel_token$"),
         implies=("PHP",)),
    Rule("Laravel Ignition", "framework",
         body=((r"(?:facade|spatie)\\{1,2}(?:laravel-)?ignition\b", 0.85),
               (r"illuminate\\{1,2}(?:foundation|routing|database|pipeline)\\{1,2}", 0.7)),
         implies=("Laravel",), review="debug"),
    Rule("Livewire", "framework",
         scripts=(r"/livewire(?:/livewire)?(?:\.min)?\.js",),
         body=((r"""\swire:id=["']""", 0.85),),
         implies=("Laravel",)),
    Rule("Whoops", "framework",
         body=(r"<title>whoops! there was an error",
               (r"whoops\\{1,2}(?:run|handler)\b", 0.8)),
         implies=("PHP",), review="debug"),
    Rule("Symfony", "framework",
         headers=(("x-debug-token", "", 0.85),),
         cookies=(r"sf_redirect$",),
         body=((r"symfony\\{1,2}component\\{1,2}[a-z]{2,30}\\{1,2}", 0.85),),
         implies=("PHP",)),
    Rule("Symfony Profiler", "framework",
         headers=(("x-debug-token-link", ""),),
         body=(r"""class=["']sf-toolbar""",
               (r"""["'=]/_(?:profiler|wdt)/[0-9a-f]{4,12}""", 0.9)),
         implies=("Symfony",), review="debug"),
    Rule("CodeIgniter", "framework",
         cookies=(r"ci_session$",),
         implies=("PHP",)),
    Rule("CakePHP", "framework",
         cookies=(r"cakephp$",),
         implies=("PHP",)),
    Rule("Yii", "framework",
         cookies=(r"yii_csrf_token$", r"_csrf-(?:frontend|backend)$"),
         scripts=((r"/assets/[0-9a-f]{6,8}/yii(?:\.[a-z]{1,20})?\.js", 0.9),),
         body=((r"yii\\{1,2}(?:base|web|db)\\{1,2}[a-z]{2,40}", 0.8),),
         implies=("PHP",)),
    Rule("ThinkPHP", "framework",
         headers=(("x-powered-by", r"\bthinkphp\b"),),
         implies=("PHP",)),
    Rule("Django", "framework",
         cookies=((r"csrftoken$", 0.7), r"django_language$"),
         body=((r"""name=["']csrfmiddlewaretoken["']""", 0.9),
               (r"django version:</th>\s{0,40}<td>(?:<pre>)?<V>", 0.95),
               (r"""["'(]/static/admin/(?:css|js|img)/""", 0.7)),
         implies=("Python",)),
    Rule("Django debug page", "framework",
         body=(r"you're seeing this error because you have <code>debug = true</code>",
               (r"""<div id=["']djdebug["']""", 0.9)),
         implies=("Django",), review="debug"),
    Rule("Django admin", "framework",
         body=(r"<title>log in \| django site admin</title>",
               (r"""<body class=["'][^"']{0,60}\blogin\b[^"']{0,60}["'][^>]{0,200}data-admin-utc-offset""", 0.9)),
         implies=("Django",), review="admin-ui"),
    Rule("Django REST framework", "framework",
         body=(r"<title>[^<]{0,80}django rest framework",
               (r"""["'(]/static/rest_framework/""", 0.9)),
         implies=("Django",)),
    Rule("Flask", "framework",
         headers=(("server", r"\bwerkzeug\b", 0.5),),
         implies=("Python",)),
    Rule("Werkzeug debugger", "framework",
         body=(r"<title>[^<]{0,120}// werkzeug debugger</title>",
               (r"\?__debugger__=yes&", 0.9),
               (r"werkzeug\.debug\b", 0.7)),
         implies=("Werkzeug",), review="debug"),
    Rule("FastAPI", "framework",
         body=(r"<title>fastapi - (?:swagger ui|redoc)</title>",
               (r"fastapi\.tiangolo\.com/img/favicon", 0.9),
               (r"^\s{0,8}\{\"detail\":\"not found\"\}\s{0,8}$", 0.5)),
         implies=("Python",)),
    Rule("Ruby on Rails", "framework",
         headers=(("x-runtime", r"^\d{1,4}\.\d{3,9}$", 0.55),),
         cookies=((r"_[a-z0-9_]{1,40}_session$", 0.5),),
         body=(r"""name=["']csrf-param["'] content=["']authenticity_token["']""",
               (r"data-turbo(?:links)?-track=", 0.8),
               (r"/rails/active_storage/", 0.9),
               (r"/assets/application-[0-9a-f]{32,64}\.(?:js|css)", 0.7)),
         implies=("Ruby",)),
    Rule("Rails error page", "framework",
         body=(r"<title>action controller: exception caught</title>",
               (r"<code>rails\.root: ", 0.9)),
         implies=("Ruby on Rails",), review="debug"),
    Rule("Sinatra", "framework",
         body=(r"sinatra doesn.{1,3}t know this ditty",),
         implies=("Ruby",)),
    Rule("Phoenix", "framework",
         body=((r"\sdata-phx-(?:main|session|static)\b", 0.9),)),
    Rule("Spring Boot", "framework",
         headers=(("x-application-context", ""),),
         body=(r"<h1>whitelabel error page</h1>",
               r"this application has no explicit mapping for /error",
               (r"""\{"timestamp":"?[^",]{1,40}"?,"status":\d{3},"error":"[^"]{1,60}","""
                r"""(?:"(?:message|exception|trace)":"[^"]{0,200}",){0,3}"path":\"""", 0.8)),
         implies=("Java",)),
    Rule("Spring Boot Actuator", "framework",
         headers=(("content-type", r"application/vnd\.spring-boot\.actuator\b"),),
         body=(r"""\{"_links":\{"self":\{"href":"[^"]{1,200}/actuator["/]""",
               (r"""^\s{0,8}\{"status":"(?:up|down|out_of_service)"[,}]""", 0.6)),
         implies=("Spring Boot",), review="debug"),
    Rule("JavaServer Faces", "framework",
         body=(r"""name=["'](?:javax|jakarta)\.faces\.viewstate["']""",),
         implies=("Java",)),
    Rule("Play Framework", "framework",
         cookies=(r"play_session$", r"play_flash$"),
         implies=("Java",)),
    Rule("Apollo Server", "framework",
         body=((r"""\"extensions\":\{\"code\":\"(?:graphql_validation_failed|graphql_parse_failed|"""
                r"""bad_user_input|persisted_query_not_found|operation_resolution_failure)\"""", 0.8),
               (r"embeddable-sandbox\.cdn\.apollographql\.com", 0.9),
               (r"apollo-require-preflight", 0.9)),
         implies=("GraphQL", "Node.js")),

    # ------------------------------------------------------------------- cms
    Rule("WordPress", "cms",
         headers=(("link", r"""rel=["']https://api\.w\.org/["']"""),
                  ("x-pingback", r"/xmlrpc\.php$"),
                  ("x-redirect-by", r"^wordpress\b")),
         cookies=(r"wordpress_(?:logged_in|sec|test_cookie)", r"wp-settings-(?:time-)?\d"),
         meta=(r"^wordpress(?: <V>)?",),
         body=((r"/wp-includes/(?:css/[^\s\"'<>?]{1,120}|js/wp-emoji-release\.min\.js)\?ver=<V>", 0.9),
               (r"/wp-content/(?:themes|plugins|uploads)/", 0.85),
               (r"/wp-includes/(?:js|css|images)/", 0.85),
               (r"/wp-json/", 0.7)),
         url=((r"/wp-(?:admin|content|includes|json)/|/wp-login\.php|/xmlrpc\.php", 0.8),),
         implies=("PHP",)),
    Rule("Drupal", "cms",
         headers=(("x-generator", r"^drupal(?: <V>)?"),
                  ("x-drupal-cache", ""),
                  ("x-drupal-dynamic-cache", "")),
         meta=(r"^drupal(?: <V>)?",),
         body=((r"""data-drupal-(?:selector|link-system-path)=""", 0.9),
               (r"\bdrupal\.settings\b", 0.85),
               (r"""<script [^<>]{0,120}data-drupal-selector=["']drupal-settings-json["']""", 0.95),
               (r"/sites/(?:default|all)/(?:files|themes|modules)/", 0.75)),
         implies=("PHP",)),
    Rule("Joomla", "cms",
         meta=(r"^joomla!",),
         body=((r"/media/(?:jui|system)/js/", 0.8),
               (r"""["'=(]/components/com_[a-z0-9_]{2,40}/""", 0.75),
               (r"/index\.php\?option=com_[a-z0-9_]{2,40}", 0.75)),
         url=((r"[?&]option=com_[a-z0-9_]{2,40}", 0.7), (r"/administrator/index\.php", 0.5)),
         implies=("PHP",)),
    Rule("TYPO3", "cms",
         meta=(r"^typo3\b(?: cms)?(?: <V>)?",),
         body=((r"""["'=(]/?typo3(?:conf|temp)/""", 0.85),),
         implies=("PHP",)),
    Rule("MediaWiki", "cms",
         meta=(r"^mediawiki(?: <V>)?",),
         body=((r"""<body class=["']mediawiki """, 0.9),),
         implies=("PHP",)),
    Rule("Moodle", "cms",
         cookies=(r"moodlesession",),
         body=((r"\bm\.cfg = \{\"wwwroot\"", 0.9),),
         implies=("PHP",)),
    Rule("phpBB", "cms",
         cookies=(r"phpbb\d?_[a-z0-9]{3,12}_(?:sid|u|k)$",),
         body=((r"powered by <a href=\"https://www\.phpbb\.com/\"", 0.9),),
         implies=("PHP",)),
    Rule("Bitrix", "cms",
         headers=(("x-powered-cms", r"^bitrix\b"),),
         cookies=(r"bitrix_sm_",),
         body=((r"""["'=(]/bitrix/(?:js|templates|cache)/""", 0.85),),
         implies=("PHP",)),
    Rule("Craft CMS", "cms",
         headers=(("x-powered-by", r"\bcraft cms\b"),),
         cookies=(r"craftsessionid$",),
         implies=("PHP",)),
    Rule("Ghost", "cms",
         headers=(("x-ghost-cache-status", ""),),
         meta=(r"^ghost(?: <V>)?",),
         implies=("Node.js",)),
    Rule("Strapi", "cms",
         headers=(("x-powered-by", r"^strapi\b"),),
         implies=("Node.js",)),
    Rule("Squarespace", "cms",
         headers=(("server", r"^squarespace$"),),
         body=((r"static1\.squarespace\.com/", 0.85),)),
    Rule("Wix", "cms",
         headers=(("x-wix-request-id", ""),),
         meta=(r"^wix\.com website builder",),
         body=((r"static\.(?:wixstatic|parastorage)\.com/", 0.8),)),
    Rule("Webflow", "cms",
         meta=(r"^webflow$",),
         body=((r"\sdata-wf-(?:site|page)=", 0.9),)),
    Rule("HubSpot CMS", "cms",
         headers=(("x-hs-hub-id", ""),
                  ("x-powered-by", r"^hubspot$")),
         meta=(r"^hubspot$",)),
    Rule("Adobe Experience Manager", "cms",
         body=((r"""["'=(]/etc\.clientlibs/""", 0.9),
               (r"""["'=(]/etc/designs/[a-z0-9_-]{1,60}/""", 0.8),
               (r"""["'=(]/content/dam/[a-z0-9_-]{1,60}/""", 0.7)),
         implies=("Java",)),
    Rule("Sitecore", "cms",
         cookies=(r"sc_analytics_global_cookie$", r"sc_expview$"),
         body=((r"""["'=(]/-/media/[^\s"'<>]{1,120}\.ashx""", 0.8),),
         url=((r"/sitecore/(?:login|shell|admin)\b", 0.9),),
         implies=("ASP.NET",)),
    Rule("Umbraco", "cms",
         headers=(("x-umbraco-version", r"^<V>"),),
         body=((r"""["'=(]/umbraco/(?:surface|api|backoffice)/""", 0.85),),
         url=((r"/umbraco(?:$|[/?#])", 0.8),),
         implies=("ASP.NET",)),
    Rule("DNN", "cms",
         cookies=(r"dotnetnukeanonymous$", r"\.dotnetnuke$"),
         body=((r"""["'=(]/desktopmodules/[a-z0-9_.-]{1,60}/""", 0.85),
               (r"\bdnnvariable\b", 0.85)),
         implies=("ASP.NET",)),
    Rule("Microsoft SharePoint", "cms",
         headers=(("microsoftsharepointteamservices", r"^<V>"),
                  ("sprequestguid", ""),
                  ("x-sharepointhealthscore", "")),
         body=((r"""["'=(]/_layouts/15/""", 0.85),),
         implies=("ASP.NET",)),
    Rule("Liferay", "cms",
         headers=(("liferay-portal", r"^liferay [a-z ]{0,40}?(?:<V>)?"),),
         cookies=(r"guest_language_id$", (r"cookie_support$", 0.6)),
         body=((r"\bliferay\.themedisplay\b", 0.9),),
         implies=("Java",)),

    # ------------------------------------------------------------- ecommerce
    Rule("WooCommerce", "ecommerce",
         meta=(r"^woocommerce(?: <V>)?",),
         cookies=(r"woocommerce_(?:cart_hash|items_in_cart)$", r"wp_woocommerce_session_"),
         body=((r"/wp-content/plugins/woocommerce/", 0.9),),
         implies=("WordPress",)),
    Rule("Magento", "ecommerce",
         headers=(("x-magento-cache-debug", ""),
                  ("x-magento-tags", ""),
                  ("x-magento-cache-control", "")),
         cookies=(r"mage-(?:cache-(?:storage|sessid)|messages|translation)",),
         body=((r"""type=["']text/x-magento-init["']""", 0.95),
               (r"/static/version\d{6,12}/(?:frontend|adminhtml)/", 0.9),
               (r"\bmage\.cookies\.", 0.85),
               (r"""["'=(]/skin/frontend/[a-z0-9_-]{1,40}/""", 0.75)),
         implies=("PHP",)),
    Rule("Shopify", "ecommerce",
         headers=(("x-shopid", ""),
                  ("x-shopify-stage", ""),
                  ("x-shardid", "", 0.6),
                  ("powered-by", r"^shopify$")),
         cookies=(r"_shopify_(?:y|s|sa_t|sa_p)$", r"cart_currency$"),
         body=((r"cdn\.shopify\.com/", 0.8),
               (r"\bshopify\.(?:theme|shop|routes|currency) = ", 0.9))),
    Rule("PrestaShop", "ecommerce",
         headers=(("powered-by", r"^prestashop$"),),
         meta=(r"^prestashop\b",),
         cookies=(r"prestashop-[0-9a-f]{32}$",),
         body=((r"\bvar prestashop = \{", 0.9),),
         implies=("PHP",)),
    Rule("OpenCart", "ecommerce",
         cookies=(r"ocsessid$",),
         body=((r"index\.php\?route=(?:common|product|checkout|account)/[a-z_]{2,30}", 0.8),),
         implies=("PHP",)),
    Rule("BigCommerce", "ecommerce",
         body=((r"cdn\d{1,2}\.bigcommerce\.com/", 0.85),)),
    Rule("Salesforce Commerce Cloud", "ecommerce",
         cookies=(r"dwsid$", r"dwanonymous_", r"dwsecuretoken_"),
         body=((r"/on/demandware\.(?:static|store)/", 0.9),)),
    Rule("Stripe.js", "ecommerce",
         scripts=(r"js\.stripe\.com/v\d{1,2}\b",),
         body=((r"""["'/]js\.stripe\.com/v\d{1,2}\b""", 0.75),),
         cookies=(r"__stripe_(?:mid|sid)$",)),
    Rule("PayPal SDK", "ecommerce",
         scripts=(r"\.paypal\.com/sdk/js\b", r"paypalobjects\.com/api/checkout(?:\.min)?\.js")),
    Rule("Braintree", "ecommerce",
         scripts=(r"js\.braintreegateway\.com/(?:web/<V>/|v\d)",)),
    Rule("Adyen", "ecommerce",
         scripts=(r"checkoutshopper-(?:live|test)[a-z0-9.-]{0,20}\.adyen\.com/",)),

    # ------------------------------------------------------------------- cdn
    Rule("Cloudflare", "cdn",
         headers=(("server", r"^cloudflare\b"),
                  ("cf-ray", ""),
                  ("cf-cache-status", ""),
                  ("cf-mitigated", "")),
         cookies=(r"__cf_bm$", r"cf_clearance$", r"__cfduid$", r"__cflb$", r"_cfuvid$"),
         body=((r"""["'=(]/cdn-cgi/(?:challenge-platform|scripts|l/email-protection)\b""", 0.85),)),
    Rule("Akamai", "cdn",
         headers=(("server", r"^akamai(?:ghost|netstorage)\b"),
                  ("x-akamai-transformed", ""),
                  ("x-akamai-request-id", ""),
                  ("akamai-grn", ""),
                  ("x-akamai-staging", "")),
         cookies=(r"ak_bmsc$", r"bm_s[vz]$", r"_abck$", r"akamai_")),
    Rule("Fastly", "cdn",
         headers=(("x-served-by", r"\bcache-[a-z]{3}\d{0,8}", 0.85),
                  ("x-fastly-request-id", ""),
                  ("fastly-debug-digest", ""),
                  ("x-timer", r"^s\d{6,12}\.\d{1,9},vs\d", 0.85))),
    Rule("Amazon CloudFront", "cdn",
         headers=(("x-amz-cf-id", ""),
                  ("x-amz-cf-pop", ""),
                  ("server", r"^cloudfront$"),
                  ("via", r"\.cloudfront\.net \(cloudfront\)"),
                  ("x-cache", r"\bfrom cloudfront$")),
         body=((r"generated by cloudfront \(cloudfront\)", 0.9),),
         implies=("Amazon Web Services",)),
    Rule("Azure Front Door", "cdn",
         headers=(("x-azure-ref", "", 0.85),
                  ("x-fd-healthprobe", ""),
                  ("x-azure-fdid", "")),
         implies=("Microsoft Azure",)),
    Rule("Imperva", "cdn",
         headers=(("x-iinfo", ""),
                  ("x-cdn", r"^(?:incapsula|imperva)\b")),
         cookies=(r"incap_ses_", r"visid_incap_", r"nlbi_\d"),
         body=((r"/_incapsula_resource\?", 0.9),)),
    Rule("Sucuri", "cdn",
         headers=(("server", r"^sucuri/cloudproxy\b"),
                  ("x-sucuri-id", ""),
                  ("x-sucuri-cache", ""))),
    Rule("BunnyCDN", "cdn",
         headers=(("server", r"^bunnycdn\b"),
                  ("cdn-pullzone", ""),
                  ("cdn-requestid", "", 0.7))),
    Rule("KeyCDN", "cdn",
         headers=(("server", r"^keycdn-engine\b"),)),
    Rule("Varnish", "cdn",
         headers=(("x-varnish", ""),
                  ("via", r"\bvarnish\b", 0.85),
                  ("server", r"^varnish\b"))),
    Rule("jsDelivr", "cdn",
         scripts=(r"//cdn\.jsdelivr\.net/",)),
    Rule("cdnjs", "cdn",
         scripts=(r"//cdnjs\.cloudflare\.com/ajax/libs/",)),
    Rule("unpkg", "cdn",
         scripts=(r"//unpkg\.com/",)),
    Rule("Polyfill.io", "cdn",
         scripts=(r"//(?:cdn\.)?polyfill\.io/v\d/",)),

    # ----------------------------------------------------------------- cloud
    Rule("Amazon Web Services", "cloud",
         headers=(("x-amzn-trace-id", "", 0.85),
                  ("x-amzn-requestid", "", 0.85),
                  ("x-amz-request-id", "", 0.85),
                  ("x-amz-id-2", "", 0.85))),
    Rule("Amazon S3", "cloud",
         headers=(("server", r"^amazons3$"),
                  ("x-amz-bucket-region", "")),
         body=((r"<listbucketresult xmlns=\"http://s3\.amazonaws\.com/doc/", 0.95),
               (r"<error><code>(?:nosuchbucket|nosuchkey|accessdenied|permanentredirect|"
                r"allaccessdisabled|invalidbucketname)</code>", 0.7)),
         implies=("Amazon Web Services",)),
    Rule("AWS Elastic Load Balancing", "cloud",
         headers=(("server", r"^awselb(?:/<V>)?"),),
         cookies=(r"awsalb(?:cors|tg|tgcors)?$", r"awselb$"),
         implies=("Amazon Web Services",)),
    Rule("AWS WAF", "cloud",
         headers=(("x-amzn-waf-action", ""),),
         cookies=(r"aws-waf-token$",),
         implies=("Amazon Web Services",)),
    Rule("Microsoft Azure", "cloud",
         headers=(("x-ms-request-id", "", 0.7),
                  ("x-msedge-ref", "", 0.7),
                  ("x-ms-middleware-request-id", "", 0.8)),
         cookies=(r"arraffinity(?:samesite)?$",)),
    Rule("Azure Blob Storage", "cloud",
         headers=(("server", r"\bwindows-azure-blob(?:/<V>)?"),
                  ("x-ms-blob-type", "")),
         body=((r"<error><code>(?:resourcenotfound|blobnotfound|containernotfound|"
                r"publicaccessnotpermitted|authenticationfailed)</code>", 0.8),),
         implies=("Microsoft Azure",)),
    Rule("Google Cloud", "cloud",
         headers=(("server", r"^google frontend$"),
                  ("via", r"^1\.1 google$", 0.85),
                  ("x-cloud-trace-context", ""),
                  ("x-guploader-uploadid", "", 0.85))),
    Rule("Google Cloud Storage", "cloud",
         headers=(("x-goog-generation", ""),
                  ("x-goog-hash", ""),
                  ("x-goog-storage-class", ""),
                  ("x-goog-stored-content-length", "")),
         body=((r"<error><code>(?:nosuchbucket|nosuchkey|accessdenied)</code><message>", 0.4),),
         implies=("Google Cloud",)),
    Rule("Firebase", "cloud",
         scripts=(r"/firebasejs/<V>/", r"/firebase-app(?:-compat)?\.js"),
         body=((r"\b[a-z0-9-]{4,40}\.firebaseio\.com\b", 0.85),
               (r"\b[a-z0-9-]{4,40}\.firebaseapp\.com\b", 0.85),
               (r"firebasestorage\.googleapis\.com/", 0.85)),
         implies=("Google Cloud",)),
    Rule("Supabase", "cloud",
         body=((r"\b[a-z0-9]{16,24}\.supabase\.co\b", 0.85),),
         headers=(("sb-gateway-version", ""),)),
    Rule("Vercel", "cloud",
         headers=(("server", r"^vercel$"),
                  ("x-vercel-id", ""),
                  ("x-vercel-cache", ""))),
    Rule("Netlify", "cloud",
         headers=(("server", r"^netlify\b"),
                  ("x-nf-request-id", ""))),
    Rule("Heroku", "cloud",
         headers=(("via", r"\b(?:vegur|heroku-router)\b"),
                  ("server", r"^heroku\b"),
                  ("reporting-endpoints", r"heroku", 0.85)),
         body=((r"herokucdn\.com/error-pages/", 0.9),)),
    Rule("GitHub Pages", "cloud",
         headers=(("server", r"^github\.com$"),
                  ("x-github-request-id", "", 0.85))),
    Rule("Fly.io", "cloud",
         headers=(("server", r"^fly/"),
                  ("fly-request-id", ""))),
    Rule("Render", "cloud",
         headers=(("x-render-origin-server", ""),
                  ("rndr-id", ""))),
    Rule("DigitalOcean App Platform", "cloud",
         headers=(("x-do-app-origin", ""),
                  ("x-do-orig-status", ""))),
    Rule("WP Engine", "cloud",
         headers=(("x-powered-by", r"^wp engine\b"),
                  ("wpe-backend", "")),
         implies=("WordPress",)),

    # ----------------------------------------------------------- api gateway
    Rule("Kong", "api-gateway",
         headers=(("x-kong-upstream-latency", ""),
                  ("x-kong-proxy-latency", ""),
                  ("x-kong-request-id", ""),
                  ("via", r"\bkong/<V>"),
                  ("server", r"^kong/<V>")),
         body=((r"""\{\s{0,8}"message"\s{0,2}:\s{0,2}"no route matched with those values\"""", 0.9),)),
    Rule("Apigee", "api-gateway",
         headers=(("x-apigee-fault-code", ""),
                  ("x-apigee-fault-source", ""),
                  ("server", r"^apigee\b")),
         body=((r"""\{"fault":\{"faultstring":"[^"]{0,200}","detail":\{"errorcode":\"""", 0.9),
               (r"""\"errorcode\":\"(?:messaging\.adaptors|steps\.|protocol\.http|oauth\.v2)\.""", 0.85))),
    Rule("Amazon API Gateway", "api-gateway",
         headers=(("x-amz-apigw-id", ""),
                  ("x-amzn-errortype", "", 0.6)),
         body=((r"""^\s{0,8}\{"message":"missing authentication token"\}""", 0.8),),
         implies=("Amazon Web Services",)),
    Rule("Azure API Management", "api-gateway",
         headers=(("ocp-apim-trace-location", ""),
                  ("ocp-apim-apiid", "")),
         body=((r"access denied due to (?:missing|invalid) subscription key", 0.95),),
         implies=("Microsoft Azure",)),
    Rule("Azure Application Gateway", "api-gateway",
         headers=(("server", r"^microsoft-azure-application-gateway(?:/v\d)?"),),
         cookies=(r"applicationgatewayaffinity(?:cors)?$",),
         implies=("Microsoft Azure",)),
    Rule("Tyk", "api-gateway",
         headers=(("x-tyk-api-expires", ""),
                  ("x-generator", r"^tyk\.io$"))),
    Rule("Apache APISIX", "api-gateway",
         headers=(("server", r"^apisix(?:/<V>)?"),)),
    Rule("KrakenD", "api-gateway",
         headers=(("x-krakend", r"^version <V>"),
                  ("x-krakend-completed", ""))),
    Rule("Istio", "api-gateway",
         headers=(("server", r"^istio-envoy$"),),
         implies=("Envoy",)),
    Rule("Hasura", "api-gateway",
         body=((r"""\"extensions\":\{\"path\":\"\$[^"]{0,80}\",\"code\":\"[a-z-]{3,40}\"""", 0.85),
               (r"""\{"path":"\$","error":"resource does not exist","code":"not-found"\}""", 0.95),
               (r"<title>hasura (?:console|graphql engine)", 0.9)),
         implies=("GraphQL",)),

    # ------------------------------------------------------------------ auth
    Rule("Keycloak", "auth",
         cookies=(r"keycloak_(?:session|identity|locale)", r"kc_restart$", (r"auth_session_id", 0.7)),
         scripts=(r"/resources/[a-z0-9]{3,8}/(?:login|common|welcome)/keycloak",
                  r"/(?:js/)?keycloak(?:\.min)?\.js"),
         body=((r"/realms/[a-z0-9_.-]{1,64}/(?:protocol/openid-connect|login-actions|account)\b", 0.85),
               (r"""<body class=["'][^"']{0,60}login-pf\b""", 0.7)),
         url=((r"/realms/[a-z0-9_.-]{1,64}/(?:protocol|login-actions|account|\.well-known)\b", 0.8),),
         implies=("Java",)),
    Rule("Okta", "auth",
         headers=(("x-okta-request-id", ""),),
         cookies=(r"okta-oauth-(?:nonce|state)$",),
         body=((r"\b[a-z0-9-]{1,40}\.oktacdn\.com/", 0.9),
               (r"""id=["']okta-sign-in["']""", 0.9),
               (r"\b[a-z0-9-]{2,40}\.okta(?:preview)?\.com/(?:oauth2|app|login)/", 0.8))),
    Rule("Auth0", "auth",
         headers=(("x-auth0-requestid", ""),),
         cookies=(r"auth0(?:_compat)?$", r"auth0\.[a-z0-9]{8,40}\.is\.authenticated$"),
         body=((r"cdn\.auth0\.com/", 0.9),
               (r"\b[a-z0-9-]{2,40}\.(?:[a-z]{2}\.)?auth0\.com/(?:authorize|u/login|v2/logout|oauth/token)\b", 0.85))),
    Rule("Microsoft Entra ID", "auth",
         headers=(("x-ms-ests-server", ""),),
         cookies=(r"estsauth(?:persistent|light)?$", r"buid$"),
         body=((r"login\.microsoftonline\.com/[a-z0-9.-]{3,60}/(?:oauth2|saml2|wsfed)\b", 0.85),),
         implies=("Microsoft Azure",)),
    Rule("Amazon Cognito", "auth",
         cookies=(r"cognitoidentityserviceprovider\.",),
         body=((r"cognito-idp\.[a-z]{2}-[a-z]{4,10}-\d\.amazonaws\.com\b", 0.9),
               (r"\.auth\.[a-z]{2}-[a-z]{4,10}-\d\.amazoncognito\.com\b", 0.9)),
         implies=("Amazon Web Services",)),
    Rule("NextAuth.js", "auth",
         cookies=(r"(?:__secure-|__host-)?(?:next-auth|authjs)\.(?:session-token|csrf-token|callback-url)",),
         implies=("Next.js",)),
    Rule("IdentityServer", "auth",
         cookies=(r"idsrv(?:\.session|\.external)?$",),
         implies=("ASP.NET",)),
    Rule("ForgeRock Access Management", "auth",
         cookies=(r"iplanetdirectorypro$", r"amlbcookie$"),
         implies=("Java",)),
    Rule("Shibboleth", "auth",
         cookies=(r"_shibsession_", r"_shibstate_")),
    Rule("OAuth2 Proxy", "auth",
         cookies=(r"_oauth2_proxy(?:_csrf)?",),
         headers=(("gap-auth", ""),)),
    Rule("Apereo CAS", "auth",
         cookies=((r"tgc$", 0.6),),
         body=((r"""<form [^<>]{0,200}id=["']fm1["']""", 0.7),
               (r"/cas/login\?service=", 0.8))),

    # ----------------------------------------------------------- database ui
    Rule("phpMyAdmin", "database-ui",
         cookies=(r"phpmyadmin(?:_https)?$", r"pma(?:user|auth)-\d", r"pma_lang(?:_https)?$"),
         body=(r"<title>phpmyadmin",
               (r"""pma_version:["']<V>""", 0.95),
               (r"""name=["']pma_username["']""", 0.95),
               (r"phpmyadmin\.css\.php\?[^\s\"'<>]{0,80}\bv=<V>", 0.9)),
         implies=("PHP",), review="admin-ui"),
    Rule("Adminer", "database-ui",
         cookies=(r"adminer_(?:sid|key|permanent|version)$",),
         body=(r"<title>[^<]{0,80} - adminer</title>",
               (r"""<span class=["']version["']>\s{0,8}<V>""", 0.9),
               (r"https://www\.adminer\.org/", 0.7)),
         implies=("PHP",), review="admin-ui"),
    Rule("pgAdmin", "database-ui",
         cookies=(r"pga4_session$",),
         body=(r"<title>pgadmin 4</title>",),
         implies=("Python",), review="admin-ui"),
    Rule("Kibana", "database-ui",
         headers=(("kbn-name", ""),
                  ("kbn-version", r"^<V>"),
                  ("kbn-license-sig", "")),
         body=((r"<kbn-injected-metadata\b", 0.95),
               (r"""class=["']kbnwelcome""", 0.9)),
         review="admin-ui"),
    Rule("Elasticsearch", "database-ui",
         headers=(("x-elastic-product", r"^elasticsearch$"),),
         body=((r"""\"tagline\"\s{0,3}:\s{0,3}\"you know, for search\"""", 0.95),
               (r"""\"cluster_uuid\"\s{0,3}:\s{0,3}\"[^"]{1,40}\",\s{0,8}\"version\"\s{0,3}:\s{0,3}\{"""
                r"""\s{0,8}\"number\"\s{0,3}:\s{0,3}\"<V>""", 0.95)),
         review="admin-ui"),
    Rule("Apache CouchDB", "database-ui",
         headers=(("server", r"^couchdb(?:/<V>)?"),),
         body=((r"""\{"couchdb":"welcome","version":"<V>""", 0.95),),
         review="admin-ui"),
    Rule("Apache Solr", "database-ui",
         body=(r"<title>solr admin</title>",
               (r"""["'=(](?:/solr)?/(?:css|js)/angular/[a-z-]{2,30}\.(?:css|js)\?_=<V>""", 0.7)),
         url=((r"/solr/(?:#|admin/|[a-z0-9_-]{1,60}/select\b)", 0.8),),
         implies=("Java",), review="admin-ui"),
    Rule("mongo-express", "database-ui",
         cookies=(r"mongo-express$",),
         body=(r"<title>[^<]{0,60}mongo express</title>",),
         implies=("Node.js",), review="admin-ui"),
    Rule("Redis Commander", "database-ui",
         body=(r"<title>redis commander",),
         implies=("Node.js",), review="admin-ui"),
    Rule("InfluxDB", "database-ui",
         headers=(("x-influxdb-version", r"^v?<V>"),
                  ("x-influxdb-build", "")),
         review="admin-ui"),
    Rule("RabbitMQ Management", "database-ui",
         body=(r"<title>rabbitmq management</title>",),
         review="admin-ui"),
    Rule("MinIO", "database-ui",
         headers=(("server", r"^minio\b"),
                  ("x-minio-deployment-id", "")),
         body=((r"<title>minio (?:console|browser)</title>", 0.95),),
         review="admin-ui"),

    # --------------------------------------------- other: admin and dev tools
    Rule("Grafana", "other",
         cookies=(r"grafana_sess(?:ion)?(?:_expiry)?$",),
         body=((r"\bwindow\.grafanabootdata\b", 0.95),
               r"<title>grafana</title>",
               (r"""\"buildinfo\":\{[^{}]{0,300}\"version\":\"<V>""", 0.95),
               (r"""["'=(]public/build/(?:app|grafana)\.[0-9a-f]{8,40}\.(?:js|css)""", 0.8)),
         review="admin-ui"),
    Rule("Prometheus", "other",
         body=(r"<title>prometheus time series collection and processing server</title>",),
         review="admin-ui"),
    Rule("Jenkins", "other",
         headers=(("x-jenkins", r"^<V>"),
                  ("x-hudson", ""),
                  ("x-jenkins-session", ""),
                  ("x-instance-identity", "", 0.7)),
         cookies=((r"jsessionid\.[0-9a-f]{8}$", 0.8),),
         body=((r"jenkins ver\. <V>", 0.9),
               (r"<title>[^<]{0,80}\[jenkins\]</title>", 0.9)),
         implies=("Java",), review="admin-ui"),
    Rule("GitLab", "other",
         headers=(("x-gitlab-meta", ""),
                  ("x-gitlab-feature-category", "")),
         cookies=(r"_gitlab_session$",),
         body=((r"""<meta content=["']gitlab["'] property=["']og:site_name["']""", 0.95),
               (r"\bgon\.gitlab_url\b", 0.9)),
         implies=("Ruby on Rails",)),
    Rule("Gitea", "other",
         cookies=(r"i_like_gitea$",),
         body=((r"powered by gitea\b", 0.9),)),
    Rule("Gogs", "other",
         cookies=(r"i_like_gogs$",)),
    Rule("Jira", "other",
         headers=(("x-ausername", "", 0.7),
                  ("x-asessionid", "", 0.7)),
         cookies=((r"atlassian\.xsrf\.token$", 0.8),),
         body=((r"""<meta name=["']application-name["'] content=["']jira["'][^<>]{0,120}data-version=["']<V>""", 0.95),
               (r"""<body id=["']jira["']""", 0.9),
               (r"""["'=(]/s/[^\s"'<>]{1,200}/_/download/(?:batch|resources)/(?:com\.atlassian\.jira|jira\.)""", 0.9)),
         implies=("Java",)),
    Rule("Confluence", "other",
         headers=(("x-confluence-request-time", ""),),
         body=((r"""<meta name=["']confluence-(?:base-url|context-path)["']""", 0.95),
               (r"""<meta name=["']ajs-version-number["'] content=["']<V>""", 0.9),
               (r"\bcom\.atlassian\.confluence\b", 0.8)),
         implies=("Java",)),
    Rule("Bitbucket Server", "other",
         cookies=(r"bitbucketsessionid$",),
         implies=("Java",)),
    Rule("SonarQube", "other",
         body=((r"<title>sonarqube</title>", 0.9),
               (r"\bwindow\.serverstatus = ", 0.7)),
         implies=("Java",), review="admin-ui"),
    Rule("Sonatype Nexus", "other",
         headers=(("server", r"^nexus/<V>"),),
         body=((r"<title>(?:sonatype )?nexus repository manager</title>", 0.95),),
         implies=("Java",), review="admin-ui"),
    Rule("JFrog Artifactory", "other",
         headers=(("x-artifactory-id", ""),
                  ("x-artifactory-node-id", ""),
                  ("x-jfrog-version", r"\bartifactory/<V>"),
                  ("server", r"^artifactory/<V>")),
         implies=("Java",), review="admin-ui"),
    Rule("Argo CD", "other",
         body=(r"<title>argo cd</title>",),
         review="admin-ui"),
    Rule("Kubernetes Dashboard", "other",
         body=(r"<title>kubernetes dashboard</title>",),
         review="admin-ui"),
    Rule("Kubernetes API", "other",
         body=((r"""\{\s{0,8}"kind"\s{0,2}:\s{0,2}"status",\s{0,8}"apiversion"\s{0,2}:\s{0,2}"v1\"""", 0.9),),
         headers=(("x-kubernetes-pf-flowschema-uid", ""),)),
    Rule("Portainer", "other",
         body=(r"<title>portainer</title>",),
         review="admin-ui"),
    Rule("Apache Airflow", "other",
         body=(r"<title>airflow(?: - [^<]{0,60})?</title>",
               (r"""["'=(]/static/dist/airflow[a-z_.-]{0,40}\.(?:js|css)""", 0.9)),
         implies=("Python",), review="admin-ui"),
    Rule("Jupyter", "other",
         body=(r"<title>(?:jupyter notebook|jupyterlab|jupyter server|home page - select or create a notebook)</title>",
               (r"""<body[^<>]{0,200}data-jupyter-api-token=""", 0.95)),
         implies=("Python",), review="admin-ui"),
    Rule("HashiCorp Consul", "other",
         headers=(("x-consul-index", ""),
                  ("x-consul-knownleader", "")),
         review="admin-ui"),
    Rule("Zabbix", "other",
         cookies=(r"zbx_session(?:id)?$",),
         body=((r"<title>[^<]{0,60}zabbix</title>", 0.8),),
         implies=("PHP",), review="admin-ui"),
    Rule("Webmin", "other",
         headers=(("server", r"^miniserv/<V>"),),
         review="admin-ui"),
    Rule("cPanel", "other",
         headers=(("server", r"^cpsrvd(?:/<V>)?"),),
         cookies=(r"cprelogin$", r"cpsession$"),
         review="admin-ui"),
    Rule("Plesk", "other",
         headers=(("x-powered-by", r"^plesk(?:lin|win)\b"),),
         review="admin-ui"),
    Rule("Roundcube", "other",
         cookies=(r"roundcube_sess(?:id|auth)$",),
         implies=("PHP",)),
    Rule("Outlook Web App", "other",
         headers=(("x-owa-version", r"^<V>"),
                  ("x-feserver", "", 0.6)),
         body=((r"""["'=(]/owa/auth/(?:logon\.aspx|<V>/)""", 0.9),),
         url=((r"/owa/auth/logon\.aspx", 0.8),),
         implies=("Microsoft IIS", "ASP.NET")),
    Rule("Citrix Gateway", "other",
         cookies=(r"nsc_(?:aaac|tmas|tass|vpnerr)$",),
         body=(r"<title>(?:citrix|netscaler) gateway</title>",
               (r"""["'=(]/vpn/(?:js/gateway_login|resources)\b""", 0.85))),
    Rule("Citrix NetScaler", "other",
         headers=(("via", r"\bns-cache-\d", 0.9),
                  ("cneonction", "", 0.8),
                  ("nncoection", "", 0.8)),
         cookies=((r"nsc_[a-z0-9_.-]{4,80}", 0.6),)),
    Rule("F5 BIG-IP", "other",
         headers=(("server", r"^big-?ip$"),),
         cookies=(r"bigipserver", r"f5_cspm$", r"f5avr", (r"ts[0-9a-f]{6,8}$", 0.5),
                  r"mrhsession$", r"lastmrh_session$")),
    Rule("Palo Alto GlobalProtect", "other",
         body=((r"""["'=(]/global-protect/(?:login\.esp|portal/)""", 0.9),),
         url=((r"/global-protect/(?:login\.esp|portal/|prelogin\.esp)", 0.8),)),
    Rule("Ivanti Connect Secure", "other",
         cookies=(r"dssignin$", r"dsid$"),
         body=((r"""["'=(]/dana-na/(?:auth|css|imgs)/""", 0.9),),
         url=((r"/dana-na/auth/", 0.8),)),
    Rule("FortiGate SSL VPN", "other",
         cookies=(r"svpncookie$",),
         body=((r"""["'=(]/remote/(?:login|fgt_lang)\?""", 0.85),),
         url=((r"/remote/(?:login|logincheck|fgt_lang)\b", 0.7),)),
    Rule("ModSecurity", "other",
         headers=(("server", r"\bmod_security\b"),),
         body=((r"\bmod_security\b", 0.8),
               (r"this error was generated by mod_security", 0.95))),
    Rule("DataDome", "other",
         headers=(("x-datadome", ""),
                  ("x-datadome-cid", "")),
         cookies=(r"datadome$",)),
    Rule("PerimeterX", "other",
         cookies=(r"_px(?:\d|hd|vid|de)?$", r"_pxff_")),
    Rule("Google reCAPTCHA", "other",
         scripts=(r"\.(?:google|recaptcha)\.(?:com|net)/recaptcha/(?:api|enterprise)\.js",),
         body=((r"""class=["']g-recaptcha\b""", 0.9),)),
    Rule("hCaptcha", "other",
         scripts=(r"//(?:js\.)?hcaptcha\.com/1/api\.js",),
         body=((r"""class=["']h-captcha\b""", 0.9),)),
    Rule("Cloudflare Turnstile", "other",
         scripts=(r"//challenges\.cloudflare\.com/turnstile/v\d/api\.js",),
         implies=("Cloudflare",)),
    Rule("OpenSSL", "other",
         headers=(("server", r"\bopenssl/(?P<version>\d\.\d{1,2}\.\d{1,2}[a-z]{0,2})"),)),
    Rule("mod_wsgi", "other",
         headers=(("server", r"\bmod_wsgi/<V>"),),
         implies=("Apache HTTP Server", "Python")),
    Rule("GraphQL", "other",
         body=((r"""\{"data":\{"__(?:schema|typename)\":""", 0.95),
               (r"""\"errors\":\[\{\"message\":\"[^"]{0,200}\",\"locations\":\[\{\"line\":\d{1,6},"""
                r"""\"column\":\d{1,6}\}""", 0.85),
               (r"must provide query string", 0.85),
               (r"""cannot query field \\?["'][a-z0-9_]{1,60}\\?["'] on type""", 0.9)),
         url=((r"/graphql(?:$|[/?#])", 0.6),)),
    Rule("GraphiQL", "other",
         body=(r"<title>[^<]{0,40}graphiql[^<]{0,40}</title>",
               (r"/graphiql(?:\.min)?\.(?:js|css)\b", 0.9),
               (r"\bgraphiql\.createfetcher\b", 0.9)),
         implies=("GraphQL",), review="debug"),
    Rule("GraphQL Playground", "other",
         body=(r"<title>[^<]{0,40}graphql playground[^<]{0,40}</title>",
               (r"\bgraphqlplayground\.init\(", 0.95)),
         implies=("GraphQL",), review="debug"),
    Rule("Swagger UI", "other",
         scripts=(r"\bswagger-ui(?:-dist)?@<V>", r"/swagger-ui/<V>/",
                  r"\bswagger-ui(?:-bundle|-standalone-preset)?(?:\.min)?\.(?:js|css)"),
         body=(r"<title>swagger ui</title>",
               (r"""id=["']swagger-ui["']""", 0.9),
               (r"\bswaggeruibundle\(", 0.95)),
         review="debug"),
    Rule("OpenAPI document", "other",
         body=((r"""^\s{0,8}\{\s{0,8}"(?:openapi|swagger)"\s{0,3}:\s{0,3}"\d\.\d""", 0.95),
               (r"""\"(?:openapi|swagger)\"\s{0,3}:\s{0,3}\"\d\.\d{1,2}(?:\.\d{1,2})?\"""", 0.8)),
         review="debug"),
    Rule("Redoc", "other",
         scripts=(r"\bredoc(?:\.standalone)?(?:\.min)?\.js",),
         body=((r"<redoc\s", 0.9),),
         review="debug"),
    Rule("WSDL service description", "other",
         body=((r"<(?:wsdl:)?definitions\b[^<>]{0,400}xmlns(?::wsdl)?=\"http://schemas\.xmlsoap\.org/wsdl/\"", 0.95),),
         review="debug"),
    Rule("phpinfo", "other",
         body=(r"<title>phpinfo\(\)</title>",
               (r"""<h1 class=["']p["']>php version <V>""", 0.95)),
         implies=("PHP",), review="debug"),
    Rule("Xdebug", "other",
         headers=(("x-xdebug-profile-filename", ""),),
         cookies=(r"xdebug_(?:session|profile|trace)$",),
         body=((r"""<table class=["']xdebug-error\b""", 0.95),),
         implies=("PHP",), review="debug"),
    Rule("PHP DebugBar", "other",
         headers=(("phpdebugbar-id", ""),),
         body=((r"\bnew phpdebugbar\.debugbar\(", 0.95),),
         implies=("PHP",), review="debug"),
    Rule("Apache server-status", "other",
         body=(r"<title>apache status</title>",
               (r"<h1>apache server status for ", 0.95)),
         implies=("Apache HTTP Server",), review="debug"),
    Rule("Hugo", "other",
         meta=(r"^hugo(?: <V>)?",)),
    Rule("Jekyll", "other",
         meta=(r"^jekyll(?: v?<V>)?",)),
    Rule("Docusaurus", "other",
         meta=(r"^docusaurus(?: v?<V>)?",),
         implies=("React",)),
    Rule("Discourse", "other",
         meta=(r"^discourse(?: <V>)?",),
         implies=("Ruby on Rails",)),
    Rule("Webpack", "other",
         body=((r"\bwebpack(?:jsonp|chunk)[a-z0-9_]{0,40}\b", 0.8),)),
    Rule("Vite", "other",
         scripts=(r"/@vite/client\b",),
         body=((r"""<script type=["']module["'] crossorigin src=["'][^"']{0,80}/assets/index[.-][a-z0-9_-]{6,12}\.js""", 0.7),)),
    Rule("Socket.IO", "other",
         scripts=(r"/socket\.io/socket\.io(?:\.min)?\.js", r"/socket\.io/<V>/"),
         cookies=((r"io$", 0.5),),
         implies=("Node.js",)),

    # ------------------------------------------------------------ js-library
    Rule("React", "js-library",
         scripts=(_NB + r"react(?:-dom)?@<V>",
                  r"/react(?:-dom)?/<V>/",
                  _NB + r"react(?:-dom)?(?:[.-]<V>)?(?:\.production|\.development)?(?:\.min)?\.js"),
         body=((r"\sdata-react(?:root|id)=", 0.9),
               (r"__react_devtools_global_hook__", 0.5))),
    Rule("Vue.js", "js-library",
         scripts=(_NB + r"vue@<V>",
                  r"/vue/<V>/",
                  _NB + r"vue(?:[.-]<V>)?(?:\.global|\.runtime|\.esm|\.common)?(?:\.prod)?(?:\.min)?\.js"),
         body=((r"\sdata-v-[0-9a-f]{8}[\s=>\"]", 0.7),
               (r"""\sdata-server-rendered=["']true["']""", 0.85))),
    Rule("Angular", "js-library",
         body=((r"""\sng-version=["']<V>""", 0.95),
               (r"\s_ng(?:host|content)-[a-z0-9-]{3,20}\b", 0.85))),
    Rule("AngularJS", "js-library",
         scripts=(r"/angular(?:\.?js)?/<V>/",
                  _NB + r"angular(?:js)?(?:[.-]<V>)?(?:\.min)?\.js"),
         body=((r"""\sng-app(?:=["'][a-z0-9_.-]{0,60}["'])?[\s>]""", 0.85),
               (r"""\sng-controller=["']""", 0.8))),
    Rule("Svelte", "js-library",
         body=((r"""class=["'][^"'<>]{0,80}\bsvelte-[a-z0-9]{5,8}[\s"']""", 0.85),)),
    Rule("Ember.js", "js-library",
         scripts=(_NB + r"ember(?:[.-]<V>)?(?:\.min|\.prod)?\.js",),
         body=((r"""id=["']ember\d{1,6}["']""", 0.85),
               (r"""class=["'][^"'<>]{0,60}\bember-view\b""", 0.85))),
    Rule("Backbone.js", "js-library",
         scripts=(_NB + r"backbone(?:[.-]<V>)?(?:[.-]min)?\.js",)),
    Rule("Knockout", "js-library",
         scripts=(_NB + r"knockout(?:[.-]<V>)?(?:\.min|\.debug)?\.js",)),
    Rule("Alpine.js", "js-library",
         scripts=(_NB + r"alpinejs(?:@<V>)?\b", r"/alpine(?:\.min)?\.js"),
         body=((r"""\sx-data=["']""", 0.6),)),
    Rule("htmx", "js-library",
         scripts=(_NB + r"htmx\.org(?:@<V>)?\b", _NB + r"htmx(?:\.min)?\.js"),
         body=((r"""\shx-(?:get|post|put|delete|target|swap|trigger)=["']""", 0.7),)),
    Rule("jQuery", "js-library",
         scripts=(_NB + r"jquery[.-]<V>(?:\.slim)?(?:\.min)?\.js",
                  r"/jquery/<V>/jquery\b",
                  _NB + r"jquery@<V>",
                  (_NB + r"jquery(?:\.slim)?(?:\.min)?\.js(?:\?ver=<V>)?", 0.75)),
         body=((r"/\*!? {0,3}jquery (?:javascript library )?v<V>", 0.9),)),
    Rule("jQuery UI", "js-library",
         scripts=(_NB + r"jquery-ui[.-]<V>", r"/jqueryui/<V>/", _NB + r"jquery-ui@<V>",
                  (_NB + r"jquery-ui(?:\.custom)?(?:\.min)?\.(?:js|css)", 0.75)),
         implies=("jQuery",)),
    Rule("jQuery Migrate", "js-library",
         scripts=(_NB + r"jquery-migrate(?:[.-]<V>)?(?:\.min)?\.js",),
         implies=("jQuery",)),
    Rule("Bootstrap", "js-library",
         scripts=(_NB + r"bootstrap@<V>",
                  r"/(?:twitter-)?bootstrap/<V>/",
                  _NB + r"bootstrap[.-]<V>",
                  (_NB + r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:js|css)", 0.75)),
         body=((r"/\*!? {0,3}\n? {0,4}\*? {0,2}bootstrap v<V>", 0.9),)),
    Rule("Lodash", "js-library",
         scripts=(_NB + r"lodash@<V>", r"/lodash(?:\.js)?/<V>/",
                  (_NB + r"lodash(?:\.core)?(?:\.min)?\.js", 0.75))),
    Rule("Underscore.js", "js-library",
         scripts=(r"/underscore(?:\.js)?/<V>/", _NB + r"underscore@<V>",
                  (_NB + r"underscore(?:[.-]min)?\.js", 0.75))),
    Rule("Moment.js", "js-library",
         scripts=(r"/moment(?:\.js)?/<V>/", _NB + r"moment@<V>",
                  (_NB + r"moment(?:-with-locales)?(?:\.min)?\.js", 0.75))),
    Rule("Axios", "js-library",
         scripts=(_NB + r"axios@<V>", r"/axios/<V>/", (_NB + r"axios(?:\.min)?\.js", 0.75))),
    Rule("D3.js", "js-library",
         scripts=(_NB + r"d3@<V>", r"/d3/<V>/", (_NB + r"d3(?:\.v\d)?(?:\.min)?\.js", 0.75))),
    Rule("Handlebars", "js-library",
         scripts=(_NB + r"handlebars@<V>", r"/handlebars(?:\.js)?/<V>/",
                  (_NB + r"handlebars(?:\.runtime)?(?:[.-]v?<V>)?(?:\.min)?\.js", 0.75))),
    Rule("Modernizr", "js-library",
         scripts=(r"/modernizr/<V>/", (_NB + r"modernizr(?:[.-](?:custom|<V>))?(?:\.min)?\.js", 0.8))),
    Rule("RequireJS", "js-library",
         scripts=(r"/require\.?js/<V>/", (_NB + r"require(?:\.min)?\.js", 0.7)),
         body=((r"""<script [^<>]{0,200}\bdata-main=["']""", 0.85),)),
    Rule("Prototype", "js-library",
         scripts=(r"/prototype/<V>/", (_NB + r"prototype(?:[.-]<V>)?(?:\.min)?\.js", 0.7))),
    Rule("DOMPurify", "js-library",
         scripts=(_NB + r"dompurify@<V>", r"/dompurify/<V>/", (_NB + r"purify(?:\.min)?\.js", 0.75))),
    Rule("PDF.js", "js-library",
         scripts=(_NB + r"pdfjs-dist@<V>", r"/pdf\.js/<V>/", (_NB + r"pdf(?:\.worker)?(?:\.min)?\.m?js", 0.7))),
    Rule("TinyMCE", "js-library",
         scripts=(r"/tinymce/<V>/", _NB + r"tinymce@<V>", (_NB + r"tinymce(?:\.min)?\.js", 0.8))),
    Rule("CKEditor", "js-library",
         scripts=(r"cdn\.ckeditor\.com/(?:ckeditor5/)?<V>/", (_NB + r"ckeditor(?:5)?(?:\.min)?\.js", 0.8))),
    Rule("Select2", "js-library",
         scripts=(_NB + r"select2@<V>", r"/select2/<V>/",
                  (_NB + r"select2(?:\.full)?(?:\.min)?\.(?:js|css)", 0.75)),
         implies=("jQuery",)),
    Rule("DataTables", "js-library",
         scripts=(r"cdn\.datatables\.net/<V>/", (_NB + r"(?:jquery\.)?datatables(?:\.min)?\.(?:js|css)", 0.75)),
         implies=("jQuery",)),
    Rule("Chart.js", "js-library",
         scripts=(_NB + r"chart\.js@<V>", r"/chart\.js/<V>/", (_NB + r"chart(?:\.umd)?(?:\.min)?\.js", 0.6))),
    Rule("Leaflet", "js-library",
         scripts=(_NB + r"leaflet@<V>", r"/leaflet/<V>/", (_NB + r"leaflet(?:\.min)?\.(?:js|css)", 0.75))),
    Rule("Font Awesome", "js-library",
         scripts=(r"/font-?awesome/<V>/", _NB + r"fontawesome-free@<V>",
                  r"use\.fontawesome\.com/releases/v<V>/", r"kit\.fontawesome\.com/",
                  (_NB + r"font-?awesome(?:\.min)?\.css", 0.75))),
    Rule("Tailwind CSS", "js-library",
         scripts=(r"//cdn\.tailwindcss\.com\b", _NB + r"tailwindcss@<V>",
                  (_NB + r"tailwind(?:\.min)?\.css", 0.75))),
    Rule("Turbo", "js-library",
         body=((r"""<meta name=["']turbo(?:links)?-(?:cache-control|visit-control|root)["']""", 0.9),
               (r"\sdata-turbo(?:links)?-track=", 0.8))),
    Rule("Google Web Toolkit", "js-library",
         scripts=((r"/[a-z0-9_.-]{1,80}\.nocache\.js", 0.85),),
         implies=("Java",)),
    Rule("Google Maps", "js-library",
         scripts=(r"//maps\.googleapis\.com/maps/api/js\b", r"//maps\.google\.com/maps/api/js\b")),

    # ------------------------------------------------------------- analytics
    Rule("Google Analytics", "analytics",
         scripts=(r"google-analytics\.com/(?:analytics|ga|urchin)\.js",
                  r"googletagmanager\.com/gtag/js\b"),
         cookies=((r"_ga(?:_[a-z0-9]{4,16})?$", 0.75), (r"_gid$", 0.75), (r"__utm[a-z]$", 0.75)),
         body=((r"\bgtag\(\s{0,3}[\"']config[\"'],\s{0,3}[\"'](?:g|ua)-[a-z0-9-]{4,20}[\"']", 0.9),
               (r"google-analytics\.com/(?:analytics|ga)\.js", 0.8))),
    Rule("Google Tag Manager", "analytics",
         scripts=(r"googletagmanager\.com/gtm\.js\b",),
         body=((r"googletagmanager\.com/(?:gtm\.js|ns\.html)\?id=gtm-[a-z0-9]{4,10}", 0.9),
               (r"googletagmanager\.com/gtm\.js", 0.85))),
    Rule("Sentry", "analytics",
         scripts=(r"browser\.sentry-cdn\.com/<V>/", r"js\.sentry-cdn\.com/[0-9a-f]{32}(?:\.min)?\.js",
                  r"/@sentry/browser@<V>/"),
         headers=(("x-sentry-id", "", 0.8),),
         body=((r"\bsentry\.init\(\s{0,8}\{", 0.9),
               (r"""<meta name=["']sentry-trace["']""", 0.9),
               (r"\b(?:o\d{1,10}\.)?ingest(?:\.[a-z]{2})?\.sentry\.io\b", 0.85))),
    Rule("Segment", "analytics",
         scripts=(r"cdn\.segment\.com/analytics\.js/",),
         body=((r"cdn\.segment\.com/analytics\.js/v\d/", 0.85),),
         cookies=(r"ajs_(?:anonymous|user)_id$",)),
    Rule("Hotjar", "analytics",
         scripts=(r"static\.hotjar\.com/c/hotjar-",),
         body=((r"static\.hotjar\.com/c/hotjar-", 0.85),),
         cookies=(r"_hj(?:id|session_\d|sessionuser_\d|firstseen)",)),
    Rule("Mixpanel", "analytics",
         scripts=(r"cdn\.mxpnl\.com/libs/mixpanel",),
         body=((r"cdn\.mxpnl\.com/libs/mixpanel", 0.85),),
         cookies=(r"mp_[0-9a-f]{32}_mixpanel$",)),
    Rule("Amplitude", "analytics",
         scripts=(r"cdn\.amplitude\.com/libs/",),
         body=((r"cdn\.amplitude\.com/libs/", 0.85),),
         cookies=(r"amp_[0-9a-f]{6}$", r"amplitude_id_")),
    Rule("Matomo", "analytics",
         scripts=(_NB + r"(?:matomo|piwik)\.js\b",),
         body=((r"\b_paq\.push\(\[[\"']trackpageview[\"']\]\)", 0.9),),
         cookies=(r"_pk_(?:id|ses|ref)\.",)),
    Rule("New Relic", "analytics",
         headers=(("x-newrelic-app-data", ""),),
         scripts=(r"js-agent\.newrelic\.com/nr-",),
         body=((r"\bnreum\.(?:info|loader_config|init)\s{0,2}=", 0.9),
               (r"js-agent\.newrelic\.com", 0.85))),
    Rule("Datadog RUM", "analytics",
         scripts=(r"datadoghq-browser-agent\.com/",),
         body=((r"\bdd_rum\.init\(", 0.9),
               (r"datadoghq-browser-agent\.com/", 0.85)),
         cookies=(r"_dd_s$",)),
    Rule("Meta Pixel", "analytics",
         scripts=(r"connect\.facebook\.net/[a-z_]{2,10}/fbevents\.js",),
         body=((r"connect\.facebook\.net/[a-z_]{2,10}/fbevents\.js", 0.85),),
         cookies=(r"_fbp$",)),
    Rule("Microsoft Clarity", "analytics",
         scripts=(r"\.clarity\.ms/tag/",),
         body=((r"\.clarity\.ms/tag/", 0.85),),
         cookies=(r"_cl(?:ck|sk)$",)),
    Rule("Cloudflare Web Analytics", "analytics",
         scripts=(r"static\.cloudflareinsights\.com/beacon(?:\.min)?\.js",),
         implies=("Cloudflare",)),
    Rule("Plausible", "analytics",
         scripts=(r"//plausible\.io/js/(?:plausible|script)\b",)),
    Rule("Adobe Experience Platform Launch", "analytics",
         scripts=(r"assets\.adobedtm\.com/",)),
    Rule("Optimizely", "analytics",
         scripts=(r"cdn\.optimizely\.com/js/\d{4,14}\.js",),
         cookies=(r"optimizelyenduserid$",)),
    Rule("FullStory", "analytics",
         scripts=(r"(?:edge\.)?fullstory\.com/s/fs\.js",),
         body=((r"fullstory\.com/s/fs\.js", 0.85),)),
    Rule("LogRocket", "analytics",
         scripts=(r"cdn\.(?:logrocket\.io|lr-ingest\.io|lr-in\.com)/",)),
    Rule("Bugsnag", "analytics",
         scripts=(_NB + r"bugsnag(?:[.-]<V>)?(?:\.min)?\.js", r"/bugsnag(?:-js)?/v?<V>/"),
         body=((r"\bbugsnag\.start\(", 0.85),)),
    Rule("Intercom", "analytics",
         scripts=(r"widget\.intercom\.io/widget/",),
         body=((r"widget\.intercom\.io/widget/", 0.85),),
         cookies=(r"intercom-(?:id|session|device-id)-",)),
    Rule("Zendesk", "analytics",
         scripts=(r"static\.zdassets\.com/ekr/snippet\.js",),
         cookies=(r"__zlcmid$", r"_zendesk_(?:session|shared_session)$")),
    Rule("HubSpot Analytics", "analytics",
         scripts=(r"js\.hs-(?:scripts|analytics)\.(?:com|net)/",),
         cookies=(r"hubspotutk$", r"__hs(?:tc|src|sc)$")),
)

_BY_NAME = {rule.name: rule for rule in RULES}
if len(_BY_NAME) != len(RULES):
    raise RuntimeError("duplicate rule names in tech_fingerprint.RULES")


# --------------------------------------------------------------------------- #
# Input normalisation
# --------------------------------------------------------------------------- #

def _text(value: Any, limit: int) -> str:
    """Bounded text for one header/cookie/url value; ``None`` becomes empty."""
    if value is None:
        return ""
    try:
        return bound(value, limit)
    except Exception:                         # hostile __str__
        return ""


def _header_pairs(headers: Any) -> Iterable:
    if headers is None:
        return ()
    if isinstance(headers, (str, bytes, bytearray)):
        block = bound(headers, _MAX_HEADER_BLOCK_CHARS)
        pairs = []
        for line in islice(block.splitlines(), _MAX_HEADERS * 2):
            name, sep, value = line.partition(":")
            if sep and name.strip() and " " not in name.strip():
                pairs.append((name, value))
        return pairs
    if isinstance(headers, Mapping):
        return headers.items()
    if isinstance(headers, Iterable):
        return headers
    return ()


def _normalise_headers(headers: Any) -> dict:
    """``{lower-case name: [value, ...]}`` from a mapping, pair list or raw block."""
    result: dict = {}
    try:
        for item in islice(_header_pairs(headers), _MAX_HEADERS):
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                continue
            name = _text(item[0], _MAX_HEADER_NAME_CHARS).strip().lower()
            if not name:
                continue
            raw = item[1]
            values = raw if isinstance(raw, (list, tuple)) else (raw,)
            bucket = result.setdefault(name, [])
            for value in values[:_MAX_VALUES_PER_HEADER]:
                if len(bucket) >= _MAX_VALUES_PER_HEADER:
                    break
                bucket.append(_text(value, _MAX_HEADER_VALUE_CHARS).strip())
    except Exception:                         # hostile iterable: keep what was read
        pass
    return result


def _cookie_names(headers: dict, cookies: Any) -> list:
    """Cookie names (never values) from ``cookies``, ``Set-Cookie`` and ``Cookie``."""
    names: list = []
    seen = set()

    def add(raw: Any) -> None:
        name = _text(raw, _MAX_COOKIE_NAME_CHARS).strip()
        if name and name not in seen and len(names) < _MAX_COOKIES:
            seen.add(name)
            names.append(name)

    def add_pairs(text: str) -> None:
        for part in islice(text.split(";"), _MAX_COOKIES):
            add(part.partition("=")[0])

    try:
        if isinstance(cookies, (str, bytes, bytearray)):
            add_pairs(_text(cookies, _MAX_HEADER_VALUE_CHARS * 4))
        elif isinstance(cookies, Mapping):
            for key in islice(cookies, _MAX_COOKIES):
                add(key)
        elif isinstance(cookies, Iterable):
            for item in islice(cookies, _MAX_COOKIES):
                add(item[0] if isinstance(item, (tuple, list)) and item else item)
    except Exception:
        pass
    for value in headers.get("set-cookie", ()):
        add(value.partition(";")[0].partition("=")[0])
    for value in headers.get("cookie", ()):
        add_pairs(value)
    return names


_TAG_RE = re.compile(r"<(script|link|meta)\b([^<>]{0,2048})")
_ATTR_RE = re.compile(
    r"""(?:^|\s)(src|href|name|content)\s{0,3}=\s{0,3}"""
    r"""(?:"([^"]{0,1024})"|'([^']{0,1024})'|([^\s"'=<>`]{1,1024}))"""
)


def _extract_tags(text: str, lowered: str) -> tuple:
    """Asset URLs (script src, link href) and meta generator contents, original case."""
    assets: list = []
    generators: list = []
    asset_chars = 0
    for tag in islice(_TAG_RE.finditer(lowered), _MAX_TAGS):
        kind = tag.group(1)
        base = tag.start(2)
        attrs = {}
        for attr in _ATTR_RE.finditer(tag.group(2)):
            index = attr.lastindex or 0
            if index >= 2 and attr.group(1) not in attrs:
                attrs[attr.group(1)] = (base + attr.start(index), base + attr.end(index))
        if kind == "meta":
            span = attrs.get("name")
            content = attrs.get("content")
            if span and content and lowered[span[0]:span[1]] == "generator":
                if len(generators) < _MAX_GENERATORS:
                    generators.append(text[content[0]:content[1]][:256])
            continue
        span = attrs.get("src" if kind == "script" else "href")
        if span and len(assets) < _MAX_ASSET_URLS and asset_chars < _MAX_ASSET_CHARS:
            value = text[span[0]:span[1]]
            asset_chars += len(value) + 1
            assets.append(value)
    # Newlines are not legal inside these values; replacing them keeps one URL per line.
    assets = [" ".join(value.split()) for value in assets]
    generators = [" ".join(value.split()) for value in generators]
    return "\n".join(assets), "\n".join(generators)


# --------------------------------------------------------------------------- #
# Matching
# --------------------------------------------------------------------------- #

_OPAQUE_RE = re.compile(r"[A-Za-z0-9_\-]{24,}")


def _mask_token(match: re.Match) -> str:
    token = match.group(0)
    if any(c.isdigit() for c in token) and any(c.isalpha() for c in token):
        return redact(token)
    return token


def _excerpt(original: str, start: int, end: int) -> str:
    """Short, single-line excerpt of a match with long opaque tokens masked."""
    piece = original[start:min(end, start + _EXCERPT_CHARS * 2)]
    return clip(_OPAQUE_RE.sub(_mask_token, piece), _EXCERPT_CHARS)


def _version_of(match: re.Match, original: str) -> Optional[str]:
    if "version" not in match.re.groupindex:
        return None
    start, end = match.span("version")
    if start < 0:
        return None
    version = original[start:end][:_MAX_VERSION_CHARS]
    return version if _VERSION_OK.match(version) else None


def _search(pattern: Pattern, original: str, lowered: str, label: str):
    if pattern.literal and pattern.literal not in lowered:
        return None
    match = pattern.compiled.search(lowered)
    if match is None:
        return None
    evidence = f"{label}: {_excerpt(original, match.start(), match.end())}"
    return pattern.confidence, evidence, _version_of(match, original)


def _combine(confidences: Iterable) -> float:
    miss = 1.0
    for value in confidences:
        miss *= 1.0 - value
    return round(min(1.0 - miss, _MAX_CONFIDENCE), 3)


def _sort_key(tech: Technology) -> tuple:
    return (_CATEGORY_RANK[tech.category], tech.name.lower(), tech.name)


def fingerprint(headers: Any, body: Any = "", *, url: str = "", cookies: Any = None) -> list:
    """Technologies directly observed in one captured response.

    ``headers`` is a mapping (values may be lists), an iterable of
    ``(name, value)`` pairs or a raw header block; ``body`` is ``str`` or
    ``bytes`` (only the first 512 KB is scanned); ``url`` is the request URL;
    ``cookies`` is a mapping, an iterable of names or a ``Cookie`` header
    string. Cookie names from ``Set-Cookie``/``Cookie`` headers are added
    automatically. Unusable input is ignored, never raised.

    The result is sorted by category (in ``CATEGORIES`` order) and name. It
    holds direct observations only; pass it to ``implied`` for the rest.
    """
    hdrs = _normalise_headers(headers)
    header_views = {name: [(value, _lower(value)) for value in values] for name, values in hdrs.items()}
    cookie_views = [(name, _lower(name)) for name in _cookie_names(hdrs, cookies)]
    text = _text(body, MAX_BODY_CHARS)
    lowered = _lower(text)
    assets, generators = _extract_tags(text, lowered) if "<" in text else ("", "")
    assets_low, generators_low = _lower(assets), _lower(generators)
    address = _text(url, _MAX_URL_CHARS).strip()
    address_low = _lower(address)

    found = []
    for rule in RULES:
        hits = []
        for pattern in rule.headers:
            views = header_views.get(pattern.header)
            if not views:
                continue
            if pattern.compiled is None:
                hits.append((pattern.confidence, f"header {pattern.header} present", None))
                continue
            for original, low in views:
                hit = _search(pattern, original, low, f"header {pattern.header}")
                if hit:
                    hits.append(hit)
                    break
        for pattern in rule.cookies:
            for original, low in cookie_views:
                if pattern.compiled.match(low):
                    hits.append((pattern.confidence, f"cookie {clip(original, 60)}", None))
                    break
        if generators_low:
            for pattern in rule.meta:
                hit = _search(pattern, generators, generators_low, "meta generator")
                if hit:
                    hits.append(hit)
        if assets_low:
            for pattern in rule.scripts:
                hit = _search(pattern, assets, assets_low, "asset url")
                if hit:
                    hits.append(hit)
        if lowered:
            for pattern in rule.body:
                hit = _search(pattern, text, lowered, "body")
                if hit:
                    hits.append(hit)
        if address_low:
            for pattern in rule.url:
                hit = _search(pattern, address, address_low, "url")
                if hit:
                    hits.append(hit)
        if not hits:
            continue
        version = None
        best = -1.0
        for confidence, _evidence, candidate in hits:
            if candidate and confidence > best:
                version, best = candidate, confidence
        evidence = list(dict.fromkeys(hit[1] for hit in hits))
        found.append(Technology(rule.name, rule.category, version,
                                _combine(hit[0] for hit in hits), evidence))
    found.sort(key=_sort_key)
    return found


def _technologies(items: Any) -> list:
    """The ``Technology`` objects of ``items``; anything else is skipped."""
    if items is None or isinstance(items, (str, bytes, Mapping)):
        return []
    try:
        return [item for item in items if isinstance(item, Technology)]
    except TypeError:
        return []


def implied(technologies: Iterable) -> list:
    """``technologies`` plus everything they imply, transitively.

    Laravel implies PHP, Next.js implies React and Node.js, WooCommerce implies
    WordPress (which implies PHP). An implied technology has no version, a
    confidence of 0.9 times its most confident source, and evidence naming what
    implied it. Technologies already present are returned unchanged; when a
    name occurs twice the first entry wins. Names without a rule imply nothing.
    """
    result: dict = {}
    for tech in _technologies(technologies):
        result.setdefault(tech.name, tech)
    added: set = set()
    # Highest confidence first, so an implied entry gets its best possible score.
    heap = [(-tech.confidence, tech.name) for tech in result.values()]
    heapq.heapify(heap)
    while heap:
        _neg, name = heapq.heappop(heap)
        source = result[name]
        rule = _BY_NAME.get(name)
        if rule is None:
            continue
        for target in rule.implies:
            note = f"implied by {source.name}"
            existing = result.get(target)
            if existing is None:
                target_rule = _BY_NAME[target]
                confidence = round(source.confidence * _IMPLIED_FACTOR, 3)
                result[target] = Technology(target_rule.name, target_rule.category, None, confidence, [note])
                added.add(target)
                heapq.heappush(heap, (-confidence, target))
            elif target in added and note not in existing.evidence:
                if len(existing.evidence) < _MAX_EVIDENCE_ITEMS:
                    existing.evidence.append(note)
    return sorted(result.values(), key=_sort_key)


def _review_kind(tech: Technology) -> str:
    rule = _BY_NAME.get(tech.name)
    if rule is not None and rule.category == tech.category and rule.review:
        return rule.review
    if tech.version and tech.category in _VERSION_REVIEW_CATEGORIES:
        return "version"
    return ""


def to_signals(technologies: Iterable) -> list:
    """One inventory ``Signal`` per technology, highest review priority first.

    Every signal is ``info`` except three cases raised to ``low``: an exposed
    admin or database interface, debug/developer tooling, and server-side
    software that discloses its version. These are review priorities for a
    human tester, not findings. Items that are not ``Technology`` are skipped.
    """
    signals = []
    for tech in sorted(_technologies(technologies), key=_sort_key):
        label = f"{tech.name} {tech.version}" if tech.version else tech.name
        review = _review_kind(tech)
        if review == "admin-ui":
            kind, title, severity = "tech.admin-ui", f"{label} management interface observed", "low"
        elif review == "debug":
            kind, title, severity = "tech.debug-tooling", f"{label} debug or developer tooling observed", "low"
        elif review == "version":
            kind, title, severity = "tech.version-disclosed", f"{tech.name} version {tech.version} disclosed", "low"
        else:
            kind, title, severity = "tech.detected", f"{label} observed", "info"
        detail = tech.to_dict()
        detail["review"] = review
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=kind,
            title=title,
            severity=severity,
            confidence=tech.confidence,
            evidence="; ".join(tech.evidence),
            location=f"{tech.category}:{tech.name}",
            detail=detail,
            references=_REFERENCES,
        ))
    return sort_signals(signals)
