"""Read a page's JavaScript and list what it talks to: endpoints, hidden routes, roles, secrets.

Loads one page, finds every in-scope script (script tags, preloads, ``import()``, and the chunk
names inside webpack, Vite and Next.js runtimes that the page itself never loads), follows source
maps, and runs RAVEN's JavaScript analyzers over all of it. Models: jsluice, xnLinkFinder,
LinkFinder, SecretFinder, sourcemapper and the Retire.js idea.

What to know
------------
* Endpoints are requests, not strings: base URLs (``axios.create``, constants, environment objects), wrapper functions,
  methods, query and body names are resolved across all scripts read (``js_calls``). Values are samples. Header names are
  listed without values. Nothing that writes is sent; such calls are returned as requests to test.
* Scripts on other hosts are listed, never fetched. Add the host to the scope if the program allows.
* A file the sender cut (512 KiB in the app, 5 MB on the command line) is continued with ``Range`` requests up to 8 MB.
  What stays incomplete is listed under ``truncated`` and still read as far as it goes.
* ``unlinked``: up to 5 ``.map`` files nobody refers to and the usual build manifests are tried, at most 15 requests.
* ``js.secret`` is reported only for key formats that are secret by definition. Publishable keys
  (Stripe ``pk_``, Google browser keys, Sentry DSN), tokens without a provider prefix and test keys
  are listed under ``review``. No key is ever tried against its provider, so the confidence is at
  most "firm".
* Routes, roles and flags come from string shapes in minified code: leads, not facts.
* Requests: up to 4 for the page, ``max_files`` scripts (40), 20 source maps, 5 repeats, 15 unlinked files, and the
  pieces of cut files.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

from ...analysis import clean
from ...analyzers.cloud_assets import find_cloud_assets
from ...analyzers.dom_sinks import scan_dom
from ...analyzers.graphql_intel import extract_operations
from ...analyzers.secrets import scan_secrets
from ...analyzers.sourcemap import SourceMapError, find_sourcemap_reference, parse_sourcemap, sanitize_source_path
from ...scope import canonical_url
from ..http import Req
from ..jsfacts import MANIFESTS, ScriptFacts, app_roots, manifest_scripts, read_whole, to_request, windows
from ..model import Finding
from ..session import Param, ToolResult

NAME = "jsrecon"
HELP = "endpoints, routes, roles and secrets in a page's JavaScript, including chunks it does not load"
PARAMS = (
    Param("url", "page (or script) to start from", required=True),
    Param("max_files", "maximum scripts to fetch (1-300)", kind="int", default=40),
    Param("unlinked", "also try source maps and build manifests that nothing links (default on)", kind="bool", default=True),
)

MAX_MAPS = 20
MAX_REPEATS = 5
MAX_INLINE = 60
MAX_CHUNKS = 3000
MAX_MAP_SOURCES = 1500
MAX_MAP_CHARS = 6_000_000
MAX_MAP_GUESSES = 5

# ── page ─────────────────────────────────────────────────────────────────────


class _Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.base, self.scripts, self.inline, self.data, self.links = "", [], [], [], []
        self._open = None

    def handle_starttag(self, tag, attrs):
        a = {k: v or "" for k, v in attrs}
        if tag == "base" and not self.base:
            self.base = a.get("href", "")
        elif tag == "script":
            kind = a.get("type", "").lower()
            if a.get("src"):
                self.scripts.append(a["src"])
            elif kind in ("", "module", "text/javascript", "application/javascript"):
                self._open = self.inline
            elif "json" in kind or kind == "importmap":
                self._open = self.data
            if self._open is not None:
                self._open.append("")
        elif tag == "link":
            rel = a.get("rel", "").lower().split()
            if "modulepreload" in rel or ("preload" in rel or "prefetch" in rel) and (
                    a.get("as") == "script" or a.get("href", "").split("?")[0].endswith((".js", ".mjs"))):
                self.scripts.append(a.get("href", ""))
        elif tag in ("a", "form"):
            self.links.append(a.get("href") or a.get("action") or "")

    def handle_endtag(self, tag):
        if tag == "script":
            self._open = None

    def handle_data(self, data):
        if self._open is not None and len(self._open) <= MAX_INLINE:
            self._open[-1] += data


def parse_page(text: str) -> _Page:
    page = _Page()
    try:
        page.feed(text)
        page.close()
    except Exception:       # malformed markup: keep what was read
        pass
    return page


# ── chunk names ──────────────────────────────────────────────────────────────
# A webpack runtime builds chunk file names with an expression such as
#   r.u = e => "static/js/" + ({7:"admin"}[e] || e) + "." + {7:"3f2a"}[e] + ".chunk.js"
# It is parsed (never executed) and evaluated for every id that occurs in it.

_STR = r'"(?:[^"\\\n]|\\.){0,400}"|' r"'(?:[^'\\\n]|\\.){0,400}'"
_LEX = re.compile(rf"\s*(?:(?P<str>{_STR})|(?P<name>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)|(?P<num>\d[\w.]*)|"
                  r"(?P<op>=>|===?|\|\||[+(){}\[\]?:,]))")
_CHUNK_ANCHOR = re.compile(r"(?<![\w$])[\w$]{1,4}\.u\s?=(?!=)|\.src\s?=(?!=)|(?<![\w$.])[\w$]{1,4}\.p\s?\+(?=\s?[\"'(])")
_PUBLIC_PATH = re.compile(r"(?<![\w$.])[\w$]{1,4}\.p\s?=\s?([\"'])((?:https?://|/)[^\"'\\\s]{0,300}|[\w./-]{1,100}/)\1")
_FUNCTION_HEAD = re.compile(r"\s{0,4}(?:function\s{0,4}[\w$]{0,20}\s{0,4}\([\w$,\s]{0,40}\)\s{0,4}\{\s{0,4}return\b|"
                            r"\(?\s{0,4}[\w$]{1,20}\s{0,4}\)?\s{0,4}=>)")


class _Bad(Exception):
    """Not a chunk name expression."""


def _unquote(raw: str) -> str:
    text = raw[1:-1]
    return re.sub(r"\\(?:u([0-9a-fA-F]{4})|(.))", lambda m: chr(int(m[1], 16)) if m[1] else m[2], text)


class _Expr:
    """Small parser: strings, ``{id:"x"}[e]``, ``||``, ``+``, ``id===e?a:b``, one function wrapper."""

    def __init__(self, text: str, pos: int):
        head = _FUNCTION_HEAD.match(text, pos)
        self.text, self.pos, self.ids, self.steps = text, head.end() if head else pos, {}, 0
        self._peek()

    def _peek(self):
        m = _LEX.match(self.text, self.pos)
        self.kind, self.val, self.end = (m.lastgroup, m[m.lastgroup], m.end()) if m else ("", "", self.pos)

    def _next(self):
        self.steps += 1
        if self.steps > 60_000:
            raise _Bad
        kind, val = self.kind, self.val
        self.pos = self.end
        self._peek()
        return kind, val

    def _take(self, *vals) -> bool:
        if self.kind in ("op", "name") and self.val in vals:
            self._next()
            return True
        return False

    def _need(self, val):
        if not self._take(val):
            raise _Bad

    def choice(self, depth=0):
        arms = []
        while True:
            cond = self.either(depth)
            if not self._take("?"):
                return ("choice", arms, cond) if arms else cond
            arms.append((cond, self.choice(depth + 1)))
            self._need(":")

    def either(self, depth):
        if depth > 25:
            raise _Bad
        left = self.concat(depth)
        while self.val in ("||", "===", "==") and self.kind == "op":
            _, op = self._next()
            right = self.concat(depth)
            if op != "||":
                for side in (left, right):
                    if side[0] == "text":
                        self.ids[side[1]] = None
            left = ("or" if op == "||" else "eq", left, right)
        return left

    def concat(self, depth):
        parts = [self.term(depth)]
        while self._take("+"):
            parts.append(self.term(depth))
        return ("cat", parts) if len(parts) > 1 else parts[0]

    def term(self, depth):
        if self._take("("):
            node = self.choice(depth + 1)
            self._need(")")
        elif self._take("{"):
            node = ("map", self.table())
        elif self.kind == "str":
            return "text", _unquote(self._next()[1])
        elif self.kind == "num":
            return "text", self._next()[1]
        elif self.kind == "name":
            name = self._next()[1]
            return ("public",) if name.endswith(".p") else ("id",) if "." not in name else ("text", "")
        else:
            raise _Bad
        if self._take("["):
            self.either(depth + 1)
            self._need("]")
        return node

    def table(self):
        out = {}
        while not self._take("}"):
            kind, key = self._next()
            self._need(":")
            vkind, value = self._next()
            if kind not in ("str", "num", "name") or vkind not in ("str", "num"):
                raise _Bad
            if kind == "str":
                key = _unquote(key)
            elif re.fullmatch(r"\d{1,6}e\d", key):     # minifiers write 1000 as 1e3
                key = str(int(float(key)))
            out[key] = _unquote(value) if vkind == "str" else value
            self.ids[key] = None
            self._take(",")
        return out


def _evaluate(node, chunk: str):
    """Text of ``node`` for one chunk id; None where JavaScript would give ``undefined``."""
    kind = node[0]
    if kind == "text":
        return node[1]
    if kind == "id":
        return chunk
    if kind == "public":
        return ""
    if kind == "map":
        return node[1].get(chunk)
    if kind == "or":
        left = _evaluate(node[1], chunk)
        return left if left else _evaluate(node[2], chunk)
    if kind == "eq":
        return "1" if _evaluate(node[1], chunk) == _evaluate(node[2], chunk) else ""
    if kind == "cat":
        parts = [_evaluate(p, chunk) for p in node[1]]
        return None if None in parts else "".join(parts)
    for cond, value in node[1]:
        if _evaluate(cond, chunk):
            return _evaluate(value, chunk)
    return _evaluate(node[2], chunk)


_JS_PATH = re.compile(r"[\w@./~%+=\[\]()-]{1,300}\.m?js(?:\?[\w=&.-]{0,80})?")


def webpack_chunks(text: str) -> list:
    """Chunk file names a webpack runtime can build, relative to its public path."""
    out, steps = {}, 0
    for anchor in _CHUNK_ANCHOR.finditer(text):
        if steps > 200_000 or len(out) >= MAX_CHUNKS:
            break
        expr = _Expr(text, anchor.end())
        try:
            node = expr.choice()
        except _Bad:
            continue
        finally:
            steps += expr.steps + 20
        for chunk in list(expr.ids)[:MAX_CHUNKS]:
            name = _evaluate(node, chunk)
            if name and _JS_PATH.fullmatch(name):
                out[name] = None
    return list(out)


_IMPORT = re.compile(r"(?<![\w$.])(?:import\s{0,2}\(\s{0,4}(?:/\*[^*]{0,200}\*/\s{0,4})?|import\s{0,2}|from\s{0,2})"
                     r"([\"'`])((?:\.{0,2}/|https?://)[^\"'`\s\\$]{1,300}?\.m?js(?:\?[^\"'`\s]{0,80})?)\1")
_STRINGS = r"\[((?:\"[^\"\n]{0,300}\"|'[^'\n]{0,300}'|[\s,])*)\]"       # file names may hold brackets: pages/[id].js
_VITE_DEPS = re.compile(r"__vite__(?:mapDeps|fileDeps)\b[^\[]{0,160}" + _STRINGS)
_QUOTED_JS = re.compile(r"[\"']([\w@./~%+=\[\]()-]{1,300}\.m?js)[\"']")
_MANIFEST = re.compile(r"__BUILD_MANIFEST\s{0,2}=")
_SORTED_PAGES = re.compile(r"sortedPages\s{0,2}:\s{0,2}" + _STRINGS)
_PAGE_KEY = re.compile(r"[\"'](/[^\"'\s]{0,200})[\"']\s{0,2}:\s{0,2}\[")
_QUOTED_ROUTE = re.compile(r"[\"'](/[^\"'\s]{0,200})[\"']")


_NEXT_CHUNK = re.compile(r"/_next/static/chunks/[\w./@~%()\[\]+-]{1,300}?\.js")
_APP_PAGE = re.compile(r"/_next/static/chunks/app/([\w./@~%()\[\]+-]{0,250}?)/?(?:page|route)-[0-9a-f]{8,40}\.js")
_ROUTE_MANIFEST = re.compile(r"__(?:remixManifest|reactRouterManifest)\s{0,2}=")


def _before(path: str, marker: str) -> str:
    head, sep, _ = path.rpartition(marker)
    return head if sep else ""


def chunk_urls(text: str, script_url: str, page_url: str) -> list:
    """Absolute URLs of further scripts named by ``text``, whatever bundler wrote it."""
    out = {}
    script = urlsplit(script_url)
    origin = f"{script.scheme}://{script.netloc}"

    def add(base, name):
        out.setdefault(urljoin(base, name), None)
    for m in _IMPORT.finditer(text):
        add(script_url, m[2])
    for m in _VITE_DEPS.finditer(text):
        for name in _QUOTED_JS.findall(m[1]):       # relative to the build root, not to this file
            top = name.lstrip("./").split("/")[0]
            add(f"{origin}{_before(script.path, f'/{top}/')}/", name.lstrip("./"))
    if _MANIFEST.search(text):
        for name in _QUOTED_JS.findall(text.replace("\\u002F", "/")):
            add(f"{origin}{_before(script.path, '/static/')}/", name)
    for name in _NEXT_CHUNK.findall(text):              # React Flight data names the chunks of the App Router
        add(script_url, name)
    if _ROUTE_MANIFEST.search(text):                    # Remix and React Router list every route module
        for name in _QUOTED_JS.findall(text):
            if name.startswith("/"):
                add(script_url, name)
    names = webpack_chunks(text)
    if names:
        public = next((m[2] for m in _PUBLIC_PATH.finditer(text) if m[2]), "")
        for name in names:
            top = name.lstrip("./").split("/")[0]
            if public:
                add(urljoin(page_url, public), name)
            elif "/" in name and f"/{top}/" in script.path:
                add(f"{origin}{_before(script.path, f'/{top}/')}/", name)
            else:
                add(script_url, name)
    return list(out)[:MAX_CHUNKS]


def app_routes(text: str) -> list:
    """App Router pages named by their chunks: ``app/(shop)/orders/[id]/page-1a2b.js`` is ``/orders/[id]``."""
    out = {}
    for path in _APP_PAGE.findall(text.replace("%5B", "[").replace("%5D", "]").replace("%28", "(").replace("%29", ")")):
        out["/" + "/".join(p for p in path.split("/") if p and not re.match(r"\(.*\)$|@", p))] = None
    return [r for r in out if r != "/" and "_not-found" not in r]


def manifest_routes(text: str) -> list:
    if not _MANIFEST.search(text):
        return []
    text = text.replace("\\u002F", "/")
    m = _SORTED_PAGES.search(text)
    found = _QUOTED_ROUTE.findall(m[1]) if m else _PAGE_KEY.findall(text)
    return [r for r in dict.fromkeys(found) if r not in ("/_app", "/_error", "/_document")]


# ── what the code knows ──────────────────────────────────────────────────────

_CHILD_ROUTE = re.compile(r"(?<![\w$])path\s{0,2}:\s{0,2}[\"'`]([a-z][\w/:.*-]{1,120})[\"'`]"
                          r"(?=[^{}]{0,200}(?:component|element|children|loadChildren|lazy)\b)", re.I)
_ROLE = re.compile(
    r"\b(ROLE_[A-Z][A-Z_]{2,40})\b|"
    r"\b(?:hasRole|hasAnyRole|isInRole|requireRole|checkRole|userHasRole)\(\s{0,2}\[?[\"'`]([\w:. -]{2,40})[\"'`]|"
    r"\b(?:role|userRole|user_role|roleName)\s{0,2}(?:===?|!==?)\s{0,2}[\"'`]([\w:. -]{2,40})[\"'`]")
_ROLE_LIST = re.compile(r"\b(?:roles|allowedRoles|requiredRoles|authorities)\s{0,2}:\s{0,2}\[([^\]]{2,400})\]")
_PERMISSION = re.compile(r"\b(?:hasPermission|checkPermission|hasPermissions|hasScope|hasAccess|can)\("
                         r"\s{0,2}[\"'`]([\w-]{2,40}[:./][\w:./-]{2,60})[\"'`]")
_FLAG = re.compile(r"\b(?:isFeatureEnabled|isFlagEnabled|useFeatureFlag|useFeature|useFlag|hasFeature|featureEnabled|"
                   r"isFeatureOn|getFeatureFlag|checkGate|useGate|getTreatment|variation|boolVariation)"
                   r"\(\s{0,2}[\"'`]([\w.:-]{2,80})[\"'`]")
_FLAG_MAP = re.compile(r"\b(?:featureFlags|feature_flags|featureToggles|flags|features)[\"']?\s{0,2}[:=]\s{0,2}"
                       r"\{([^{}]{3,4000})\}")
_FLAG_ENTRY = re.compile(r"[\"']?([A-Za-z_][\w.-]{2,60})[\"']?\s{0,2}:\s{0,2}(?:!0|!1|true|false)\b")
_ENV_NAME = re.compile(r"\b((?:REACT_APP|NEXT_PUBLIC|VITE|VUE_APP|NUXT_PUBLIC|GATSBY|EXPO_PUBLIC)_[A-Z][A-Z0-9_]{1,60})\b")
_HOST = re.compile(r"(?:https?|wss?):(?:\\?/){2}((?:[a-zA-Z0-9_-]{1,63}\.){0,8}[a-zA-Z0-9-]{1,63})(:\d{2,5})?(?![\w.@-])")
_NONPROD = re.compile(r"(?:^|[.-])(?:dev|develop|stg|stage|staging|uat|qa|test|testing|int|integration|preprod|pre|sandbox|"
                      r"internal|intranet|corp|local|demo|beta)\d{0,2}(?=[.-]|$)", re.I)
_PRIVATE = re.compile(r"localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+")
_ADMIN = re.compile(r"(?:^|[/_-])(?:admin\w*|backoffice|back-office|internal|manage(?:ment)?|superuser|super-?admin|staff|"
                    r"operator|moderat\w*|impersonat\w*|debug|dev-?tools|console|audit\w*|feature-?flags|tenants?)"
                    r"(?=[/_-]|$)", re.I)
_PATH_LITERAL = re.compile(r"[\"'`](/[A-Za-z][\w/:-]{2,120})[\"'`]")
_LOGOUT = re.compile(r"(?:log|sign)[-_]?(?:out|off)", re.I)

# A licence banner: a comment or a line that starts with the name ("requires jQuery v1.9.1" is not one).
_BANNER = re.compile(r"(?:^|/\*|//|\*)[ \t*!]{0,8}(?:@license\s{1,4}|@preserve\s{1,4})?"
                     r"(jQuery UI|jQuery|Bootstrap|AngularJS|Lodash|lodash|Moment\.js|moment\.js|Handlebars|handlebars|"
                     r"DOMPurify|axios|Axios|Vue\.js|Underscore\.js|Knockout)"
                     r"(?: JavaScript Library| - v| -|\r?\n//! version :)?\s{0,2}v?(\d{1,2}\.\d{1,2}\.\d{1,3})\b", re.M)
# Published advisories: affected from, fixed in, what it is. Checked against the GitHub/GitLab advisory pages, January 2027.
_ADVISORIES = {
    "jquery": (((1, 2, 0), (3, 5, 0), "CVE-2020-11022, CVE-2020-11023: XSS through HTML passed to DOM methods"),),
    "jquery ui": (((0, 0, 0), (1, 13, 2), "CVE-2022-31160: XSS when a checkboxradio widget is refreshed"),
                  ((0, 0, 0), (1, 13, 0), "CVE-2021-41182, CVE-2021-41183, CVE-2021-41184: XSS through widget options")),
    "bootstrap": (((0, 0, 0), (3, 4, 1), "CVE-2019-8331: XSS in tooltip/popover data-template"),
                  ((4, 0, 0), (4, 3, 1), "CVE-2019-8331: XSS in tooltip/popover data-template")),
    "angularjs": (((0, 0, 0), (99, 0, 0), "end of life since January 2022, no more fixes"),),
    "lodash": (((4, 0, 0), (4, 18, 0), "CVE-2026-4800: code injection through _.template imports"),
               ((4, 0, 0), (4, 17, 23), "CVE-2025-13465: prototype pollution in _.unset and _.omit"),
               ((0, 0, 0), (4, 17, 21), "CVE-2021-23337: code injection through _.template")),
    "moment.js": (((2, 18, 0), (2, 29, 4), "CVE-2022-31129: slow parsing of long date texts"),),
    "handlebars": (((4, 0, 0), (4, 7, 10), "CVE-2026-33937, CVE-2026-106446: code injection when compiling an untrusted AST"),
                   ((0, 0, 0), (4, 7, 7), "CVE-2021-23369, CVE-2021-23383: untrusted templates with certain compile options")),
}
# Component libraries compare these all the time (role === "listbox"); they say nothing about permissions.
_ARIA_ROLES = frozenset("""alert alertdialog application article banner blockquote button caption cell checkbox code
columnheader combobox complementary contentinfo definition deletion dialog document emphasis feed figure form generic
grid gridcell group heading img image insertion link list listbox listitem log main mark marquee math menu menubar
menuitem menuitemcheckbox menuitemradio meter navigation none note option paragraph presentation progressbar radio
radiogroup region row rowgroup rowheader scrollbar search searchbox separator slider spinbutton status strong subscript
superscript switch tab table tablist tabpanel term textbox time timer toolbar tooltip tree treegrid treeitem text
iframe""".split())
_REGEX_FLAGS = frozenset(("global", "ignoreCase", "multiline", "unicode", "sticky", "dotAll", "hasIndices", "unicodeSets"))


def known_issues(name: str, version: str) -> str:
    """Published advisories for a library version, "" when there is none in the table."""
    have = tuple(map(int, version.split(".")))
    return "; ".join(why for since, fixed, why in _ADVISORIES.get(name.lower(), ()) if since <= have < fixed)


def _grab(pattern, text, limit=300) -> list:
    out = {}
    for m in pattern.finditer(text):
        value = next((g for g in m.groups() if g), "")
        out[value] = None
        if len(out) >= limit:
            break
    return list(out)


def intel(text: str) -> dict:
    """Names found by shape in one script."""
    roles = _grab(_ROLE, text)
    for m in _ROLE_LIST.finditer(text):
        roles += re.findall(r"[\"'`]([\w:. -]{2,40})[\"'`]", m[1])
    flags = _grab(_FLAG, text)
    for m in _FLAG_MAP.finditer(text):
        flags += _FLAG_ENTRY.findall(m[1])
    libs = [(m[1], m[2], known_issues(m[1], m[2])) for m in _BANNER.finditer(text)]
    admin = [p for p in _grab(_PATH_LITERAL, text, 5000) if _ADMIN.search(p) and "/api" not in p]
    return {"routes": ["/" + r for r in _grab(_CHILD_ROUTE, text)] + admin[:300], "roles": [r for r in roles if r not in _ARIA_ROLES],
            "permissions": _grab(_PERMISSION, text), "flags": [f for f in flags if f not in _REGEX_FLAGS], "env_names": _grab(_ENV_NAME, text),
            "hosts": [(m[1].lower(), m[2] or "") for m in _HOST.finditer(text)][:5000], "libraries": libs}


# Formats that are a credential by the provider's own definition, and names that say so. Everything else goes to "review".
SECRET_RULES = frozenset((
    "aws-secret-access-key aws-mws-auth-token azure-storage-account-key digitalocean-token heroku-api-key-prefixed "
    "github-personal-access-token github-oauth-token github-app-token github-refresh-token github-fine-grained-pat "
    "gitlab-personal-access-token npm-access-token pypi-upload-token slack-token slack-app-token slack-webhook-url "
    "telegram-bot-token discord-webhook-url discord-bot-token stripe-live-secret-key stripe-live-restricted-key "
    "square-oauth-secret shopify-access-token google-oauth-client-secret sendgrid-api-key mailchimp-api-key "
    "anthropic-api-key openai-api-key huggingface-token postman-api-key databricks-token newrelic-user-api-key "
    "linear-api-key server-side-key").split())


def _inside_blob(text: str, signal) -> bool:
    """A match in the middle of base64 data is chance, not a key."""
    line, _, column = signal.location.partition(":")
    start = 0
    for _ in range(int(line) - 1):
        start = text.index("\n", start) + 1
    at = start + int(column) - 1
    return at > 0 and text[at - 1] in "+/" and "webhook" not in signal.detail["rule"]


class _Collector:
    def __init__(self, page_url: str):
        self.page_url = page_url
        self.facts, self.other = ScriptFacts(), []
        self.endpoints, self.secrets, self.review = {}, [], []
        self.names = {k: {} for k in ("routes", "roles", "permissions", "flags", "env_names", "libraries")}
        self.hosts, self.cloud, self.operations = Counter(), {}, {}
        self.flows, self._seen_secret = [], set()

    def add(self, text: str, source: str, *, original: bool = False) -> None:
        self.facts.add(text, source, self.page_url)
        for part, label in windows(text, source):           # the other analyzers stop at 2 million characters
            self._look(part, label, original)

    def _look(self, text: str, source: str, original: bool) -> None:
        for s in scan_secrets(text, source=source):
            mark = (s.detail["rule"], s.detail["fingerprint"])
            if mark not in self._seen_secret:
                self._seen_secret.add(mark)
                sure = s.detail["rule"] in SECRET_RULES and not _inside_blob(text, s)
                (self.secrets if sure else self.review).append((s, source))
        found = intel(text)
        self.hosts.update(h + p for h, p in found.pop("hosts"))
        for kind, values in found.items():
            for value in values:
                self.names[kind].setdefault(value, source)
        for a in find_cloud_assets(text, source=source):
            self.cloud.setdefault((a.provider, a.service, a.identifier), a)
        for op in extract_operations(text):
            if op.type != "fragment" and (op.name or op.fields):
                self.operations.setdefault((op.type, op.name or op.fields[0].name), (op, source))
        if not original:            # the bundle already covers the same code
            self.flows += [{"source": f.source_kind, "sink": f.sink_kind, "sanitiser": f.sanitiser,
                            "confidence": round(f.confidence, 2), "at": f"{source}:{f.sink_line}:{f.sink_column}",
                            "code": f.evidence} for f in scan_dom(text, source=source).flows]

    def resolve(self) -> list:
        """Fill ``endpoints`` from all scripts together. Returns ``(Call, base was guessed)`` for everything with an address."""
        calls, other = self.facts.take()
        rows = [(c, False) for c in self.facts.program.calls.values()] + [(c, True) for _, c in self.facts.guesses(other)]
        for c, guessed in rows:
            self._entry(c.url or c.path, c.path, c.method, [k for k, _ in c.query], c.confidence, f"{c.source}:{c.line}",
                        body=c.body, body_type=c.body_type, headers=c.headers, base=c.base, guessed=guessed)
        for c in self.facts.program.unresolved.values():
            self._entry(c.path, c.path, c.method, [k for k, _ in c.query], c.confidence, f"{c.source}:{c.line}", body=c.body,
                        body_type=c.body_type, headers=c.headers)
        for e in other:
            if e.kind == "route-definition":
                self.names["routes"].setdefault(e.url_or_path, e.source)
            else:
                self._entry(e.resolved_url or e.url_or_path, e.url_or_path, e.method, e.params, e.confidence, f"{e.source}:{e.line}")
                self.other.append(e)
        return rows

    def _entry(self, key, path, method, params, confidence, where, *, body=None, body_type="", headers=(), base="", guessed=False) -> None:
        entry = self.endpoints.setdefault(key, {"url": key, "path": path, "methods": set(), "params": set(), "path_params": set(),
                                                "confidence": 0.0, "found_in": [], "body": {}, "headers": set(), "base": base})
        entry["methods"] |= {method} - {""}
        entry["params"] |= set(params)
        entry["path_params"] |= set(re.findall(r"\{(\w+)\}", path.partition("?")[0]))
        entry["confidence"] = max(entry["confidence"], round(confidence, 2))
        entry["headers"] |= set(headers)
        if body is not None:
            entry["body"][method] = {"type": body_type, "value": body}
        if guessed:
            entry["base_guessed"] = True
        if len(entry["found_in"]) < 5 and where not in entry["found_in"]:
            entry["found_in"].append(where)


# ── source maps ──────────────────────────────────────────────────────────────

def _strings_after(text: str, key: str) -> list:
    """The complete strings of a JSON array, also when the document was cut in the middle."""
    m = re.search(rf'"{key}"\s*:\s*\[', text)
    out, decode = [], json.JSONDecoder().raw_decode
    pos = m.end() if m else len(text)
    while len(out) < MAX_MAP_SOURCES:
        while text[pos:pos + 1] in (" ", ",", "\n", "\r", "\t"):
            pos += 1
        try:
            value, pos = decode(text, pos)
        except (ValueError, RecursionError):
            break
        out.append(value if isinstance(value, str) else None)
    return out


def map_sources(text: str) -> tuple:
    """([(safe path, content)] of the application's own files, all paths, was it cut?)."""
    try:
        sm = parse_sourcemap(text)
        paths, contents, cut = list(sm.source_paths), list(sm.sources_content), sm.truncated
    except SourceMapError:
        paths, contents, cut = _strings_after(text, "sources"), _strings_after(text, "sourcesContent"), True
        if not paths:
            return [], [], False
    paths = [sanitize_source_path(p or "") for p in paths[:MAX_MAP_SOURCES]]
    own, total = [], 0
    for path, content in zip(paths, contents):
        if content and "node_modules/" not in path and not path.startswith("webpack/"):
            total += len(content)
            if total > MAX_MAP_CHARS:
                cut = True
                break
            own.append((path, content))
    return own, [p for p in paths if "node_modules/" not in p], cut


# ── run ──────────────────────────────────────────────────────────────────────

_LATE = re.compile(r"polyfill|vendor|framework|react-dom|jquery|recaptcha|analytics", re.I)


def _rank(url: str) -> int:
    name = urlsplit(url).path.lower()
    if re.search(r"manifest|runtime|webpack", name):
        return 0
    if _ADMIN.search(name) or re.search(r"admin|account|billing|setting|internal|api|auth|main|app", name):
        return 1
    return 3 if _LATE.search(name) else 2


def _load_page(session, url: str) -> tuple:
    for _ in range(4):
        resp = session.send(Req(url, headers={"Accept": "text/html,*/*;q=0.8"}))
        if resp.blocked:
            raise ValueError(f"{url}: {resp.error}")
        target = resp.header("location")
        if not (resp.status in (301, 302, 303, 307, 308) and target and session.client.allows(urljoin(url, target))):
            break
        url = canonical_url(urljoin(url, target))
    return url, resp


def _sample_url(url: str) -> str:
    """A requestable example of an endpoint: placeholders become ``1``."""
    return canonical_url(re.sub(r"\{[^{}/]{1,80}\}", "1", url).replace("wss://", "https://").replace("ws://", "http://"))


def _fingerprints(body: str) -> set:
    """Of every key in a file, including those inside a source map (the file itself or inline)."""
    ref = find_sourcemap_reference(body)
    texts = [body]
    for doc in (body if body.lstrip()[:1] == "{" else "", ref.inline_json if ref else ""):
        texts += [content for _, content in map_sources(doc)[0]] if doc else []
    return {s.detail["fingerprint"] for t in texts for s in scan_secrets(t)}


def _secret_finding(session, signal, source: str, file_url: str, repeats: dict) -> Finding:
    rule, mark = signal.detail["rule"], signal.detail["fingerprint"]
    if file_url not in repeats and len(repeats) < MAX_REPEATS:
        again = session.send(Req(file_url))
        repeats[file_url] = _fingerprints(again.body), again
    marks, resp = repeats.get(file_url, ((), None))
    same = mark in marks
    return Finding(
        check_id="js.secret", title=signal.title.replace(" observed", "") + " in client-side JavaScript",
        severity="medium" if rule == "google-oauth-client-secret" else signal.severity,
        confidence="firm" if same else "tentative", url=file_url, param=mark, point="fingerprint",
        evidence=f"{source} line {signal.detail['line']}: {signal.evidence}. {'Judged by its name' if rule == 'server-side-key' else 'Key format check only'}: not tried "
                 f"against the provider." + (" Same value on a second request." if same else ""),
        request=Req(file_url), response=resp, cwe="CWE-798",
        description="Everybody who can load this file can read the value. Whether it is active, and what it may do, "
                    "has to be confirmed with the owner.",
        remediation="Revoke the key, then keep it on the server and let the browser call your own endpoint.",
        references=("https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html",
                    *signal.references),
        detail={"rule": rule, "fingerprint": mark, "source": source})


def run(session, params: dict) -> ToolResult:
    allows = session.client.allows
    start = canonical_url(params["url"])
    if not allows(start):
        raise ValueError(f"{start} is outside the scope")
    max_files = min(max(params["max_files"], 1), 300)
    page_url, resp = _load_page(session, start)
    if not resp.ok:
        return ToolResult(data={"url": page_url, "error": resp.error}, lines=[f"no answer from {page_url}: {resp.error}"])

    col = _Collector(page_url)
    queue, known, external, origin_of = [], set(), {}, {}
    files, maps, truncated, failed, sources_seen = [], [], [], [], []
    order, named_maps, tried, misses = 0, {}, 0, 0

    def enqueue(urls, why, bonus=0):
        nonlocal order
        for raw in urls:
            try:
                url = canonical_url(raw.split("#", 1)[0])
            except (ValueError, UnicodeError):
                continue
            if url in known:
                continue
            known.add(url)
            if not allows(url):
                external[url] = why
                continue
            order += 1
            queue.append((bonus + _rank(url), order, url, why))

    def whole(url, resp):
        text, complete = read_whole(session.client, url, resp)
        if not complete:
            truncated.append(url)
        return text

    def study(text, script_url, headers=None):
        """Analyze one script and queue what it points to."""
        col.add(text, script_url)
        for route in [*manifest_routes(text), *app_routes(text)]:
            col.names["routes"].setdefault(route, script_url)
        enqueue(chunk_urls(text, script_url, page_url), "chunk", 10)
        nonlocal tried, misses
        ref, plain = find_sourcemap_reference(text, script_url=script_url, headers=headers), script_url.split("?", 1)[0]
        body, where = ref.inline_json if ref else None, script_url
        if body is None:
            where = ref.resolved_url if ref else named_maps.get(plain, "")
            if ref is None and not where and params["unlinked"] and tried < MAX_MAP_GUESSES and misses < 2 and not _LATE.search(plain):
                where, tried = plain + ".map", tried + 1
            if not where or where in known:
                return
            known.add(where)
            if not allows(where):
                external[where] = "source map"
                return
            if len(maps) >= MAX_MAPS:
                return
            got = session.send(Req(where))
            if not got.ok or got.status != 200 or got.is_html:
                if ref is None and plain not in named_maps:
                    misses += 1                 # only a guess: not worth a line under "failed"
                else:
                    failed.append({"url": where, "status": got.status})
                return
            body = whole(where, got)
        own, paths, cut = map_sources(body)
        if not paths:
            misses += ref is None
            return
        maps.append({"url": where, "script": script_url, "files": len(paths), "with_source": len(own), "cut": cut,
                     **({"unlinked": True} if ref is None else {})})
        sources_seen.extend(paths)
        if cut and where not in truncated:
            truncated.append(where)
        for path, content in own:
            origin_of[path] = where
            col.add(content, path, original=True)

    def manifests():
        """Scripts that only a build manifest names."""
        for root in app_roots(f["url"] for f in files):
            for name in MANIFESTS:
                url = urljoin(root, name)
                if url in known or not allows(url):
                    continue
                known.add(url)
                got = session.send(Req(url))
                if not got.ok or got.status != 200 or got.is_html:
                    continue
                named = manifest_scripts(whole(url, got), url)
                named_maps.update((u[:-4], u) for u in named if u.endswith(".map"))
                enqueue([u for u in named if not u.endswith(".map")], "manifest", 5)

    links = []
    if resp.is_html:
        page = parse_page(resp.body)
        links = page.links
        base = urljoin(page_url, page.base)
        enqueue([urljoin(base, s) for s in page.scripts], "page")
        builds = {m for s in page.scripts for m in re.findall(r"^(.{0,300}/_next/static/[\w.-]{1,80}/)_ssgManifest\.js", s)}
        for blob in page.data:
            try:
                doc = json.loads(blob)
            except (ValueError, RecursionError):
                continue
            if isinstance(doc, dict) and re.fullmatch(r"[\w.-]{1,80}", str(doc.get("buildId", ""))):
                builds.add(f"{str(doc.get('assetPrefix') or '').rstrip('/')}/_next/static/{doc['buildId']}/")
            col.add(blob, page_url + " (page data)", original=True)
        enqueue([urljoin(base, b + "_buildManifest.js") for b in sorted(builds)], "page")
        for i, code in enumerate(page.inline[:MAX_INLINE], 1):
            origin_of[f"{page_url} (inline {i})"] = page_url
            col.add(code, f"{page_url} (inline {i})")
            for route in app_routes(code):
                col.names["routes"].setdefault(route, page_url)
            enqueue(chunk_urls(code, page_url, page_url), "chunk", 10)
    else:
        known.add(page_url)
        col.page_url = urljoin(page_url, "/")       # a script does not say which page loads it
        study(whole(page_url, resp), page_url, resp.headers)
        files.append({"url": page_url, "bytes": len(resp.body), "from": "start"})

    asked = False
    for _ in range(max_files):
        if files and params["unlinked"] and not asked:
            asked = True
            manifests()
        if not queue:
            break
        queue.sort(reverse=True)
        _, _, url, why = queue.pop()
        got = session.send(Req(url))
        if not got.ok or got.status != 200 or got.is_html:      # a single page app answers any path with its page
            failed.append({"url": url, "status": got.status})
            continue
        text = whole(url, got)
        files.append({"url": url, "bytes": len(text), "from": why})
        session.log(f"read {url}")
        study(text, url, got.headers)
    return _report(session, col, page_url, {
        "page_status": resp.status,
        "files": files, "failed": failed, "not_fetched": [q[2] for q in queue][:200], "source_maps": maps,
        "source_files": sources_seen[:MAX_MAP_SOURCES], "truncated": truncated,
        "external_scripts": [{"url": u, "from": w} for u, w in external.items()][:200]}, links, origin_of)


def _report(session, col: _Collector, page_url: str, files: dict, links: list, origin_of: dict) -> ToolResult:
    allows = session.client.allows
    from .crawl import dangerous, destroys          # crawl uses this module
    inside, outside, unresolved, urls, requests, refused = [], [], [], {}, [], []
    rows = col.resolve()
    for call, guessed in rows:
        req = None if guessed else to_request(call)         # a guess is shown; the crawler is the one that checks it
        if req is None or not allows(req.url) or _LOGOUT.search(urlsplit(req.url).path):
            continue
        if req.method not in ("POST", "OPTIONS"):           # an object that is changed can often be read
            urls[canonical_url(req.url) if req.method == "GET" else canonical_url(req.url).partition("?")[0]] = None
        if req.method in ("GET", "HEAD"):
            continue
        if req.method == "DELETE" or dangerous(req.url, get=False) or destroys(call.body):
            refused.append(f"{req.method} {req.url}")
        elif len(requests) < 1000:
            requests.append(req.with_(url=canonical_url(req.url)))
    resolved = {c.url for c, _ in rows}
    for e in sorted(col.endpoints.values(), key=lambda e: (-e["confidence"], e["url"])):
        e.update(methods=sorted(e["methods"]), params=sorted(e["params"]), path_params=sorted(e["path_params"]), headers=sorted(e["headers"]))
        try:
            if "{" in urlsplit(e["url"]).netloc:
                raise ValueError("unknown host")
            sample = _sample_url(e["url"])
        except (ValueError, UnicodeError):
            unresolved.append(e)
            continue
        (inside if allows(sample) else outside).append(e)
        if allows(sample) and e["url"].startswith("http") and e["url"] not in resolved and not _LOGOUT.search(urlsplit(sample).path) \
                and not set(e["methods"]) - {"GET", "HEAD"}:
            urls[sample] = None

    linked = {urlsplit(urljoin(page_url, h)).path.rstrip("/") for h in links}
    routes = [{"path": r, "found_in": src, "linked": r.rstrip("/") in linked} for r, src in col.names["routes"].items()]
    hidden = [r for r in routes if _ADMIN.search(r["path"]) and not r["linked"]]
    for r in routes:
        if r["path"].startswith("/") and "*" not in r["path"]:
            path = re.sub(r"\[{1,2}[^\]]{1,80}\]{1,2}|\{[^}]{1,80}\}|(?<=/):\w{1,80}\??", "1", r["path"])
            try:
                url = canonical_url(urljoin(page_url, path))
            except (ValueError, UnicodeError):
                continue
            if allows(url) and not _LOGOUT.search(path):
                urls[url] = None

    hosts, env_hosts = defaultdict(list), []
    for host, count in col.hosts.most_common(1000):
        name = host.split(":")[0]
        scoped = session.scope.allows_host(name)
        if scoped or "." in name:
            hosts["in_scope" if scoped else "out_of_scope"].append(host)
        if _PRIVATE.fullmatch(name) or ("." in name and _NONPROD.search(name.rsplit(".", 1)[0])):
            env_hosts.append({"host": host, "in_scope": scoped, "seen": count})

    status = files.pop("page_status")
    repeats: dict = {}
    findings = [_secret_finding(session, s, src, origin_of.get(src, src if src.startswith("http") else page_url), repeats)
                for s, src in col.secrets]
    names = {k: sorted(v)[:300] for k, v in col.names.items() if k not in ("routes", "libraries")}
    libraries = [{"name": n, "version": v, "found_in": src, "known_issue": why}
                 for (n, v, why), src in col.names["libraries"].items()]
    flows = sorted(col.flows, key=lambda f: -f["confidence"])[:200]
    data = {
        "url": page_url, **files, "endpoints": inside, "out_of_scope_endpoints": outside[:500],
        "unresolved_endpoints": unresolved[:500], "routes": routes, "admin_routes": hidden, **names,
        "hosts": dict(hosts), "environment_hosts": env_hosts, "libraries": libraries, "dom_flows": flows,
        "graphql": [{**op.to_dict(), "found_in": src} for op, src in col.operations.values()][:500],
        "page_params": list(col.facts.params)[:300], "requests": [r.to_dict() for r in requests], "skipped_dangerous": refused[:300],
        "notes": col.facts.notes,
        "cloud_assets": [a.to_dict() for a in col.cloud.values()][:200],
        "review": [{"rule": s.detail["rule"], "title": s.title, "evidence": s.evidence, "found_in": src,
                    "line": s.detail["line"]} for s, src in col.review][:200],
    }
    lines = [f"{len(files['files'])} scripts read ({sum(f['from'] == 'chunk' for f in files['files'])} the page does not "
             f"load), {len(files['source_maps'])} source maps, {len(inside)} in-scope endpoints, {len(routes)} routes"]
    if status != 200:
        lines.append(f"the page itself answered HTTP {status}")
    if files["not_fetched"]:
        lines.append(f"{len(files['not_fetched'])} more scripts found but not read (raise max_files)")
    if files["truncated"]:
        lines.append(f"{len(files['truncated'])} files are longer than the response limit and were read in part: "
                     + ", ".join(files["truncated"][:5]))
    lines += [clean(note, 300) for note in col.facts.notes[:5]]
    other = Counter(urlsplit(x["url"]).hostname for x in files["external_scripts"])
    if other:
        lines.append("scripts on out-of-scope hosts, not fetched: " + ", ".join(f"{h} ({n})" for h, n in other.most_common(8)))
    for e in inside[:25]:
        fields = [*e["params"], *(f"body.{k}" for b in e["body"].values() if isinstance(b["value"], dict) for k in b["value"])]
        lines.append(f"{'/'.join(e['methods']) or '?':10} {e['url']}" + (f"  [{', '.join(fields[:10])}]" if fields else "")
                     + (f"  headers: {', '.join(e['headers'][:5])}" if e["headers"] else "") + ("  (base guessed)" if e.get("base_guessed") else ""))
    if len(inside) > 25:
        lines.append(f"... {len(inside) - 25} more endpoints in the JSON output")
    for title, values in (("admin-like routes not linked on the page", [r["path"] for r in hidden]),
                          ("roles", names["roles"]), ("permissions", names["permissions"]), ("feature flags", names["flags"]),
                          ("environment hosts", [h["host"] for h in env_hosts]),
                          ("GraphQL operations", [f"{k[0]} {k[1]}" for k in col.operations]),
                          ("parameters read from the page address", data["page_params"]),
                          ("old libraries", [f"{x['name']} {x['version']}" for x in libraries if x["known_issue"]])):
        if values:
            lines.append(f"{title}: " + ", ".join(clean(v, 80) for v in values[:12]) + (" ..." if len(values) > 12 else ""))
    if flows:
        lines.append(f"{len(flows)} places where page input may reach a DOM sink (dom_flows)")
    if data["review"]:
        kinds = Counter(x["title"] for x in data["review"])
        lines.append("to look at by hand (review): " + "; ".join(f"{t} ({n})" for t, n in kinds.most_common(6)))
    return ToolResult(data=data, lines=lines, findings=findings, urls=list(urls)[:3000], requests=requests,
                      hosts=sorted({h.split(":")[0] for h in hosts["in_scope"]}))
