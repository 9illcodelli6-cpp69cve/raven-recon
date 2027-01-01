"""What was not understood: text that looks like a route registration where no extractor found a route.

A short route list must not read as a complete one. This pass reads tokens again, independent of the
extractors, and lists every call such as ``s.handle(mux, "GET /x", h)`` whose line gave no route.
"""
from __future__ import annotations

import re

from ...analyzers.base import clip
from .model import Result

MAX_MISSED = 1000
_TEXT = re.compile(r"[\"'`](?:(?:GET|POST|PUT|PATCH|DELETE|HEAD) )?/")
_PATTERN = re.compile(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) [^\s]*/\S*$")
_PATH = re.compile(r"^/[\w./~:{}<>*$\[\]()?+@|\\^-]*$")
_ASSET = re.compile(r"\.(?:js|mjs|css|png|jpe?g|gif|svg|ico|woff2?|ttf|map|txt|log|sock|pid|conf|json|ya?ml|sh|py|go|rb|php|tmpl|tpl|html?)$", re.I)
_CALLEE = frozenset("""get post put patch delete del all any head options route routes handle handlefunc handler handleroute register registerroute endpoint addroute add_route addendpoint addurlrule
    add_url_rule add_get add_post add_put add_patch add_delete add_view add_handler add_api_route map mapget mapping mount httproute api_route view addhandler""".split())
_SHORT = frozenset("get post put patch map view head delete options all any".split())   # as a bare call more often a helper that sends a request
_CLIENT = frozenset("""axios http https fetch client request requests api $http ky got superagent supertest session cy page agent httpx rest nock mock server_mock cache redis storage localstorage
    sessionstorage map config params headers os path fs re logger log console store settings env t i18n q queue db jquery $ urlparse router_test assert expect navigate history""".split())
_SAYS = re.compile(r"(?i)log|print|err|warn|debug|info|panic|fatal|assert|expect|test|equal|format|sprintf|comment|describe|replace|prefix|suffix|match|contains|split|join|index|redirect|navigate|push")
_UNREAD = {
    "js": (("hono", r"from ['\"]hono['\"]"), ("hapi", r"@hapi/hapi"), ("restify", r"['\"]restify['\"]"), ("SvelteKit", r"@sveltejs/kit"), ("Remix", r"@remix-run/"), ("AdonisJS", r"@adonisjs/core"),
           ("tRPC", r"@trpc/server"), ("Elysia", r"from ['\"]elysia['\"]")),
    "py": (("Sanic", r"^from sanic\b"), ("Falcon", r"^import falcon\b"), ("Bottle", r"^from bottle\b"), ("Starlette", r"^from starlette\.routing\b"), ("Pyramid", r"^from pyramid\b"), ("CherryPy", r"^import cherrypy\b"),
           ("Litestar", r"^from litestar\b"), ("http.server", r"^class \w+\((?:http\.server\.)?(?:Base|Simple)HTTPRequestHandler")),
    "php": (("Slim", r"\bSlim\\Factory\b"), ("CodeIgniter", r"\bCodeIgniter\\Router\b"), ("CakePHP", r"\bCake\\Routing\b"), ("Yii", r"\bYii::\$app\b"), ("Drupal", r"\bDrupal\\Core\b")),
    "java": (("Micronaut", r"io\.micronaut\.http\.annotation"), ("Ktor", r"io\.ktor\.server\.routing"), ("Vert.x", r"io\.vertx\.ext\.web"), ("Play", r"play\.mvc\.Controller")),
    "rb": (("Sinatra", r"require ['\"]sinatra"), ("Grape", r"<\s*Grape::API"), ("Hanami", r"\bHanami\b")),
    "go": (("httprouter", r"julienschmidt/httprouter"), ("beego", r"beego/beego"), ("iris", r"kataras/iris"), ("go-zero", r"zeromicro/go-zero/rest"), ("hertz", r"cloudwego/hertz")),
    "rs": (("warp", r"\buse warp::"), ("poem", r"\buse poem::")),
    "cs": (("Carter", r"\bICarterModule\b"), ("FastEndpoints", r"\bFastEndpoints\b")),
}


def _handler(s, a: int, b: int) -> bool:
    """An argument that can be a request handler: a function, a name, a class or ``[Class, "method"]``."""
    if s.t[a] in ("function", "func", "fn", "async", "(", "fun") or any(s.t[x] == "=>" for x in range(a, min(b, a + 12))):
        return True
    if s.t[a] == "[":
        return any(s.t[x] == "class" for x in range(a, b))
    if s.k[a] != "i" or s.t[a] in ("true", "false", "null", "nil", "None", "True", "False", "undefined", "new", "this", "self"):
        return False
    return b - a < 40


def _missing(s, i: int) -> int:
    """Token of the called name when the string at ``i`` is the path of a registration, else -1."""
    t, k = s.t, s.k
    text = t[i] if k[i] == "s" else "".join(p if kind == "s" else "x" for kind, p in s.parts.get(i, ()))
    strong = bool(_PATTERN.match(text[:300]))
    if not strong and (not _PATH.match(text[:300]) or len(text) < 2 or _ASSET.search(text)):
        return -1
    paren = s.up[i]
    if paren < 1 or t[paren] != "(" or k[paren - 1] != "i":
        return -1
    callee, first = s.before(paren - 1)
    last = t[paren - 1]
    if s.t[first - 1] in ("func", "def", "function", "fn") or _SAYS.search(last):
        return -1
    args = s.args(paren)
    at = next((n for n, (a, b) in enumerate(args) if a <= i < b), 0)
    later = args[at + 1:]
    if strong:
        return paren - 1 if any(_handler(s, a, b) for a, b in later) else -1
    if at > 1 or last.lower() not in _CALLEE or last in _SHORT and (s.lang == "go" or s.lang == "py" and t[first - 1] != "@"):       # dict.get("/x", default)
        return -1
    owner = callee.split(".")[0].lower()
    if t[first - 1] == "@":
        return paren - 1 if "." in callee and s.lang in ("py", "js") else -1
    if owner in _CLIENT or "client" in callee.lower() or "." not in callee and s.lang != "go" and last.lower() in _SHORT:
        return -1
    return paren - 1 if later and _handler(s, *later[-1]) else -1


def scan(tree, res: Result) -> None:
    """Fill ``res.missed`` and note frameworks that no extractor reads."""
    known = {(r.file, r.line) for r in res.routes} | {(u["file"], u["line"]) for u in res.unresolved} | res.replayed
    dropped = 0
    found = {r.framework.lower() for r in res.routes}
    for name, text in sorted(tree.texts.items()):
        lang = tree.lang(name)
        for label, rx in _UNREAD.get(lang, ()):
            if label.lower() not in found and re.search(rx, text, re.M):
                res.note(f"{label} is used ({name}) and is not read by this tool: its routes are missing here")
        if lang in ("", "rb", "rs", "cs") or not _TEXT.search(text):
            continue
        s = tree.src(name)
        if s is None:
            continue
        for i in range(s.n):
            if s.k[i] not in "sd" or s.t[i][:1] not in ("", "/", "G", "P", "D", "H", "O"):
                continue
            at = _missing(s, i)
            if at < 0 or {(name, s.line(at)), (name, s.line(i))} & known:
                continue
            known.add((name, s.line(at)))
            if len(res.missed) >= MAX_MISSED:
                dropped += 1
                continue
            first = s.before(at)[1]
            res.missed.append({"file": name, "line": s.line(at), "text": clip(s.raw(first, s.end(at + 1) + 1, 160), 200)})
    if dropped:
        res.note(f"{dropped} more possible registrations were not listed")
