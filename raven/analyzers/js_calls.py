"""Turn the HTTP calls in JavaScript into complete requests: full URL, method, query, body and header names.

``js_endpoints`` lists URL-looking text. This module asks what the code would *send*: it follows constants,
client objects and small wrapper functions, so that ``http.post("/orders", {sku})`` on a client created with
``baseURL: "/gw/v2"`` becomes ``POST /gw/v2/orders`` with a JSON body that has ``sku``. Nothing is executed. A small
evaluator works on the token stream of ``js_endpoints`` and knows strings, ``+``, templates, ``||``, ``?:``, object
literals, ``URLSearchParams``, ``FormData``, ``URL``, ``HttpParams``, classes, functions that only pass values on,
ES module imports and webpack modules. Everything else is "unknown", and an unknown value never becomes a fact:
it shows as ``{name}`` or the call is left out.

Use: one :class:`Program` for all scripts of a page, ``add`` each script, then ``analyze``.

Limits, on purpose: loops, prototypes and run-time configuration are not followed; of a value assigned in several
branches at most ``MAX_ALTS`` variants are kept; each call may use ``MAX_STEPS`` evaluation steps and a program
``MAX_TOTAL_STEPS``. What was not read is listed in ``Program.notes``.
"""
from __future__ import annotations

import posixpath
import re
from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field, replace
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, quote, unquote_plus, urljoin, urlsplit

from .js_endpoints import (_ABSOLUTE_HEAD, _HTTP_CLIENT_NAMES, _HTTP_CLIENT_SUFFIXES, _MUSTACHE, _OPAQUE_VALUE, _SENSITIVE_NAME, _SKIP_SCHEME, _TOKEN_VALUE, _classify, _Extractor, _normalise,
                           _redact_url, _skip_placeholder, _unescape, extract_endpoints)
from .js_scope import _PREFIX, _SELF, MAX_KEYS, _Hole, _Mod, _Scope, before_generic

__all__ = ["Call", "MAX_SCRIPT_CHARS", "Program", "extract_calls", "sample"]

MAX_SCRIPT_CHARS = 8_000_000        # read per script; the rest is named in ``notes``
MAX_PROGRAM_CHARS = 16_000_000      # read per program: its tokens stay in memory, about 55 bytes per character
MAX_CALLS = 3000
MAX_STEPS, MAX_TOTAL_STEPS = 4000, 6_000_000
MAX_SKIPPED = 300_000               # tokens stepped over per call
MAX_DEPTH, MAX_ALTS, MAX_ROUNDS = 34, 4, 4
MAX_WRAPPER_CALLS = 20_000          # calls of wrapper functions followed per program
_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE", "del": "DELETE",
          "head": "HEAD", "options": "OPTIONS", "getJSON": "GET", "$get": "GET", "$post": "POST", "$put": "PUT",
          "$patch": "PATCH", "$delete": "DELETE"}
_FETCHERS = frozenset(("fetch", "$fetch", "ofetch", "useFetch", "ky", "got", "axios", "$axios", "authFetch", "apiFetch"))
_DIRECT = frozenset((*_VERBS, *_FETCHERS, "request", "ajax", "open", "Request", "sendBeacon", "WebSocket", "EventSource",
                     "assign", "query", "mutation", "__request"))
_METHODS = frozenset(("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"))
_BASE_KEYS = ("baseURL", "baseUrl", "prefixUrl", "base_url", "basePath", "prefix")
_URL_KEYS = ("url", "path", "uri", "endpoint")
_NOT_CLIENTS = re.compile(
    r"(?:local|session)?storage|cookies?|cache\w*|\w*map|headers?|params|search_?params|query|i18n\w*|router|history|store|registry|"
    r"_|lodash|formdata|fd|reflect|object|injector|config|container|state|weakmap|set|db|redis|app|server|fastify", re.I)
_PASS = frozenset(("encodeURIComponent", "encodeURI", "decodeURI", "decodeURIComponent", "String", "escape", "trim", "toString", "toLowerCase",
                   "toUpperCase", "replace", "replaceAll", "valueOf", "freeze", "assign", "toJSON", "unref", "ref", "readonly", "href"))
_NUMBERS = frozenset(("Number", "parseInt", "parseFloat", "round", "floor", "ceil", "abs", "max", "min", "now", "getTime", "indexOf"))
_COLLECTIONS = frozenset(("Map", "WeakMap", "Set", "WeakSet", "Cache", "LRU"))
_LOCATION = {"origin": "", "href": "", "host": "{location.host}", "hostname": "{location.hostname}", "protocol": "{location.protocol}",
             "pathname": "{path}", "search": "?", "hash": ""}
_GLOBALS = frozenset(("window", "self", "globalThis", "document", "global", "top", "parent"))
_TS = re.compile(r"\.(?:[mc]?tsx?|vue|svelte)(?:[?#].*)?$", re.I)
_SFC = re.compile(r"<script\b[^>]{0,200}>(.*?)</script>", re.S | re.I)
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_BASE_ONLY = re.compile(r"(?:https?://[^/]+)?/?(?:(?:api|apis|rest|gw|gateway|service|services|public|internal|v\d+(?:\.\d+)?)/?)*", re.I)
_HEADER = re.compile(r"[A-Za-z][\w-]{1,60}")
_NAME = re.compile(r"[\w.$\[\]-]{1,64}")


# ── values ───────────────────────────────────────────────────────────────────

class _V:
    """Unknown value. ``param`` names the function parameter it comes from, ``hint`` an object it was built from."""

    __slots__ = ("name", "param", "type", "hint")

    def __init__(self, name="param", param=None, type="", hint=None):
        self.name, self.param, self.type, self.hint = name, param, type, hint


class _Text:
    """Text with holes: ``parts`` holds strings and unknown values, ``lits`` the literal tokens it was made of."""

    __slots__ = ("parts", "lits")

    def __init__(self, parts, lits=()):
        self.parts, self.lits = tuple(p for p in parts if p != ""), tuple(lits)[:64]

    def plain(self) -> Optional[str]:
        return "".join(self.parts) if all(isinstance(p, str) for p in self.parts) else None


@dataclass(slots=True)
class _Lit:                     # number, boolean or null
    value: Any


@dataclass(slots=True)
class _Obj:
    """Object literal: ``keys`` maps a name to a value or to a place to evaluate; ``spread`` are merged objects."""
    keys: dict
    spread: list = field(default_factory=list)


@dataclass(slots=True)
class _Arr:
    items: list


@dataclass(slots=True)
class _Alt:
    values: tuple


@dataclass(slots=True)
class _Json:                    # JSON.stringify(value)
    value: Any


@dataclass(slots=True)
class _Bag:
    """URLSearchParams / HttpParams (``query``), FormData (``form``) or URL (``url``) with the names put into it."""
    kind: str
    items: list
    base: Any = None


@dataclass(slots=True)
class _Client:
    base: Any = None            # _Text or None
    style: str = "axios"        # axios: (url, data, config); options: (url, options)
    headers: tuple = ()


@dataclass(slots=True)
class _Ext:                     # a global or a package: fetch, axios, location ...
    name: str


@dataclass(slots=True)
class _Func:
    fn: Any
    env: dict


@dataclass(slots=True)
class _This:                    # an object made by a class, or ``this`` inside it
    scope: Any
    env: dict


@dataclass(slots=True)
class _Exports:                 # everything a module exports
    mod: Any
    wp: Any = None              # the webpack module function, when it is one


_UNKNOWN = _V()


class _Stop(Exception):
    """The step limit of one call."""


# ── results ──────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class Call:
    """One request the code can send. A lead: the server was not asked."""

    method: str                     # "" when the code does not say
    url: str                        # absolute when it can be resolved; unknown parts are {name}
    path: str = ""                  # as the code spells it, base included
    query: tuple = ()               # (name, literal value or None)
    body: Any = None                # JSON-able value; None inside it stands for "a value of that name"
    body_type: str = ""             # "json" | "form" | "multipart" | ""
    headers: tuple = ()             # names only
    base: str = ""                  # the prefix that came from a client object or a constant
    confidence: float = 0.8
    source: str = ""
    line: int = 0
    column: int = 0

    def names(self) -> list:
        """Query and body names, nested ones as ``a.b``."""
        out = [k for k, _ in self.query]

        def walk(node, prefix, depth):
            if isinstance(node, dict) and depth < 5:
                for k, v in node.items():
                    out.append(prefix + k)
                    walk(v, prefix + k + ".", depth + 1)
            elif isinstance(node, list) and node:
                walk(node[0], prefix, depth + 1)
        walk(self.body, "", 0)
        return list(dict.fromkeys(out))

    def to_dict(self) -> dict:
        return {"method": self.method, "url": self.url, "path": self.path, "query": [k for k, _ in self.query], "body": self.body,
                "body_type": self.body_type, "headers": list(self.headers), "base": self.base,
                "confidence": round(self.confidence, 2), "source": self.source, "line": self.line, "column": self.column}


_SAMPLES = (
    (r"e-?mail", "user@example.com"), (r"uuid|guid", "00000000-0000-4000-8000-000000000001"),
    (r"(?:^|_)(?:is|has|can|should)(?:[A-Z_]|$)|enabled?$|^(?:active|archived|public|private|verbose|remember\w*|agree\w*|accept\w*|confirm(?:ed)?)$", True),
    (r"ids$|Ids$|^(?:items|tags|list|roles|scopes|permissions|files|keys|values|rows)$", ["1"]),
    (r"(?:^|_)id$|[a-z]Id$|ID$|^(?:user|order|item|account|org|team|group|client|customer|product|post|file|doc)id$", 1),
    (r"(?:^|_)(?:count|size|limit|page|offset|skip|take|first|qty|quantity|amount|price|total|age|num\w*|year|month|day|seats?|width|height|"
     r"rating|score|version|index|position|priority|level|duration|timeout|weight)$|(?:Count|Size|Limit|Page|Offset|Qty|Quantity|Amount|"
     r"Price|Total|Number|Index|Level)$|^per_?page$", 1),
    (r"(?i:date|birth|dob)|(?:^|_)at$|[a-z]At$|^(?:since|until)$", "2024-01-15"),
    (r"(?i:phone|mobile)|^tel", "+12025550100"), (r"(?i:lang|locale)", "en"), (r"(?i:currency)", "USD"), (r"(?i:country)", "US"),
    (r"(?i:url|uri|website|redirect|callback)|(?:^|_)link$", "https://example.com/"), (r"(?i:zip|postal|postcode)", "10001"),
)


def sample(name: str, kind: str = "") -> Any:
    """A harmless value of a plausible type for a property of this name."""
    if kind:
        return {"number": 1, "bool": True, "date": "2024-01-15"}.get(kind, "test")
    return next((v for pattern, v in _SAMPLES if re.search(pattern, name[:100], 0 if pattern[0] == "(" else re.I)), "test")


@dataclass
class _Spec:
    """A request while it is being put together."""
    method: Any = ""
    url: Any = None
    query: list = field(default_factory=list)
    body: Any = None
    body_type: str = ""
    headers: list = field(default_factory=list)
    base: Any = None
    confidence: float = 0.9
    strict: bool = False            # an unknown receiver: the URL itself has to look like an endpoint
    loose: bool = False             # sent by a client object that was not found: it may put a base in front


# ── the evaluator ────────────────────────────────────────────────────────────

class Program:
    """All scripts of one page (or site). Names are resolved across them."""

    def __init__(self, *, max_script: int = MAX_SCRIPT_CHARS, max_total: int = MAX_PROGRAM_CHARS):
        self.max_script, self.max_total = max_script, max_total
        self.mods: list = []
        self.by_url: dict = {}
        self.webpack: dict = {}
        self.calls: dict = {}           # key -> Call
        self.endpoints: list = []       # js_endpoints entries that no call explains
        self.loose: dict = {}           # calls of a client object that was not found: its base may be missing
        self.unresolved: dict = {}      # calls whose address starts with something unknown: path -> Call without url
        self.bases: dict = {}           # base URL text -> times used
        self.notes: list = []
        self.chars = self.steps = self.total = self.followed = self._mark = 0
        self._meter = [0]               # tokens stepped over, shared with the modules
        self._new: list = []
        self._todo: list = []
        self._wrappers: dict = {}       # function scope -> [site]
        self._cache: dict = {}
        self._touched: set = set()
        self._resolved: set = set()     # wrappers with at least one caller that was understood
        self._filled: dict = {}         # parameter -> longest text a caller passed for it
        self._late: list = []           # calls that only count when no caller completes them: (parameter, call)
        self._done: set = set()
        self._followed: set = set()     # names of wrappers whose calls in the older scripts were evaluated
        self._default = None            # axios.defaults.baseURL
        self._rtk: list = []

    def add(self, text: str, source: str = "", document: str = "") -> None:
        """Add one script. ``source`` is its URL (or its path in a source map), ``document`` the page that loads it."""
        if not text or self.chars >= self.max_total:
            if text:
                self.notes.append(f"{source}: addresses listed but not resolved, {self.max_total} characters of script were read already")
                self.endpoints += extract_endpoints(text, base_url=document, source=source)
            return
        room = min(self.max_script, self.max_total - self.chars)
        if len(text) > room:
            self.notes.append(f"{source}: {len(text)} characters, analyzed up to {room}")
            text = text[:room]
        self.chars += len(text)
        if re.search(r"\.(?:vue|svelte)$", source, re.I):
            text = "\n;".join(_SFC.findall(text))
        mod = _Mod(text, source, document, bool(_TS.search(source)), self._meter)
        self.mods.append(mod)
        self.by_url[source.split("?")[0]] = mod
        for key, fn in mod.webpack.items():
            self.webpack.setdefault(key, fn)
        self._todo.append(mod)

    # -- driver
    def analyze(self) -> list:
        """Analyze the scripts added since the last time (and older ones that waited for them). Returns the new calls."""
        fresh = {id(m) for m in self._todo}
        todo = self._todo + [m for m in self.mods if id(m) not in fresh and m.missing and any(
            self._module(m, spec) is not None or spec in self.webpack for spec in m.missing)]
        self._todo, self._new = [], []
        for mod in todo:
            mod.missing = set()
            self._done -= {s for s in self._done if s[0] is mod}
        self._cache.clear()
        self._defaults(todo)
        for mod in todo:
            for word in _DIRECT & mod.calls.keys():
                for opener in mod.calls[word]:
                    self._site((mod, opener, "direct"))
            for at in mod.queries:
                self._site((mod, at, "rtk"))
            for name in ("location", "href"):
                for at in self._navigations(mod, name):
                    self._site((mod, at, "navigate"))
        done: set = set()                           # names looked at in this round of scripts
        for _ in range(MAX_ROUNDS):
            names = self._wrapper_names(self._wrappers) if self._wrappers else set()
            if names <= done:
                break
            for mod in self.mods:
                fresh_mod = mod in todo
                for word in (names - done if fresh_mod else names - done - self._followed) & mod.calls.keys():
                    for opener in mod.calls[word]:
                        self._site((mod, opener, "call"))
            done |= names
        self._followed |= done
        self._settle()
        for mod in todo:
            self._rest(mod)
        if self.total >= MAX_TOTAL_STEPS or self.followed >= MAX_WRAPPER_CALLS:
            self.notes.append("the scripts hold more calls than the analysis limit: some were not resolved")
        return self._new

    def _navigations(self, mod: _Mod, name: str) -> list:
        defs = list(mod.members.get(name, ())) if name == "href" else []
        if name == "location":
            defs = [d[4] for s in (mod.top,) for d in s.names.get("location", ()) if d[3] == "at"] + mod.members.get("location", [])
        elif name == "href":
            defs = [d for d in defs if mod.vals[d - 4] == "location"]
        return defs[:200]

    def _wrapper_names(self, wrappers: Iterable) -> set:
        """Every name a call of these functions can carry, aliases of exports and imports included."""
        names = {fn.label for fn in wrappers if fn.label}
        for fn in wrappers:
            if fn.kind == "function" and not fn.label:
                names.add("default")
        for _ in range(3):
            size = len(names)
            for mod in self.mods:
                for name, how in mod.exports.items():
                    if how[0] in ("name", "from") and how[-1] in names:
                        names.add(name)
                    elif how[0] == "at" and (name in names or mod.kinds[how[1]] == "w" and mod.vals[how[1]] in names
                                             or any(fn.mod is mod and fn.start in (how[1], how[1] + 1) for fn in wrappers)):
                        names.add(name)
                        names.add("default")
                for local, defs in mod.top.names.items():
                    if any(d[3] == "import" and (d[4][1] in names or d[4][1] == "*") for d in defs):
                        names.add(local)
                for fn in mod.webpack.values():
                    for name, (kind, where) in self._wp_exports(fn).items():
                        if kind == "at" and (mod.vals[where] in names or any(w.mod is mod and w.start in (where, where + 1) for w in wrappers)):
                            names.add(name)
            if len(names) == size:
                break
        return names

    def _site(self, site: tuple) -> None:
        """Evaluate one place that sends a request (or calls a wrapper) and keep what is complete."""
        mod, at, kind = site
        if site in self._done and kind != "call" or self.total >= MAX_TOTAL_STEPS or len(self.calls) >= MAX_CALLS:
            return
        self._done.add(site)
        if kind == "call" and self.followed >= MAX_WRAPPER_CALLS:
            return
        self.steps, self._mark, self._touched = 0, self._meter[0], set()
        try:
            specs = self._specs(site, {}, ())
        except (_Stop, RecursionError):
            specs = []
        self.total += self.steps + (self._meter[0] - self._mark) // 50
        for fn in {key[0] for key in self._touched}:
            sites = self._wrappers.setdefault(fn, [])
            if site not in sites and len(sites) < 40:
                sites.append(site)
        for spec in specs:
            self._keep(spec, mod, at, kind, bool(self._touched))

    def _specs(self, site: tuple, env: dict, active: tuple) -> list:
        """Requests sent at ``site``. ``active``: the wrappers being followed (they may call each other)."""
        mod, at, kind = site
        if kind == "direct":
            return self._direct(mod, at, env)
        if kind == "rtk":
            return self._rtk_spec(mod, at, env)
        if kind == "navigate":
            return [_Spec("GET", v, confidence=0.7, strict=True) for v in self._alts(self.ev(mod, at, env)[0])]
        callee = self._callee(mod, at, env)
        out = []
        for value in self._alts(callee):
            if isinstance(value, _Func) and value.fn in self._wrappers and value.fn not in active and len(active) < 5:
                self.followed += 1
                inner = self._bind(value, self._args(mod, at, env))
                for nested in self._wrappers[value.fn][:8]:
                    if nested != site:
                        out += self._specs(nested, inner, (*active, value.fn))
                if any(s.url is not None for s in out):
                    self._resolved.add(value.fn)
        return out[:16]

    # -- direct requests
    def _callee(self, mod, opener: int, env: dict) -> Any:
        start = self._callee_start(mod, opener)
        return self.ev(mod, start, env, stop=opener)[0]

    def _callee_start(self, mod, opener: int) -> int:
        """First token of the member chain that is called at ``opener``."""
        kinds, j, opens = mod.kinds, before_generic(mod, opener), mod.opens
        for _ in range(60):
            k = kinds[j]
            if k in (")", "]"):
                j = opens.get(j, -1)
                if j < 0:
                    return opener
                if kinds[j - 1] in ("w", ")", "]") and mod.vals[j - 1] not in _PREFIX:
                    j -= 1
                    continue
            elif k not in ("w", "s", "t"):
                return j + 1
            if kinds[j - 1] == "." and j > 1:
                j -= 2
                if kinds[j] in ("?", "!"):
                    j -= 1
                continue
            if mod.vals[j - 1] == "new" and kinds[j - 1] == "w":
                j -= 1
            return j
        return j

    def _args(self, mod, opener: int, env: dict) -> list:
        out, j, close = [], opener + 1, mod.match[opener]
        while 0 < j < close and len(out) < 12:
            if mod.kinds[j] == ".":                 # f(...args)
                out.append(_V("args"))
            else:
                out.append(self.ev(mod, j, env)[0])
            j = mod.skip(j) + 1
        return out

    def _direct(self, mod, opener: int, env: dict) -> list:
        kinds, vals = mod.kinds, mod.vals
        start = self._callee_start(mod, opener)
        last = before_generic(mod, opener)
        while kinds[last] != "w" and last > start:
            last -= 1
        word = vals[last]
        dotted = kinds[last - 1] == "." and last > start
        receiver = self.ev(mod, start, env, stop=last - (2 if kinds[last - 2] == "?" else 1))[0] if dotted else None
        name = vals[last - 2] if dotted and kinds[last - 2] == "w" else vals[last - 3] if dotted and kinds[last - 2] == "?" else ""
        args = self._args(mod, opener, env)
        if not args or isinstance(self._first(self._callee(mod, opener, env), _Func), _Func):
            return []                               # a function of their own is followed as a wrapper instead
        made = []
        for one in self._alts(receiver) if receiver is not None else [None]:
            made += self._request(word, one, name, dotted, args, mod, opener, last, env)
        return [s for base in made for s in self._spread_alts(base)]

    def _spread_alts(self, spec: _Spec) -> list:
        """One request per variant of the URL and the method (``x ? "/a" : "/b"``)."""
        return [replace(spec, url=u, method=m, query=list(spec.query), headers=list(spec.headers))
                for u in self._alts(spec.url) for m in self._alts(spec.method)][:MAX_ALTS]

    def _request(self, word, receiver, name, dotted, args, mod, opener, last, env) -> list:
        vals = mod.vals
        url, rest = args[0], args[1:]
        if isinstance(receiver, (_Bag, _Text, _Arr, _Lit)):
            return []
        window = isinstance(receiver, _Ext) and receiver.name in _GLOBALS
        client = receiver if isinstance(receiver, _Client) else None
        ext = receiver.name if isinstance(receiver, _Ext) else ""
        if ext == "axios":
            client = _Client(self._default)
        if word in ("open",) and dotted:
            method = self._str(url)
            if method and method.upper() in _METHODS and rest:
                return self._xhr(mod, opener, last, method.upper(), rest[0], env)
            return [_Spec("GET", url, confidence=0.7, strict=True)] if window or ext == "window" else []
        if word == "assign":
            return [_Spec("GET", url, confidence=0.7, strict=True)] if ext == "location" else []
        if word in ("WebSocket", "EventSource"):
            return [_Spec("GET", url)] if vals[last - 1] == "new" or dotted else []
        if word == "sendBeacon":
            return [self._body(_Spec("POST", url), rest[0] if rest else None, "text")]
        if word == "Request":
            return [self._options(_Spec("GET", url), rest[0] if rest else None)] if vals[last - 1] == "new" else []
        if word in ("query", "mutation"):
            return []
        if word == "__request" and rest:            # openapi-typescript-codegen: request(OpenAPI, {method, url, path, query, body})
            return self._config(rest[0], _Client(self._text(self._member(url, "BASE"))), 0.9)
        if word == "ajax" or word == "request" or word in _FETCHERS and (not dotted or window or client is None and name in ("", "$", "ky")):
            if not dotted and word not in ("ajax",):
                found = self._lookup(mod, word, last, env)
                if isinstance(found, _Client):
                    client = found
                elif isinstance(found, _Ext) and found.name == "axios" or word == "axios":
                    client = _Client(self._default)
            if isinstance(url, _Obj):
                style = "jquery" if word == "ajax" else ""
                return self._config(url, client, 0.9 if word != "request" else 0.75, style)
            spec = _Spec("GET", url, base=client and client.base, headers=list(client.headers) if client else [])
            if word == "request":
                method = self._str(url)
                if method and method.upper() in _METHODS and rest:          # http.request("GET", url, options)
                    return [self._options(replace(spec, method=method.upper(), url=rest[0], strict=client is None), rest[1] if len(rest) > 1 else None)]
                spec.strict, spec.loose, spec.confidence = client is None, client is None, 0.75
            return [self._options(spec, rest[0] if rest else None, "jquery" if word == "ajax" else "")]
        if word not in _VERBS or not dotted:
            return []
        method = _VERBS[word]
        if ext in ("$", "jQuery") or name in ("$", "jQuery"):
            spec = _Spec(method, url)
            data = rest[0] if rest and not isinstance(rest[0], _Func) else None
            return [self._query(spec, data) if method == "GET" else self._body(spec, data, "form")]
        low = name.lower().lstrip("$_")
        known = client is not None or low in _HTTP_CLIENT_NAMES or low.endswith(_HTTP_CLIENT_SUFFIXES)
        if not known and (_NOT_CLIENTS.fullmatch(low) or rest and isinstance(rest[0], _Func) or ext):
            return []
        if isinstance(url, _Obj):
            return self._config(url, client, 0.8, method=method)
        spec = _Spec(method, url, base=client and client.base, headers=list(client.headers) if client else [],
                     strict=client is None, loose=client is None, confidence=0.9 if client else 0.8 if known else 0.6)
        style = client.style if client else "options" if low in ("ky", "got", "ofetch") else ""
        first = rest[0] if rest else None
        if not style and isinstance(first, _Obj) and ({"json", "searchParams", "form"} & first.keys.keys()
                                                       or "body" in first.keys and {"headers", "timeout", "signal"} & first.keys.keys()):
            style = "options"
        if style == "options" or method in ("GET", "HEAD", "DELETE", "OPTIONS"):
            spec = self._options(spec, first)
        else:
            spec = self._options(self._body(spec, first, "json"), rest[1] if len(rest) > 1 else None, keep=True)
        if low in ("superagent", "request", "agent"):
            spec = self._chain(spec, mod, mod.match[opener] + 1, env)
        return [spec]

    def _chain(self, spec: _Spec, mod, j: int, env: dict) -> _Spec:
        """superagent: ``.send({..}).query({..}).set("X-H", v)``."""
        for _ in range(12):
            if mod.kinds[j] != "." or mod.kinds[j + 2] != "(" or mod.match[j + 2] < 0:
                break
            word, args = mod.vals[j + 1], self._args(mod, j + 2, env)
            if word == "send" and args:
                spec = self._body(spec, args[0], "json")
            elif word == "query" and args:
                spec = self._query(spec, args[0])
            elif word == "set" and args and self._str(args[0]):
                spec.headers.append(self._str(args[0]))
            j = mod.match[j + 2] + 1
        return spec

    def _xhr(self, mod, opener, last, method, url, env) -> list:
        """``x.open(m, u); x.setRequestHeader(..); x.send(body)``: the calls on the same variable that follow."""
        spec, name = _Spec(method, url), mod.vals[last - 2]
        scope = mod.scope_at(opener)
        for pos, _, how, where in mod.changes.get(name, ()):
            if opener < pos <= scope.end and how == "setRequestHeader":
                text = self._str(self.ev(mod, where, env)[0])
                if text:
                    spec.headers.append(text)
            elif opener < pos <= scope.end and how == "send" and method not in ("GET", "HEAD") and mod.match[where - 1] > where:
                form = any("urlencoded" in str(v) for v in mod.vals[opener:pos][:400])
                spec = self._body(spec, self.ev(mod, where, env)[0], "form" if form else "json")
                break
        return [spec]

    def _config(self, obj: _Obj, client, confidence: float, style: str = "", method: str = "") -> list:
        """A request described by one object: ``axios({url, method, params, data})``."""
        key = next((k for k in _URL_KEYS if self._has(obj, k) and not isinstance(self._member(obj, k), _Obj)), "")
        if not key:
            return []
        spec = _Spec(method or "GET", self._member(obj, key), confidence=confidence, strict=key != "url" or client is None and confidence < 0.8,
                     base=client and client.base, headers=list(client.headers) if client else [])
        spec = self._options(spec, obj, style)
        return [spec]

    def _options(self, spec: _Spec, opt: Any, style: str = "", keep: bool = False) -> _Spec:
        """Fold ``{method, params, body, headers, baseURL ...}`` into the request."""
        opt = self._first(opt, _Obj)
        if isinstance(opt, _V) and opt.param:
            self._touched.add(opt.param)
        if not isinstance(opt, _Obj):
            return spec
        for key in ("method", "type"):
            if self._has(opt, key) and not keep:
                found = self._member(opt, key)
                texts = [t.upper() for t in map(self._str, self._alts(found)) if t and t.upper() in _METHODS]
                if texts:
                    spec.method = _Alt(tuple(_Text((t,)) for t in dict.fromkeys(texts))) if len(texts) > 1 else texts[0]
                elif key == "method":
                    if isinstance(found, _V) and found.param:
                        self._touched.add(found.param)
                    spec.method = ""
                break
        for key in _BASE_KEYS[:3]:
            if self._has(opt, key):
                spec.base = self._text(self._member(opt, key)) or spec.base
        for key in ("params", "searchParams", "query", "qs"):
            if self._has(opt, key):
                spec = self._query(spec, self._member(opt, key))
        for key in ("headers",):
            if self._has(opt, key):
                spec.headers += self._names(self._member(opt, key))
        for key, kind in (("body", ""), ("data", ""), ("json", "json"), ("form", "form"), ("formData", "multipart")):
            if self._has(opt, key):
                value = self._member(opt, key)
                if style == "jquery" and spec.method in ("GET", ""):
                    spec = self._query(spec, value)
                elif spec.method not in ("GET", "HEAD"):
                    spec = self._body(spec, value, kind or ("form" if style == "jquery" else "json"))
        return spec

    def _query(self, spec: _Spec, value: Any) -> _Spec:
        value = self._first(value, _Obj, _Bag)
        if isinstance(value, _V) and value.param:
            self._touched.add(value.param)
        spec.query += self._pairs(value)
        return spec

    def _body(self, spec: _Spec, value: Any, kind: str) -> _Spec:
        value = self._first(value, _Json, _Obj, _Bag, _Arr)
        if isinstance(value, _Json):
            kind, value = "json", self._first(value.value, _Obj, _Arr)
        if isinstance(value, _V):
            if value.param:
                self._touched.add(value.param)
            if isinstance(value.hint, _Obj):
                value = value.hint
        if isinstance(value, _Bag):
            spec.body, spec.body_type = value, "form" if value.kind == "query" else "multipart"
        elif isinstance(value, (_Obj, _Arr)) and kind != "text":
            spec.body, spec.body_type = value, kind
        elif isinstance(value, _Text) and value.plain() and "=" in value.plain() and kind == "form":
            spec.body, spec.body_type = _Bag("query", [(k, _Text((v,))) for k, v in parse_qsl(value.plain())[:MAX_KEYS]]), "form"
        return spec

    def _rtk_spec(self, mod, at: int, env: dict) -> list:
        """RTK Query: ``build.query({query: id => ({url, method, body})})`` under ``createApi({baseQuery})``."""
        fn = self.ev(mod, at, env)[0]
        if not isinstance(fn, _Func):
            return []
        near = [r for r in self._rtk if r[0] is mod and r[1] < at] or self._rtk
        base = near[-1][2] if near and (near[0][0] is mod or len(self._rtk) == 1) else _Client(_Text((_V("baseUrl"),)), "options")
        out = []
        for value in self._alts(self._call(fn, None)):
            if isinstance(value, _Obj) and self._has(value, "url"):
                out += self._config(value, base, 0.9)
            elif isinstance(value, _Text):
                out.append(_Spec("GET", value, base=base.base, headers=list(base.headers)))
        return [s for spec in out for s in self._spread_alts(spec)]

    def _defaults(self, mods: list) -> None:
        """``axios.defaults.baseURL`` and the base of ``fetchBaseQuery``, which count for calls elsewhere."""
        for mod in mods:
            for at in mod.members.get("baseURL", ()):
                if mod.vals[at - 4] == "defaults":
                    self.steps, self._mark = 0, self._meter[0]
                    owner = self._quiet(mod, self._callee_start(mod, at - 4), at - 5) if mod.kinds[at - 5] == "." else None
                    if isinstance(owner, _Ext) and owner.name == "axios" or owner is None or isinstance(owner, _V):
                        self._default = self._text(self._quiet(mod, at)) or self._default
            for word in [w for w in mod.calls if w == "fetchBaseQuery" or "basequery" in w.lower()]:
                for opener in mod.calls[word][:20]:
                    self._rtk_base(mod, opener)
            if not mod.calls.get("fetchBaseQuery"):
                for opener in mod.calls.get("createApi", ())[:20]:      # the helper's name was minified away
                    j = mod.skip(opener + 1)
                    for q in range(opener, min(j, opener + 400)):
                        if mod.vals[q] == "baseQuery" and mod.kinds[q + 1] == ":":
                            end = mod.skip(q + 2)
                            for p in range(q + 2, min(end, q + 12)):
                                if mod.kinds[p] == "(" and mod.kinds[p + 1] == "{":
                                    self._rtk_base(mod, p)
                                    break
            if mod.queries and not any(r[0] is mod for r in self._rtk):
                for at in [q for q in range(mod.count) if mod.vals[q] == "baseQuery" and mod.kinds[q + 1] == ":"][:5]:
                    p = next((p for p in range(at + 2, at + 12) if mod.kinds[p] == "(" and mod.kinds[p + 1] == "{"), -1)
                    if p > 0:
                        self._rtk_base(mod, p)

    def _rtk_base(self, mod, opener: int) -> None:
        self.steps, self._mark = 0, self._meter[0]
        obj = self._quiet(mod, opener + 1)
        if isinstance(obj, _Obj) and self._has(obj, "baseUrl"):
            self._rtk.append((mod, opener, _Client(self._text(self._member(obj, "baseUrl")), "options", tuple(self._names(self._member(obj, "headers"))))))

    def _quiet(self, mod, i: int, stop: int = -1) -> Any:
        try:
            return self.ev(mod, i, {}, stop=stop)[0]
        except (_Stop, RecursionError):
            return _UNKNOWN

    # -- reading values
    @staticmethod
    def _alts(value: Any) -> list:
        return list(value.values) if isinstance(value, _Alt) else [value]

    def _first(self, value: Any, *types) -> Any:
        """Of several variants the first of a useful type."""
        options = self._alts(value)
        return next((v for v in options if isinstance(v, types)), options[0] if options else None)

    def _str(self, value: Any) -> str:
        value = self._first(value, _Text)
        return value.plain() or "" if isinstance(value, _Text) else value if isinstance(value, str) else ""

    def _text(self, value: Any) -> Optional[_Text]:
        value = self._first(value, _Text, _Bag)
        if isinstance(value, _Text):
            return value
        if isinstance(value, _Bag) and value.kind == "url":
            return self._bag_text(value)
        return None

    def _has(self, obj: Any, key: str) -> bool:
        if not isinstance(obj, _Obj):
            return False
        return key in obj.keys or any(self._has(one, key) for s in obj.spread for one in self._alts(self._force(s)))

    def _force(self, place: Any) -> Any:
        """A value, or the evaluation of a ``(module, index, env)`` place."""
        return self.ev(*place)[0] if type(place) is tuple else place

    def _keys(self, value: Any, depth: int = 0) -> dict:
        """name -> place of an object with its spreads."""
        out: dict = {}
        if isinstance(value, _Obj) and depth < 5:
            for s in value.spread[:8]:
                for one in self._alts(self._force(s)):
                    if isinstance(one, _V) and one.param:
                        self._touched.add(one.param)
                    out.update(self._keys(one, depth + 1))
            out.update(value.keys)
        return out

    def _names(self, value: Any) -> list:
        """Header names of an object, ``new Headers({..})`` or ``HttpHeaders``."""
        value = self._first(value, _Obj, _Bag)
        names = [n for n, _ in value.items] if isinstance(value, _Bag) else list(self._keys(value))
        return [n for n in names if _HEADER.fullmatch(n)][:40]

    def _pairs(self, value: Any) -> list:
        """(name, value) of a query: an object, a URLSearchParams, ``"a=1&b=2"``."""
        if isinstance(value, _Bag):
            return [(n, self._force(v)) for n, v in value.items][:MAX_KEYS]
        if isinstance(value, _Obj):
            return [(n, self._force(v)) for n, v in list(self._keys(value).items())[:MAX_KEYS]]
        if isinstance(value, _Text):
            return self._split_query(self._show(value).lstrip("?"))
        return []

    @staticmethod
    def _split_query(text: str) -> list:
        out = []
        for pair in text.split("&")[:MAX_KEYS]:
            name, _, value = pair.partition("=")
            if name and "{" not in name and _NAME.fullmatch(name):
                out.append((name, _V(name) if not value or "{" in value else _Text((unquote_plus(value),))))
        return out

    @staticmethod
    def _show(text: _Text) -> str:
        return "".join(p if isinstance(p, str) else "{" + (p.name if _IDENT.fullmatch(p.name or "") else "param") + "}" for p in text.parts)

    def _bag_text(self, bag: _Bag) -> _Text:
        query = []
        for name, value in bag.items[:MAX_KEYS]:
            known = self._scalar(name, self._force(value))
            query += ["&" if query else "", name + "=", _V(name) if known is None else quote(known)]
        if bag.kind != "url":
            return _Text(query)
        base = bag.base if isinstance(bag.base, _Text) else _Text((bag.base if isinstance(bag.base, _V) else _V("url"),))
        mark = "&" if "?" in self._show(base) else "?"
        return _Text((*base.parts, mark if query else "", *query), base.lits)

    def _member(self, value: Any, key: str, depth: int = 0) -> Any:
        """``value.key``."""
        if isinstance(value, _Alt):
            return self._join([self._member(v, key, depth + 1) for v in value.values]) if depth < 3 else _UNKNOWN
        if isinstance(value, _Obj):
            if key in value.keys:
                return self._force(value.keys[key])
            for s in reversed(value.spread):
                for one in self._alts(self._force(s)):
                    if self._has(one, key):
                        return self._member(one, key, depth + 1)
                    if isinstance(one, _V) and (one.param or one.name == "this"):
                        return self._member(one, key, depth + 1)
            return _Lit(None) if not value.spread else _V(key)
        if isinstance(value, _V):
            if isinstance(value.hint, _Exports):
                return self._member(value.hint, key, depth + 1)
            return _V(key, value.param) if value.name != "this" or value.param else self._shared(key, _V(key))
        if isinstance(value, _This):
            return self._this(value, key)
        if isinstance(value, _Exports):
            found = self._exported(value, key)
            return found if found is not None else _V(key)
        if isinstance(value, _Ext):
            if value.name in _GLOBALS:
                return self._global(key)
            if value.name == "location":
                return _Text((_LOCATION[key],)) if key in _LOCATION and _LOCATION[key] not in ("?",) else _Ext("location.search") if key == "search" else _V(key)
            if key == "default" or key == "a" and value.name == "axios":
                return value
            return _V(key)
        if isinstance(value, _Bag):
            if key == "searchParams":
                return value
            return self._bag_text(value) if key in ("href", "search") else _V(key)
        if isinstance(value, _Arr) and key.isdigit() and int(key) < len(value.items):
            return self._force(value.items[int(key)])
        return _V(key)

    def _join(self, values: list) -> Any:
        """Several possible values: the known ones, each once."""
        flat = [v for one in values for v in self._alts(one)]
        known = [v for v in flat if not isinstance(v, _V)] or flat
        out, seen = [], set()
        for v in known:
            mark = self._show(v) if isinstance(v, _Text) else id(v)
            if mark not in seen:
                seen.add(mark)
                out.append(v)
        return _UNKNOWN if not out else out[0] if len(out) == 1 else _Alt(tuple(out[:MAX_ALTS]))

    # -- names
    def _lookup(self, mod, name: str, i: int, env: dict) -> Any:
        root, pos = (mod.root, mod.at) if isinstance(mod, _Hole) else (mod, i)
        scope, inner = mod.scope_at(i), True
        while scope is not None:
            defs = scope.names.get(name)
            if defs:
                found = self._defined(root, scope, name, defs, pos, env, inner)
                if found is not None:
                    return self._changed(root, scope, name, found, pos, env)
            for kind, what, default in scope.params:
                for local, key, other in (what if kind == "pick" else ((what, "", default),)):
                    if local != name:
                        continue
                    if (scope, name) in env:
                        value = env[(scope, name)]
                        if not (isinstance(value, _Lit) and value.value is None and other >= 0):
                            return self._changed(root, scope, name, value, pos, env)
                    if other >= 0:
                        self._touched.add((scope, name))
                        return self._changed(root, scope, name, self.ev(root, other, env)[0], pos, env)
                    if scope.module_id and len(scope.params) == 3 and what == scope.params[2][1]:
                        return _Ext("require")
                    return self._changed(root, scope, name, _V(name, (scope, name)), pos, env)
            inner = inner and scope.kind != "function"
            scope = scope.parent
        return self._global(name, root)

    def _defined(self, mod, scope, name, defs, pos, env, same) -> Any:
        """Value of a variable at ``pos``: the last assignment that must have run, and those that may have."""
        before = [d for d in defs if d[0] <= pos <= d[1] or d[0] <= pos and d[3] != "none" and d[1] < pos and same and d[2] == "="
                  and scope.end >= pos and any(o[0] < d[0] and o[1] >= pos for o in defs)]
        real = [d for d in before if d[3] != "none"]
        if not same or not real:                    # used in a function that runs later: any assignment may be the last
            real = [d for d in defs if d[3] != "none" and d[2] == "=" and (d[1] >= pos or d[3] == "at")]
            if len(real) > 1:
                values = [v for v in (self._one(mod, name, d, env) for d in real[:MAX_ALTS + 1]) if not (
                    isinstance(v, _Lit) and not v.value or isinstance(v, _Text) and not v.parts)]
                shown = {self._show(v) if isinstance(v, _Text) else id(v) for v in values}
                return values[0] if len(shown) == 1 else _V(name)
            if not real:
                return _V(name)
        out, adds = [], []
        for d in reversed(real):
            if d[2] == "+=":
                adds.append(d)
                continue
            value = self._one(mod, name, d, env)
            for add in reversed(adds):
                if add[0] > d[0]:
                    value = self._concat(value, self.ev(mod, add[4], env)[0])
            out.append(value)
            if d[1] >= pos or len(out) >= MAX_ALTS:     # its block holds this place, so it certainly ran
                break
        if not out:                                 # only "x += ..." here: what it starts from is further out
            value = _V(name)
            for add in reversed(adds):
                value = self._concat(value, self.ev(mod, add[4], env)[0])
            return value
        return self._join(out) if len(out) > 1 else out[0]

    def _one(self, mod, name: str, d: tuple, env: dict) -> Any:
        kind, where = d[3], d[4]
        if kind == "at":
            return self.ev(mod, where, env)[0]
        if kind == "function":
            return _Func(where, env)
        if kind == "class":
            return _Func(where, env)
        if kind == "pick":
            at, key, default = where
            value = self._member(self.ev(mod, at, env)[0], key)
            return self.ev(mod, default, env)[0] if default >= 0 and isinstance(value, (_V, _Lit)) else value
        if kind == "import":
            spec, key = where
            target = self._module(mod, spec)
            if target is None:
                mod.missing.add(spec)
                package = spec.split("/")[0].lower()
                return _Ext(package) if package in ("axios", "ky", "got", "ofetch", "jquery", "superagent") else _V(name)
            exports = _Exports(target)
            if key == "*":
                return exports
            found = self._exported(exports, key)
            return found if found is not None else _V(name)
        return _V(name)

    def _changed(self, mod, scope, name, value, pos, env) -> Any:
        """Add what was put into an object after it was made: ``p.append("k", v)``, ``o.k = v``."""
        rows = mod.changes.get(name)
        kinds = (_Obj, _Bag, _Client)
        if not rows or not any(isinstance(v, kinds) for v in self._alts(value)):
            return value
        value = self._first(value, *kinds)
        items, here = [], mod.scope_at(pos)
        for at, member, method, where in rows:
            if not (scope.start <= at <= scope.end) or at > pos and mod.scope_at(at) is here:
                continue
            owner = mod.scope_at(at)
            while owner is not None and owner is not scope and name not in owner.names and not any(
                    name == p[1] or p[0] == "pick" and any(name == q[0] for q in p[1]) for p in owner.params):
                owner = owner.parent
            if owner is not scope or len(items) >= MAX_KEYS:
                continue
            if method in ("append", "set"):
                key = self._str(self.ev(mod, where, env)[0])
                j = mod.skip(where)
                if key and mod.kinds[j] == ",":
                    items.append((key, (mod, j + 1, env)))
            elif not method:
                items.append((member, (mod, where, env)))
        if not items:
            return value
        if isinstance(value, _Obj):
            return _Obj({**value.keys, **dict(items)}, value.spread)
        if isinstance(value, _Bag):
            if value.kind == "url":
                for key, where in items:
                    if key == "search":
                        value = _Bag("url", value.items + self._pairs(self._first(self._force(where), _Bag, _Text)), value.base)
                items = [i for i in items if i[0] not in ("search", "pathname", "hash", "href")]
            have = {n for n, _ in value.items}
            return _Bag(value.kind, value.items + [i for i in dict(items).items() if i[0] not in have], value.base)
        return value

    def _this(self, obj: _This, key: str, depth: int = 0) -> Any:
        """``this.key``: a field, an assignment in the constructor, a method, or the parent class."""
        scope = obj.scope
        while scope is not None and depth < 6:
            places = scope.this.get(key)
            if places:
                found = self._join([self.ev(scope.mod, at, obj.env)[0] for at in places[:MAX_ALTS]])
                if not isinstance(found, _V) or found.param or scope.kind == "class":
                    if isinstance(found, _V) and key not in scope.methods:
                        return self._shared(key, found)
                    return found
            if key in scope.methods:
                return _Func(scope.methods[key], {**obj.env, "this": obj})
            if scope.kind == "class":
                if scope.base >= 0:
                    parent = self.ev(scope.mod, scope.base, obj.env, stop=scope.body)[0]
                    if isinstance(parent, _Func) and parent.fn.kind == "class" and parent.fn is not scope:
                        return self._this(_This(parent.fn, self._super(scope, parent, obj.env)), key, depth + 1)
                break
            scope = scope.parent
        return self._shared(key, _V(key))

    def _super(self, cls: _Scope, parent: _Func, env: dict) -> dict:
        ctor = cls.methods.get("constructor")
        for opener in range(ctor.body, min(ctor.end, ctor.body + 200)) if ctor else ():
            if cls.mod.kinds[opener] == "(" and cls.mod.vals[opener - 1] == "super":
                return {**env, **self._bind(parent, self._args(cls.mod, opener, env))}
        return env

    def _shared(self, key: str, default: Any) -> Any:
        """``Vue.prototype.$http = client``: a member set once in all scripts to a client or text."""
        places = [(m, at) for m in self.mods for at in m.members.get(key, ())] if len(key) > 2 else []
        if len(places) == 1:
            value = self.ev(*places[0], {})[0]
            if isinstance(value, (_Client, _Ext)) or isinstance(value, _Text) and value.plain():
                return value
        return default

    def _global(self, name: str, mod=None) -> Any:
        if name in ("axios", "fetch", "$", "jQuery", "location", "JSON", "Object", "ky", "superagent", "URL") or name in _GLOBALS:
            return _Ext("window" if name in _GLOBALS else name)
        if len(name) > 2:
            places = [(m, at) for m in self.mods for at in m.members.get(name, ()) if m.vals[at - 4] in _GLOBALS]
            for m in self.mods:
                if m is not mod and not m.esm:
                    places += [(m, d) for d in m.top.names.get(name, ())]
            if len(places) == 1:
                where = places[0]
                return self._one(where[0], name, where[1], {}) if type(where[1]) is tuple else self.ev(*where, {})[0]
        return _V(name)

    # -- modules
    def _module(self, mod: _Mod, spec: str) -> Optional[_Mod]:
        """The script an import names: by URL, or by path inside a source map."""
        if "://" in mod.url and not spec.startswith(("@", "~")):
            found = self.by_url.get(urljoin(mod.url, spec).split("?")[0]) if spec[:1] in "./" or "://" in spec else None
            if found or spec[:1] not in "./":
                return found
        if spec.startswith("."):
            path = posixpath.normpath(posixpath.join(posixpath.dirname(mod.url), spec))
        elif spec.startswith(("@/", "~/", "src/")):
            path = spec.partition("/")[2]
        else:
            return None
        path = re.sub(r"\.[mc]?[jt]sx?$", "", path)
        tails = [path + e for e in (".ts", ".js", ".tsx", ".jsx", ".mjs", ".vue", "/index.ts", "/index.js", "/index.tsx")]
        hit = next((self.by_url[t] for t in tails if t in self.by_url), None)
        if hit is None:
            found = [m for u, m in self.by_url.items() if any(u.endswith("/" + t) for t in tails)]
            hit = found[0] if len(found) == 1 else None
        return hit

    def _wp_exports(self, fn: _Scope) -> dict:
        """Names a webpack module exports -> ("at", index)."""
        if fn.exports is not None:
            return fn.exports
        mod, out = fn.mod, {}
        fn.exports = out
        names = [p[1] if p[0] == "name" else "" for p in fn.params] + ["", "", ""]
        kinds, vals, match = mod.kinds, mod.vals, mod.match
        own = mod.scope_at(fn.body + 1)
        j, end = fn.body + 1, fn.end
        while 0 < j < end and len(out) < 400:
            if kinds[j] == "w" and kinds[j - 1] != ".":
                if vals[j] == names[2] and kinds[j + 1] == "." and vals[j + 2] == "d" and kinds[j + 3] == "(":
                    q = mod.skip(j + 4) + 1
                    if kinds[q] == "{":                             # n.d(t, {Z: () => r, a: function(){return r}})
                        close, q = match[q], q + 1
                        while q < close:
                            if kinds[q] in ("w", "s"):
                                out.setdefault(vals[q], ("at", self._thunk(mod, q + 2 if kinds[q + 1] == ":" else q + 1)))
                            q = mod.skip(q) + 1
                    elif kinds[q] == "s":                           # n.d(t, "a", function(){return r})
                        out.setdefault(vals[q], ("at", self._thunk(mod, q + 2)))
                    j = match[j + 3] if match[j + 3] > 0 else j
                elif vals[j] in (names[1], "exports") and vals[j] and kinds[j + 1] == "." and kinds[j + 3] == "=" and kinds[j + 4] != "=":
                    if vals[j + 4] != "void":
                        out.setdefault(vals[j + 2], ("at", j + 4))
                elif vals[j] in (names[0], "module") and vals[j] and vals[j + 2] == "exports" and kinds[j + 3] == "=" and kinds[j + 4] != "=":
                    out.setdefault("*", ("at", j + 4))
            elif kinds[j] == "{" and match[j] > 0 and mod.scope_at(j + 1) is not own:
                j = match[j]
            j += 1
        return out

    @staticmethod
    def _thunk(mod, j: int) -> int:
        """Index of the value behind ``() => r`` or ``function(){return r}``."""
        kinds, vals = mod.kinds, mod.vals
        while kinds[j] == "(" and kinds[j + 1] != ")":
            j += 1
        if kinds[j] == "(" and kinds[j + 1] == ")" and kinds[j + 2] == "{" and vals[j + 3] == "return":
            return j + 4
        if kinds[j] == "(" and kinds[j + 1] == ")" and kinds[j + 2] == "=":
            return j + 4
        if vals[j] == "function":
            q = next((q for q in range(j, j + 10) if vals[q] == "return"), -1)
            return q + 1 if q > 0 else j
        return j

    def _exported(self, exports: _Exports, key: str, depth: int = 0) -> Any:
        if depth > 6:
            return None
        if exports.wp is not None:
            table = self._wp_exports(exports.wp)
            how = table.get(key)
            if how is None and "*" in table:
                whole = self.ev(exports.wp.mod, table["*"][1], {})[0]
                return whole if key == "default" else self._member(whole, key)
            return None if how is None else self.ev(exports.wp.mod, how[1], {})[0]
        mod = exports.mod
        how = mod.exports.get(key)
        if how is None:
            for spec in mod.stars:
                target = self._module(mod, spec)
                found = self._exported(_Exports(target), key, depth + 1) if target else None
                if found is not None:
                    return found
            return None
        if how[0] == "at":
            return self.ev(mod, how[1], {})[0]
        if how[0] == "name":
            return self._lookup(mod, how[1], mod.count - 1, {})
        target = self._module(mod, how[1])
        if target is None:
            mod.missing.add(how[1])
            return None
        return self._exported(_Exports(target), how[2], depth + 1)

    # -- calls
    def _bind(self, func: _Func, args: list) -> dict:
        """Environment in which a function runs with these arguments."""
        fn, env = func.fn, dict(func.env)
        if fn.kind == "class":
            fn = fn.methods.get("constructor")
            if fn is None:
                return env
        for at, (kind, what, _) in enumerate(fn.params):
            if kind == "rest":
                env[(fn, what)] = _Arr(args[at:])
            elif at >= len(args):
                for local in ([p[0] for p in what] if kind == "pick" else [what]):
                    env[(fn, local)] = _Lit(None)
            elif kind == "pick":
                for local, key, _ in what:
                    env[(fn, local)] = self._member(args[at], key)
            else:
                env[(fn, what)] = args[at]
                text = self._str(args[at])
                if re.match(r"[/?]?[A-Za-z]", text) and len(text) > len(self._filled.get((fn, what), "")):
                    self._filled[(fn, what)] = text[:200]
        return env

    def _call(self, func: _Func, args: Optional[list]) -> Any:
        """What a function returns; without ``args`` its parameters stay unknown."""
        fn, env = func.fn, func.env if args is None else self._bind(func, args)
        if fn.kind == "class":
            return _This(fn, env)
        if fn.mod.kinds[fn.body] != "{":
            return self.ev(fn.mod, fn.body, env)[0]
        return self._join([self.ev(fn.mod, at, env)[0] for at in fn.returns[:MAX_ALTS]]) if fn.returns else _UNKNOWN

    def _invoke(self, mod, callee: Any, word: str, receiver: Any, opener: int, env: dict, new: bool) -> Any:
        """Value of ``callee(...)``."""
        if isinstance(callee, _Alt):
            callee = self._first(callee, _Func, _Client)
        if isinstance(callee, _Func):
            got = self._args(mod, opener, env)
            value = self._call(callee, got)
            hint = self._first(got[0], _Obj, _Bag) if len(got) == 1 else None
            return _V(value.name, value.param, value.type, hint) if isinstance(value, _V) and isinstance(hint, (_Obj, _Bag)) else value
        if new and word in _COLLECTIONS:
            return _Arr([])                                 # has get() and set(), and is no client
        if word == "Object" and isinstance(callee, _Ext):      # webpack 4: Object(r.a)("/x")
            return (self._args(mod, opener, env) or [_UNKNOWN])[0]
        args = lambda: self._args(mod, opener, env)          # noqa: E731 - most branches need none
        if isinstance(callee, _Ext) and callee.name == "require":
            key = self._args(mod, opener, env)[:1]
            key = str(key[0].value) if key and isinstance(key[0], _Lit) else self._str(key[0]) if key else ""
            fn = self.webpack.get(key)
            if fn is None:
                (mod.root if isinstance(mod, _Hole) else mod).missing.add(key)
                return _V("module")
            return _Exports(fn.mod, fn)
        if isinstance(receiver, _Ext) and receiver.name == "require":
            first = args()[:1]
            return first[0] if word in ("n", "t") and first else _UNKNOWN
        if isinstance(callee, (_Exports, _Client, _Ext)) and not word and not new:
            return callee                                   # the () of webpack's default getter
        if word in ("create", "extend", "defaults", "instance"):
            got = args()
            obj = self._first(got[0], _Obj) if got else None
            if isinstance(obj, _Obj):
                base = next((self._text(self._member(obj, k)) for k in _BASE_KEYS if self._has(obj, k)), None)
                outer = receiver if isinstance(receiver, _Client) else None
                axios = isinstance(receiver, _Ext) and receiver.name == "axios"
                if base or outer or axios or any(self._has(obj, k) for k in ("timeout", "headers", "withCredentials")):
                    style = "options" if self._has(obj, "prefixUrl") or word == "extend" and not self._has(obj, "baseURL") \
                        or isinstance(receiver, _Ext) and receiver.name in ("ky", "got", "ofetch") or outer and outer.style == "options" else "axios"
                    return _Client(base or outer and outer.base, style, tuple(self._names(self._member(obj, "headers")))
                                   + (outer.headers if outer else ()))
            elif isinstance(receiver, _Ext) and receiver.name == "axios":
                return _Client(self._default)
        if word in ("URLSearchParams", "HttpParams", "HttpHeaders", "Headers", "FormData"):
            got = args()
            bag = _Bag("form" if word == "FormData" else "query", [])
            if got:
                obj = self._first(got[0], _Obj, _Bag, _Text)
                inner = self._member(obj, "fromObject") if word == "HttpParams" and self._has(obj, "fromObject") else obj
                bag.items = self._pairs(self._first(inner, _Obj, _Bag, _Text))
            return bag
        if word == "URL":
            got = args()
            base = self._first(got[0], _Text, _Bag) if got else _UNKNOWN
            if isinstance(base, _Bag):
                return _Bag("url", list(base.items), base.base)
            outer = self._str(got[1]) if len(got) > 1 else ""
            if isinstance(base, _Text) and _ABSOLUTE_HEAD.match(outer) and base.parts and isinstance(base.parts[0], str):
                base = _Text((urljoin(outer, base.parts[0]), *base.parts[1:]), base.lits)
            return _Bag("url", [], base)
        if isinstance(receiver, _Bag) and word in ("set", "append"):
            got = args()
            name = self._str(got[0]) if got else ""
            return _Bag(receiver.kind, receiver.items + ([(name, got[1] if len(got) > 1 else _V(name))] if name else []), receiver.base)
        if isinstance(receiver, _Bag) and word in ("toString", "toJSON", "valueOf"):
            return receiver if receiver.kind != "url" else self._bag_text(receiver)
        if isinstance(receiver, _Ext) and receiver.name == "JSON" and word == "stringify":
            got = args()
            return _Json(got[0]) if got else _UNKNOWN
        if word in ("stringify", "param"):                  # qs.stringify(obj), $.param(obj)
            got = args()
            obj = self._first(got[0], _Obj) if got else None
            return _Bag("query", self._pairs(obj)) if isinstance(obj, _Obj) else _Json(got[0]) if got else _UNKNOWN
        if word == "concat" and isinstance(receiver, _Text):
            value = receiver
            for one in args():
                value = self._concat(value, one)
            return value
        if word == "join" and isinstance(receiver, _Arr):
            got, out = args(), None
            glue = (self._str(got[0]) if got else ",") or ("," if not got else "")
            for item in receiver.items[:30]:
                piece = self._force(item)
                out = piece if out is None else self._concat(self._concat(out, _Text((glue,))), piece)
            return self._concat(_Text(()), out) if out is not None else _Text(())
        if word == "filter" and isinstance(receiver, _Arr):
            return receiver
        if word == "assign" and isinstance(receiver, _Ext) and receiver.name == "Object":
            return _Obj({}, args())
        if word in _NUMBERS:
            return _V(self._name_of(mod, opener + 1), type="number")
        if word in ("toISOString", "toDateString"):
            return _V("date", type="date")
        if word in _PASS or word == "bind":
            value = receiver if receiver is not None and not isinstance(receiver, _Ext) else (args() or [_UNKNOWN])[0]
            return _Text(value.parts, value.lits) if isinstance(value, _Text) else value
        if word in ("useSearchParams",):
            return _Arr([_Bag("query", [])])
        got = args() if word and mod.match[opener] - opener < 400 else []
        hint = self._first(got[0], _Obj, _Bag) if len(got) == 1 else None
        return _V(word if word and not new else "param", hint=hint if isinstance(hint, (_Obj, _Bag)) else None)

    @staticmethod
    def _name_of(mod, j: int) -> str:
        """Last word of a plain reference ``a.b.c`` at ``j``."""
        name = "param"
        while mod.kinds[j] == "w":
            name = mod.vals[j]
            if mod.kinds[j + 1] != ".":
                break
            j += 2
        return name

    # -- expressions
    def ev(self, mod, i: int, env: dict, *, stop: int = -1, depth: int = 0) -> tuple:
        """Value of the expression that starts at token ``i`` and the index where reading ended."""
        self.steps += 1
        self._depth = getattr(self, "_depth", 0) + 1
        try:
            if self.steps > MAX_STEPS or self._meter[0] - self._mark > MAX_SKIPPED:
                raise _Stop
            if self._depth > MAX_DEPTH:
                return _UNKNOWN, mod.skip(i)
            key = (mod, i, stop)
            if not env and key in self._cache:
                value, end, touched = self._cache[key]
                self._touched |= touched
                return value, end
            outer, self._touched = self._touched, set()
            try:
                value, end = self._choice(mod, i, env, stop)
                if not env and len(self._cache) < 200_000:
                    self._cache[key] = (value, end, frozenset(self._touched))
            finally:
                self._touched |= outer
            return value, end
        finally:
            self._depth -= 1

    def _choice(self, mod, i, env, stop):
        kinds = mod.kinds
        value, j = self._logic(mod, i, env, stop)
        if kinds[j] == "?" and kinds[j + 1] != "." and j != stop:
            a, j = self.ev(mod, j + 1, env)
            if kinds[j] == ":":
                b, j = self.ev(mod, j + 1, env)
                nothing = (_Lit,)
                if isinstance(a, nothing) and not isinstance(b, nothing) and a.value is None:
                    return b, j
                if isinstance(b, nothing) and not isinstance(a, nothing) and b.value is None:
                    return a, j
                return self._join([a, b]), j
            return a, j
        return value, j

    def _logic(self, mod, i, env, stop):
        kinds, vals = mod.kinds, mod.vals
        left, j = self._sum(mod, i, env, stop)
        for _ in range(60):
            if j == stop or j >= mod.count:
                break
            k = kinds[j]
            if k == "|" and kinds[j + 1] == "|" or k == "?" and kinds[j + 1] == "?":
                right, j = self._sum(mod, j + 2, env, stop)
                if isinstance(left, _V) or isinstance(left, _Lit) and not left.value or isinstance(left, _Text) and not left.parts:
                    if isinstance(left, _V) and left.param and not isinstance(right, _V):
                        self._touched.add(left.param)
                    if not isinstance(right, (_V,)) or not isinstance(left, _V):
                        left = right
            elif k == "&" and kinds[j + 1] == "&":
                right, j = self._sum(mod, j + 2, env, stop)
                left = right
            elif k in ("=", "!", "<", ">") and not (k == "=" and kinds[j + 1] == ">") and (k in "<>" or kinds[j + 1] == "="):
                while kinds[j] in ("=", "!", "<", ">"):
                    j += 1
                    if kinds[j] == "!" and kinds[j + 1] != "=":
                        break
                _, j = self._sum(mod, j, env, stop)
                left = _V(type="bool")
            elif k in ("*", "/", "%", "-", "^", "&", "|") and k:
                _, j = self._sum(mod, j + 1, env, stop)
                left = _V(type="number")
            elif k == "w" and vals[j] in ("in", "instanceof"):
                _, j = self._sum(mod, j + 1, env, stop)
                left = _V(type="bool")
            elif k == "w" and vals[j] in ("as", "satisfies") and mod.ts:
                j = mod._type(j + 1, ",;)]}+?:|&")
            else:
                break
        return left, j

    def _sum(self, mod, i, env, stop):
        kinds = mod.kinds
        left, j = self._unary(mod, i, env, stop)
        for _ in range(64):
            if kinds[j] != "+" or j == stop or kinds[j + 1] in ("+", "="):
                break
            right, j = self._unary(mod, j + 1, env, stop)
            left = self._concat(left, right)
        return left, j

    def _pieces(self, value: Any, before: str = "") -> tuple:
        """Parts and literals of a value inside text."""
        if isinstance(value, _Text):
            return value.parts, value.lits
        if isinstance(value, _Lit):
            return (("" if value.value is None else str(value.value).lower() if isinstance(value.value, bool) else str(value.value)),), ()
        if isinstance(value, _Bag):
            text = self._bag_text(value)
            return text.parts, text.lits
        if isinstance(value, _V):
            if isinstance(value.hint, (_Obj, _Bag)) and before[-1:] in ("?", "&"):
                return self._bag_text(_Bag("query", self._pairs(value.hint))).parts, ()
            return (value,), ()
        if isinstance(value, _Ext) and value.name == "location":
            return (), ()
        if isinstance(value, _Json):
            return (_V("json"),), ()
        return (_V(),), ()

    def _concat(self, left: Any, right: Any) -> Any:
        if isinstance(left, _Alt) or isinstance(right, _Alt):
            return self._join([self._concat(a, b) for a in self._alts(left) for b in self._alts(right)][:MAX_ALTS])
        if isinstance(left, _Lit) and isinstance(right, _Lit) and not isinstance(left.value, (bool, type(None))):
            return _V(type="number")
        a, la = self._pieces(left)
        tail = a[-1] if a and isinstance(a[-1], str) else ""
        b, lb = self._pieces(right, tail)
        if len(a) + len(b) > 200:
            return _V()
        return _Text((*a, *b), (*la, *lb))

    def _unary(self, mod, i, env, stop):
        k, word = mod.kinds[i], mod.vals[i]
        if k == "!":
            value, j = self._unary(mod, i + 1, env, stop)
            return (_Lit(not value.value) if isinstance(value, _Lit) else _V(type="bool")), j
        if k in ("-", "+", "~"):
            value, j = self._unary(mod, i + 1 + (mod.kinds[i + 1] == k), env, stop)
            if isinstance(value, _Lit) and isinstance(value.value, (int, float)) and k == "-":
                return _Lit(-value.value), j
            return _V(getattr(value, "name", "param") or "param", getattr(value, "param", None), "number"), j
        if k == "w" and word in ("await", "void", "typeof", "yield", "delete") and mod.kinds[i + 1] not in (":", ",", ")", "=", "."):
            value, j = self._unary(mod, i + 1, env, stop)
            return (value if word in ("await", "yield") else _Lit(None) if word == "void" else _V()), j
        return self._postfix(mod, i, env, stop)

    def _primary(self, mod, i, env, stop) -> tuple:
        kinds, vals, match = mod.kinds, mod.vals, mod.match
        k, word = kinds[i], vals[i]
        if k == "s":
            return _Text((_unescape(word),), ((mod, i),)), i + 1
        if k == "t":
            return self._template(mod, i, env), i + 1
        if k == "{" and match[i] > 0:
            return self._object(mod, i, env), match[i] + 1
        if k == "[" and match[i] > 0:
            items, j = [], i + 1
            while j < match[i] and len(items) < 50:
                items.append((mod, j, env))
                j = mod.skip(j) + 1
            return _Arr(items), match[i] + 1
        func = self._function_at(mod, i) if k in ("(", "w") else None
        if func is not None:
            return _Func(func, env), func.end + 1
        if k == "(" and match[i] > 0:
            j = i + 1
            while True:                              # (a, b): the last one counts
                value, _ = self.ev(mod, j, env)
                end = mod.skip(j)
                if kinds[end] != "," or end >= match[i]:
                    break
                j = end + 1
            return value, match[i] + 1
        if k != "w":
            return _UNKNOWN, max(mod.skip(i), i)
        if word[0].isdigit():
            j = i + 1
            if kinds[j] == "." and vals[j + 1][:1].isdigit():
                return _Lit(float(f"{re.sub(r'[^0-9].*', '', word) or 0}.{re.sub(r'[^0-9].*', '', vals[j + 1]) or 0}")), j + 2
            try:
                number = int(word, 0) if word[:2].lower() in ("0x", "0b", "0o") else int(float(word)) if len(word) < 20 else 1
            except (ValueError, OverflowError):
                number = 1
            return _Lit(number), j
        if word in ("true", "false"):
            return _Lit(word == "true"), i + 1
        if word in ("null", "undefined"):
            return _Lit(None), i + 1
        if word == "async" and kinds[i + 1] in ("(", "w"):
            return self._primary(mod, i + 1, env, stop)
        if word in _SELF and (word == "this" or not self._known(mod, word, i)):
            if "this" in env:
                return env["this"], i + 1
            root, at = (mod.root, mod.at) if isinstance(mod, _Hole) else (mod, i)
            literal = self._literal_this(root, at, env)
            return literal or _This(root._owner(mod.scope_at(i)), env), i + 1
        if word == "import" and kinds[i + 1] == ".":
            return _V("env"), i + 3
        return self._lookup(mod, word, i, env), i + 1

    def _known(self, mod, name: str, i: int) -> bool:
        scope = mod.scope_at(i)
        while scope is not None:
            if name in scope.names:
                return not any(d[3] == "at" and scope.mod.vals[d[4]] == "this" for d in scope.names[name])
            scope = scope.parent
        return False

    def _literal_this(self, mod, i: int, env: dict) -> Any:
        """``this`` in a method of an object literal: the literal itself."""
        fn = mod.scope_at(i)
        while fn is not None and fn.arrow:
            fn = fn.parent
        if fn is None or fn.kind != "function" or fn.parent.kind == "class" or not fn.label:
            return None
        starts = mod.braces
        at = bisect_right(starts, fn.start - 1) - 1
        for q in range(at, max(-1, at - 400), -1):
            if mod.match[starts[q]] >= fn.end:
                before = mod.kinds[starts[q] - 1]
                if before in ("=", "(", ",", ":", "[") or mod.vals[starts[q] - 1] in ("return", "default"):
                    obj = self._object(mod, starts[q], env)
                    obj.spread.insert(0, _V("this"))        # what is not in the literal may be set from outside
                    return obj if len(obj.keys) > 1 or fn.label in obj.keys else None
                return None
        return None

    def _function_at(self, mod, i: int) -> Optional[_Scope]:
        if isinstance(mod, _Hole):
            return None
        at = bisect_right(mod.starts, i) - 1
        while at > 0 and mod.starts[at] == i:
            if mod.scopes[at].kind in ("function", "class"):
                return mod.scopes[at]
            at -= 1
        return None

    def _object(self, mod, opener: int, env: dict) -> _Obj:
        kinds, vals, match, obj = mod.kinds, mod.vals, mod.match, _Obj({})
        j, close = opener + 1, match[opener]
        while j < close and len(obj.keys) < 400:
            k = kinds[j]
            if k == "." and kinds[j + 1] == "." and kinds[j + 2] == ".":
                obj.spread.append((mod, j + 3, env))
            elif k in ("w", "s"):
                while vals[j] in ("async", "get", "set") and kinds[j + 1] in ("w", "s") or kinds[j] == "*":
                    j += 1
                name = _unescape(vals[j]) if kinds[j] == "s" else vals[j]
                if kinds[j + 1] == ":":
                    obj.keys[name] = (mod, j + 2, env)
                    j += 2
                elif kinds[j + 1] == "(":
                    fn = self._function_at(mod, j + 1)
                    if fn is not None:
                        obj.keys[name] = _Func(fn, env)
                        j = fn.end
                elif kinds[j + 1] in (",", "}"):
                    obj.keys[name] = (mod, j, env)
            elif k == "[" and kinds[j + 1] == "s" and kinds[j + 2] == "]" and kinds[j + 3] == ":":
                obj.keys[_unescape(vals[j + 1])] = (mod, j + 4, env)
                j += 4
            j = mod.skip(j) + 1
        return obj

    def _template(self, mod, i: int, env: dict) -> Any:
        pieces = mod.templates.get(i)
        if pieces is None:
            pieces, text = [], mod.text
            pos, n, start = mod.tok.offset(i) + 1, len(text), mod.tok.offset(i) + 1
            while pos < n and len(pieces) < 80:
                c = text[pos]
                if c == "\\":
                    pos += 2
                elif c == "`":
                    break
                elif c == "$" and text.startswith("{", pos + 1):
                    pieces.append(_unescape(text[start:pos]))
                    ok, end = _skip_placeholder(text, pos + 2, n)
                    if not ok:
                        break
                    hole = text[pos + 2:end - 1]
                    pieces.append(_Hole(hole, mod, i) if len(hole) < 2000 else _V())
                    pos = start = end
                    continue
                else:
                    pos += 1
            pieces.append(_unescape(text[start:pos]))
            mod.templates[i] = pieces
        value: Any = _Text((), ((mod, i),))
        for piece in pieces:
            value = self._concat(value, _Text((piece,)) if isinstance(piece, str) else piece if isinstance(piece, _V) else self.ev(piece, 0, env)[0])
        return value

    def _postfix(self, mod, i, env, stop) -> tuple:
        kinds, vals, match = mod.kinds, mod.vals, mod.match
        if kinds[i] == "w" and vals[i] == "new" and kinds[i + 1] in ("w", "("):
            j, word = i + 1, ""
            value, j = self._primary(mod, j, env, stop) if kinds[j] == "w" else (_UNKNOWN, match[j] + 1)
            word = vals[i + 1]
            while kinds[j] == "." and kinds[j + 1] == "w":
                value, word = self._member(value, vals[j + 1]), vals[j + 1]
                j += 2
            if kinds[j] == "<" and mod.ts:
                j = self._generic(mod, j)
            if kinds[j] == "(" and match[j] > 0:
                value = self._invoke(mod, value, word, None, j, env, True)
                j = match[j] + 1
            else:
                value = _Bag("form" if word == "FormData" else "query", []) if word in ("FormData", "URLSearchParams", "HttpParams") \
                    else _Arr([]) if word in _COLLECTIONS else value
        else:
            value, j = self._primary(mod, i, env, stop)
        receiver, word = None, vals[i] if kinds[i] == "w" and j == i + 1 else ""
        for _ in range(80):
            if j == stop or j >= mod.count:
                break
            k = kinds[j]
            if k == "!" and mod.ts and kinds[j + 1] in (".", "[", ")", ",", "+", ";"):
                j += 1
                continue
            if k == "?" and kinds[j + 1] == "." and kinds[j + 2] in ("w", "(", "["):
                j += 1
                k = "."
                if kinds[j + 1] != "w":
                    j += 1
                    k = kinds[j]
            if k == "." and kinds[j + 1] in ("w", "@"):
                receiver, word = value, vals[j + 1]
                value = self._member(value, word)
                j += 2
            elif k == "[" and match[j] > 0:
                inner = self.ev(mod, j + 1, env)[0]
                key = str(inner.value) if isinstance(inner, _Lit) else self._str(inner)
                receiver, word = value, key
                value = self._member(value, key) if key else _UNKNOWN
                j = match[j] + 1
            elif k == "(" and match[j] > 0:
                if isinstance(receiver, _Obj) and isinstance(value, _Func) and "this" not in value.env:
                    value = _Func(value.fn, {**value.env, "this": receiver} if not value.fn.arrow else value.env)
                value = self._invoke(mod, value, word, receiver, j, env, False)
                receiver, word = None, ""
                j = match[j] + 1
            elif k == "<" and mod.ts and self._generic(mod, j) != j:
                j = self._generic(mod, j)
            else:
                break
        return value, j

    @staticmethod
    def _generic(mod, j: int) -> int:
        """Step over ``<User[]>`` when a call follows."""
        depth = 0
        for q in range(j, min(j + 60, mod.count)):
            k = mod.kinds[q]
            depth += (k == "<") - (k == ">" and mod.kinds[q - 1] != "=")
            if not depth:
                return q + 1 if mod.kinds[q + 1] == "(" else j
            if k not in ("<", ">", "w", ",", ".", "[", "]", "{", "}", "|", "&", ":", ";", "?", "s", "=", "(", ")"):
                return j
        return j

    # -- results
    def _keep(self, spec: _Spec, mod: _Mod, at: int, kind: str, open_: bool) -> None:
        """Turn a finished request into a ``Call``, or leave it out when its address is not known."""
        url = spec.url
        if isinstance(url, _Bag):
            url = self._bag_text(url)
        if isinstance(url, _Ext) and url.name == "location" or not isinstance(url, _Text) or not url.parts:
            return
        parts, lits, base = list(url.parts), list(url.lits), ""
        first = parts[0] if isinstance(parts[0], str) else ""
        if isinstance(spec.base, _Text) and spec.base.parts and not re.match(r"(?:https?:)?//|wss?:", first):
            prefix = list(spec.base.parts)
            lits += spec.base.lits
            tail = prefix[-1]
            if isinstance(tail, str):
                prefix[-1] = tail.rstrip("/")
            if first:
                parts[0] = "/" + first.lstrip("/") if not first.startswith("?") else first
            else:
                parts.insert(0, "/")
            base = self._show(_Text(prefix))
            parts = [p for p in prefix if p != ""] + parts
        unknown = None
        if not isinstance(parts[0], str):
            unknown = parts.pop(0)
            if unknown.param:
                self._open(unknown.param, mod, at, kind)
            if not parts or not isinstance(parts[0], str) or not re.match(r"/?[A-Za-z]", parts[0]) or unknown.param and unknown.param[0] in self._resolved:
                return
            parts[0] = "/" + parts[0].lstrip("/")   # the address starts with something unknown: only the rest is a fact
        # An unknown piece glued to the end of a path is a query string or a path that only the caller knows.
        text, late, holes = "", None, []
        for n, part in enumerate(parts):
            if isinstance(part, str):
                text += part
                continue
            if "?" not in text and text[-1:] not in "/-_.:,@=(~" and n == len(parts) - 1:
                if part.param:
                    self._open(part.param, mod, at, kind)
                    late = part.param
                if _BASE_ONLY.fullmatch(text):
                    return
                spec.confidence -= 0.15
                break
            if part.param and "?" not in text:
                holes.append((part.param, bool(_BASE_ONLY.fullmatch(text))))
            text += "{" + (part.name if _IDENT.fullmatch(part.name or "") else "param") + "}"
        text = _normalise(_MUSTACHE.sub(r"{\1}", text.strip()))
        if not text or len(text) > 2048 or re.search(r"[\s<>\"\\^`\x00-\x1f]", text) or _SKIP_SCHEME.match(text) or not re.search(r"[A-Za-z]", text):
            return
        found = _classify(text, True)
        if spec.strict and not base and found is None:
            return
        path, _, query = text.partition("#")[0].partition("?")
        if len(path) < 2 and not query or not re.search(r"[A-Za-z]", re.sub(r"\{\w+\}", "", path)):
            return
        pairs: dict = {}
        for name, value in [*self._split_query(query), *spec.query]:
            if _NAME.fullmatch(name) and len(pairs) < MAX_KEYS:
                pairs.setdefault(name, self._scalar(name, value))
        document = mod.document
        absolute = "" if unknown else self._absolute(path, document)
        method = self._str(spec.method) if not isinstance(spec.method, str) else spec.method
        body = None
        self._budget = 400
        if spec.body is not None:
            items = spec.body.items if isinstance(spec.body, _Bag) else None
            try:
                body = {n: self._value(n, self._force(v), 0) for n, v in items} if items is not None else self._value("", spec.body, 0)
            except _Stop:
                body = None
            method = method or "POST"
        line, column = self._where(mod, url.lits, at)
        call = Call(method, "" if unknown else _redact_url(absolute or path), _redact_url(text), tuple(pairs.items()), body, spec.body_type if body is not None else "",
                    tuple(dict.fromkeys(h for h in spec.headers if h.lower() not in ("content-type", "accept"))), base,
                    round(min(max(spec.confidence - (0.05 if kind == "call" else 0), 0.05), 1.0), 2), mod.url, line, column)
        if unknown:
            if len(self.unresolved) < MAX_CALLS and found is not None:
                self.unresolved.setdefault((call.method, call.path), call)
            return
        for owner, token in lits:
            (owner.root if isinstance(owner, _Hole) else owner).consumed.add(owner.at if isinstance(owner, _Hole) else token)
        lead = base or next((p for p in [self._lead(url, mod)] if p), "")
        if lead:
            self.bases[lead] = self.bases.get(lead, 0) + 1
        if spec.loose and path.startswith("/") and len(self.loose) < MAX_CALLS:
            self.loose.setdefault((call.method, call.path), call)
        for param, leading in holes:
            self._late.append((param, leading, call))
        if late:
            self._late.append((late, None, call))
        else:
            self._merge(call)

    def _settle(self) -> None:
        """``/api/{path}`` is no address of its own when callers pass "/users/1" for the path."""
        for param, leading, call in self._late:
            text = self._filled.get(param, "")
            if leading is None:
                if param[0] not in self._resolved:
                    self._merge(call)
            elif "/" in text or "?" in text or leading and text:
                self.calls = {k: c for k, c in self.calls.items() if (c.method, c.path) != (call.method, call.path)}
                self._new = [c for c in self._new if (c.method, c.path) != (call.method, call.path)]
        self._late = []

    def _open(self, param: tuple, mod, at: int, kind: str) -> None:
        sites = self._wrappers.setdefault(param[0], [])
        if (mod, at, kind) not in sites and len(sites) < 40:
            sites.append((mod, at, kind))

    @staticmethod
    def _lead(url: _Text, mod) -> str:
        """A constant that other text was put behind: ``API + "/users"``."""
        if len(url.lits) < 2 or not isinstance(url.parts[0], str):
            return ""
        owner, token = url.lits[0]
        if isinstance(owner, _Hole) or owner.kinds[token] != "s":
            return ""
        text = _unescape(owner.vals[token]).rstrip("/")
        return text if owner.kinds[token + 1] != "+" and re.match(r"/[\w./-]+$|https?://", text) else ""

    def _merge(self, call: Call) -> None:
        """One entry per method and address; names seen in several places are united."""
        shape = re.sub(r"\{\w+\}", "{}", call.url)
        key = (call.method, shape, call.body_type and "body")
        old = self.calls.get(key)
        if old is None and not call.body_type:
            other = (call.method, shape, "body")
            key, old = (other, self.calls[other]) if other in self.calls else (key, None)
        elif old is None and (call.method, shape, "") in self.calls:
            old = self.calls.pop((call.method, shape, ""))
        if old is None:
            self.calls[key] = call
            self._new.append(call)
            return
        query = dict(old.query)
        for name, value in call.query:
            query.setdefault(name, value)
        body = old.body
        if isinstance(body, dict) and isinstance(call.body, dict):
            body = {**call.body, **body}
        elif body is None:
            body = call.body
        merged = replace(old, query=tuple(query.items()), body=body, body_type=old.body_type or call.body_type,
                         headers=tuple(dict.fromkeys(old.headers + call.headers)), confidence=max(old.confidence, call.confidence))
        self.calls[key] = merged
        for at, one in enumerate(self._new):
            if one is old:
                self._new[at] = merged
                return
        if merged.names() != old.names():
            self._new.append(merged)

    def _where(self, mod, lits, at) -> tuple:
        root = mod.root if isinstance(mod, _Hole) else mod
        token = next((t for owner, t in reversed(lits) if owner is root), None)      # the base comes first, the path last
        offset = root.tok.offset(token) if token is not None else 0
        row = bisect_left(root.lines, offset)
        return row + 1, offset - (root.lines[row - 1] if row else -1)

    @staticmethod
    def _absolute(path: str, document: str) -> str:
        if "{location." in path:
            d = urlsplit(document)
            for name, value in (("host", d.netloc), ("hostname", d.hostname or ""), ("protocol", d.scheme + ":")):
                path = path.replace("{location." + name + "}", value)
        if _ABSOLUTE_HEAD.match(path):
            return path if "{" not in path.split("/")[2] else ""
        try:
            return urljoin(document, path) if document else ""
        except ValueError:
            return ""

    def _scalar(self, name: str, value: Any) -> Any:
        """Literal text of a query value, None when it is not known or looks like a credential."""
        value = self._first(value, _Text, _Lit)
        if isinstance(value, _Lit):
            return None if value.value is None else str(value.value).lower() if isinstance(value.value, bool) else str(value.value)
        text = value.plain() if isinstance(value, _Text) else None
        return None if not text or self._secret(name, text) else text[:200]

    @staticmethod
    def _secret(name: str, text: str) -> bool:
        return bool(_SENSITIVE_NAME.search(name[:128]) or _TOKEN_VALUE.match(text) or _OPAQUE_VALUE.fullmatch(text))

    def _value(self, name: str, value: Any, depth: int) -> Any:
        """JSON-able form of a body: literals stay, unknown values get a sample of a plausible type."""
        self._budget -= 1
        if self._budget < 0:
            raise _Stop
        value = self._first(value, _Obj, _Arr, _Text, _Lit)
        if isinstance(value, _Obj) and depth < 5:
            return {k: self._value(k, self._force(v), depth + 1) for k, v in list(self._keys(value).items())[:MAX_KEYS] if len(k) <= 64}
        if isinstance(value, _Arr) and depth < 5:
            return [self._value(name, self._force(v), depth + 1) for v in value.items[:3]]
        if isinstance(value, _Lit) and value.value is not None:
            return value.value
        if isinstance(value, _Text):
            text = value.plain()
            return sample(name) if text is None or self._secret(name, text) else text[:4000]
        if isinstance(value, _Json):
            return "{}"
        return sample(name, value.type if isinstance(value, _V) else "")

    def _rest(self, mod: _Mod) -> None:
        """What ``js_endpoints`` finds and no call above explains."""
        self.endpoints += _Extractor(mod.text, mod.document, _redact_url(mod.url[:300]), 5000, mod.tok, mod.consumed).run()


def extract_calls(text: str, *, base_url: str = "", source: str = "script.js") -> list:
    """Requests one script can send, without other scripts to look names up in."""
    program = Program()
    program.add(text, source, base_url)
    program.analyze()
    return list(program.calls.values())
