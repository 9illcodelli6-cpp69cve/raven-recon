"""Routes, guards and the graph of routers that gives each route its full path."""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from functools import cached_property, lru_cache

from ...analyzers.base import clip

MAX_ROUTES = 20_000
MAX_VISITS = 60_000                 # routers visited while prefixes are composed (a mount cycle multiplies them)
MAX_TIMES = 200                     # one router mounted this often is a cycle, not an application
MAX_DEPTH = 40
WRITES = frozenset(("POST", "PUT", "PATCH", "DELETE"))
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
ANY = "ANY"

# ── guards ───────────────────────────────────────────────────────────────────

_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_AUTH = frozenset("""auth authn authz authenticate authenticated authentication authenticator authorize authorized authorization authorise
    authorised permission permissions perm perms role roles jwt jwtauth keyauth basicauth guard guarded authed acl rbac abac passport oauth bearer apikey protect
    protected secured admin superuser can policy policies sanctum loggedin logged signedin signed principal claims credentials granted
    authority authorities gate pundit cancan doorkeeper""".split())
_ROLE = frozenset("admin role roles permission permissions perm perms superuser staff acl rbac abac can policy policies authority authorities "
                  "granted scope scopes owner ownership gate".split())
_ASK = frozenset("require required requires ensure check verify verified validate must is has need needs only assert valid current enforce".split())
_WHO = frozenset("user session token member owner ownership scope scopes login account access signature staff identity logged key".split())
# "validateUser" may check a login or the fields of a form: only its body can tell.
_VAGUE = (frozenset("check verify verified validate valid assert".split()), frozenset("user member account identity".split()))
_FIELDS = frozenset("input body payload schema params form data field fields format dto query id ids name profile".split())
_CSRF = frozenset("csrf xsrf forgery nonce".split())
_TENANT = frozenset("tenant tenancy org organization organisation workspace".split())
_BINDS = frozenset("with scope scoped set ensure require check verify resolve current same belongs identify initialize guard middleware by".split())
_NOT = frozenset("""optional exempt disable disabled cors rate limit limiter limits throttle throttler throttling captcha recaptcha redirect already not no
    helmet log logs logger logging cache cached headers content sign generate create issue encode register registration compress attempts
    routes router unauthorized unauthenticated exists email password""".split())
_PUBLIC = re.compile(r"allow_?any|allow_?anonymous|permit_?all|anonymous_?allowed|is_?public|^public|skip_?auth|no_?auth|unauthenticated|login_?exempt|^anon", re.I)
_BODY_NOT = frozenset("service services provider repository repo store client logout out decode controller url uri link".split())
# A call on an object with such a name (auth.check(), Gate::allows()) counts only when the method asks something.
_BODY_ASK = frozenset("check verify require protect authenticate authorize validate user session allows denies inspect current enforce ensure assert can must guard".split())
_JS_SESSION = frozenset(("getToken", "getSession", "currentUser"))        # next-auth, Clerk and the like
_DENIALS = frozenset("Unauthorized Forbidden UnauthorizedError ForbiddenError UnauthorizedException ForbiddenException AccessDeniedException "
                     "PermissionDenied NotAuthenticated StatusUnauthorized StatusForbidden UNAUTHORIZED FORBIDDEN Unauthenticated "
                     "HTTP_401_UNAUTHORIZED HTTP_403_FORBIDDEN HTTPUnauthorized HTTPForbidden NotAuthorizedException UnauthorizedHttpException "
                     "AccessDeniedHttpException AuthorizationException AccessError AccessDenied NotAuthorized Forbid denyAccessUnlessGranted is_authenticated isAuthenticated".split())


@lru_cache(maxsize=8192)
def words_of(name: str) -> frozenset:
    """Lower-case words of a camelCase or snake_case name."""
    return frozenset(w.lower() for w in _WORDS.findall(name[:200]))


def kind_of(name: str) -> str:
    """What a middleware, decorator or type called ``name`` seems to do: ``role``, ``auth``, ``public``, ``csrf``, ``tenant``,
    ``unknown`` (the name fits a login check as well as a form check) or ``other``. Its body decides, when it can be read."""
    name = name[:200]
    have = words_of(name)
    if _PUBLIC.search(name.rpartition(".")[2]):
        return "public"
    if have & _NOT or "api" in have and have <= {"api", "view", "controller"}:
        return "other"
    if have & _CSRF:
        return "csrf"
    pair = have & _ASK and have & _WHO or {"api", "key"} <= have or {"server", "session"} <= have or {"log", "in"} <= have or {"signed", "in"} <= have
    if not (have & _AUTH or pair):
        return "tenant" if have & _TENANT and have & _BINDS else "other"
    if not have & _AUTH and have & _ASK <= _VAGUE[0] and have & _WHO and have & _WHO <= _VAGUE[1]:
        return "other" if have & _FIELDS else "unknown"
    return "role" if have & _ROLE else "auth"


@dataclass(frozen=True)
class Guard:
    """One middleware, decorator, annotation or hook that runs before a handler."""

    name: str
    level: str = "route"            # route | handler | router | class | app
    kind: str = ""                  # auth | role | public | denial | csrf | tenant | unknown | other
    by: str = ""                    # "body" when its code was read, "name" when only its name speaks for it
    why: str = ""
    at: str = ""                    # "file:line" of its body

    @staticmethod
    def of(name: str, level: str = "route", kind: str = "") -> "Guard":
        name = clip(name, 120)
        return Guard(name, level, kind or kind_of(name.split("(")[0]))

    @property
    def protects(self) -> bool:
        return self.kind in ("auth", "role", "denial")

    def to_dict(self) -> dict:
        row = {"name": self.name, "level": self.level, "kind": self.kind}
        row.update({k: clip(v, 300) for k, v in (("by", self.by), ("why", self.why), ("at", self.at)) if v})
        return row


def body_guards(src, a: int, b: int, look=None) -> list:
    """Authentication or authorisation that a handler body (tokens ``a`` to ``b``) does itself. ``look(token index)``
    gives the verdict about a helper of the project that is called there, or None: it outweighs the helper's name."""
    found: dict = {}
    looks = 60
    t, k = src.t, src.k
    for i in range(a, min(b, a + 6000)):
        x = t[i]
        if k[i] == "n":
            if x in ("401", "403"):
                found.setdefault("denial", Guard(f"answers {x}", "handler", "denial"))
        elif k[i] == "i":
            if x in _DENIALS:
                found.setdefault("denial", Guard(x, "handler", "denial"))
            elif (t[i + 1] == "(" or src.lang == "rb" and (src.first[i] or x[-1] == "?")) and len(x) < 80:
                name = src.before(i)[0]
                verdict = look(i) if look and looks > 0 else None
                if verdict is not None:
                    looks -= 1
                    if verdict.protects:
                        found.setdefault(name, Guard(clip(name, 80) + "()", "handler", verdict.kind, verdict.by, verdict.why, verdict.at))
                    if verdict.kind != "unknown":
                        continue
                words = {w.lower() for w in _WORDS.findall(name)}
                kind = "auth" if src.lang == "js" and x in _JS_SESSION else kind_of(name)
                if kind != "other" and x != name and x not in _JS_SESSION and kind_of(x) == "other" and not {w.lower() for w in _WORDS.findall(x)} & _BODY_ASK:
                    kind = "other"
                if kind in ("auth", "role") and not words & _BODY_NOT:
                    found.setdefault(name, Guard(clip(name, 80) + "()", "handler", kind))
        elif k[i] == "y" and x in ("unauthorized", "forbidden"):
            found.setdefault("denial", Guard(x, "handler", "denial"))
        if len(found) >= 6:
            break
    return list(found.values())


# ── paths ────────────────────────────────────────────────────────────────────

_COLON = re.compile(r":([A-Za-z_]\w*)(\((?:[^()\\]|\\.)*+\))?([?*+])?|\{?\*([A-Za-z_]\w*)?\}?|\{([A-Za-z_]\w*)\}")
_ANGLE = re.compile(r"<(?:([\w.]+)(?:\([^)>]*\))?:)?([A-Za-z_]\w*)(\.\.)?>")
_TYPES = {"int": "integer", "long": "integer", "integer": "integer", "float": "number", "double": "number", "decimal": "number",
          "uuid": "uuid", "guid": "uuid", "ulid": "uuid", "path": "path", "bool": "boolean", "boolean": "boolean",
          "i32": "integer", "i64": "integer", "u32": "integer", "u64": "integer", "usize": "integer", "u8": "integer", "u16": "integer",
          "objectid": "objectid", "parseintpipe": "integer", "parseuuidpipe": "uuid", "date": "date"}


def type_name(text: str) -> str:
    """OpenAPI-like type of a declared language type; empty when unknown."""
    return _TYPES.get(re.sub(r"\W", "", text.rpartition(".")[2]).lower(), "")


def _by_pattern(rx: str) -> str:
    if re.fullmatch(r"\(?\[?(?:\\d|0-9)\]?(?:[+*]|\{[\d,]+\})\)?", rx):
        return "integer"
    return "path" if rx in (".*", ".+", "(.*)", "(.+)") else "uuid" if "a-f" in rx and "{8}" in rx or "a-f" in rx and "{36}" in rx else ""


def _param(name, type_="", required=True) -> dict:
    return {"name": name, "in": "path", "type": type_ or "string", "required": required}


def template(path: str, style: str) -> tuple:
    """``(path with {name} parameters, parameters)``. ``style``: colon, angle or brace, as the framework writes them."""
    params: list = []

    def add(name, type_="", required=True):
        names = {p["name"] for p in params}
        name = name or "wildcard"
        base, n = name, 2
        while name in names:
            name, n = f"{base}{n}", n + 1
        params.append(_param(name, type_, required))
        return "{" + name + "}"

    path = path[:2000]
    if style == "colon":
        def swap(m):
            if m[1]:
                return add(m[1], _by_pattern((m[2] or "")[1:-1]) or ("path" if m[3] in ("*", "+") else ""), m[3] not in ("?", "*"))
            return add(m[5]) if m[5] else add(m[4], "path")
        path = re.sub(r"\(\.:format\)|\.:format$", "", path)
        out = _COLON.sub(swap, path)
        # Rails "(/:x)" and Express 5 "{/:x}" mark an optional part.
        return re.sub(r"[()]", "", re.sub(r"\{(/\{\w+\})\}", r"\1", out)), params
    if style == "angle":
        return _ANGLE.sub(lambda m: add(m[2], "path" if m[3] else _TYPES.get((m[1] or "").lower(), "")), path), params
    out, i, n = [], 0, len(path)
    while i < n:
        c = path[i]
        if c == "{":
            j, depth = i + 1, 1
            while j < n and depth:
                depth += (path[j] == "{") - (path[j] == "}")
                j += 1
            body = path[i + 1:j - 1] if not depth else path[i + 1:j]
            i = j
            if body == "$":                        # Go: exact match of a trailing slash
                continue
            rest = body.endswith("...") or body.startswith("*")
            m = re.match(r"\**([\w.-]*)(.*)", body.removesuffix("..."), re.S)
            tail = m[2]
            kind = "path" if rest else _by_pattern(tail[1:].partition(">")[0]) if tail[:1] == "<" else _by_pattern(tail[1:].removesuffix("?")) or _TYPES.get(re.split(r"[:(?=]", tail[1:])[0].lower(), "") if tail[:1] == ":" else ""
            out.append(add(m[1], kind, not ("?" in tail[-1:] or tail[:1] == "=")))
        elif c == "*":
            i += 1 + (path[i + 1:i + 2] == "*")
            out.append(add("", "path"))
        else:
            j = i + 1
            while j < n and path[j] not in "{*":
                j += 1
            out.append(path[i:j])
            i = j
    return "".join(out), params


def join(prefix: str, path: str) -> str:
    """Most frameworks: one slash between the parts, and "/" inside a router is the router itself."""
    left, right = prefix.rstrip("/"), path.lstrip("/")
    return left + "/" + right if right else left or "/"


def join_raw(prefix: str, path: str) -> str:
    """Flask, FastAPI and Django: a trailing slash belongs to the address."""
    return "/" + (prefix + path).lstrip("/") if not prefix.endswith("/") or not path.startswith("/") else prefix + path[1:]


_LEVELS = ("app", "router", "class", "route", "handler")


# ── routes ───────────────────────────────────────────────────────────────────

@dataclass
class Route:
    framework: str
    method: str                     # an HTTP method or ANY
    path: str
    handler: str
    file: str
    line: int
    params: list = field(default_factory=list)
    guards: list = field(default_factory=list)
    group: str = ""                 # router or class it is declared in
    mounted: bool = True            # False: where the router is mounted was not found, so the prefix is unknown
    action: bool = False            # a Next.js server action: no address of its own
    blind: str = ""                 # why a missing guard says nothing, e.g. the controller is not in the tree
    body: tuple = None              # (src, first token, end) of the handler
    model: str = ""                 # name of the type the request body is read into
    binds: dict = None              # mass-assignment hint, see ``schemas``

    @property
    def public(self) -> bool:
        """Declared open to everyone at a level no narrower guard overrides."""
        return not self.protected and any(g.kind == "public" for g in self.guards)

    @property
    def protected(self) -> bool:
        return bool(self.effective)

    @property
    def state(self) -> str:
        """``guarded``, ``public`` (declared so), ``open``, or ``unknown`` when something that may be a guard could not be judged."""
        if self.protected:
            return "guarded"
        if self.public:
            return "public"
        return "unknown" if self.blind or any(g.kind == "unknown" for g in self.guards) else "open"

    @cached_property
    def effective(self) -> list:
        """Guards that apply: an "allow anonymous" marker lifts those of its own and of wider levels."""
        floor = max((_LEVELS.index(g.level) for g in self.guards if g.kind == "public"), default=-1)
        reads = self.method in ("GET", "HEAD")
        return [g for g in self.guards if g.protects and _LEVELS.index(g.level) > floor and not (reads and "readonly" in g.name.lower().replace("_", ""))]

    def to_dict(self) -> dict:
        row = {"framework": self.framework, "method": self.method, "path": self.path, "handler": self.handler, "file": self.file,
               "line": self.line, "params": self.params, "guards": [g.to_dict() for g in self.guards if g.kind != "other"],
               "middleware": [g.name for g in self.guards if g.kind == "other"], "guarded": self.protected, "state": self.state, "group": self.group}
        if self.binds:
            row["mass_assignment"] = self.binds
        row.update({"mounted": False} if not self.mounted else {}, **({"guards_unknown": self.blind} if self.blind else {}))
        return row


@dataclass
class Result:
    """What the extractors add to."""

    routes: list = field(default_factory=list)
    unresolved: list = field(default_factory=list)      # {framework, file, line, text, reason}
    notes: list = field(default_factory=list)
    hints: list = field(default_factory=list)           # extra leads found while reading: (kind, route or None, text, file, line)
    found: list = field(default_factory=list)           # leads of the extractors: (kind, severity, title, evidence, file, line, label)
    flaws: dict = field(default_factory=dict)           # "file:line" of a guard body -> (name, why, flaw): named like a guard, but none
    replayed: set = field(default_factory=set)          # (file, line) of registrations inside a helper, counted where it is called
    missed: list = field(default_factory=list)          # {file, line, text}: looks like a registration, was not understood
    dropped: int = 0
    _seen: set = field(default_factory=set)

    def add(self, route: Route) -> None:
        key = (route.method, route.path, route.file, route.line, route.handler)
        if key in self._seen:
            return
        if len(self.routes) >= MAX_ROUTES:
            self.dropped += 1
            return
        self._seen.add(key)
        seen, guards = set(), []
        for g in route.guards:
            if (g.name, g.kind) not in seen:
                seen.add((g.name, g.kind))
                guards.append(g)
        route.guards, route.handler = guards[:30], clip(route.handler, 160)
        self.routes.append(route)

    def skip(self, framework: str, src, i: int, text: str, reason: str) -> None:
        if len(self.unresolved) < 2000:
            self.unresolved.append({"framework": framework, "file": src.name, "line": src.line(i), "text": clip(text, 200), "reason": reason})
        else:
            self.dropped += 1

    def lead(self, kind: str, severity: str, title: str, evidence: str, src, i: int, label: str) -> None:
        self.lead_at(kind, severity, title, evidence, src.name, src.line(i), label)

    def lead_at(self, kind: str, severity: str, title: str, evidence: str, file: str, line: int, label: str) -> None:
        row = (kind, severity, title, evidence, file, line, label)
        if row not in self.found and len(self.found) < 2000:
            self.found.append(row)

    def note(self, text: str) -> None:
        if text not in self.notes and len(self.notes) < 200:
            self.notes.append(text)


@dataclass
class Endpoint:
    methods: tuple
    path: object                    # str, or None when it is computed at run time
    handler: str
    src: object
    at: int                         # token index
    guards: list = field(default_factory=list)
    params: list = field(default_factory=list)
    text: str = ""
    group: str = ""
    order: int = -1                 # position in the router; the token index unless set
    blind: str = ""
    body: tuple = None
    model: str = ""


class Node:
    """A router: its endpoints, the middleware it applies and the routers mounted on it. ``root``: it is the
    application itself, so its paths are complete when nothing mounts it.

    ``uses`` rows are ``(order, scope, prefix, guards)``; scope says which endpoints of the router a
    middleware covers: those registered "after" it, "before" it, or "all".
    """

    def __init__(self, fw: str, src, at: int, label: str, *, root: bool = False, prefix="", style: str = "brace", raw: bool = False):
        self.fw, self.src, self.at, self.label, self.root = fw, src, at, label, root
        self.prefix, self.style, self.join = prefix, style, join_raw if raw else join
        self.ends: list = []
        self.uses: list = []
        self.mounts: list = []                      # (order, child, prefix, guards, token)
        self.inner = False                          # some other router mounts it

    def use(self, order: int, guards: list, scope: str = "after", prefix: str = "") -> None:
        if guards:
            self.uses.append((order, scope, prefix, guards))

    def mount(self, order: int, child: "Node", prefix="", guards=(), replace: bool = False) -> None:
        """``replace``: ``prefix`` takes the place of the child's own prefix (Flask)."""
        if child is not self:
            child.inner = True
            self.mounts.append((order, child, prefix, list(guards), replace))

    def cover(self, order: int, path: str) -> list:
        out = []
        for at, scope, prefix, guards in self.uses:
            if scope == "after" and at > order or scope == "before" and at < order:
                continue
            if prefix and prefix != "/" and not (path == prefix or path.startswith(prefix.rstrip("/") + "/")):
                continue
            out += guards
        return out


class Scopes:
    """Which router a variable name means at a token of a file."""

    MAX_SAME_NAME = 200

    def __init__(self):
        self.rows: dict = {}                        # name -> [(start, end, Node)]

    def bind(self, name: str, start: int, end: int, node: Node) -> None:
        rows = self.rows.setdefault(name, [])
        if len(rows) < self.MAX_SAME_NAME:
            rows.append((start, end, node))

    def bound(self, name: str, i: int):
        """The innermost binding; of several in one block, the latest one written before ``i``."""
        best = None
        for a, b, node in self.rows.get(name, ()):
            if a <= i < b and (best is None or a > best[0] or a == best[0] and node.at <= i):
                best = (a, node)
        return best[1] if best else None


def compose(nodes: list, res: Result) -> None:
    """Walk every router from where it is mounted and add its routes with full path and guards."""
    visits, empty = 0, set()
    roots = [n for n in nodes if not n.inner]
    reached: Counter = Counter()
    for start in roots + nodes:                     # the second pass reaches routers that only mount each other
        if reached[id(start)]:
            continue
        stack = [(start, "", [], 0, start.root, frozenset(), None)]
        while stack:
            node, prefix, guards, depth, mounted, chain, own = stack.pop()
            reached[id(node)] += 1
            visits += 1
            if visits > MAX_VISITS or reached[id(node)] > MAX_TIMES:
                res.note("routers mount each other too often: some mounts were not followed")
                if visits > MAX_VISITS:
                    return
                continue
            own = node.prefix if own is None else own
            base = None if prefix is None or own is None else node.join(prefix, own) if own else prefix
            for e in node.ends:
                order = e.order if e.order >= 0 else e.at
                if e.path is None or base is None:
                    if (id(e), base is None) not in empty:
                        empty.add((id(e), base is None))
                        res.skip(node.fw, e.src, e.at, f"{'/'.join(e.methods)} {e.text if e.path is None else e.path}",
                                 "the path is computed at run time" if e.path is None else "a prefix is computed at run time")
                    continue
                full = node.join(base, e.path) if e.path or not base else base
                path, params = template(full if full.startswith("/") else "/" + full, node.style)
                names = {p["name"] for p in params}
                typed = {p["name"]: p["type"] for p in e.params if p["in"] == "path" and p["type"] != "string"}
                for p in params:
                    p["type"] = typed.get(p["name"], p["type"]) if p["type"] == "string" else p["type"]
                params += [p for p in e.params if p["in"] != "path" and p["name"] not in names]
                cover = guards + node.cover(order, join("/", e.path)) + e.guards
                for method in e.methods:
                    res.add(Route(node.fw, method, path, e.handler, e.src.name, e.src.line(e.at), [dict(p) for p in params], list(cover),
                                  e.group or f"{node.src.name}:{node.label}", mounted, blind=e.blind, body=e.body, model=e.model))
            if depth >= MAX_DEPTH:
                continue
            for order, child, at, extra, replace in reversed(node.mounts):
                if id(child) in chain or child is node:
                    continue
                inner = None if at is None or base is None else node.join(base, at) if at else base
                stack.append((child, inner, guards + (node.cover(order, join("/", at or "/")) if node.uses else []) + extra, depth + 1, mounted,
                              chain | {id(node)}, "" if replace else None))
