"""Laravel route files (groups, resources, controller middleware) and Symfony route attributes."""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, replace

from .behaviour import Body, Judge, guard
from .model import ANY, MAX_ROUTES, METHODS, Guard, Result, Route, body_guards, join, kind_of, template, type_name
from .rails import _singular

_VERBS = {m.lower(): (m,) for m in METHODS} | {"any": (ANY,)}
_RESOURCE = (("index", "GET", 0, ""), ("create", "GET", 0, "create"), ("store", "POST", 0, ""), ("show", "GET", 1, ""), ("edit", "GET", 1, "edit"), ("update", "PUT", 1, ""), ("destroy", "DELETE", 1, ""))
_MODS = frozenset("public private protected static final abstract readonly async".split())
MAX_NEST = 30


@dataclass(frozen=True)
class Ctx:
    path: object = ""
    guards: tuple = ()
    controller: str = ""
    mounted: bool = True


class Php:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.loaded: set = set()
        self.classes: dict = {}                     # short class name -> [file]
        self.info: dict = {}
        self._aliases: dict = None                  # middleware alias -> class name
        self.judge = Judge(self.resolve)
        for name in tree.texts:
            if name.endswith(".php"):
                self.classes.setdefault(posixpath.basename(name)[:-4], []).append(name)

    # ── controllers ──────────────────────────────────────────────────────────

    def controller(self, src, name: str) -> dict:
        """Middleware rows and method bodies of a controller class named in ``src``."""
        short = name.rpartition("\\")[2]
        full = name
        if "\\" not in name:
            for i in range(src.n):
                if src.t[i] == "use" and src.k[i + 1] == "i" and src.t[i + 1].rpartition("\\")[2] == short:
                    full = src.t[i + 1]
                    break
                if src.t[i] == "class" or i > 3000:
                    break
        want = full.replace("\\", "/").lower()
        rows = self.classes.get(short, [])
        file = max(rows, key=lambda n: (len(posixpath.commonprefix([n[:-4].lower()[::-1], want[::-1]])), -len(n)), default="")
        if file not in self.info:
            self.info[file] = self._read(file) if file else {"file": "", "rows": [], "methods": {}}
        return self.info[file]

    def _read(self, file: str, depth: int = 0) -> dict:
        out = {"file": file, "rows": [], "methods": {}}
        self.info[file] = out
        s = self.tree.src(file)
        if s is None:
            return out
        for i in range(s.n):
            if s.t[i] == "function" and s.k[i + 1] == "i" and s.t[i + 2] == "(":
                brace = s.end(i + 2) + 1
                while brace < i + 300 and s.t[brace] not in ("{", ";", ""):
                    brace += 1
                if s.t[brace] == "{":
                    out["methods"][s.t[i + 1]] = (s, brace + 1, s.end(brace), i + 2)
            elif s.t[i] == "extends" and s.k[i + 1] == "i" and depth < 6 and not out["rows"]:
                up = s.t[i + 1].rpartition("\\")[2]
                other = next((n for n in self.classes.get(up, []) if n != file), None)
                if other:
                    parent = self.info.get(other) or self._read(other, depth + 1)
                    out["rows"] += parent["rows"]
            elif s.t[i] == "middleware" and s.t[i - 1] == "->" and s.t[i - 2] == "$this" and s.t[i + 1] == "(":
                only = skip = None
                j = s.end(i + 1) + 1
                while s.t[j] == "->" and s.t[j + 2] == "(":
                    words = [s.t[x] for x in range(j + 2, s.end(j + 2)) if s.k[x] == "s"]
                    only, skip = (words if s.t[j + 1] == "only" else only), (words if s.t[j + 1] == "except" else skip)
                    j = s.end(j + 2) + 1
                out["rows"] += [(g, only, skip or []) for g in self.middleware(s, s.args(i + 1), "class")]
            elif s.t[i] == "new" and s.t[i + 1].rpartition("\\")[2] == "Middleware" and s.t[i + 2] == "(":
                only, skip = (self._strings(s, s.named_arg(i + 2, (w,), ":")) for w in ("only", "except"))
                out["rows"] += [(g, only, skip or []) for g in self.middleware(s, s.plain_args(i + 2, ":")[:1], "class")]
        return out

    def _strings(self, s, rng):
        return [s.t[x] for x in range(*rng) if s.k[x] == "s"] if rng else None

    def resolve(self, body: Body, i: int, first: int):
        """``$this->check()`` inside a class that was read."""
        t = body.src.t
        row = (body.ref or {}).get(t[i]) if t[i - 1] == "->" and t[i - 2] == "$this" else None
        return Body(row[0], row[1], row[2], self.names(row[0], row[3]), "falls", body.ref, t[i]) if row else None

    @staticmethod
    def names(s, paren: int) -> tuple:
        return tuple(next((s.t[x] for x in range(a, b) if s.t[x].startswith("$")), "") for a, b in s.args(paren))

    def handles(self, s, name: str):
        """Verdict about the ``handle`` method of a middleware, named by alias or class; None when it is not in the tree."""
        if self._aliases is None:
            self._aliases = {}
            for src in self.tree.find("php", r"(?i)middleware(?:Aliases|Groups)?\s{0,9}=|->alias\("):
                for i in range(src.n):
                    if src.k[i] == "s" and src.t[i + 1] == "=>" and src.k[i + 2] == "i" and src.t[i + 3] == "::" and src.t[i + 4] == "class":
                        self._aliases.setdefault(src.t[i], (src, src.t[i + 2]))
        where, cls = self._aliases.get(name.partition(":")[0], (s, name))
        row = self.controller(where, cls)["methods"].get("handle") if re.fullmatch(r"[\w\\]+", cls) else None
        return self.judge.judge(Body(row[0], row[1], row[2], self.names(row[0], row[3]), "next", self.controller(where, cls)["methods"], cls)) if row else None

    def middleware(self, s, args: list, level: str) -> list:
        out = []
        for a, b in args:
            if s.t[a] == "[":
                out += self.middleware(s, s.args(a), level)
            elif s.k[a] == "s":
                out.append(guard(self.res, s.t[a], level, s.t[a], self.handles(s, s.t[a]), kind_of(s.t[a].partition(":")[0].replace("auth.", "auth ") or s.t[a])))
            elif s.k[a] == "i" and s.t[a + 1] == "::":
                name = s.t[a].rpartition("\\")[2]
                out.append(guard(self.res, name, level, name, self.handles(s, s.t[a])))
        return out

    # ── Laravel ──────────────────────────────────────────────────────────────

    def included(self, s, a: int, b: int):
        """File named by ``base_path("routes/x.php")`` or ``__DIR__."/x.php"``."""
        words = [s.t[x] for x in range(a, b) if s.k[x] == "s" and s.t[x].endswith(".php")]
        if not words:
            return None
        folder = posixpath.dirname(s.name) if any(s.t[x] == "__DIR__" for x in range(a, b)) else ""
        name = posixpath.normpath(posixpath.join(folder, words[-1].lstrip("/")))
        return name if name in self.tree.texts else next((n for n in sorted(self.tree.texts) if n.endswith("/" + words[-1].lstrip("./"))), None)

    def load(self, name, ctx: Ctx, depth: int) -> None:
        src = self.tree.src(name) if name else None
        if src and (name, ctx) not in self.loaded and depth < MAX_NEST:
            self.loaded |= {(name, ctx), name}
            self.block(src, 0, src.n, ctx, depth + 1)

    def block(self, s, a: int, b: int, ctx: Ctx, depth: int = 0) -> None:
        if depth > MAX_NEST or len(self.res.routes) >= MAX_ROUTES:
            return
        i = a
        while i < b:
            x = s.t[i]
            if x in ("require", "require_once", "include") and s.k[i] == "i":
                stop = i + 1
                while stop < min(b, i + 30) and s.t[stop] != ";":
                    stop += 1
                self.load(self.included(s, i + 1, stop), ctx, depth)
                i = stop
            elif s.k[i] == "i" and (x.rpartition("\\")[2] == "Route" and s.t[i + 1] == "::" or x == "$router" and s.t[i + 1] == "->") and s.k[i + 2] == "i":
                i = self.chain(s, i + 1, ctx, depth)
            elif x == "{" and s.t[i - 1] == ")" and s.m[i] > i and s.t[s.m[i - 1] - 1] not in ("if", "foreach"):
                i += 1
            else:
                i += 1

    def chain(self, s, i: int, ctx: Ctx, depth: int) -> int:
        """One ``Route::a()->b()->c()`` statement starting at its first ``::``; the index after it."""
        calls = []
        j = i
        while s.t[j] in ("::", "->") and s.k[j + 1] == "i" and s.t[j + 2] == "(":
            calls.append((s.t[j + 1], j + 2, j + 1))
            j = s.end(j + 2) + 1
        drop, extra = [], []
        main = None
        for name, paren, at in calls:
            args = s.args(paren)
            if name == "middleware":
                extra += self.middleware(s, args, "route" if main else "router")
            elif name == "can" and args:
                extra.append(Guard.of("can:" + ",".join(s.t[x] for x in range(paren, s.end(paren)) if s.k[x] == "s"), "route", "role"))
            elif name == "withoutMiddleware":
                drop += [g.name for g in self.middleware(s, args, "route")]
            elif name == "prefix" and not main:
                ctx = self.under(ctx, self.tree.string(s, *args[0]) if args else None)
            elif name == "prefix" and args:
                main = (*main, self.tree.string(s, *args[0]))
            elif name == "controller" and args:
                ctx = replace(ctx, controller=s.t[args[0][0]])
            elif name == "group" and args:
                self.group(s, args, replace(ctx, guards=ctx.guards + tuple(extra)), depth)
                return j
            elif main is None and (name in _VERBS or name in ("match", "resource", "apiResource", "resources", "apiResources", "singleton", "view", "redirect", "permanentRedirect", "fallback")):
                main = (name, paren, at)
        if main:
            options = {n: self._strings(s, (p, s.end(p))) for n, p, _ in calls if n in ("only", "except", "methods")}
            self.route(s, main, ctx, extra, drop, options)
        return j

    def under(self, ctx: Ctx, path) -> Ctx:
        return replace(ctx, path=None if path is None or ctx.path is None else join(ctx.path, path))

    def group(self, s, args: list, ctx: Ctx, depth: int) -> None:
        a = args[0][0]
        if s.t[a] == "[" and len(args) > 1:
            for x, y in s.args(a):
                if s.k[x] == "s" and s.t[x + 1] == "=>":
                    if s.t[x] == "prefix":
                        ctx = self.under(ctx, self.tree.string(s, x + 2, y))
                    elif s.t[x] == "middleware":
                        ctx = replace(ctx, guards=ctx.guards + tuple(self.middleware(s, [(x + 2, y)], "router")))
                    elif s.t[x] == "controller":
                        ctx = replace(ctx, controller=s.t[x + 2])
            args = args[1:]
        a, b = args[0]
        brace = next((x for x in range(a, min(b, a + 60)) if s.t[x] in ("{", "=>")), -1)
        if brace >= 0 and s.t[brace] == "=>":
            self.block(s, brace + 1, b, ctx, depth + 1)
        elif brace >= 0:
            self.block(s, brace + 1, s.end(brace), ctx, depth + 1)
        else:
            self.load(self.included(s, a, b), ctx, depth)

    def route(self, s, main, ctx: Ctx, extra: list, drop: list, options: dict) -> None:
        name, paren, at = main[:3]
        args = s.args(paren)
        if len(main) > 3:
            ctx = self.under(ctx, main[3])
        if name == "fallback":
            return
        if not args:
            return
        methods = _VERBS.get(name, ("GET",))
        if name == "match":
            methods = tuple(dict.fromkeys(w.upper() for w in self._strings(s, args[0]) if w.upper() in METHODS)) or (ANY,)
            args = args[1:]
        if name in ("redirect", "permanentRedirect"):
            methods = (ANY,)
        rows = [(s.t[x], (x + 2, y)) for x, y in s.args(args[0][0]) if s.t[x + 1] == "=>"] if name in ("resources", "apiResources") else None
        if rows is None and not args:
            return
        if name in ("resource", "apiResource", "singleton") or rows is not None:
            for uri, rng in rows if rows is not None else [(self.tree.string(s, *args[0]), args[1] if len(args) > 1 else None)]:
                if uri is None or rng is None or ctx.path is None:
                    self.res.skip("laravel", s, at, s.raw(at, s.end(paren) + 1), "the resource path is computed at run time")
                    continue
                only, skip = options.get("only"), options.get("except") or []
                inline = s.args(args[2][0]) if len(args) > 2 and s.t[args[2][0]] == "[" and rows is None else []
                for x, y in inline:
                    only = self._strings(s, (x + 2, y)) if s.t[x] == "only" else only
                    skip = self._strings(s, (x + 2, y)) if s.t[x] == "except" else skip
                parts = uri.strip("/").split(".")
                one = [f"{p}/{{{_singular(p.rpartition('/')[2]).replace('-', '_')}}}" for p in parts]
                base = "/".join([*one[:-1], parts[-1]])
                for action, verb, member, tail in _RESOURCE:
                    if name.startswith("api") and action in ("create", "edit") or only is not None and action not in only or action in skip or name == "singleton" and action in ("index", "create", "store", "destroy"):
                        continue
                    path = ("/".join(one) if member and name != "singleton" else base) + ("/" + tail if tail else "")
                    self.emit(s, at, (verb, "PATCH") if action == "update" else (verb,), ctx, path, s.t[rng[0]], action, extra, drop)
            return
        path = self.tree.string(s, *args[0])
        cls = action = ""
        body = None
        if len(args) > 1 and name not in ("view", "redirect", "permanentRedirect"):
            a, b = args[1]
            if s.t[a] == "[":
                inner = s.args(a)
                uses = next((r for r in inner if s.t[r[0]] == "uses"), None)
                if uses:
                    cls, _, action = s.t[uses[0] + 2].partition("@")
                    extra = extra + [g for x, y in inner if s.t[x] == "middleware" for g in self.middleware(s, [(x + 2, y)], "route")]
                elif len(inner) > 1:
                    cls, action = s.t[inner[0][0]], s.t[inner[1][0]]
            elif s.k[a] == "s":
                cls, _, action = s.t[a].partition("@")
                if not action:
                    cls, action = (ctx.controller, cls) if ctx.controller else (cls, "__invoke")
            elif s.t[a] in ("function", "fn", "static"):
                brace = next((x for x in range(a, min(b, a + 60)) if s.t[x] in ("{", "=>")), a)
                body = (s, brace, s.end(brace) if s.t[brace] == "{" else b)
                action = "closure"
            elif s.k[a] == "i":
                cls, action = s.t[a], "__invoke"
        elif ctx.controller and len(args) == 1:
            cls, action = ctx.controller, "__invoke"
        self.emit(s, at, methods, ctx, path, cls, action, extra, drop, body, s.raw(*args[0]))

    def emit(self, s, at, methods, ctx: Ctx, tail, cls: str, action: str, extra: list, drop: list, body=None, text: str = "") -> None:
        if tail is None or ctx.path is None:
            self.res.skip("laravel", s, at, f"{'/'.join(methods)} {text or tail}", "the path is computed at run time")
            return
        path, params = template(join("/" + ctx.path.lstrip("/"), tail), "brace")
        guards, group, blind = [*ctx.guards, *extra], "", ""
        if cls:
            info = self.controller(s, cls)
            group = info["file"] or "controller " + cls
            blind = "" if info["file"] else "the controller was not found in the tree"
            guards += [g for g, only, skip in info["rows"] if (only is None or action in only) and action not in skip]
            got = info["methods"].get(action)
            body = got[:3] if got else None
        guards = [g for g in guards if g.name not in drop]
        reads = []
        if body:
            guards += self.judge.handler(Body(*body, mode="falls", ref=self.controller(s, cls)["methods"] if cls else None))
            reads = self.reads(*body, methods[0])
        known = {p["name"] for p in params}
        short = cls.rpartition("\\")[2]
        for method in methods:
            self.res.add(Route("laravel", method, path, f"{short}@{action}" if cls else action, s.name, s.line(at),
                               [dict(p) for p in params] + [p for p in reads if p["name"] not in known], list(guards), group, ctx.mounted, blind=blind, body=body))

    def reads(self, s, a: int, b: int, method: str) -> list:
        """Names in ``$request->input("x")``, ``$request->x`` and ``$request->validate([...])``."""
        out: dict = {}
        for i in range(a, min(b, a + 3000)):
            if s.t[i] in ("$request", "request") and s.t[i + 1] in ("->", "("):
                j = i + 1 if s.t[i + 1] == "->" else s.end(i + 1) + 1
                if s.t[j] != "->":
                    continue
                name, paren = s.t[j + 1], j + 2
                if s.t[paren] != "(":
                    out[name] = 1
                elif name in ("input", "get", "query", "post", "string", "integer", "boolean", "file", "has", "filled") and s.k[paren + 1] == "s":
                    out[s.t[paren + 1]] = 1
                elif name == "validate" and s.t[paren + 1] == "[":
                    out.update({s.t[x].split(".")[0]: 1 for x, _ in s.args(paren + 1) if s.k[x] == "s"})
                elif name == "only":
                    out.update({s.t[x]: 1 for x in range(paren, s.end(paren)) if s.k[x] == "s"})
        where = "query" if method in ("GET", "HEAD", "DELETE") else "body"
        return [{"name": n, "in": where, "type": "string", "required": False} for n in list(out)[:60] if n != "user"]

    def laravel(self) -> None:
        api, boot = "api", False
        for s in self.tree.find("php", r"\bRoute::|->withRouting\("):
            if re.search(r"(?:^|/)routes/", s.name):
                continue
            for i in range(s.n):
                if s.t[i] == "withRouting" and s.t[i + 1] == "(":
                    got = s.named_arg(i + 1, ("apiPrefix",), ":")
                    api = self.tree.string(s, *got) if got else api
                    boot = True
            self.block(s, 0, s.n, Ctx())             # a RouteServiceProvider or the "then" hook of bootstrap/app.php
        files = [s for s in self.tree.find("php", r"\bRoute::|\$router->") if re.search(r"(?:^|/)routes/", s.name)]
        mains = [s for s in files if posixpath.basename(s.name) in ("web.php", "api.php")]
        for s in mains:
            if s.name not in self.loaded:
                is_api = posixpath.basename(s.name) == "api.php"
                if is_api and not boot:
                    self.res.note(f"laravel: {s.name} is taken to be served under /{api}, the framework's default")
                self.load(s.name, Ctx(path=api if is_api else "", guards=(Guard("api" if is_api else "web", "app", "other"),)), 0)
        for s in files:
            if s.name not in self.loaded:
                self.load(s.name, Ctx(mounted=False), 0)

    # ── Symfony ──────────────────────────────────────────────────────────────

    def attributes(self, s, i: int) -> tuple:
        """``([(name, "(" or -1, token)], index after the attribute groups and modifiers)``."""
        out = []
        while s.t[i] == "#[" and s.k[i] == "p":
            for a, _ in s.args(i):
                if s.k[a] == "i":
                    out.append((s.t[a].rpartition("\\")[2], a + 1 if s.t[a + 1] == "(" else -1, a))
            i = s.end(i) + 1
        while s.t[i] in _MODS:
            i += 1
        return out, i

    def granted(self, s, attrs: list, level: str) -> list:
        return [Guard.of(f"#[{n}({', '.join(s.raw(a, b, 40) for a, b in s.args(p)[:3]) if p >= 0 else ''})]", level, "role" if n == "IsGranted" else "auth")
                for n, p, _ in attrs if n in ("IsGranted", "Security") and not (p >= 0 and "PUBLIC_ACCESS" in s.raw(p, s.end(p)))]

    def route_attr(self, s, attr) -> tuple:
        """``([paths], methods)`` of a #[Route] attribute."""
        _, paren, _ = attr
        plain = s.plain_args(paren, ":")
        got = s.named_arg(paren, ("path",), ":") or (plain[0] if plain else None)
        paths = [""]
        if got and s.t[got[0]] == "[":                   # localised paths
            paths = [self.tree.string(s, *((a + 2, b) if s.t[a + 1] == "=>" else (a, b))) for a, b in s.args(got[0])]
        elif got:
            paths = [self.tree.string(s, *got)]
        ways = s.named_arg(paren, ("methods",), ":")
        return paths, tuple(w.upper() for w in self._strings(s, ways) or [] if w.upper() in METHODS)

    def symfony(self) -> None:
        rules = self.access_control()
        for s in self.tree.find("php", r"#\[[^\]\n]{0,200}\bRoute\b"):
            top, shared, cls, i = [""], [], "", 0
            own: tuple = ()
            while i < s.n:
                if s.t[i] == "class" and s.k[i + 1] == "i" and s.t[i - 1] != "::":
                    if cls:
                        top, shared, own = [""], [], ()
                    cls = s.t[i + 1]
                if s.t[i] != "#[":
                    i += 1
                    continue
                attrs, j = self.attributes(s, i)
                i = max(j, i + 1)
                routes = [a for a in attrs if a[0] == "Route"]
                if s.t[j] == "class":
                    cls, shared = s.t[j + 1], self.granted(s, attrs, "class")
                    top, own = self.route_attr(s, routes[0]) if routes else ([""], ())
                    if s.t[j + 2] in ("extends", "implements", "{"):
                        i = j + 2
                elif s.t[j] == "function" and s.t[j + 2] == "(":
                    brace = s.end(j + 2) + 1
                    while brace < j + 400 and s.t[brace] not in ("{", ";", ""):
                        brace += 1
                    body = (s, brace + 1, s.end(brace)) if s.t[brace] == "{" else None
                    guards = shared + self.granted(s, attrs, "route") + (body_guards(*body) if body else [])
                    types = {s.t[x + 1].lstrip("$"): type_name(s.t[x]) for x in range(j + 2, s.end(j + 2)) if s.t[x + 1].startswith("$")}
                    for attr in routes:
                        paths, methods = self.route_attr(s, attr)
                        for prefix in top:
                            for path in paths:
                                if prefix is None or path is None:
                                    self.res.skip("symfony", s, attr[2], s.raw(attr[2], attr[2] + 6), "the path is computed at run time")
                                    continue
                                full, params = template(join("/" + prefix.lstrip("/"), path) if path else "/" + prefix.lstrip("/"), "brace")
                                for p in params:
                                    p["type"] = types.get(p["name"]) or p["type"]
                                for m in methods or own or (ANY,):
                                    self.res.add(Route("symfony", m, full, f"{cls}::{s.t[j + 1]}", s.name, s.line(attr[2]), [dict(p) for p in params],
                                                       guards + [g for rx, g in rules if rx(full)][:1], f"{s.name}:{cls}", body=body))
        old = [n for n, t in self.tree.texts.items() if n.endswith(".php") and re.search(r"\*[ \t]*@Route\(", t)]
        if old:
            self.res.note(f"symfony: {len(old)} files declare routes in doc comments (@Route), which are not read: {', '.join(sorted(old)[:5])}")

    def access_control(self) -> list:
        """``(path test, guard)`` of security.yaml's access_control, first match first."""
        out = []
        for name, text in self.tree.config(r"security\.ya?ml$"):
            for m in re.finditer(r"^[ \t]*-[ \t]*\{[^}\n]{0,200}?path:[ \t]*[\"']?([^\s,\"'}]{1,200})[^\n]{0,300}$", text, re.M):
                roles = re.search(r"roles?:[ \t]*([^}\n]{1,200})", m[0])
                stem = m[1].removeprefix("^")
                if not roles or not m[1].startswith("^") or re.search(r"[\[\](){}|*+?.\\]", stem.removesuffix("$")):
                    self.res.note(f"symfony: an access_control rule in {name} was not evaluated: {m[1]}")
                    continue
                public = "PUBLIC_ACCESS" in roles[1] or "ANONYMOUS" in roles[1]
                exact = stem.endswith("$")
                stem = stem.removesuffix("$")
                out.append((lambda p, stem=stem, exact=exact: p == stem if exact else p.startswith(stem),
                            Guard(f"access_control {m[1]} {roles[1].strip()}", "app", "public" if public else "role")))
        return out


def extract(tree, res: Result) -> list:
    php = Php(tree, res)
    php.laravel()
    php.symfony()
    return []
