"""Rust: axum routers, actix-web scopes and macros, Rocket mounts."""
from __future__ import annotations

import posixpath
import re

from .model import ANY, METHODS, Endpoint, Guard, Node, Result, Scopes, body_guards, kind_of, type_name

_VERBS = {m.lower(): (m,) for m in METHODS} | {"any": (ANY,)}
_EXTRACT = {"Path": "path", "Query": "query", "Json": "body", "Form": "body", "Multipart": "body"}
_PLAIN = frozenset(("State", "Extension", "Data", "HttpRequest", "Request", "HeaderMap", "Option", "Result", "Arc", "Pool", "Self"))


class Fn:
    def __init__(self, src, name: str, attrs: list, paren: int, a: int, b: int, returns: set):
        self.src, self.name, self.attrs, self.paren, self.a, self.b, self.returns = src, name, attrs, paren, a, b, returns
        self.node = None                            # router parameter (actix ServiceConfig)


class RsFile(Scopes):
    def __init__(self, src):
        super().__init__()
        self.src = src
        self.fns: dict = {}
        self.uses: dict = {}                        # local name -> full path as a list
        self.mods = set(re.findall(r"\bmod (\w+)", src.text))
        self.made: dict = {}                        # first token of a router expression -> Node
        t, k = src.t, src.k
        attrs: list = []
        i = 0
        while i < src.n:
            if t[i] == "#" and t[i + 1] == "[" and src.m[i + 1] > i:
                attrs.append((i + 2, src.m[i + 1]))
                i = src.m[i + 1] + 1
                continue
            if t[i] == "use" and src.first[i]:
                end = i + 1
                while end < src.n and t[end] != ";":
                    end = src.m[end] + 1 if src.m[end] > end else end + 1
                self._use(i + 1, end, [], 0)
                i = end
            elif t[i] == "fn" and k[i + 1] == "i":
                self._fn(i, attrs)
            if t[i] not in ("pub", "(", ")", "crate", "async", "unsafe", "const", "super"):
                attrs = []
            i += 1

    def _use(self, a: int, b: int, head: list, depth: int) -> None:
        t = self.src.t
        path, i = list(head), a
        while i < b:
            if t[i] == "{" and depth < 8:
                for x, y in self.src.args(i):
                    self._use(x, y, path, depth + 1)
                return
            if t[i] == "as":
                self.uses[t[i + 1]] = path
                return
            if t[i] == "self" and path and i > a - 1 and i == b - 1 and head:
                break
            if self.src.k[i] == "i":
                path.append(t[i])
            i += 1
        if path:
            self.uses[path[-1]] = path

    def _fn(self, i: int, attrs: list) -> None:
        s = self.src
        j = s.skip_generic(i + 2)
        if s.t[j] != "(":
            return
        brace = s.end(j) + 1
        returns = set()
        while brace < j + 400 and s.t[brace] not in ("{", ";", ""):
            returns.add(s.t[brace])
            brace += 1
        if s.t[brace] == "{":
            self.fns.setdefault(s.t[i + 1], Fn(s, s.t[i + 1], attrs, j, brace + 1, s.end(brace), returns))


class Rust:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.files: dict = {}
        self.nodes: list = []
        self.by_name: dict = {}                     # function name -> [(RsFile, Fn)]
        self.structs: dict = {}
        self.used: set = set()                      # macro handlers that are registered somewhere
        self.rocket = None

    def new(self, fw: str, src, at: int, label: str, root: bool = False, prefix="", style: str = "brace") -> Node:
        node = Node(fw, src, at, label, root=root, prefix=prefix, style=style)
        self.nodes.append(node)
        return node

    def function(self, f: RsFile, name: str):
        """``(file, Fn)`` for a path such as ``users::list``."""
        parts = name.split(".")
        if len(parts) == 1 and parts[0] in f.fns:
            return f, f.fns[parts[0]]
        if parts[0] in f.uses:
            parts = f.uses[parts[0]] + parts[1:]
        rows = self.by_name.get(parts[-1], [])
        if len(parts) == 1:
            return None
        mod = parts[-2]
        if mod in ("self", "Self"):
            return (f, f.fns[parts[-1]]) if parts[-1] in f.fns else None
        here = posixpath.dirname(f.src.name)
        hits = [r for r in rows if r[0].src.name.endswith((f"/{mod}.rs", f"/{mod}/mod.rs")) or r[0].src.name in (f"{mod}.rs", f"{mod}/mod.rs")]
        hits = hits or ([r for r in rows if r[0] is f] if mod in f.mods else []) or (rows if len(rows) == 1 else [])
        return max(hits, key=lambda r: len(posixpath.commonprefix([r[0].src.name, here])), default=None)

    # ── handlers ─────────────────────────────────────────────────────────────

    def signature(self, fn: Fn, rocket: bool = False) -> tuple:
        """``(guards, parameters)`` from the types of a handler's arguments, plus what its body checks."""
        s = fn.src
        guards, params = [], []
        for a, b in s.args(fn.paren)[:30]:
            colon = next((x for x in range(a, b) if s.t[x] == ":"), -1)
            if colon < 0:
                continue
            types = [s.t[x] for x in range(colon + 1, b) if s.k[x] == "i" and not s.t[x].startswith("'")]
            head = next((w for w in types if w in _EXTRACT), "")
            if head and not rocket:
                inner = types[types.index(head) + 1:]
                if head == "Path":
                    names = [s.t[x] for x in range(a, colon) if s.k[x] == "i" and s.t[x] not in ("Path", "mut")] or [s.t[a]]
                    params += [{"name": n, "in": "path", "type": type_name(ty) or "string", "required": True} for n, ty in zip(names, inner)]
                else:
                    params += [{**p, "in": _EXTRACT[head]} for w in inner for p in self.fields(w)]
                continue
            for w in types:
                kind = kind_of(w) if w not in _PLAIN else "other"
                if kind in ("auth", "role") and "Option" not in types:
                    guards.append(Guard.of(s.raw(a, b, 60), "route", kind))
                    break
            if rocket:
                params.append({"name": s.t[a], "in": "path", "type": type_name(types[-1] if types else "") or "string", "required": True})
        return guards + body_guards(s, fn.a, fn.b), params

    def fields(self, name: str) -> list:
        """Fields of a struct."""
        if not self.structs:
            self.structs[""] = []
            for s in self.tree.find("rs", r"\bDeserialize\b"):
                for i in range(s.n):
                    if s.t[i] == "struct" and s.t[i + 2] == "{":
                        rows, j = [], i + 3
                        while j < s.end(i + 2) and len(rows) < 60:
                            if s.t[j] == ":" and s.k[j - 1] == "i":
                                rows.append({"name": s.t[j - 1], "in": "body", "type": type_name(s.t[j + 1]) or "string", "required": s.t[j + 1] != "Option"})
                                while j < s.end(i + 2) and s.t[j] != ",":
                                    j = s.m[j] + 1 if s.m[j] > j else s.skip_generic(j) if s.t[j] == "<" and s.skip_generic(j) > j else j + 1
                            j = s.m[j] + 1 if s.m[j] > j else j + 1
                        self.structs.setdefault(s.t[i + 1], rows)
        return self.structs.get(name, [])

    def handler(self, f: RsFile, a: int, b: int) -> tuple:
        s = f.src
        if s.t[a] in ("|", "||", "move", "async"):
            return "inline", body_guards(s, a, b), []
        name, j = s.dotted(a)
        got = self.function(f, name) if name else None
        if got:
            guards, params = self.signature(got[1])
            return name, guards, params
        return name or s.raw(a, b, 60), [], []

    def layer(self, f: RsFile, rng: tuple, level: str) -> list:
        """Guards named anywhere in a ``.layer(...)`` or ``.wrap(...)`` argument."""
        s = f.src
        out, first = [], ""
        i = rng[0]
        while i < rng[1]:
            name, j = s.dotted(i)
            if not name:
                i += 1
                continue
            first = first or name
            kind = kind_of(name)
            if kind == "other" and "." not in name:
                got = self.function(f, name)
                kind = "auth" if got and body_guards(got[1].src, got[1].a, got[1].b) else "other"
            if kind in ("auth", "role"):
                out.append(Guard.of(name, level, kind))
            i = max(j, i + 1)
        return out or ([Guard(first, level, "other")] if first else [])

    def method_router(self, f: RsFile, a: int, b: int) -> list:
        """``get(list).post(create).layer(x)`` or ``web::get().to(list)`` as ``[methods, name, guards, parameters]`` rows."""
        s = f.src
        rows: list = []
        verbs: tuple = ()
        guards: list = []
        i = a
        name, j = s.dotted(i)
        calls = [(name.rpartition(".")[2], j)] if name and s.t[s.skip_generic(j)] == "(" else []
        i = s.end(s.skip_generic(j)) + 1 if calls else b
        while i < b and s.t[i] == "." and s.t[s.skip_generic(i + 2)] == "(":
            calls.append((s.t[i + 1], s.skip_generic(i + 2)))
            i = s.end(calls[-1][1]) + 1
        for x, paren in calls:
            args = s.args(paren)
            x = x.removesuffix("_service")
            if x == "on" and len(args) == 2:
                verbs, args = tuple(s.t[y] for y in range(*args[0]) if s.t[y] in METHODS) or (ANY,), args[1:]
                rows.append([verbs, *self.handler(f, *args[0])])
            elif x in _VERBS and args:
                rows.append([_VERBS[x], *self.handler(f, *args[-1])])
            elif x in _VERBS:
                verbs = _VERBS[x]                          # actix: web::get()
            elif x == "method" and args:
                verbs = tuple(s.t[y] for y in range(*args[0]) if s.t[y] in METHODS) or (ANY,)
            elif x in ("to", "to_async") and args:
                rows.append([verbs or (ANY,), *self.handler(f, *args[0])])
            elif x in ("layer", "route_layer", "wrap") and args:
                found = self.layer(f, args[0], "route")
                if x == "wrap":
                    guards += found
                for r in rows:
                    r[2] = found + r[2]
        for r in rows if guards else ():
            r[2] = [g for g in guards if g not in r[2]] + r[2]
        return rows

    def macro(self, fn: Fn):
        """``(methods, path, range of the attribute, guards)`` of #[get("/x")] and #[route(...)]."""
        s = fn.src
        for a, b in fn.attrs:
            name, j = s.dotted(a)
            last = name.rpartition(".")[2]
            if s.t[j] != "(" or last not in _VERBS and last != "route":
                continue
            args = s.args(j)
            if not args:
                continue
            path, methods = None, _VERBS.get(last, ())
            guards = []
            for x, y in args:
                if s.t[x + 1] == "=":
                    if s.t[x] in ("method",):
                        methods += (s.t[x + 2].upper(),) if s.t[x + 2].upper() in METHODS else ()
                    elif s.t[x] == "wrap":
                        guards.append(Guard.of(s.t[x + 2], "route"))
                    elif s.t[x] in ("uri", "path"):
                        path = self.tree.string(s, x + 2, y)
                elif s.k[x] == "s":
                    path = s.t[x]
                elif s.t[x] in METHODS:                   # Rocket: #[route(GET, uri = "/x")]
                    methods += (s.t[x],)
            return methods or (ANY,), path, a, guards
        return None

    def register(self, f: RsFile, node: Node, name: str, order: int, rocket: bool = False) -> bool:
        """Add the endpoint of a handler with a route macro to ``node``."""
        got = self.function(f, name)
        spec = self.macro(got[1]) if got else None
        if not spec:
            return False
        fn = got[1]
        self.used.add(id(fn))
        methods, path, at, extra = spec
        guards, params = self.signature(fn, rocket)
        query = ""
        if rocket and path is not None:
            path, _, query = path.partition("?")
            params = [p for p in params if f"<{p['name']}>" in path] + [
                {"name": q.strip("<>").rstrip("."), "in": "query", "type": "string", "required": False} for q in query.split("&") if q.startswith("<")]
        node.ends.append(Endpoint(methods, path, name.replace(".", "::"), fn.src, at, extra + guards, params, path or "", order=order))
        return True

    # ── routers ──────────────────────────────────────────────────────────────

    def declare(self, f: RsFile) -> None:
        s = f.src
        for i in range(s.n):
            if s.k[i] != "i" or s.t[i - 1] == "fn":
                continue
            x = s.t[i]
            j = i + 1
            if x in ("Router", "App") and s.t[j] == "::":
                j = s.skip_generic(j + 1) if s.t[j + 1] == "<" else j
                j += s.t[j] == "::"
                if s.t[j] not in ("new", "default") or s.t[j + 1] != "(" or x == "Router" and not s.says("axum"):
                    continue
                node = self.new("axum" if x == "Router" else "actix", s, i, "router" if x == "Router" else "App", True, style="colon" if x == "Router" else "brace")
                close = s.end(j + 1)
            elif x in ("scope", "resource") and s.t[j] == "(" and (s.t[i - 1] == "::" and s.t[i - 2] == "web" or s.t[i - 1] != "." and f.uses.get(x, [""])[0] == "actix_web"):
                args = s.args(j)
                node = self.new("actix", s, i, s.raw(*args[0]) if args else x, prefix=self.tree.string(s, *args[0]) if args else "")
                close = s.end(j)
            else:
                continue
            _, first = s.before(i)
            f.made[first] = node
            f.made[close] = node
            self._name(f, first, node)
        for fn in f.fns.values():
            for a, b in s.args(fn.paren):
                if any(s.t[x] == "ServiceConfig" for x in range(a, b)):
                    fn.node = self.new("actix", s, fn.a, fn.name)
                    f.bind(s.t[a] if s.t[a] != "mut" else s.t[a + 1], fn.a, fn.b, fn.node)

    def _name(self, f: RsFile, first: int, node: Node) -> None:
        s = f.src
        j = first - 1
        if s.t[j] != "=":
            return
        j -= 1
        for back in range(j, j - 12, -1):
            if s.t[back] == "let":
                j = back + 1 + (s.t[back + 1] == "mut")
                break
        brace = s.block_of(first)
        f.bind(s.t[j], *((brace, s.end(brace)) if brace >= 0 else (0, s.n)), node)

    def value(self, f: RsFile, a: int, depth: int = 0):
        """Router of an expression: an inline chain, a variable, or a call of a function that returns one."""
        s = f.src
        if a in f.made:
            return f.made[a]
        name, j = s.dotted(a)
        if not name:
            return None
        if "." not in name and s.t[j] != "(":
            return f.bound(name, a)
        if "." in name and f.bound(name.partition(".")[0], a):
            return f.bound(name.partition(".")[0], a)
        got = self.function(f, name)
        return self.returned(*got, depth + 1) if got and depth < 10 else None

    def returned(self, f: RsFile, fn: Fn, depth: int):
        s = f.src
        if not fn.returns & {"Router", "Scope", "Resource", "ApiRouter"}:
            return None
        start = i = fn.a
        while i < fn.b:
            if s.t[i] == ";":
                start = i + 1
            elif s.t[i] == "return":
                start = i + 1
                break
            i = s.m[i] + 1 if s.m[i] > i else i + 1
        return self.value(f, start, depth)

    def calls(self, f: RsFile) -> None:
        s = f.src
        t = s.t
        chain: dict = {}
        for i in range(1, s.n):
            if s.k[i] != "i" or t[i - 1] != ".":
                continue
            x, paren = t[i], i + 1
            if t[paren] != "(":
                continue
            args, close = s.args(paren), s.end(paren)
            if x == "mount" and len(args) == 2:
                self._mount(f, args, i)
                continue
            if t[i - 2] == ")":
                node = chain.get(i - 2) or f.made.get(i - 2)
            else:
                name, first = s.before(i - 2)
                node = f.bound(name, i) if name and "." not in name else None
                if node and t[first - 1] == "=":             # let app = app.layer(..): another name for it
                    self._name(f, first, node)
            if node is None and t[i - 2] == ")" and x in ("route", "nest", "merge", "layer", "route_layer", "service", "wrap"):
                start = self._chain_start(s, i)               # users::router().layer(..)
                node = self.value(f, start) if start >= 0 else None
            if node is None:
                continue
            chain[close] = node
            level = "app" if node.label == "App" else "router"
            if x == "route" and len(args) == 2:
                path = self.tree.string(s, *args[0])
                for methods, name, guards, params in self.method_router(f, *args[1]):
                    node.ends.append(Endpoint(methods, path, name, s, i, guards, params, s.raw(*args[0])))
            elif x == "route" and len(args) == 1 and node.fw == "actix":
                for methods, name, guards, params in self.method_router(f, *args[0]):
                    node.ends.append(Endpoint(methods, "", name, s, i, guards, params))
            elif x == "to" and node.fw == "actix" and args:
                name, guards, params = self.handler(f, *args[0])
                node.ends.append(Endpoint((ANY,), "", name, s, i, guards, params))
            elif x in ("nest", "merge", "nest_api_service") and args:
                child = self.value(f, args[-1][0])
                if child:
                    node.mount(i, child, self.tree.string(s, *args[0]) if x != "merge" else "")
                else:
                    self.res.skip(node.fw, s, i, s.raw(i, close + 1), "the nested router was not found in the tree")
            elif x in ("layer", "route_layer") and args:
                node.use(i, self.layer(f, args[0], level), "before")
            elif x == "wrap" and args:
                node.use(i, self.layer(f, args[0], level), "all")
            elif x == "configure" and args:
                got = self.function(f, s.dotted(args[0][0])[0])
                if got and got[1].node:
                    node.mount(i, got[1].node)
                else:
                    self.res.skip("actix", s, i, s.raw(i, close + 1), "the configuration function was not found")
            elif x == "service" and node.fw == "actix" and args:
                rows = s.args(args[0][0]) if t[args[0][0]] == "(" else args
                for a, b in rows:
                    child = self.value(f, a)
                    name, j = s.dotted(a)
                    if child:
                        node.mount(i, child)
                    elif not (j >= b and self.register(f, node, name, i)) and not name.startswith(("Files", "fs.", "actix_files")):
                        self.res.skip("actix", s, a, s.raw(a, b, 80), "the service was not found in the tree")

    def _chain_start(self, s, i: int) -> int:
        j = i - 2
        for _ in range(60):
            if s.t[j] == ")" and s.m[j] >= 0:
                name, first = s.before(s.m[j] - 1)
                if not name:
                    return -1
                if s.t[first - 1] != ".":
                    return first
                j = first - 2
            else:
                return -1
        return -1

    def _mount(self, f: RsFile, args: list, i: int) -> None:
        s = f.src
        a = args[1][0]
        name, j = s.dotted(a)
        where = f
        if s.t[j] == "(":                                     # .mount("/x", users::routes())
            got = self.function(f, name)
            if not got:
                return
            where, fn = got
            j = next((x for x in range(fn.a, fn.b) if where.src.t[x] == "!" and where.src.t[x - 1].endswith("routes")), -1)
        if j < 0 or where.src.t[j] != "!" or where.src.t[j + 1] not in ("[", "(", "{"):
            return
        self.rocket = self.rocket or self.new("rocket", s, i, "rocket", True, style="angle")
        child = self.new("rocket", s, i, "routes at " + s.raw(*args[0]), style="angle")
        self.rocket.mount(i, child, self.tree.string(s, *args[0]))
        for x, y in where.src.args(j + 1):
            word = where.src.dotted(x)[0]
            if not self.register(where, child, word, i, rocket=True):
                self.res.skip("rocket", where.src, x, where.src.raw(x, y), "the handler was not found in the tree")

    def run(self) -> list:
        sources = list(self.tree.find("rs", r"\b(?:axum|actix_web|rocket|Router|ServiceConfig|HttpResponse)\b"))
        for s in sources:
            f = self.files[s.name] = RsFile(s)
            for name, fn in f.fns.items():
                self.by_name.setdefault(name, []).append((f, fn))
        for f in self.files.values():
            self.declare(f)
        for f in self.files.values():
            self.calls(f)
        for f in self.files.values():
            lost = [fn for fn in f.fns.values() if id(fn) not in self.used and fn.attrs and self.macro(fn)]
            if lost:
                rocket = "rocket" in f.src.text
                node = self.new("rocket" if rocket else "actix", f.src, 0, "handlers never registered", style="angle" if rocket else "brace")
                for fn in lost:
                    self.register(f, node, fn.name, fn.a, rocket)
        return [n for n in self.nodes if n.ends or n.mounts]


def extract(tree, res: Result) -> list:
    return Rust(tree, res).run()
