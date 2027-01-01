"""aiohttp (router calls, route tables, sub-applications, middlewares) and Tornado (handler classes)."""
from __future__ import annotations

from .behaviour import Body, guard
from .django import regex_path
from .model import ANY, METHODS, Endpoint, Node, Result
from .python import Def, PyFile, PyProgram

_VERBS = {m.lower(): (m,) for m in METHODS}
_ADDS = {"add_" + v: m for v, m in _VERBS.items()} | {"add_route": (), "add_view": ("view",), "add_static": ("static",)}


class Web(PyProgram):
    """Shares imports and definitions with the Flask reader, and nothing of its routers."""

    def _makers(self, f: PyFile) -> None:
        s = f.src
        for i in range(s.n):
            if s.k[i] != "i" or s.t[i + 1] != "(" or s.t[i] not in ("Application", "RouteTableDef"):
                continue
            name, first = s.before(i)
            module = f.imports.get(name, ("", "", ""))[2] or f.imports.get(name.split(".")[0], ("", "", ""))[2]
            if not module.startswith("aiohttp") or s.t[first - 1] != "=":
                continue
            label = s.before(first - 2)[0]
            node = Node("aiohttp", s, first, label, root=s.t[i] == "Application", style="brace", raw=True)
            self.nodes.append(node)
            inner = next(f.enclosing(i), None)
            f.bind(label, *((inner.a, inner.b) if inner else (0, s.n)), node)
            got = s.named_arg(i + 1, ("middlewares",))
            if got:
                node.use(0, self.stack(f, *got), "all")

    def param_node(self, f: PyFile, d: Def, index: int):
        """``def setup(app: web.Application)``: the application a function receives."""
        if index not in d.nodes:
            name, note, _ = d.params()[index]
            d.nodes[index] = None
            if name == "app" or note and f.src.dotted(note[0])[0].endswith("Application"):
                d.nodes[index] = Node("aiohttp", f.src, d.at, d.name, style="brace", raw=True)
                self.nodes.append(d.nodes[index])
        return d.nodes[index]

    def stack(self, f: PyFile, a: int, b: int) -> list:
        """``middlewares=[auth, error]``."""
        s, out = f.src, []
        for x, y in s.args(a) if s.t[a] in ("[", "(") else ():
            name = s.dotted(x)[0]
            out.append(guard(self.res, s.raw(x, y, 60), "app", name, self.verdict(f, name)))
        return out

    # ── aiohttp ──────────────────────────────────────────────────────────────

    def add(self, f: PyFile, node: Node, methods: tuple, rng, view, at: int) -> None:
        s = f.src
        path, text = self.tree.string(s, *rng), s.raw(*rng)
        if path is not None and not path.startswith("/"):
            return
        name = s.dotted(view[0])[0]
        d = self.definition(f, name)
        if d and d.is_class:
            self.view(f, node, d, path, text, at)
            return
        guards = self.decorator_guards(self.file(d.src.name), d.decos) + self.judge.handler(self.body(d)) if d else []
        node.ends.append(Endpoint(methods or (ANY,), path, name or s.raw(*view), s, at, guards, self.reads(d) if d else [], text, blind="" if d else "the handler was not found in the tree",
                                  body=(d.src, d.a, d.b) if d else None))

    def view(self, f: PyFile, node: Node, d: Def, path, text: str, at: int) -> None:
        file = self.file(d.src.name)
        for n, m in d.members().items():
            if n in _VERBS:
                node.ends.append(Endpoint(_VERBS[n], path, f"{d.name}.{n}", f.src, at, self.decorator_guards(file, m.decos) + self.judge.handler(self.body(m)), self.reads(m), text, f"{d.src.name}:{d.name}",
                                          body=(m.src, m.a, m.b)))

    def reads(self, d: Def) -> list:
        """``request.query["x"]``, ``(await request.json())["x"]`` and ``data.get("x")`` of both frameworks."""
        s, out, held = d.src, {}, {}
        for i in range(d.a, min(d.b, d.a + 4000)):
            x = s.t[i]
            if x in ("json", "post") and s.t[i - 1] == "." and s.t[i - 2].endswith("request") and s.t[i + 1] == "(":
                first = s.before(i)[1]
                first -= s.t[first - 1] == "await"
                if s.t[first - 1] == "=" and s.k[first - 2] == "i":
                    held[s.t[first - 2]] = "body"
            where = {"query": "query", "rel_url": "query"}.get(x) if s.t[i - 1] == "." else held.get(x) if s.t[i - 1] != "." else None
            if where:
                if s.t[i + 1] == "[" and s.k[i + 2] == "s":
                    out[where, s.t[i + 2]] = 1
                elif s.t[i + 2] == "get" and s.k[i + 4] == "s":
                    out[where, s.t[i + 4]] = 1
            elif x in ("get_argument", "get_arguments", "get_query_argument", "get_body_argument") and s.k[i + 2] == "s":
                out["body" if x == "get_body_argument" or d.name in ("post", "put", "patch") and "query" not in x else "query", s.t[i + 2]] = 1
        return [{"name": n, "in": w, "type": "string", "required": False} for w, n in list(out)[:60]]

    def aiohttp(self, f: PyFile) -> None:
        s, t = f.src, f.src.t
        for d in [*f.functions, *(c for c in f.defs.values() if c.is_class)]:
            for name, paren, at in d.decos:          # @routes.get("/x")
                owner, _, verb = name.rpartition(".")
                node = self.node(f, owner, at) if owner and paren >= 0 and (verb in _VERBS or verb in ("route", "view")) else None
                rows = s.plain_args(paren) if node else []
                if len(rows) < 1 + (verb == "route"):
                    continue
                rng = rows[verb == "route"]
                if d.is_class:
                    self.view(f, node, d, self.tree.string(s, *rng), s.raw(*rng), at)
                    continue
                methods = self.word(s, *rows[0]) if verb == "route" else _VERBS.get(verb, (ANY,))
                guards = self.decorator_guards(f, [x for x in d.decos if x[2] > at]) + self.judge.handler(self.body(d))
                node.ends.append(Endpoint(methods, self.tree.string(s, *rng), d.name, s, at, guards, self.reads(d), s.raw(*rng), body=(s, d.a, d.b)))
        for i in range(1, s.n):
            if s.k[i] != "i" or t[i + 1] != "(" or t[i - 1] != ".":
                if s.k[i] == "i" and t[i + 1] == "(" and t[i - 1] not in ("def", "class", "@"):
                    self.handed(f, i)
                continue
            owner = s.before(i - 2)[0]
            rows = s.plain_args(i + 1)
            if t[i] in _ADDS:
                node = self.node(f, owner.removesuffix(".router"), i)
                need = 3 if t[i] == "add_route" else 2
                if node is None or len(rows) < need or t[i] == "add_static":
                    continue
                self.add(f, node, self.word(s, *rows[0]) if need == 3 else _ADDS[t[i]] if t[i] != "add_view" else (), rows[need - 2], rows[need - 1], i)
            elif t[i] == "add_routes" and rows:
                node = self.node(f, owner.removesuffix(".router"), i)
                if node is None:
                    continue
                a = rows[0][0]
                table = self.node(f, s.dotted(a)[0], i) if s.k[a] == "i" else None
                if table:
                    node.mount(i, table)
                    continue
                for x, y in s.args(a) if t[a] == "[" else ():
                    name, j = s.dotted(x)
                    args = s.plain_args(j) if t[j] == "(" else []
                    verb = name.rpartition(".")[2]
                    if verb == "route" and len(args) > 2:
                        self.add(f, node, self.word(s, *args[0]), args[1], args[2], x)
                    elif (verb in _VERBS or verb == "view") and len(args) > 1:
                        self.add(f, node, _VERBS.get(verb, ()), args[0], args[1], x)
                if t[a] != "[":
                    self.res.skip("aiohttp", s, i, s.raw(i, s.end(i + 1) + 1), "the route table was not found in the tree")
            elif t[i] == "add_subapp" and len(rows) > 1:
                node, child = self.node(f, owner, i), self.node(f, s.dotted(rows[1][0])[0], i)
                if node and child:
                    node.mount(i, child, self.tree.string(s, *rows[0]))
                elif node:
                    self.res.skip("aiohttp", s, i, s.raw(i, s.end(i + 1) + 1), "the sub-application was not found in the tree")
            elif t[i] == "append" and owner.endswith(".middlewares") and rows:
                node = self.node(f, owner.removesuffix(".middlewares"), i)
                if node:
                    name = s.dotted(rows[0][0])[0]
                    node.use(0, [guard(self.res, name, "app", name, self.verdict(f, name))], "all")
            else:
                self.handed(f, i)

    def handed(self, f: PyFile, i: int) -> None:
        """``setup_routes(app)``."""
        s = f.src
        for n, (a, b) in enumerate(s.args(i + 1)[:6]):
            node = self.node(f, s.t[a], i) if b - a == 1 and s.k[a] == "i" else None
            d = self.definition(f, s.before(i)[0]) if node else None
            if d and not d.is_class and n < len(d.params()):
                child = self.param_node(self.file(d.src.name), d, n)
                if child:
                    node.mount(i, child)

    @staticmethod
    def word(s, a: int, b: int) -> tuple:
        return (s.t[a].upper(),) if s.k[a] == "s" and s.t[a].upper() in METHODS else (ANY,)

    # ── Tornado ──────────────────────────────────────────────────────────────

    def tornado(self, f: PyFile, node: Node) -> None:
        """Handler rows ``(r"/x/(\\d+)", Handler)`` and ``url(r"/x", Handler)`` wherever they are written."""
        s, t = f.src, f.src.t
        for i in range(s.n):
            rows = s.args(i) if t[i] == "(" and (t[i - 1] in ("[", ",", "(") or t[i - 1] in ("url", "URLSpec", "Rule")) else []
            if not 2 <= len(rows) <= 4 or s.k[rows[1][0]] != "i" or s.k[rows[0][0]] not in "sd":
                continue
            d = self.definition(f, s.dotted(rows[1][0])[0])
            if d is None or not d.is_class or not self.handles(d):
                if d is None and t[s.up[i] if s.up[i] >= 0 else i] == "[" and t[rows[0][0]].startswith("/") and t[rows[1][0]].endswith("Handler"):
                    self.res.skip("tornado", s, i, s.raw(i, s.end(i) + 1), "the handler class was not found in the tree")
                continue
            raw = self.tree.string(s, *rows[0])
            path = regex_path(raw) if raw is not None else None
            chain = self.parents(d)
            shared = [g for c in chain for n in ("prepare",) if n in c.members() for g in self.prepared(c.members()[n])][:3]
            done: set = set()
            for c in chain:
                for n, m in c.members().items():
                    if n in _VERBS and n not in done:
                        done.add(n)
                        guards = shared + self.decorator_guards(self.file(c.src.name), m.decos) + self.judge.handler(self.body(m))
                        node.ends.append(Endpoint(_VERBS[n], path, f"{d.name}.{n}", s, i, guards, self.reads(m), s.raw(*rows[0]), f"{d.src.name}:{d.name}", body=(m.src, m.a, m.b)))

    def prepared(self, m: Def) -> list:
        g = guard(self.res, "prepare()", "class", "prepare", self.judge.judge(Body(m.src, m.a, m.b, ("self",), "hook", self.file(m.src.name), "prepare")))
        return [g] if g.kind != "other" else []

    def parents(self, d: Def) -> list:
        out, todo = [], [d]
        while todo and len(out) < 12:
            c = todo.pop(0)
            if c not in out:
                out.append(c)
                todo += [u for u in (self.definition(self.file(c.src.name), b) for b in c.bases) if u and u.is_class]
        return out

    def handles(self, d: Def) -> bool:
        return any(b.rpartition(".")[2] in ("RequestHandler", "WebSocketHandler") for c in self.parents(d) for b in c.bases)


def extract(tree, res: Result) -> list:
    web = Web(tree, res)
    names = [s.name for s in tree.find("py", r"(?m)^\s{0,20}(?:from|import) aiohttp\b")]
    for name in names:
        web.file(name)
    for name in names:
        web.aiohttp(web.files[name]) if web.files[name] else None
    last = None
    for s in tree.find("py", r"(?m)^\s{0,20}(?:from|import) tornado\b"):
        last = last or Node("tornado", s, 0, "application", root=True, style="angle", raw=True)
        f = web.file(s.name)
        if f:
            web.tornado(f, last)
    return [n for n in [*web.nodes, last] if n and (n.ends or n.mounts)]
