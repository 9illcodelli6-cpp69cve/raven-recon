"""Go: net/http (with 1.22 patterns), gin, echo, chi, gorilla/mux and fiber."""
from __future__ import annotations

import posixpath
import re

from .behaviour import Body, Judge, guard
from .model import ANY, METHODS, Endpoint, Guard, Node, Result, Scopes, kind_of

_LIBS = (("github.com/gin-gonic/gin", "gin"), ("github.com/labstack/echo", "echo"), ("github.com/go-chi/chi", "chi"), ("github.com/gorilla/mux", "gorilla"),
         ("net/http", "net/http"), ("github.com/gofiber/fiber", "fiber"))
_MAKE = {"gin": ("Default", "New"), "echo": ("New",), "chi": ("NewRouter", "NewMux"), "gorilla": ("NewRouter",), "net/http": ("NewServeMux",), "fiber": ("New",)}
_TYPE = {"gin": ("Engine", "RouterGroup", "IRouter", "IRoutes"), "echo": ("Echo", "Group"), "chi": ("Router", "Mux"), "gorilla": ("Router",), "net/http": ("ServeMux",),
         "fiber": ("App", "Router", "Group")}
_UPPER = {m: (m,) for m in METHODS} | {"Any": (ANY,)}
_TITLE = {m.capitalize(): (m,) for m in METHODS} | {"All": (ANY,)}
_CALLS = frozenset((*_UPPER, *_TITLE, "Handle", "HandleFunc", "Method", "MethodFunc", "Match", "Add", "Group", "Use", "Pre", "Route", "Mount", "With", "PathPrefix", "Path",
                    "Subrouter", "Methods", "StrictSlash", "Handler", "HandlerFunc", "Name", "Queries", "Headers", "Host", "Schemes", "NewRoute", "UseEncodedPath", "SkipClean"))
LATE = 1 << 60                      # registered from another file: after everything the router's own file does
_WRAP = frozenset(("http.HandlerFunc", "http.StripPrefix", "http.TimeoutHandler", "gin.WrapF", "gin.WrapH", "echo.WrapHandler", "http.MaxBytesHandler"))
_READS = {"Query": "query", "DefaultQuery": "query", "GetQuery": "query", "QueryParam": "query", "PostForm": "body", "DefaultPostForm": "body", "FormValue": "body",
          "GetHeader": "header", "FormFile": "body", "PostFormValue": "body"}


class Func:
    def __init__(self, file, name: str, recv: str, paren: int, a: int, b: int):
        self.file, self.name, self.recv, self.paren, self.a, self.b = file, name, recv, paren, a, b
        self.nodes: dict = {}                       # parameter index -> Node
        self.wraps: dict = {}                       # parameter index -> guards put around the router it receives

    @property
    def params(self) -> tuple:
        s = self.file.src
        return tuple(s.t[a] for a, _ in s.args(self.paren))


class GoFile(Scopes):
    def __init__(self, src):
        super().__init__()
        self.src, self.folder = src, posixpath.dirname(src.name)
        self.imports: dict = {}                     # local name -> import path
        self.libs: dict = {}                        # local name -> framework
        self.funcs: list = []
        self.literals: dict = {}                    # "func" token -> Func
        self.receivers: dict = {}                   # receiver variable -> its type, "" when several types use the name
        t, k = src.t, src.k
        i = 0
        while i < src.n:
            if t[i] == "import" and src.first[i]:
                end = src.end(i + 1) if t[i + 1] == "(" else i + 2 + (k[i + 1] != "s")
                for j in range(i + 1, min(end, src.n)):
                    if k[j] == "s":
                        parts = [p for p in t[j].split("/") if not re.fullmatch(r"v\d+", p)]
                        name = t[j - 1] if k[j - 1] == "i" and t[j - 1] != "import" and not (src.first[j]) else (parts[-1] if parts else "").partition(".")[0]
                        self.imports[name] = t[j]
                        for path, fw in _LIBS:
                            if t[j] == path or t[j].startswith(path + "/v"):
                                self.libs[name] = fw
                i = max(end, i + 1)
                continue
            if t[i] == "func" and k[i] == "i":
                self._func(i)
            i += 1

    def _func(self, i: int) -> None:
        s = self.src
        t = s.t
        j, recv, name = i + 1, "", ""
        if s.first[i] and t[j] == "(" and s.k[s.end(j) + 1] == "i":
            recv, mine = t[s.end(j) - 1], t[j + 1]
            self.receivers[mine] = recv if self.receivers.get(mine, recv) == recv else ""
            j = s.end(j) + 1
        if s.k[j] == "i":
            name, j = t[j], j + 1
            j = s.end(j) + 1 if t[j] == "[" else j
        if t[j] != "(":
            return
        brace = s.end(j) + 1
        stop = brace + 40
        while brace < stop and t[brace] not in ("{", "") and not (s.first[brace] and name):
            brace = s.m[brace] + 1 if t[brace] in "([" and s.m[brace] > brace else brace + 1 if t[brace] != "{" else brace
            if t[brace] == "{" and t[brace - 1] in ("interface", "struct"):
                brace = s.end(brace) + 1
        if t[brace] != "{":
            return
        fn = Func(self, name, recv, j, brace + 1, s.end(brace))
        if name:
            self.funcs.append(fn)
        else:
            self.literals[i] = fn


class Go:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.files: list = []
        self.nodes: list = []
        self.funcs: dict = {}                       # (folder, name) -> Func; methods as well
        self.methods: dict = {}                     # method name -> [Func]
        self.fields: dict = {}                      # (folder, field name) -> Node
        self.folders: dict = {}
        self.default = None                         # http.DefaultServeMux
        self.embeds: dict = {}                      # (folder, struct name) -> framework of the router type it embeds
        self.helpers: dict = {}                     # id of a Func -> (Func, registrations whose path is its parameter)
        self.env: dict = {}                         # while a helper is replayed: parameter -> (file, range) at the call
        self.site = None
        self.passes: list = []                      # (router, the parameter that receives it)
        self.judge = Judge(self.resolve)

    def body(self, fn: Func) -> Body:
        mode = "gin" if "gin" in fn.file.libs.values() and re.search(r"\bgin\.Context\b", fn.file.src.raw(fn.paren, min(fn.b, fn.a + 60), 400)) else "next"
        return Body(fn.file.src, fn.a, fn.b, fn.params, mode, fn.file, fn.name)

    def resolve(self, body: Body, i: int, first: int):
        fn = self.function(body.ref, body.src.before(i)[0]) if body.ref else None
        return self.body(fn) if fn else None

    def new(self, fw: str, src, at: int, label: str, root: bool = False, prefix="") -> Node:
        node = Node(fw, src, at, label, root=root, prefix=prefix, style="colon" if fw in ("gin", "echo", "fiber") else "brace")
        self.nodes.append(node)
        return node

    def lib_at(self, f: GoFile, i: int, names: dict) -> str:
        """Framework when tokens at ``i`` read ``pkg.Name`` with Name in ``names``."""
        s = f.src
        fw = f.libs.get(s.t[i]) if s.k[i] == "i" and s.t[i + 1] == "." and s.t[i - 1] != "." else None
        if fw and s.t[i + 2] in names[fw]:
            return fw
        if names is _TYPE and s.k[i] == "i" and self.embeds:
            if s.t[i - 1] != ".":
                return self.embeds.get((f.folder, s.t[i]), "") if s.t[i + 1] != "." else self.embeds.get((self.package(f.imports.get(s.t[i], "")), s.t[i + 2]), "")
        return ""

    def structs(self, f: GoFile) -> None:
        """``type apiMux struct { *http.ServeMux }``: a router under a name of the project's own."""
        s = f.src
        for i in range(s.n):
            if s.t[i] == "struct" and s.t[i + 1] == "{" and s.k[i - 1] == "i" and s.t[i - 2] in ("type", "(", "}") or s.t[i] == "struct" and s.t[i + 1] == "{" and s.first[i - 1]:
                for j in range(i + 2, min(s.end(i + 1), i + 200)):
                    if s.first[j] and (fw := self.lib_at(f, j + (s.t[j] == "*"), _TYPE)):
                        self.embeds[f.folder, s.t[i - 1]] = fw

    # ── declarations ─────────────────────────────────────────────────────────

    def declare(self, f: GoFile) -> None:
        s = f.src
        t = s.t
        for fn in f.funcs:
            if fn.recv:
                self.methods.setdefault(fn.name, []).append(fn)
            else:
                self.funcs.setdefault((f.folder, fn.name), fn)
        for fn in [*f.funcs, *f.literals.values()]:
            rows = s.args(fn.paren)
            for n, (a, b) in enumerate(rows):
                at = next((x for x in range(a, b) if self.lib_at(f, x, _TYPE)), -1)
                if at < 0:
                    continue
                fw = self.lib_at(f, at, _TYPE)
                names = [t[a]]
                back = n - 1                         # func(a, b *gin.RouterGroup)
                while back >= 0 and rows[back][1] - rows[back][0] == 1:
                    names.append(t[rows[back][0]])
                    back -= 1
                for shift, name in enumerate(names):
                    node = self.new(fw, s, fn.a, fn.name or "func")
                    fn.nodes[n - shift] = node
                    f.bind(name, fn.a, fn.b, node)
        for i in range(s.n):
            fw = self.lib_at(f, i, _MAKE)
            if not fw or t[i + 3] != "(":
                continue
            name, start = self._target(f, i)
            node = self.new(fw, s, i, name or t[i], True)
            f.literals[("made", i)] = f.literals[("closed", s.end(i + 3))] = node
            self._assign(f, name, start, i, node)

    def _target(self, f: GoFile, i: int) -> tuple:
        """Name a value at ``i`` is assigned to, as ``x := value``, ``s.x = value`` or ``x: value``."""
        s = f.src
        j = i - 1
        if s.t[j] in ("=", ":=", ":") and s.k[j] == "p":
            return s.before(j - 1)
        return "", i

    def _assign(self, f: GoFile, name: str, start: int, i: int, node: Node) -> None:
        s = f.src
        if not name:
            return
        if "." in name or s.t[i - 1] == ":":
            self.fields[f.folder, name.rpartition(".")[2]] = node
        if s.t[i - 1] != ":":
            brace = s.block_of(i)
            f.bind(name, *((brace, s.end(brace)) if brace >= 0 else (0, s.n)), node)

    # ── values ───────────────────────────────────────────────────────────────

    def lookup(self, f: GoFile, name: str, at: int):
        node = f.bound(name, at)
        if node or not name:
            return node
        if "." in name:
            return self.fields.get((f.folder, name.rpartition(".")[2]))
        return next((g.bound(name, 0) for g in self.folders.get(f.folder, ())[:200] if g is not f and g.rows.get(name) and g.bound(name, 0)), None)

    def function(self, f: GoFile, name: str):
        """Func a call refers to: same package, an imported package, or the only method of that name."""
        head, _, last = name.rpartition(".")
        if not head:
            return self.funcs.get((f.folder, last))
        if head in f.imports:
            return self.funcs.get((self.package(f.imports[head]), last))
        rows = self.methods.get(last, [])
        if len(rows) == 1:
            return rows[0]
        made, package = self._type_of(f, head)
        folder = self.package(f.imports.get(package, "")) if package else f.folder
        near = [r for r in rows if r.file.folder == folder]
        rows = near if len(near) == 1 else [r for r in near or rows if r.recv == made]
        return rows[0] if len(rows) == 1 else None

    def package(self, path: str):
        """Folder of an import path: the one sharing its longest tail."""
        if ("go package", path) not in self.tree.cache:
            parts = path.split("/")
            tails = ["/".join(parts[n:]) for n in range(len(parts))] if path else []
            self.tree.cache["go package", path] = next((d for tail in tails for d in self.folders if d == tail or d.endswith("/" + tail)), None)
        return self.tree.cache["go package", path]

    def _type_of(self, f: GoFile, name: str) -> tuple:
        """``(receiver type, package name)`` from ``h := users.NewHandler(..)`` or ``h := &Handler{}``."""
        s = f.src
        rows = self.tree.cache.get(("go", s.name))
        if rows is None:
            rows = self.tree.cache["go", s.name] = {}
            for i in range(s.n):
                if s.t[i] in (":=", "=") and s.k[i - 1] == "i":
                    call, j = s.dotted(i + 1 + (s.t[i + 1] == "&"))
                    if call and s.t[j] in ("(", "{"):
                        rows.setdefault(s.t[i - 1], (call.rpartition(".")[2].removeprefix("New" if s.t[j] == "(" else ""), call.rpartition(".")[0]))
        return rows.get(name) or (f.receivers.get(name, ""), "")

    def value(self, f: GoFile, a: int, b: int, depth: int = 0):
        """Router an expression stands for, as ``(Node, prefix cut off by StripPrefix or None)``."""
        s = f.src
        if depth > 5 or a >= b:
            return None, None
        if ("made", a) in f.literals:
            return f.literals["made", a], None
        name, j = s.dotted(a)
        if not name:
            return None, None
        if j >= b:
            return self.lookup(f, name, a), None
        if s.t[j] != "(" or s.end(j) != b - 1:
            return None, None
        args = s.args(j)
        if name.endswith(".StripPrefix") and len(args) == 2:
            return self.value(f, *args[1], depth + 1)[0], self.tree.string(s, *args[0])
        fn = self.function(f, name)
        if fn:
            src = fn.file.src
            for i in range(fn.a, min(fn.b, fn.a + 20_000)):
                if src.t[i] == "return" and src.t[i + 1] == "&":      # return &apiMux{ServeMux: http.NewServeMux()}
                    made = next((fn.file.literals["made", x] for x in range(i + 2, min(i + 60, fn.b)) if ("made", x) in fn.file.literals), None)
                    if made:
                        return made, None
                if src.t[i] == "return" and src.k[i + 1] == "i":
                    got = self.lookup(fn.file, src.dotted(i + 1)[0], i) if src.t[src.dotted(i + 1)[1]] != "(" else None
                    if got or ("made", i + 1) in fn.file.literals:
                        return got or fn.file.literals["made", i + 1], None
        if args and kind_of(name) in ("auth", "role"):       # requireAuth(router)
            return self.value(f, *args[-1], depth + 1)
        return None, None

    def middleware(self, f: GoFile, rows: list, level: str) -> list:
        s = f.src
        out = []
        for a, b in rows:
            if a in f.literals:
                verdict = self.judge.judge(self.body(f.literals[a]))
                out.append(guard(self.res, f"inline function ({verdict.why})" if verdict.protects else "inline function", level, "inline", verdict))
                continue
            name, j = s.dotted(a)
            if not name:
                continue
            out.append(guard(self.res, s.raw(a, b, 60) if s.t[j] == "(" else name, level, name, self.verdict(f, name)))
        return out

    def verdict(self, f: GoFile, name: str):
        fn = self.function(f, name)
        return self.judge.judge(self.body(fn)) if fn else None

    def handler(self, f: GoFile, a: int, b: int) -> tuple:
        """``(name, guards, parameters, body)``; wrappers around the handler are its guards."""
        s = f.src
        if self.env and b - a == 1 and s.t[a] in self.env:
            (there, x, y), env = self.env[s.t[a]], self.env
            self.env = {}
            got = self.handler(there, x, y)
            self.env = env
            return got
        guards: list = []
        for _ in range(8):
            if a in f.literals:
                fn = f.literals[a]
                return "inline", guards + self.judge.handler(self.body(fn)), self.reads(s, fn.a, fn.b), (s, fn.a, fn.b)
            name, j = s.dotted(a)
            if not name or s.t[j] != "(" or not s.args(j):
                break
            rows = s.args(j)
            last = next((r for r in rows if self._is_handler(f, *r)), None) or next((r for r in rows if "hand" in s.raw(*r).lower()), rows[-1])
            if name not in _WRAP:
                if s.k[last[0]] != "i":
                    break
                if kind_of(name) != "other" or self._is_handler(f, *last) or self.env and s.t[last[0]] in self.env:
                    guards.append(guard(self.res, name + "()", "route", name, self.verdict(f, name)))
                else:
                    break
            a, b = last
            if self.env and b - a == 1 and s.t[a] in self.env:
                name, more, params, body = self.handler(f, a, b)
                return name, guards + more, params, body
        name, j = s.dotted(a)
        fn = self.function(f, name) if name else None
        if fn and (j >= b or s.t[j] == "("):
            return name, guards + self.judge.handler(self.body(fn)), self.reads(fn.file.src, fn.a, fn.b), (fn.file.src, fn.a, fn.b)
        return name or s.raw(a, b, 60), guards, [], None

    def _is_handler(self, f: GoFile, a: int, b: int) -> bool:
        name, j = f.src.dotted(a)
        return a in f.literals or name in _WRAP or bool(name and self.function(f, name))

    def reads(self, s, a: int, b: int) -> list:
        out: dict = {}
        for i in range(a, min(b, a + 4000)):
            if s.k[i] == "s" and s.t[i - 1] == "(" and s.t[i - 3] == ".":
                where = _READS.get(s.t[i - 2]) or ("query" if s.t[i - 2] == "Get" and s.t[i - 5:i - 3] == ["(", ")"] and s.t[i - 6] == "Query" else "")
                if where:
                    out[(where, s.t[i])] = 1
        return [{"name": n, "in": w, "type": "string", "required": False} for w, n in list(out)[:60]]

    # ── calls ────────────────────────────────────────────────────────────────

    def calls(self, f: GoFile) -> None:
        s = f.src
        t, k = s.t, s.k
        chain: dict = {}
        for i in range(1, s.n):
            if k[i] != "i":
                continue
            if t[i - 1] == "." and t[i + 1] == "(" and t[i] in _CALLS:
                if t[i - 2] == ")":
                    got = chain.get(i - 2) or f.literals.get(("closed", i - 2))
                else:
                    name, _ = s.before(i - 2)
                    got = self.lookup(f, name, i)
                    if got is None and f.libs.get(name) == "net/http" and t[i] in ("Handle", "HandleFunc"):
                        got = self.default = self.default or self.new("net/http", s, i, "http.DefaultServeMux", True)
                if got is not None and not self._template(f, t[i], i, got):
                    self._call(f, t[i], i, got, chain)
            elif t[i - 1] in ("(", ",") and t[i + 1] in (")", ",", ".") and s.up[i] >= 0 and t[s.up[i]] == "(" and k[s.up[i] - 1] == "i":
                self._passed(f, i, chain)
            elif t[i - 1] in ("=", ":=", ":") and t[i + 1] not in ("(", "."):       # an alias, or Server{router: r}
                node = f.bound(t[i], i)
                if node:
                    self._assign(f, *self._target(f, i), i, node)

    def text(self, f: GoFile, a: int, b: int):
        """A constant string, with the parameters of a replayed helper filled in."""
        s = f.src
        if not self.env or not any(s.t[x] in self.env for x in range(a, b)):
            return self.tree.string(s, a, b)
        out = []
        for x, y in s.split(a, b, "+"):
            there, p, q = self.env[s.t[x]] if y - x == 1 and s.t[x] in self.env else (f, x, y)
            out.append(self.tree.string(there.src, p, q))
        return None if None in out else "".join(out)

    def _template(self, f: GoFile, x: str, i: int, got) -> bool:
        """``func (s *S) handle(mux, pattern, h) { mux.HandleFunc(pattern, h) }``: registered where it is called."""
        s = f.src
        if isinstance(got, tuple) or x in ("Use", "Pre", "Methods", "With", "Group", "Route", "Mount", "PathPrefix"):
            return False
        args = s.args(i + 1)
        rng = args[1:2] if x in ("Method", "MethodFunc", "Add", "Match") or x == "Handle" and got.fw == "gin" else args[:1]
        fn = next((g for g in f.funcs if g.a <= i < g.b), None)
        if not rng or len(args) < 2 or fn is None:
            return False
        names = set(fn.params)
        if not any(s.k[y] == "i" and s.t[y] in names and s.t[y - 1] != "." for y in range(*rng[0])):
            return False
        self.helpers.setdefault(id(fn), (fn, []))[1].append((f, x, i, got, s.raw(*rng[0])))
        self.res.replayed.add((s.name, s.line(i)))
        return True

    def replay(self) -> None:
        """Every call of a registration helper as the registration it makes."""
        names = {fn.name for fn, _ in self.helpers.values()}
        used: set = set()
        for f in [*self.files, *self.more(names)] if names else ():
            s = f.src
            for i in range(1, s.n):
                if s.t[i] not in names or s.t[i + 1] != "(" or s.k[i] != "i" or s.t[i - 1] == "func":
                    continue
                name, first = s.before(i)
                fn = self.function(f, name)
                if fn is None or id(fn) not in self.helpers:
                    continue
                rows = s.args(i + 1)
                params = fn.params
                if len(rows) != len(params) or fn.file is f and fn.a <= i < fn.b:
                    continue
                used.add(id(fn))
                env = {p: (f, *row) for p, row in zip(params, rows)}
                marks = [Guard(s.raw(*row, 60), "route", kind_of(s.raw(*row, 60)), "name", f"given to {name}() at the registration") for row in rows if s.k[row[0]] == "i" and self.policy(f, *row)]
                for there, x, at, node, _ in self.helpers[id(fn)][1]:
                    index = next((n for n, v in fn.nodes.items() if v is node), None)
                    if index is not None:
                        node = self.value(f, *rows[index])[0]
                    if node is None:
                        self.res.skip("go", s, i, s.raw(first, s.end(i + 1) + 1), "the router given to the helper was not found")
                        continue
                    self.env, self.site = env, (s, i, marks)
                    self._call(there, x, at, node, {})
                    self.env, self.site = {}, None
        for key, (fn, rows) in self.helpers.items():
            if key not in used:
                for there, x, at, node, text in rows:
                    self.res.skip(node.fw, there.src, at, text, f"the path is a parameter of {fn.name}(), and no call of it was found")

    def policy(self, f: GoFile, a: int, b: int) -> bool:
        """An argument such as ``perm.Admin`` that says who may call the route."""
        name, j = f.src.dotted(a)
        return j == b and "." in name and self.function(f, name) is None and kind_of(name) in ("auth", "role", "public")

    def more(self, names: set) -> list:
        """Files that only call the helpers and import no framework."""
        have = {f.src.name for f in self.files}
        folders = {fn.file.folder for fn, _ in self.helpers.values()}
        out = []
        for s in self.tree.find("go", r"\b(?:" + "|".join(map(re.escape, sorted(names))) + r")\("):
            if s.name not in have and len(out) < 500:
                f = GoFile(s)
                if f.folder in folders or any(self.package(p) in folders for p in f.imports.values()):
                    self.folders.setdefault(f.folder, []).append(f)
                    self.declare(f)
                    self.returned(f)
                    out.append(f)
        return out

    def _around(self, f: GoFile, i: int) -> list:
        """Guards of the wrappers around a router: ``cors(requireAuth(mux))``."""
        s, out = f.src, []
        j = s.up[i]
        while j >= 0 and s.t[j] == "(" and s.k[j - 1] == "i" and len(out) < 8:
            name, first = s.before(j - 1)
            fn = self.function(f, name)
            if fn and not any(fn.file.src.t[x] in ("Handler", "HandlerFunc") for x in range(fn.file.src.end(fn.paren) + 1, fn.a - 1)) or s.t[first - 1] not in ("(", ",", "=", ":=", ":", "return"):
                break
            if name.rpartition(".")[2] in _CALLS or name in _WRAP or s.t[first - 1] == "func" or name.startswith("http."):
                break
            g = guard(self.res, name + "()", "app", name, self.verdict(f, name))
            out += [g] if g.kind != "other" else []
            j = s.up[j]
        return out[::-1]

    def _passed(self, f: GoFile, i: int, chain: dict) -> None:
        s = f.src
        paren = s.up[i]
        near = self.lookup(f, s.t[i], i) if s.t[i + 1] in (")", ",") else None
        if near is not None:
            around = self._around(f, i)
            if around:
                near.use(0, around, "all")
        callee, first = s.before(paren - 1)
        if callee.rpartition(".")[2] in _CALLS or s.t[first - 1] == "func":
            return
        name, j = s.dotted(i)
        index, (a, b) = next(((n, r) for n, r in enumerate(s.args(paren)) if r[0] <= i < r[1]), (0, (0, 0)))
        fn = self.function(f, callee)
        if not fn or index not in fn.nodes or a != i:
            return
        if j == b:
            node = self.lookup(f, name, i)
            if node:
                node.mount(i, fn.nodes[index])
                self.passes.append((node, fn.nodes[index]))
        elif s.t[j] == "(" and name.endswith((".Group", ".Subrouter")):      # Register(r.Group("/x"))
            base = self.lookup(f, name.rpartition(".")[0], i)
            args = s.args(j)
            if base and args:
                base.mount(i, fn.nodes[index], self.tree.string(s, *args[0]), self.middleware(f, args[1:], "router"))

    def _call(self, f: GoFile, x: str, i: int, got, chain: dict) -> None:
        s = f.src
        paren = i + 1
        args, close = s.args(paren), s.end(paren)
        if isinstance(got, tuple):
            kind, node, data = got
            if kind == "ends" and x == "Methods":
                names = tuple(dict.fromkeys(m for a, b in args for m in self._method(f, a, b)))
                for e in data:
                    e.methods = names or e.methods
            elif kind == "path":
                prefix, guards = data
                if x == "Subrouter":
                    child = self.new(node.fw, s, i, self._left(f, i) or "subrouter")
                    node.mount(i, child, prefix)
                    self._assign(f, *self._left_at(f, i), child)
                    chain[close] = child
                    return
                if x in ("HandlerFunc", "Handler") and args:
                    self._end(f, node, guards[0] or (ANY,), prefix, s.raw(*args[0], 60), args[:1], [], i)
                elif x == "Methods":
                    guards[0] = tuple(dict.fromkeys(m for a, b in args for m in self._method(f, a, b)))
            chain[close] = got
            return
        node, fw = got, got.fw
        chain[close] = node
        level = "app" if node.root else "router"
        if x in ("Use", "Pre"):
            prefix = ""
            if fw == "fiber" and args and s.k[args[0][0]] == "s":
                prefix, args = s.t[args[0][0]], args[1:]
            node.use(0 if fw in ("chi", "gorilla") or fw == "echo" and node.root else i, self.middleware(f, args, level), "after", prefix)
        elif x == "With" and fw == "chi":
            child = self.new(fw, s, i, node.label)
            node.mount(i, child, "", self.middleware(f, args, "route"))
            chain[close] = child
            self._assign(f, *self._left_at(f, i), child)
        elif x in ("Group", "Route") and args:
            inline = f.literals.get(args[-1][0])
            prefix = self.text(f, *args[0]) if args[0][0] not in f.literals else ""
            mws = args[1:-1] if inline else args[1:]
            child = inline.nodes.get(0) if inline else None
            if child is None:
                if inline:
                    return
                child = self.new(fw, s, i, self._left(f, i) or "group")
                self._assign(f, *self._left_at(f, i), child)
            node.mount(i, child, prefix, self.middleware(f, mws, "router"))
            chain[close] = child
        elif x == "Mount" and len(args) == 2:
            child, _ = self.value(f, *args[1])
            if child:
                node.mount(i, child, self.text(f, *args[0]), self._wraps(f, *args[1]))
            else:
                self.res.skip(fw, s, i, s.raw(i, close + 1), "the mounted router was not found in the tree")
        elif x in ("PathPrefix", "Path") and fw == "gorilla" and args:
            chain[close] = ("path", node, (self.text(f, *args[0]), [None]))
        elif x in ("StrictSlash", "UseEncodedPath", "SkipClean", "NewRoute", "Host", "Schemes", "Headers", "Queries", "Name") and fw == "gorilla":
            pass
        elif x in ("Method", "MethodFunc", "Add") or x == "Handle" and fw in ("gin",):
            if len(args) >= 3:
                self._end(f, node, self._method(f, *args[0]) or (ANY,), self.text(f, *args[1]), s.raw(*args[1]), *self._split(fw, args[2:]), i, chain)
        elif x == "Match" and len(args) >= 3:
            a, b = args[0]
            names = tuple(dict.fromkeys(m for y in range(a, b) if s.k[y] == "s" or s.t[y].startswith("Method") for m in self._method(f, y, y + 1)))
            self._end(f, node, names or (ANY,), self.text(f, *args[1]), s.raw(*args[1]), *self._split(fw, args[2:]), i, chain)
        elif x in ("Handle", "HandleFunc") and len(args) == 2:
            child, cut = self.value(f, *args[1])
            path = self.text(f, *args[0])
            if child:
                node.mount(i, child, cut or "", self._wraps(f, *args[1]))
                return
            methods = (ANY,)
            if path and fw == "net/http":
                m = re.match(r"(?:([A-Z]+)[ \t]+)?[^/\s]*(/.*)$", path)
                if not m:
                    return
                methods, path = ((m[1],) if m[1] in METHODS else (ANY,)), m[2]
            self._end(f, node, methods, path, s.raw(*args[0]), args[1:], [], i, chain)
        else:
            methods = (_UPPER if fw in ("gin", "echo") else _TITLE).get(x)
            if methods and len(args) >= 2:
                self._end(f, node, methods, self.text(f, *args[0]), s.raw(*args[0]), *self._split(fw, args[1:]), i, chain)

    def _method(self, f: GoFile, a: int, b: int) -> tuple:
        s = f.src
        if self.env and b - a == 1 and s.t[a] in self.env:
            f, a, b = self.env[s.t[a]]
            s = f.src
        word = s.t[b - 1].removeprefix("Method").upper() if b > a else ""
        return (word,) if word in METHODS else ()

    def _split(self, fw: str, rows: list) -> tuple:
        """(handler, middleware) argument ranges: echo puts the handler first, the others last."""
        return (rows[:1], rows[1:]) if fw == "echo" else (rows[-1:], rows[:-1])

    def _wraps(self, f: GoFile, a: int, b: int) -> list:
        name, j = f.src.dotted(a)
        return [Guard.of(name + "()", "router")] if name and f.src.t[j] == "(" and kind_of(name) in ("auth", "role") else []

    def _end(self, f, node, methods, path, text, handler, mws, i, chain=None) -> None:
        name, guards, params, body = self.handler(f, *handler[0])
        src, at, marks = self.site or (f.src, i, [])
        text = src.raw(at, src.end(at + 1) + 1) if self.site else text
        i = at if src is node.src else i if f.src is node.src else LATE
        end = Endpoint(methods, path, name, src, at, marks + self.middleware(f, mws, "route") + guards, params, text, order=i, body=body)
        node.ends.append(end)
        if chain is not None and node.fw == "gorilla":
            chain[f.src.end(i + 1)] = ("ends", node, [end])

    def _left_at(self, f: GoFile, i: int) -> tuple:
        """``(name, first token of it, token after the "=")`` of the assignment the call chain at ``i`` belongs to."""
        s = f.src
        j = i
        while j > 0 and j > i - 80 and s.t[j] not in ("=", ":=", ";", "{", "}"):
            if s.first[j] and s.t[j - 1] not in (".", ",", "("):
                break
            j = s.m[j] - 1 if 0 <= s.m[j] < j else j - 1
        if s.t[j] not in ("=", ":="):
            j = next((y for y in range(j, i) if s.t[y] in ("=", ":=") and s.up[y] == s.up[i]), -1)
        if j <= 0:
            return "", i, i
        name, first = s.before(j - 1)
        return name, first, j + 1

    def _left(self, f: GoFile, i: int) -> str:
        return self._left_at(f, i)[0]

    def run(self) -> list:
        sources = list(self.tree.find("go", r"\"(?:net/http|github\.com/(?:gin-gonic/gin|labstack/echo|go-chi/chi|gorilla/mux|gofiber/fiber))"))
        self.files = [GoFile(s) for s in sources]
        for f in self.files:
            self.folders.setdefault(f.folder, []).append(f)
        for f in self.files:
            self.structs(f)
        for f in self.files:
            self.declare(f)
        for f in self.files:
            self.returned(f)
        for f in self.files:
            self.calls(f)
        self.replay()
        for node, param in self.passes[::-1]:        # what wraps the parameter wraps the router
            node.uses += [u for u in param.uses if u not in node.uses and u[0] == 0 and u[1] == "all" and not param.ends]
        for n in self.nodes:
            n.mounts = [m for m in n.mounts if m[1].ends or m[1].mounts]
        return [n for n in self.nodes if n.ends or n.mounts]

    def returned(self, f: GoFile) -> None:
        """``mux := newMux()``: a router made by a function of the project."""
        s = f.src
        for i in range(1, s.n):
            if s.t[i] in (":=", "=") and s.k[i - 1] == "i" and s.k[i + 1] == "i":
                name, j = s.dotted(i + 1)
                if s.t[j] != "(" or s.m[j] < j or f.bound(s.t[i - 1], i):
                    continue
                fn = self.function(f, name)
                head = range(fn.file.src.end(fn.paren) + 1, fn.a - 1) if fn else ()
                if any(self.lib_at(fn.file, x, _TYPE) for x in head) or any(fn.file.src.t[x] == "Handler" for x in head):
                    node = self.value(f, i + 1, s.m[j] + 1)[0]
                    if node:
                        self._assign(f, s.before(i - 1)[0], i - 1, i + 1, node)


def extract(tree, res: Result) -> list:
    return Go(tree, res).run()
