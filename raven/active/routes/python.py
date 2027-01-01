"""Flask (blueprints, MethodView, Flask-RESTful) and FastAPI (routers, dependencies)."""
from __future__ import annotations

import posixpath
import re
from bisect import bisect_right

from ...analyzers.base import clip
from .behaviour import Body, Judge, guard
from .model import METHODS, Endpoint, Guard, Node, Result, Scopes, kind_of

_ASSIGNED = re.compile(r"^(\w{1,100})[ \t]*(?::[^=\n]{1,100})?=", re.M)
_VERBS = {m.lower(): (m,) for m in METHODS}
_MAKERS = {"Flask": ("flask", True), "Blueprint": ("flask", False), "APIBlueprint": ("flask", False), "FastAPI": ("fastapi", True), "APIRouter": ("fastapi", False),
           "Api": ("restful", False), "Namespace": ("restful", False), "APIFlask": ("flask", True), "Quart": ("flask", True)}
_PARAMS = {"app": "", "api": "", "bp": "flask", "blueprint": "flask", "router": "fastapi"}
# The method of a class that decides, per use: a permission class, a view's base class, a middleware.
_METHODS_OF = {"bool": ("has_permission", "has_object_permission"), "mixin": ("test_func", "dispatch"), "middleware": ("process_request", "process_view", "__call__")}
_WHERE = {"Path": "path", "Query": "query", "Body": "body", "Header": "header", "Form": "body", "Cookie": "cookie", "File": "body"}
_SIMPLE = {"int": "integer", "float": "number", "bool": "boolean", "str": "string", "UUID": "uuid", "date": "date", "datetime": "string", "Decimal": "number"}


class Def:
    """A function or class: header, decorators and body range."""

    def __init__(self, src, at: int, decos: list):
        t = src.t
        self.src, self.at, self.decos, self.name, self.is_class = src, at, decos, t[at + 1], t[at] == "class"
        j = at + 2
        self.paren = j if t[j] == "(" else -1
        self.first = decos[0][2] if decos else at
        while j < src.n and t[j] != ":":
            j = src.m[j] + 1 if src.m[j] > j else j + 1
        self.a = j + 1
        col, line = src.col(at - (t[at - 1] == "async")), src.line(j)
        j += 1
        while j < src.n and not (src.first[j] and src.line(j) > line and src.col(j) <= col):
            j += 1
        self.b = j
        self.nodes: dict = {}
        self.outer = None                             # the function around this one
        self._members = self._params = None

    def params(self) -> list:
        """``(name, annotation range or None, default range or None)``."""
        if self._params is not None:
            return self._params
        out = self._params = []
        for a, b in self.src.args(self.paren)[:80] if self.paren >= 0 else ():
            t, m = self.src.t, self.src.m
            while t[a] == "*":
                a += 1
            j, colon, eq = a, -1, -1
            while j < b:
                if t[j] == ":" and colon < 0 and eq < 0:
                    colon = j
                elif t[j] == "=" and eq < 0:
                    eq = j
                j = m[j] + 1 if m[j] > j else j + 1
            out.append((t[a], (colon + 1, eq if eq > 0 else b) if colon > 0 else None, (eq + 1, b) if eq > 0 else None))
        return out

    def members(self) -> dict:
        """Functions directly inside a class."""
        if self._members is None:
            self._members = {d.name: d for d in definitions(self.src, self.a, self.b)}
        return self._members

    def attr(self, name: str):
        """Range of the value of a class attribute."""
        s = self.src
        for i in range(self.a, self.b):
            if s.t[i] == name and s.first[i] and s.t[i + 1] == "=" and s.up[i] == s.up[self.at]:
                return i + 2, statement_end(s, i)
        return None

    @property
    def bases(self) -> list:
        return [self.src.dotted(a)[0] for a, _ in self.src.args(self.paren)] if self.is_class and self.paren >= 0 else []


def statement_end(s, i: int) -> int:
    j = i + 1
    while j < s.n and not s.first[j] and s.t[j] != ";":
        j = s.m[j] + 1 if s.m[j] > j else j + 1
    return j


def definitions(s, a: int, b: int):
    """Functions and classes of one level, in tokens ``a`` to ``b``; those inside an ``if`` or ``try`` included."""
    i = a
    while i < b:
        if not s.first[i]:
            i += 1
            continue
        decos, j = s.decorators(i)
        j += s.t[j] == "async"
        if s.t[j] in ("def", "class") and s.k[j + 1] == "i":
            d = Def(s, j, decos)
            yield d
            i = max(d.b, j + 1)
        else:
            i = max(j, i + 1)


class PyFile(Scopes):
    def __init__(self, tree, src):
        super().__init__()
        self.tree, self.src = tree, src
        self.imports: dict = {}                     # local name -> (file or None, name or "", dotted module)
        self.defs: dict = {}
        self.functions: list = []                   # every function at any level, outer first
        for d in definitions(src, 0, src.n):
            self.defs[d.name] = d
        todo = [(d, 0, None) for d in self.defs.values()]
        while todo:
            d, depth, d.outer = todo.pop()
            if not d.is_class:
                self.functions.append(d)
            if depth < 6:
                todo += [(x, depth + 1, d if not d.is_class else d.outer) for x in (d.members().values() if d.is_class else definitions(src, d.a, d.b))]
        self.functions.sort(key=lambda d: d.a)
        self._starts = [d.a for d in self.functions]
        self.aliases: dict = {}                     # X = Annotated[..., Depends(...)] -> (first token, end)
        for i in range(src.n) if "Annotated" in src.text else ():
            if src.first[i] and src.k[i] == "i" and src.t[i + 1] == "=" and src.t[i + 2] in ("Annotated", "typing"):
                self.aliases[src.t[i]] = (i + 2, statement_end(src, i))
        for i in range(src.n):
            if src.k[i] == "i" and src.t[i] in ("import", "from") and src.first[i]:
                self._import(i)

    def enclosing(self, i: int):
        """Functions around token ``i``, inner first."""
        at = bisect_right(self._starts, i) - 1
        d = self.functions[at] if at >= 0 else None
        while d is not None:
            if i < d.b:
                yield d
            d = d.outer

    def _module(self, dots: int, dotted: str):
        here = self.src.name
        if not dots:
            return self.tree.python_module(dotted, here)
        folder = posixpath.dirname(here)
        for _ in range(dots - 1):
            folder = posixpath.dirname(folder)
        stem = posixpath.join(folder, *dotted.split(".")) if dotted else folder
        return next((n for n in (stem + ".py", posixpath.join(stem, "__init__.py")) if n in self.tree.texts), None)

    def _import(self, i: int) -> None:
        s = self.src
        t = s.t
        end = statement_end(s, i)
        if t[i] == "import":
            for a, b in s.split(i + 1, end):
                name, j = s.dotted(a)
                if name:
                    self.imports[t[b - 1] if t[j] == "as" else name] = (self._module(0, name), "", name)
            return
        j, dots = i + 1, 0
        while t[j] in (".", "..", "..."):
            dots += len(t[j])
            j += 1
        dotted = ""
        if t[j] != "import":
            dotted, j = s.dotted(j)
        if t[j] != "import":
            return
        file = self._module(dots, dotted)
        rows = s.args(j + 1) if t[j + 1] == "(" else s.split(j + 1, end)
        for a, b in rows:
            sub = self._module(dots, f"{dotted}.{t[a]}" if dotted else t[a])
            self.imports[t[b - 1]] = (sub, "", f"{dotted}.{t[a]}") if sub and not (file and self._defines(file, t[a])) else (file, t[a], dotted)

    def _defines(self, file: str, name: str) -> bool:
        """``from pkg import x``: an object of pkg/__init__.py hides the module of the same name."""
        known = self.tree.cache.get(file)
        if known is None:
            known = self.tree.cache[file] = frozenset(_ASSIGNED.findall(self.tree.texts.get(file, "")))
        return name in known


class PyProgram:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.files: dict = {}
        self.nodes: list = []
        self.judge = Judge(self.resolve)
        self.helpers: dict = {}                     # id of a Def -> (Def, registrations whose path is its parameter)
        self.env: dict = {}                         # while one is replayed: name -> (file, first token, end)
        self.site = None

    def body(self, d: Def, mode: str = "next") -> Body:
        return Body(d.src, d.a, d.b, tuple(p[0] for p in d.params()), mode, self.file(d.src.name), d.name)

    def resolve(self, body: Body, i: int, first: int):
        name, _ = body.src.before(i)
        if body.ref is None or not name:
            return None
        if name.startswith("self."):
            owner = next((c for c in body.ref.defs.values() if c.is_class and c.a <= body.a < c.b), None)
            d = self.member(owner, name[5:]) if owner else None
        else:
            d = self.definition(body.ref, name)
        return self.body(d, "falls") if d and not d.is_class else None

    def member(self, d: Def, name: str, depth: int = 0):
        """A method of a class or of its parents in the tree."""
        if name in d.members():
            return d.members()[name]
        f = self.file(d.src.name)
        for base in d.bases[:12] if depth < 8 else ():
            up = self.definition(f, base)
            got = self.member(up, name, depth + 1) if up and up.is_class and up is not d else None
            if got:
                return got
        return None

    def verdict(self, f: PyFile, name: str, mode: str = "next"):
        """What a decorator (``next``), a dependency (``falls``) or a permission class (``bool``) does; None when it is not in the tree."""
        d = self.definition(f, name) if name else None
        if d and d.is_class:
            d = next((m for n in _METHODS_OF.get(mode, ("__call__",)) for m in [self.member(d, n)] if m), None)
            mode = {"test_func": "bool", "dispatch": "next", "__call__": "falls" if mode == "falls" else "next", "process_request": "falls", "process_view": "falls"}.get(d.name, mode) if d else mode
        return self.judge.judge(self.body(d, mode)) if d else None

    def file(self, name: str):
        if not name:
            return None
        if name not in self.files:
            src = self.tree.src(name)
            self.files[name] = None
            if src and src.lang == "py":
                self.files[name] = PyFile(self.tree, src)
                self._makers(self.files[name])
        return self.files[name]

    def find(self, f: PyFile, name: str, depth: int = 0):
        """``(file, last name)`` where a dotted name is defined, following imports."""
        if f is None or depth > 12 or not name:
            return None
        head, _, rest = name.partition(".")
        if head in f.defs or f.rows.get(head):
            return f, name
        for cut in range(name.count(".") + 1, 0, -1):
            local = ".".join(name.split(".")[:cut])
            if local in f.imports:
                file, what, _ = f.imports[local]
                rest = ".".join(name.split(".")[cut:])
                target = self.file(file) if file else None
                return self.find(target, ".".join(x for x in (what, rest) if x), depth + 1) if target else None
        return (f, name) if depth else None

    def definition(self, f: PyFile, name: str):
        got = self.find(f, name)
        if not got:
            return None
        file, last = got
        head, _, member = last.partition(".")
        d = file.defs.get(head)
        return d.members().get(member) if d and member and d.is_class else d

    def node(self, f: PyFile, name: str, at: int):
        """Router a dotted name means at token ``at``."""
        got = f.bound(name, at)
        if got:
            return got
        for d in f.enclosing(at) if "." not in name else ():
            if d.paren >= 0:
                index = next((i for i, p in enumerate(d.params()) if p[0] == name), -1)
                if index >= 0:
                    return self.param_node(f, d, index)
        found = self.find(f, name)
        if not found or found[0] is f and found[1] == name:
            return None
        rows = found[0].rows.get(found[1]) if found[0] else None
        return rows[-1][2] if rows else None

    def param_node(self, f: PyFile, d: Def, index: int):
        if index not in d.nodes:
            rows = d.params()
            d.nodes[index] = None
            if index < len(rows) and d.paren >= 0:
                name, note, _ = rows[index]
                typ = f.src.dotted(note[0])[0].rpartition(".")[2] if note else ""
                fw = _MAKERS.get(typ, (_PARAMS.get(name),))[0]
                if fw == "" and name in _PARAMS:
                    fw = "fastapi" if "fastapi" in f.src.text.lower() else "flask"
                if fw:
                    d.nodes[index] = self._new(fw, f.src, d.at, d.name)
        return d.nodes[index]

    def _new(self, fw: str, src, at: int, label: str, root: bool = False, prefix="") -> Node:
        node = Node(fw, src, at, label, root=root, prefix=prefix, style="brace" if fw == "fastapi" else "angle", raw=True)
        self.nodes.append(node)
        return node

    def _makers(self, f: PyFile) -> None:
        s = f.src
        t = s.t
        for i in range(s.n):
            name = t[i]
            if name == "namespace" and t[i - 1] == "." and t[i + 1] == "(" and "restx" in s.text:
                self._namespace(f, i)
            if name not in _MAKERS or s.k[i] != "i" or t[i + 1] != "(":
                continue
            fw, root = _MAKERS[name]
            _, first = s.before(i)
            if t[first - 1] != "=":
                continue
            j = first - 2
            while j > first - 10 and not s.first[j]:
                j -= 1
            label, _ = s.dotted(j)
            module = f.imports.get(name, ("", "", ""))[2] or f.imports.get(t[first], ("", "", ""))[2]
            if fw == "restful" and not module.startswith(("flask_rest", "flask_smorest")):
                continue
            paren = i + 1
            key = {"Blueprint": "url_prefix", "APIBlueprint": "url_prefix", "APIRouter": "prefix", "Api": "prefix", "Namespace": "path"}.get(name)
            got = s.named_arg(paren, (key,)) if key else None
            prefix = self.tree.string(s, *got) if got else ""
            if name == "Namespace" and not got and s.args(paren):
                value = self.tree.string(s, *s.args(paren)[0])
                prefix = None if value is None else "/" + value
            node = self._new(fw, s, first, label, root, prefix)
            deps = s.named_arg(paren, ("dependencies",))
            if deps:
                node.use(0, self.depends(f, *deps, "app" if root else "router"), "all")
            inner = next(f.enclosing(i), None)
            f.bind(label, *((inner.a, inner.b) if inner else (0, s.n)), node)
            plain = s.plain_args(paren)
            if fw == "restful" and plain and name == "Api":
                parent = f.bound(s.dotted(plain[0][0])[0], i)
                if parent:
                    parent.mount(i, node)

    def _namespace(self, f: PyFile, i: int) -> None:
        """``ns = api.namespace("users", path="/u")`` of Flask-RESTX."""
        s = f.src
        owner, first = s.before(i - 2)
        api, plain = f.bound(owner, i), s.plain_args(i + 1)
        if api is None or api.fw != "restful" or s.t[first - 1] != "=" or not plain:
            return
        got = s.named_arg(i + 1, ("path",))
        value = self.tree.string(s, *(got or plain[0]))
        label = s.before(first - 2)[0]
        node = self._new("restful", s, first, label, prefix=value if got or value is None else "/" + value)
        f.bind(label, 0, s.n, node)
        api.mount(i, node)

    # ── guards ───────────────────────────────────────────────────────────────

    def depends(self, f: PyFile, a: int, b: int, level: str = "route", depth: int = 0) -> list:
        """Guards behind ``Depends(x)`` and ``Security(x)`` anywhere in tokens ``a`` to ``b``."""
        s = f.src
        out = []
        for i in range(a, min(b, a + 400)):
            if s.t[i] in ("Depends", "Security") and s.t[i + 1] == "(" and s.args(i + 1):
                x, y = s.args(i + 1)[0]
                name, j = s.dotted(x)
                if not name:
                    continue
                verdict = self.verdict(f, name, "falls")
                if verdict is not None and not verdict.protects and depth < 4:
                    d = self.definition(f, name)     # get_service(user = Depends(get_current_user))
                    d = self.member(d, "__call__") or self.member(d, "__init__") if d and d.is_class else d
                    inner = [g for g in self.depends(self.file(d.src.name), d.paren, d.src.end(d.paren), level, depth + 1) if g.protects] if d and d.paren >= 0 else []
                    if inner:
                        out.append(Guard(clip(s.raw(x, y), 120), level, inner[0].kind, inner[0].by, f"depends on {inner[0].name}", inner[0].at))
                        continue
                out.append(guard(self.res, s.raw(x, y), level, name, verdict))
        return out

    def decorator_guards(self, f: PyFile, decos: list, level: str = "route") -> list:
        s = f.src
        out = []
        for name, paren, _ in decos:
            words = [s.raw(a, b, 40) for a, b in s.args(paren)[:4]] if paren >= 0 else []
            judge = name
            if name.endswith("method_decorator") and words:
                judge = words[0]
            judge = judge.split("(")[0].strip("[]")
            out.append(guard(self.res, f"@{name}({', '.join(words)})" if paren >= 0 else "@" + name, level, judge, self.verdict(f, judge)))
        return out

    # ── Flask and FastAPI ────────────────────────────────────────────────────

    def methods(self, f: PyFile, rng) -> tuple:
        s = f.src
        return tuple(dict.fromkeys(s.t[i].upper() for i in range(*rng) if s.k[i] == "s" and s.t[i].upper() in METHODS)) if rng else ()

    def class_methods(self, f: PyFile, d: Def) -> tuple:
        return tuple(_VERBS[n][0] for n in d.members() if n in _VERBS)

    def signature(self, f: PyFile, d: Def) -> tuple:
        """``(parameters, guards)`` of a FastAPI endpoint."""
        s = f.src
        params, guards = [], []
        for name, note, default in d.params():
            for rng in (note, default):
                if rng:
                    guards += self.depends(f, *rng)
            words = [s.t[i] for i in range(*note) if s.k[i] == "i"] if note else []
            call = s.t[default[0]].rpartition(".")[2] if default and s.t[default[0] + 1] == "(" else ""
            marks = set(words) | {call}
            if marks & {"Depends", "Security"}:
                continue
            alias = f.src.dotted(note[0])[0] if note and note[1] - note[0] == 1 else ""
            if alias and alias not in _SIMPLE:
                got = self._alias(f, alias)
                if got is not None:
                    guards += got
                    continue
            if marks & {"Request", "Response", "BackgroundTasks", "WebSocket", "self"} or name in ("self", "request", "response"):
                continue
            where = next((_WHERE[w] for w in (call, *words) if w in _WHERE), "")
            simple = next((_SIMPLE[w] for w in words if w in _SIMPLE), "")
            if not simple and words:
                fields = self.fields(f, next((w for w in words if w not in ("Annotated", "Optional", "List", "list", "Body")), ""))
                if fields:
                    params += fields
                    continue
            params.append({"name": name, "in": where or "query", "type": simple or "string", "required": default is None})
        return params, guards

    def _alias(self, f: PyFile, name: str):
        """``CurrentUser = Annotated[User, Depends(get_current_user)]``: its guards, or None when it is no dependency."""
        got = self.find(f, name) or (f, name)
        rng = got[0].aliases.get(got[1])
        if rng and any(got[0].src.t[j] in ("Depends", "Security") for j in range(*rng)):
            return self.depends(got[0], *rng)
        return None

    def fields(self, f: PyFile, name: str) -> list:
        """Body fields of a pydantic model."""
        d = self.definition(f, name) if name else None
        if not d or not d.is_class:
            return []
        s, out = d.src, []
        for i in range(d.a, d.b):
            if s.first[i] and s.k[i] == "i" and s.t[i + 1] == ":" and len(out) < 60:
                out.append({"name": s.t[i], "in": "body", "type": _SIMPLE.get(s.t[i + 2], "string"), "required": "=" not in s.t[i + 2:statement_end(s, i)]})
        return out

    def handler(self, f: PyFile, d: Def, decos: list) -> tuple:
        """``(guards, parameters)`` of a view function below its route decorator."""
        guards = self.decorator_guards(f, decos)
        params, more = self.signature(f, d)
        return guards + more + self.judge.handler(self.body(d)), params

    def view_class(self, f: PyFile, node: Node, d: Def, path, text: str, at: int, src, methods=()) -> None:
        """One endpoint per HTTP method of a MethodView or Resource."""
        file = self.file(d.src.name)
        shared = self.decorator_guards(file, d.decos, "class")
        chain, todo = [], [d]
        while todo and len(chain) < 12:
            c = todo.pop(0)
            if c not in chain:
                chain.append(c)
                todo += [u for u in (self.definition(self.file(c.src.name), b) for b in c.bases) if u and u.is_class]
        for c, attr in ((c, attr) for c in chain for attr in ("decorators", "method_decorators")):
            got = c.attr(attr)
            if got:
                s, file = c.src, self.file(c.src.name)
                shared += [guard(self.res, s.raw(a, b), "class", s.dotted(a)[0], self.verdict(file, s.dotted(a)[0])) for a, b in (s.args(got[0]) if s.t[got[0]] == "[" else [])]
        names = [n for n in d.members() if n in _VERBS and (not methods or n.upper() in methods)]
        for c in chain:
            for base in c.bases:
                shared += self.mixin(self.file(c.src.name), base)
        file = self.file(d.src.name)
        for n in names:
            m = d.members()[n]
            guards = shared + self.decorator_guards(file, m.decos) + self.judge.handler(self.body(m))
            node.ends.append(Endpoint(_VERBS[n], path, f"{d.name}.{n}", src, at, guards, self._reads(m), text, f"{d.src.name}:{d.name}", body=(m.src, m.a, m.b)))

    def mixin(self, f: PyFile, base: str) -> list:
        """Guard of a base class: one with a name like LoginRequiredMixin, or whose ``dispatch`` refuses."""
        verdict = self.verdict(f, base, "mixin")
        if verdict is None and (self.definition(f, base) or kind_of(base) not in ("auth", "role")) or base.endswith("APIView"):
            return []
        g = guard(self.res, base, "class", base, verdict)
        return [g] if g.kind != "other" else []

    def _reads(self, d: Def) -> list:
        """Names read from request.args, request.form, request.json and request.get_json()."""
        s, out = d.src, {}
        where = {"args": "query", "form": "body", "json": "body", "values": "query", "headers": "header", "files": "body", "GET": "query", "POST": "body", "data": "body"}
        body_vars = {"request.get_json"}
        for i in range(d.a, min(d.b, d.a + 4000)):
            if s.t[i] in where and s.t[i - 1] == "." and s.t[i - 2] == "request":
                j = i + 1
                if s.t[j] == "." and s.t[j + 1] in ("get", "getlist") and s.t[j + 2] == "(" and s.k[j + 3] == "s":
                    out[(where[s.t[i]], s.t[j + 3])] = 1
                elif s.t[j] == "[" and s.k[j + 1] == "s":
                    out[(where[s.t[i]], s.t[j + 1])] = 1
                elif s.t[i] in ("json", "data") and s.t[i - 3] == "=" and s.k[i - 4] == "i":
                    body_vars.add(s.t[i - 4])
            elif s.t[i] == "get_json" and s.t[i - 1] == "." and s.t[i - 3] == "=" and s.k[i - 4] == "i":
                body_vars.add(s.t[i - 4])
            elif s.k[i] == "i" and s.t[i] in body_vars and s.t[i - 1] != ".":
                if s.t[i + 1] == "[" and s.k[i + 2] == "s":
                    out[("body", s.t[i + 2])] = 1
                elif s.t[i + 1] == "." and s.t[i + 2] == "get" and s.k[i + 4] == "s":
                    out[("body", s.t[i + 4])] = 1
        return [{"name": n, "in": w, "type": "string", "required": False} for w, n in list(out)[:60]]

    def routes(self, f: PyFile) -> None:
        s = f.src
        members = {id(m): c for c in f.defs.values() if c.is_class for m in c.members().values()}
        for d in [*f.functions, *(c for c in f.defs.values() if c.is_class)]:
            for n, (name, paren, at) in enumerate(d.decos):
                owner, _, verb = name.rpartition(".")
                if not owner:
                    continue
                if verb not in _VERBS and verb not in ("route", "api_route", "before_request", "before_app_request"):
                    continue
                if verb.startswith("before"):
                    node = self.node(f, owner, at)
                    if node:
                        level = "app" if node.root else "router"
                        mine = guard(self.res, f"before_request {d.name}", level, d.name, self.judge.judge(self.body(d, "falls")))
                        node.use(0, [mine, *(g for g in self.decorator_guards(f, d.decos[n + 1:], level) if g.protects)], "all")
                    continue
                if paren < 0:
                    continue
                node = self.node(f, owner, at)
                if node is None:
                    continue
                rows = s.plain_args(paren)
                named = s.named_arg(paren, ("path", "rule"))
                rng = rows[0] if rows else named
                if not rng:
                    continue
                path, text = self.tree.string(s, *rng), s.raw(*rng)
                if d.is_class:
                    self.view_class(f, node, d, path, text, at, s)
                    continue
                methods = _VERBS.get(verb) or self.methods(f, s.named_arg(paren, ("methods",))) or ("GET",)
                guards, params = self.handler(f, d, d.decos[n + 1:])
                if node.fw != "fastapi":
                    params = self._reads(d)
                deps = s.named_arg(paren, ("dependencies",))
                if deps:
                    guards = self.depends(f, *deps) + guards
                late = [g for g in self.decorator_guards(f, [x for x in d.decos[:n] if x[0].rpartition(".")[2] not in (*_VERBS, "route", "api_route")]) if g.kind in ("auth", "role")]
                if late and not members.get(id(d)):
                    self.res.hints.append(("guard_not_applied", f"{'/'.join(methods)} {path or text}", late[0].name, s.name, s.line(at), d.name))
                group = f"{s.name}:{node.label}" if node.src is s else ""
                node.ends.append(Endpoint(methods, path, d.name, s, at, guards, params, text, group, body=(d.src, d.a, d.b)))

    def calls(self, f: PyFile) -> None:
        s = f.src
        t = s.t
        for i in range(1, s.n):
            if s.k[i] != "i" or t[i + 1] != "(":
                continue
            x, paren = t[i], i + 1
            if t[i - 1] == "." and x in ("register_blueprint", "include_router", "mount", "add_url_rule", "add_api_route", "add_resource", "add_namespace", "init_app"):
                node = self.node(f, s.before(i - 2)[0], i)
                if node is not None:
                    self._call(f, node, x, i, paren)
            elif t[i - 1] not in ("def", "class") and x not in _MAKERS:
                for index, (a, b) in enumerate(s.args(paren)[:10]):
                    if b - a == 1 and s.k[a] == "i" and (t[a] in _PARAMS or t[a] in f.rows):
                        node = self.node(f, t[a], i)
                        d = self.definition(f, s.before(i)[0]) if node else None
                        if d and not d.is_class:
                            child = self.param_node(self.file(d.src.name), d, index)
                            if child:
                                node.mount(i, child)

    def _call(self, f: PyFile, node: Node, x: str, i: int, paren: int) -> None:
        s = f.src
        rows = s.plain_args(paren)
        if x in ("register_blueprint", "include_router", "add_namespace", "mount", "init_app"):
            if x == "mount":
                if len(rows) < 2:
                    return
                rows = rows[::-1] if len(rows) == 2 else [rows[1], rows[0]]
            if not rows:
                return
            name, j = s.dotted(rows[0][0])
            child = self.node(f, name, i) if j == rows[0][1] else None
            got = s.named_arg(paren, ("url_prefix", "prefix", "path")) or (rows[1] if x in ("mount", "add_namespace") and len(rows) > 1 else None)
            if child is None:
                if x != "mount" and x != "init_app":
                    self.res.skip(node.fw, s, i, s.raw(rows[0][0], rows[0][1]), "the mounted router was not found in the tree")
                return
            deps = s.named_arg(paren, ("dependencies",))
            guards = self.depends(f, *deps, "router") if deps else []
            node.mount(i, child, self.tree.string(s, *got) if got else "", guards, replace=bool(got) and node.fw in ("flask", "restful"))
            return
        if x == "add_resource":
            d = self.definition(f, s.dotted(rows[0][0])[0]) if rows else None
            for a, b in rows[1:]:
                if d and d.is_class:
                    self.view_class(f, node, d, self.tree.string(s, a, b), s.raw(a, b), i, s)
            return
        if self.deferred(f, node, x, i, paren):
            return
        rng = s.named_arg(paren, ("rule", "path")) or (rows[0] if rows else None)
        view = s.named_arg(paren, ("view_func", "endpoint" if x == "add_api_route" else "view_func")) or (rows[1 if x == "add_api_route" else 2] if len(rows) > (1 if x == "add_api_route" else 2) else None)
        if not rng or not view:
            return
        path, text = self.text(f, *rng), s.raw(*rng)
        given = s.named_arg(paren, ("methods",))
        there, given = self.given(f, given)
        methods = self.methods(there, given)
        f, view = self.given(f, view)
        src, at = self.site or (s, i)
        s = f.src
        wraps, a, b = [], *view
        while s.dotted(a)[0] and s.t[s.dotted(a)[1]] == "(" and not s.dotted(a)[0].endswith(".as_view"):
            name, j = s.dotted(a)
            wraps.append(guard(self.res, name, "route", name, self.verdict(f, name)))
            if not s.args(j):
                break
            a, b = s.args(j)[-1]
        f, (a, b) = self.given(f, (a, b))
        s = f.src
        name = s.dotted(a)[0]
        d = self.definition(f, name.removesuffix(".as_view"))
        if d and d.is_class:
            self.view_class(f, node, d, path, text, at, src, methods)
        else:
            guards, params = self.handler(self.file(d.src.name), d, d.decos) if d else ([], [])
            node.ends.append(Endpoint(methods or ("GET",), path, name, src, at, wraps + guards, params if node.fw == "fastapi" or not d else self._reads(d), text,
                                      blind="" if d else "the view was not found in the tree", body=(d.src, d.a, d.b) if d else None))


    # ── helpers and tables that register routes ──────────────────────────────

    def given(self, f: PyFile, rng):
        """``(file, range)`` an argument stands for while a helper or a table row is replayed."""
        if rng and self.env and rng[1] - rng[0] == 1 and f.src.t[rng[0]] in self.env:
            there, a, b = self.env[f.src.t[rng[0]]]
            return there, (a, b)
        return f, rng

    def text(self, f: PyFile, a: int, b: int):
        s, out = f.src, []
        for x, y in s.split(a, b, "+") if self.env else ((a, b),):
            there, rng = self.given(f, (x, y))
            if there is f and y - x == 1 and s.k[x] == "d" and self.env:
                for kind, part in s.parts.get(x, ()):
                    row = self.env.get(part) if kind == "e" else None
                    out.append(part if kind == "s" else self.tree.string(row[0].src, *row[1:]) if row else self.tree._lookup(s, part) if re.fullmatch(r"[\w.]{1,100}", part) else None)
            else:
                out.append(self.tree.string(there.src, *rng))
        return None if None in out else "".join(out)

    def deferred(self, f: PyFile, node: Node, x: str, i: int, paren: int) -> bool:
        """``add_url_rule(path, ...)`` whose path is a parameter of the function around it or a loop variable."""
        s, t = f.src, f.src.t
        rows = s.plain_args(paren)
        rng = s.named_arg(paren, ("rule", "path")) or (rows[0] if rows else None)
        if self.site or not rng or self.tree.string(s, *rng) is not None:
            return False
        names = {t[y] for y in range(*rng) if s.k[y] == "i"} | {re.split(r"\W", p)[0] for y in range(*rng) for k, p in s.parts.get(y, ()) if k == "e"}
        for j in range(i, max(i - 400, 0), -1):      # for path, view in [("/x", f), ...]:
            if t[j] == "for" and s.first[j] and s.col(j) < s.col(next(y for y in range(i, -1, -1) if s.first[y])):
                mark = next((y for y in range(j, i) if t[y] == "in"), -1)
                end = mark + 1
                while mark > 0 and end < i and t[end] != ":":
                    end = s.m[end] + 1 if s.m[end] > end else end + 1
                var = [t[y] for y in range(j + 1, mark) if s.k[y] == "i"]
                if mark < 0 or not names & set(var):
                    break
                a = mark + 1
                if s.k[a] == "i" and end - a == 1:
                    a = next((y + 2 for y in range(s.n) if t[y] == t[a] and t[y + 1] == "=" and s.first[y]), a)
                if t[a] not in ("[", "("):
                    return False
                for p, q in s.args(a)[:500]:
                    cells = s.args(p) if t[p] in ("(", "[") and len(var) > 1 else [(p, q)]
                    self.env, self.site = {v: (f, *c) for v, c in zip(var, cells)}, (s, p)
                    self._call(f, node, x, i, paren)
                self.env, self.site = {}, None
                return True
        d = next((d for d in f.enclosing(i) if names & {p[0] for p in d.params()}), None)
        if d is None:
            return False
        self.helpers.setdefault(id(d), (d, []))[1].append((f, node, x, i, paren))
        self.res.replayed.add((s.name, s.line(i)))
        return True

    def replay(self) -> None:
        """Every call of a registration helper as the registration it makes."""
        names, used = {d.name for d, _ in self.helpers.values()}, set()
        for f in [f for f in self.files.values() if f] if names else ():
            s = f.src
            for i in range(1, s.n):
                if s.t[i] not in names or s.t[i + 1] != "(" or s.t[i - 1] == "def" or s.k[i] != "i":
                    continue
                d = self.definition(f, s.before(i)[0])
                if d is None or id(d) not in self.helpers:
                    continue
                used.add(id(d))
                params = [p[0] for p in d.params()]
                env = {p: (f, *row) for p, row in zip(params, s.plain_args(i + 1))}
                env.update({s.t[a]: (f, a + 2, b) for a, b in s.args(i + 1) if s.t[a + 1] == "=" and s.t[a] in params})
                for there, node, x, at, paren in self.helpers[id(d)][1]:
                    index = next((n for n, v in d.nodes.items() if v is node), None)
                    row = env.get(params[index]) if index is not None else None
                    node = node if index is None else self.node(f, s.dotted(row[1])[0], i) if row else None
                    if node is None:
                        self.res.skip("flask", s, i, s.raw(i, s.end(i + 1) + 1), "the router given to the helper was not found")
                        continue
                    self.env, self.site = env, (s, i)
                    self._call(there, node, x, at, paren)
                    self.env, self.site = {}, None
        for key, (d, rows) in self.helpers.items():
            if key not in used:
                for f, node, _, at, _ in rows:
                    self.res.skip(node.fw, f.src, at, f.src.raw(at, at + 6), f"the path is a parameter of {d.name}(), and no call of it was found")


def extract(tree, res: Result) -> list:
    prog = PyProgram(tree, res)
    names = [s.name for s in tree.find("py", r"(?i)\b(?:flask|fastapi|quart|apiflask|blueprint|APIRouter|add_resource|include_router)|@\w+\.(?:route|get|post|put|patch|delete)\(")]
    for name in names:
        prog.file(name)
    seen: set = set()
    while len(seen) < len(prog.files):               # following an import can open further files
        for name in sorted(n for n in set(prog.files) - seen if n):
            seen.add(name)
            if prog.files[name]:
                prog.routes(prog.files[name])
                prog.calls(prog.files[name])
    prog.replay()
    for n in prog.nodes:
        n.mounts = [m for m in n.mounts if m[1].ends or m[1].mounts]
    return [n for n in prog.nodes if n.ends or n.mounts]

