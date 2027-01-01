"""Django URL configurations (``include`` followed across files) and Django REST framework routers."""
from __future__ import annotations

import re

from .behaviour import guard
from .model import ANY, Guard, Node, Result, Endpoint, kind_of
from .python import PyProgram, statement_end

_PATHS = frozenset(("path", "re_path", "url"))
_VIEWSET = {"list": ("GET", False), "create": ("POST", False), "retrieve": ("GET", True), "update": ("PUT", True), "partial_update": ("PATCH", True), "destroy": ("DELETE", True)}
_MIXIN = {"ModelViewSet": tuple(_VIEWSET), "ReadOnlyModelViewSet": ("list", "retrieve"), "ListModelMixin": ("list",), "CreateModelMixin": ("create",),
          "RetrieveModelMixin": ("retrieve",), "UpdateModelMixin": ("update", "partial_update"), "DestroyModelMixin": ("destroy",)}
_VERBS = {"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE"}
_GROUP = re.compile(r"\(\?P<(\w+)>")


def _generic(base: str) -> tuple:
    """Methods of Django's and DRF's generic class-based views, by name."""
    name = base.rpartition(".")[2]
    if name.endswith("APIView"):
        got = [v for w, vs in (("List", ("GET",)), ("Retrieve", ("GET",)), ("Create", ("POST",)), ("Update", ("PUT", "PATCH")), ("Destroy", ("DELETE",))) if w in name for v in vs]
        return tuple(dict.fromkeys(got))
    return {"ListView": ("GET",), "DetailView": ("GET",), "TemplateView": ("GET",), "RedirectView": ("GET",), "CreateView": ("GET", "POST"), "UpdateView": ("GET", "POST"),
            "DeleteView": ("GET", "POST"), "FormView": ("GET", "POST"), "LoginView": ("GET", "POST"), "LogoutView": ("POST",)}.get(name, ())


def regex_path(rx: str):
    """A URL regular expression as ``<name>`` path text, or None when it is more than literals and groups."""
    rx = rx.removeprefix("^").removesuffix("$").removesuffix("\\Z").removesuffix("/?")
    out, i, n = [], 0, 0
    while i < len(rx):
        c = rx[i]
        if c == "(":
            j, depth, inside = i + 1, 1, False
            while j < len(rx) and depth:
                if rx[j] == "\\":
                    j += 1
                elif rx[j] in "[]":
                    inside = rx[j] == "["
                elif not inside:
                    depth += (rx[j] == "(") - (rx[j] == ")")
                j += 1
            m = _GROUP.match(rx, i)
            if rx.startswith("(?:", i) or rx[j:j + 1] in ("?", "*", "+") and rx[j:j + 1]:
                return None
            body = rx[m.end() if m else i + 1:j - 1]
            n += 1
            kind = "int:" if re.fullmatch(r"(?:\\d|\[0-9\])(?:\+|\{[\d,]+\})", body) else "path:" if body in (".*", ".+") else ""
            out.append(f"<{kind}{m[1] if m else f'arg{n}'}>")
            i = j
        elif c == "\\" and i + 1 < len(rx) and not rx[i + 1].isalnum():
            out.append(rx[i + 1])
            i += 2
        elif c in "\\[]{}|*+?.^$":
            return None
        else:
            out.append(c)
            i += 1
    return "".join(out)


class Django:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.prog = PyProgram(tree, res)
        self.nodes: dict = {}                       # (file, variable) -> Node
        self.defaults: list = []                    # REST_FRAMEWORK default permissions
        self.depth = 0
        self.empty: set = set()                     # routers on which nothing is registered

    def settings(self) -> str:
        """ROOT_URLCONF's file; reads the default permissions and login middleware on the way."""
        root = ""
        for s in self.tree.find("py", r"\b(?:ROOT_URLCONF|DEFAULT_PERMISSION_CLASSES|MIDDLEWARE)\b"):
            for i in range(s.n):
                if s.t[i] == "ROOT_URLCONF" and s.t[i + 1] == "=" and s.k[i + 2] == "s":
                    root = self.tree.python_module(s.t[i + 2], s.name) or root
                elif s.t[i] == "DEFAULT_PERMISSION_CLASSES" and s.k[i] == "s":
                    j = i + 2 if s.t[i + 2] in ("[", "(") else -1
                    self.defaults = [self.named(s.t[x], "bool") for x in range(j, s.end(j)) if s.k[x] == "s"] if j > 0 else []
                elif s.t[i] == "MIDDLEWARE" and s.t[i + 1] in ("=", "+=") and s.t[i + 2] in ("[", "("):
                    got = [self.named(s.t[x], "middleware") for x in range(i + 2, s.end(i + 2)) if s.k[x] == "s" and not s.t[x].startswith("django.") or s.t[x].endswith("LoginRequiredMiddleware")]
                    self.login = self.login + [g for g in got if g.protects]
        return root

    login: list = []

    def named(self, dotted: str, mode: str) -> Guard:
        """Guard of a class that the settings name by its path."""
        module, _, last = dotted.rpartition(".")
        file = self.tree.python_module(module)
        return guard(self.res, last, "app", last, self.prog.verdict(self.prog.file(file), last, mode) if file else None)

    def run(self) -> list:
        root = self.settings()
        names = [s.name for s in self.tree.find("py", r"\burlpatterns\b")]
        for name in names:
            self.urls(name, "urlpatterns")
        start = self.nodes.get((root, "urlpatterns"))
        if start:
            start.root = True
        elif names:
            tops = [n for n in self.nodes.values() if not n.inner]
            if len(tops) == 1:                       # the only configuration nobody includes
                tops[0].root = True
        return list(self.nodes.values())

    def urls(self, name: str, var: str):
        """Node of a list of patterns in a file."""
        if (name, var) in self.nodes:
            return self.nodes[name, var]
        f = self.prog.file(name)
        if f is None:
            return None
        s = f.src
        node = Node("django", s, 0, var, style="angle", raw=True)
        self.nodes[name, var] = node
        for i in range(s.n):
            if s.t[i] == var and s.k[i] == "i" and s.t[i + 1] in ("=", "+=") and s.up[i] < 0 or s.t[i] == var and s.t[i + 1] == ":" and s.first[i]:
                end = statement_end(s, i)
                self.patterns(f, node, next((x for x in range(i, end) if s.t[x] in ("=", "+=")), i) + 1, end)
        return node

    def patterns(self, f, node: Node, a: int, b: int) -> None:
        s = f.src
        i = a if self.depth < 30 else b
        self.depth += 1
        while i < b:
            x = s.t[i]
            if s.k[i] == "i" and x in _PATHS and s.t[i + 1] == "(":
                self.pattern(f, node, i)
                i = s.end(i + 1)
            elif s.k[i] == "i" and x == "urls" and s.t[i - 1] == "." and s.t[i - 2] not in (".", ")"):
                self.router(f, node, s.before(i - 2)[0], "", i, [])
            elif x == "format_suffix_patterns" or x in ("[", "(", "+", ",", "]", ")"):
                pass
            elif s.k[i] == "i" and s.up[i] < 0 and (f.src.name, x) not in self.nodes and i == a and s.t[i + 1] in ("+", ""):
                child = self.urls(s.name, x)
                if child:
                    node.mount(i, child)
            i += 1
        self.depth -= 1

    def pattern(self, f, node: Node, i: int) -> None:
        s = f.src
        rows = s.plain_args(i + 1)
        route = s.named_arg(i + 1, ("route", "regex")) or (rows[0] if rows else None)
        view = s.named_arg(i + 1, ("view",)) or (rows[1] if len(rows) > 1 else None)
        if not route or not view:
            return
        if s.t[route[0]] in ("_", "gettext_lazy") and s.t[route[0] + 1] == "(":
            route = (route[0] + 2, route[1] - 1)
        path, text = self.tree.string(s, *route), s.raw(*route)
        if s.t[i] != "path" and path is not None:
            path = regex_path(path)
        a, b = view
        if s.t[a] == "include" and s.t[a + 1] == "(" and s.args(a + 1):
            self.include(f, node, path, *s.args(a + 1)[0], i)
            return
        name, j = s.dotted(a)
        if name.endswith("site.urls"):
            self.res.note(f"django admin is mounted at {path or text} ({s.name}:{s.line(i)})")
            return
        if name.endswith(".urls") and j == b:
            self.router(f, node, name.removesuffix(".urls"), path, i, [])
            return
        guards = []
        while name and s.t[j] == "(" and not name.endswith(".as_view"):      # login_required(view)
            guards.append(guard(self.res, name + "()", "route", name, self.prog.verdict(f, name)))
            inner = s.args(j)
            if not inner:
                break
            a, b = inner[-1]
            if s.t[j + 1] and s.t[s.end(j) + 1] == "(":                     # permission_required("x")(view)
                inner = s.args(s.end(j) + 1)
                a, b = inner[0] if inner else (a, b)
            name, j = s.dotted(a)
        self.view(f, node, path, text, name, j, i, guards)

    def include(self, f, node: Node, path, a: int, b: int, at: int) -> None:
        s = f.src
        if s.t[a] == "(" and s.args(a):
            a, b = s.args(a)[0]
        child = None
        if s.k[a] == "s":
            target = self.tree.python_module(s.t[a], s.name)
            child = self.urls(target, "urlpatterns") if target else None
        elif s.t[a] == "[":
            child = Node("django", s, a, "include", style="angle", raw=True)
            self.nodes[s.name, f"#{a}"] = child
            self.patterns(f, child, a, s.end(a))
        else:
            name, j = s.dotted(a)
            if name.endswith(".urls") and self.router(f, node, name.removesuffix(".urls"), path, at, []):
                return
            got = (self.prog.find(f, name) or (f, name)) if name and name not in f.imports else None
            if got and got[0]:
                child = self.urls(got[0].src.name, got[1])
                child = child if child and (child.ends or child.mounts) else None
            elif name in f.imports and f.imports[name][0]:
                file, what, _ = f.imports[name]
                child = self.urls(file, what or "urlpatterns")
        if child is None:
            if not s.raw(a, b).strip("\"'").startswith(("django.", "rest_framework")):
                self.res.skip("django", s, at, s.raw(a, b), "the included URL module was not found in the tree")
            return
        node.mount(at, child, path)

    # ── views ────────────────────────────────────────────────────────────────

    def class_info(self, d, depth: int = 0) -> tuple:
        """``(methods by name, mixin and decorator guards, generic methods, permission_classes or None)``, bases included."""
        f = self.prog.file(d.src.name)
        s = d.src
        methods, generic, mixins = {}, (), []
        got = d.attr("permission_classes")
        perms = self.allowed(f, s, s.args(got[0]), "class") if got and s.t[got[0]] in ("[", "(") else [] if got else None
        for base in d.bases[:12] if depth < 8 else ():
            generic += _generic(base)
            mixins += self.prog.mixin(f, base)
            up = self.prog.definition(f, base)
            if up and up.is_class and up is not d:
                m, g, more, has = self.class_info(up, depth + 1)
                methods = {**m, **methods}
                generic += more
                mixins += g
                perms = has if perms is None else perms
        methods.update(d.members())
        if "get_permissions" in d.members():
            perms = [Guard("get_permissions() decides per action", "class", "auth")]
        return methods, self.prog.decorator_guards(f, d.decos, "class") + mixins, tuple(dict.fromkeys(generic)), perms

    def allowed(self, f, s, rows: list, level: str) -> list:
        """Permission classes, also combined as ``IsAdmin | IsOwner``."""
        out = []
        for a, b in rows:
            names = [n for n in (s.dotted(x)[0] for x, _ in s.split(a, b, "|")) if n]
            got = [guard(self.res, s.raw(a, b), level, n, self.prog.verdict(f, n, "bool")) for n in names]
            # one open side of an "or" opens the whole
            out += [next((g for g in got if not g.protects), got[0])] if got else []
        return out

    def rest(self, d, depth: int = 0) -> bool:
        """Whether a class is a DRF view, so the default permissions apply."""
        f = self.prog.file(d.src.name)
        for base in d.bases[:12]:
            last = base.rpartition(".")[2]
            if last.endswith(("APIView", "ViewSet")):
                return True
            up = self.prog.definition(f, base)
            if up and up.is_class and depth < 8 and up is not d and self.rest(up, depth + 1):
                return True
        return False

    def view(self, f, node, path, text, name, j, at, guards) -> None:
        s = f.src
        guards = guards + self.login
        plain = name.removesuffix(".as_view")
        d = self.prog.definition(f, plain) if name else None
        if d is None:
            methods = _generic(plain) or (ANY,)
            node.ends.append(Endpoint(methods, path, name or s.raw(at, at + 3), s, at, guards, [], text, blind="the view was not found in the tree"))
            return
        src, group = d.src, f"{d.src.name}:{d.name}" if d.is_class else ""
        file = self.prog.file(src.name)
        if d.is_class:
            methods, shared, generic, perms = self.class_info(d)
            guards = guards + shared + (perms if perms is not None else self.defaults if self.rest(d) else [])
            mapping = [(s.t[x - 2].upper(), s.t[x]) for x in range(j, s.end(j)) if s.k[x] == "s" and s.t[x - 1] == ":" and s.t[x - 2] in _VERBS] if s.t[j] == "(" else []
            rows = [(v, methods.get(n)) for v, n in mapping] or [(_VERBS[n], m) for n, m in methods.items() if n in _VERBS]
            rows += [(v, None) for v in generic if v not in {r[0] for r in rows}] if not mapping else []
            for verb, m in rows or [(ANY, None)]:
                extra = self.prog.decorator_guards(self.prog.file(m.src.name), m.decos) + self.prog.judge.handler(self.prog.body(m)) if m else []
                node.ends.append(Endpoint((verb,), path, f"{d.name}.{m.name}" if m else d.name, s, at, guards + extra, self.prog._reads(m) if m else [], text, group,
                                          body=(m.src, m.a, m.b) if m else None))
            return
        verbs: tuple = ()
        decos = []
        for deco in d.decos:
            last, paren = deco[0].rpartition(".")[2], deco[1]
            if last == "permission_classes" and paren >= 0:
                a = paren + 1
                guards = guards + self.allowed(file, src, src.args(a) if src.t[a] in ("[", "(") else src.args(paren), "route")
            elif last in ("api_view", "require_http_methods") and paren >= 0:
                verbs = tuple(dict.fromkeys(src.t[x].upper() for x in range(paren, src.end(paren)) if src.k[x] == "s")) or ("GET",)
            elif last in ("require_POST", "require_GET", "require_safe"):
                verbs = ("POST",) if last == "require_POST" else ("GET",)
            else:
                decos.append(deco)
        if any(x[0].rpartition(".")[2] == "api_view" for x in d.decos) and not any(x[0].rpartition(".")[2] == "permission_classes" for x in d.decos):
            guards = guards + self.defaults
        guards = guards + self.prog.decorator_guards(file, decos) + self.prog.judge.handler(self.prog.body(d))
        node.ends.append(Endpoint(verbs or self._compared(d), path, d.name, s, at, guards, self.prog._reads(d), text, body=(src, d.a, d.b)))

    def _compared(self, d) -> tuple:
        """Methods a function view compares ``request.method`` with."""
        s = d.src
        got = [s.t[i + 2] for i in range(d.a, d.b) if s.t[i] == "method" and s.t[i + 1] in ("==", "!=") and s.k[i + 2] == "s"]
        return ("GET", *dict.fromkeys(m for m in got if m != "GET" and m in _VERBS.values())) if got else (ANY,)

    # ── DRF routers ──────────────────────────────────────────────────────────

    def router(self, f, node, name: str, path, at: int, guards) -> bool:
        """Mount the viewsets registered on the router ``name``."""
        got = self.prog.find(f, name) or (f, name)
        if got[0] is None:
            return False
        file, var = got[0], got[1]
        key = (file.src.name, "router " + var)
        if key in self.empty:
            return False
        if key not in self.nodes:
            child = Node("django", file.src, 0, var, style="angle", raw=True)
            self.nodes[key] = child
            self.register(file, child, var)
            if not child.ends:
                del self.nodes[key]
                self.empty.add(key)
                return False
        node.mount(at, self.nodes[key], path, guards)
        return True

    def register(self, f, node: Node, var: str) -> None:
        s = f.src
        slash = "/"
        for i in range(s.n):
            if s.t[i] == var and s.t[i + 1] == "=" and s.first[i]:
                end = statement_end(s, i)
                slash = "" if any(s.t[x:x + 3] == ["trailing_slash", "=", "False"] for x in range(i, end)) else "/"
            if s.t[i] != "register" or s.t[i + 1] != "(" or s.before(i)[0] != var + ".register":
                continue
            rows = s.plain_args(i + 1)
            rng, view = s.named_arg(i + 1, ("prefix",)) or (rows[0] if rows else None), s.named_arg(i + 1, ("viewset",)) or (rows[1] if len(rows) > 1 else None)
            if not rng or not view:
                continue
            prefix = self.tree.string(s, *rng)
            d = self.prog.definition(f, s.dotted(view[0])[0])
            if d is None or not d.is_class:
                self.res.skip("django", s, i, s.raw(i, s.end(i + 1) + 1), "the viewset was not found in the tree")
                continue
            self.viewset(s, node, i, prefix, d, slash)

    def viewset(self, s, node, at, prefix, d, slash) -> None:
        methods, shared, _, perms = self.class_info(d)
        fixed = self.login + shared
        guards = fixed + (self.defaults if perms is None else perms)
        bases, todo, seen = [], [d], set()
        while todo and len(seen) < 50:
            c = todo.pop()
            if id(c) in seen:
                continue
            seen.add(id(c))
            bases += c.bases
            todo += [u for u in (self.prog.definition(self.prog.file(c.src.name), b) for b in c.bases) if u and u.is_class]
        actions = {a for b in bases for a in _MIXIN.get(b.rpartition(".")[2], ())} | (set(methods) & set(_VIEWSET))
        only = d.attr("http_method_names")
        allowed = {d.src.t[x].upper() for x in range(only[0], only[1]) if d.src.k[x] == "s"} if only else None
        field = d.attr("lookup_url_kwarg") or d.attr("lookup_field")
        pk = d.src.t[field[0]] if field and d.src.k[field[0]] == "s" else "id"
        group = f"{d.src.name}:{d.name}"
        base = None if prefix is None else prefix

        def add(verb, tail, m, name):
            if allowed is not None and verb not in allowed:
                return
            extra, override = [], guards
            if m:
                file = self.prog.file(m.src.name)
                for deco in m.decos:
                    got = m.src.named_arg(deco[1], ("permission_classes",))
                    if got:
                        override = fixed + self.allowed(file, m.src, m.src.args(got[0]), "route")
                extra = self.prog.decorator_guards(file, [x for x in m.decos if not x[0].endswith("action")]) + self.prog.judge.handler(self.prog.body(m))
            src, line = (m.src, m.at) if m else (s, at)
            node.ends.append(Endpoint((verb,), None if base is None else base + tail + slash, f"{d.name}.{name}", src, line, override + extra, self.prog._reads(m) if m else [], str(prefix), group, order=at,
                                      body=(m.src, m.a, m.b) if m else None))

        for a in _VIEWSET:
            if a in actions:
                add(_VIEWSET[a][0], f"/<{pk}>" if _VIEWSET[a][1] else "", methods.get(a), a)
        for name, m in methods.items():
            deco = next((x for x in m.decos if x[0].rpartition(".")[2] in ("action", "detail_route", "list_route")), None)
            if not deco:
                continue
            ms = m.src
            detail, verbs, url = ms.named_arg(deco[1], ("detail",)), ms.named_arg(deco[1], ("methods",)), ms.named_arg(deco[1], ("url_path",))
            one = detail and ms.t[detail[0]] == "True" or deco[0].endswith("detail_route")
            tail = self.tree.string(ms, *url) if url else name
            for verb in self.prog.methods(self.prog.file(ms.name), verbs) or ("GET",):
                add(verb, f"{f'/<{pk}>' if one else ''}/{tail or name}", m, name)


def extract(tree, res: Result) -> list:
    return [n for n in Django(tree, res).run() if n.ends or n.mounts]
