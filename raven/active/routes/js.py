"""Express, Koa (koa-router) and Fastify: routers followed through imports, exports and factory functions."""
from __future__ import annotations

import posixpath
import re
from contextlib import contextmanager
from dataclasses import replace

from ...analyzers.base import clip
from .behaviour import Body, Judge, guard
from .model import ANY, METHODS, Endpoint, Node, Result, Scopes, kind_of

_VERBS = {m.lower(): (m,) for m in METHODS} | {"all": (ANY,), "del": ("DELETE",)}
_LIBS = {"express": "express", "express-promise-router": "express", "koa": "koa", "koa-router": "koa", "@koa/router": "koa", "fastify": "fastify"}
_TYPED = {"Express": "express", "Application": "express", "Router": "express", "IRouter": "express", "FastifyInstance": "fastify", "Koa": "koa", "KoaRouter": "koa"}
_PARAMS = {"app": "express", "router": "express", "fastify": "fastify"}
_LOOSE = frozenset(("server", "instance", "f", "api", "routes"))       # a router only in a file that mentions Fastify
_HOOKS = frozenset(("onRequest", "preParsing", "preValidation", "preHandler"))
_SOURCES = {"query": "query", "body": "body", "headers": "header", "cookies": "cookie"}
_EXTS = ("", ".ts", ".js", ".mjs", ".cjs", ".tsx", ".jsx", ".mts", "/index.ts", "/index.js", "/index.mjs", "/index.cjs")
LATE = 1 << 60                      # registered from another file: after everything the router's own file does
MAX_DEFERRED = 2000                 # registrations with a computed path that are looked into
HINT = r"\b(?:express|koa|fastify|Router|router|app|server|instance)\b"


def resolve_import(tree, here: str, spec: str):
    """File a relative or ``@/`` import refers to, or None."""
    if spec.startswith("."):
        bases = [posixpath.normpath(posixpath.join(posixpath.dirname(here), spec))]
    elif spec[:2] in ("@/", "~/"):
        parts = here.split("/")
        bases = ["/".join([*parts[:i], *mid, spec[2:]]) for i in range(len(parts) - 1, -1, -1) for mid in ((), ("src",))]
    else:
        bases = [posixpath.join("src", spec), spec] if "/" in spec else []
    for base in bases[:40]:
        for stem in (base, re.sub(r"\.[mc]?jsx?$", "", base)):
            for ext in _EXTS:
                if stem + ext in tree.texts and tree.lang(stem + ext) == "js":
                    return stem + ext
    return None


class JsFile(Scopes):
    """Imports, exports, functions and routers of one file."""

    def __init__(self, src):
        super().__init__()
        self.src = src
        self.imports: dict = {}                 # local name -> (module, exported name or "*")
        self.exports: dict = {}                 # name -> (first token, end) of the value, or ("from", module, name)
        self.stars: list = []                   # export * from
        self.functions: dict = {}               # name -> Function
        self.by_brace: dict = {}                # "{" of a body -> Function
        self.lambdas: dict = {}                 # first token of a function expression -> Function
        self.values: dict = {}                  # const name -> (first token, end)
        self.classes: dict = {}                 # "{" -> class name
        self.made: dict = {}                    # token of a constructor call -> Node
        self._arrow_end = (0, -1)
        self._ends: dict = {}                   # token -> end of the expression it was passed in, see ``stop``
        self._read()

    def _read(self) -> None:
        s = self.src
        t, k, m = s.t, s.k, s.m
        for i in range(s.n):
            x = t[i]
            if k[i] != "i":
                if x == "=>":
                    self._arrow(i)
                elif x == "(" and k[i - 1] == "i" and t[m[i] + 1] in ("{", ":") and m[i] > i:
                    self._function(i, i - 1)
                continue
            if x == "import" and t[i + 1] not in ("(", "."):
                self._import(i)
            elif x == "require" and t[i + 1] == "(" and k[i + 2] == "s":
                self._require(i)
            elif x == "export":
                self._export(i)
            elif x == "exports" and t[i - 1] != "." or x == "module" and t[i + 1] == "." and t[i + 2] == "exports":
                self._commonjs(i if x == "exports" else i + 2)
            elif x == "class" and k[i + 1] == "i":
                j = i + 2
                while j < i + 60 and t[j] not in ("{", ""):
                    j = s.skip_generic(j) if t[j] == "<" and s.skip_generic(j) > j else j + 1
                if t[j] == "{":
                    self.classes[j] = t[i + 1]
            elif t[i + 1] in ("=", ":") and k[i + 1] == "p" and t[i - 1] in ("const", "let", "var", ",", "."):
                j = i + 1
                if t[j] == ":":
                    while j < i + 40 and t[j] not in ("=", ";", ",", ")", ""):
                        j = s.skip_generic(j) if t[j] == "<" and s.skip_generic(j) > j else j + 1
                if t[j] == "=":
                    self.values.setdefault(x, (j + 1, self.stop(j + 1)))

    def stop(self, i: int) -> int:
        """End of the expression that starts at ``i``. An expression inside one that was read ends where that one
        does, so a line such as ``a = b = c = ...`` is read once and not once for each name."""
        s = self.src
        t, m, k = s.t, s.m, s.k
        if i in self._ends:
            return self._ends[i]
        j, last, passed = i, min(s.n, i + 2000), []
        while j < last and t[j] not in (";", ",", ")", "]", "}"):
            if j > i and s.first[j] and k[j] == "i" and (k[j - 1] in "isdn" and t[j - 1] not in ("new", "await", "async", "return") or t[j - 1] in (")", "]", "}")):
                break
            passed.append(j)
            j = m[j] + 1 if m[j] > j else j + 1
        self._ends.update((p, j) for p in passed if j < i + 2000 or p < i + 1000)
        return j

    def _import(self, i: int) -> None:
        s = self.src
        t, k = s.t, s.k
        j, names = i + 1, []
        while j < i + 400 and k[j] != "s" and t[j] not in (";", ""):
            if t[j] == "*" and t[j + 1] == "as":
                names.append((t[j + 2], "*"))
                j += 3
            elif t[j] == "{":
                for a, b in s.args(j):
                    a += t[a] == "type" and b - a > 1
                    names.append((t[b - 1], t[a]))
                j = s.end(j) + 1
            elif t[j] == "from" and k[j + 1] == "s":
                j += 1
            else:
                if k[j] == "i" and t[j] != "type":
                    names.append((t[j], "default"))
                j += 1
        if k[j] == "s":
            for local, name in names:
                self.imports[local] = (t[j], name)

    def _require(self, i: int) -> None:
        """``const x = require("m")``, ``const {a, b: c} = require("m")`` and ``const x = require("m").name``."""
        s = self.src
        t, k = s.t, s.k
        if t[i - 1] != "=":
            return
        end = s.end(i + 1) + 1
        name = t[end + 1] if t[end] == "." and t[end + 2] != "(" else "default"
        if t[i - 2] == "}" and s.m[i - 2] >= 0:
            for a, b in s.args(s.m[i - 2]):
                self.imports[t[b - 1]] = (t[i + 2], t[a])
        elif k[i - 2] == "i" and t[end] != "(" and not (t[end] == "." and t[end + 2] == "("):
            self.imports[t[i - 2]] = (t[i + 2], name)

    def _export(self, i: int) -> None:
        s = self.src
        t, k = s.t, s.k
        j = i + 1
        if t[j] == "default":
            j += 1
            if t[j] == "async" and t[j + 1] == "function":
                j += 1
            if t[j] in ("function", "class") and k[j + 1] == "i" and t[j + 1] != "extends":
                self.exports["default"] = (j + 1, j + 2)
            else:
                self.exports["default"] = (j, self.stop(j))
        elif t[j] == "{":
            end = s.end(j) + 1
            for a, b in s.args(j):
                if t[end] == "from" and k[end + 1] == "s":
                    self.exports[t[b - 1]] = ("from", t[end + 1], t[a])
                else:
                    self.exports[t[b - 1]] = (a, a + 1)
        elif t[j] == "*":
            if t[j + 1] == "from" and k[j + 2] == "s":
                self.stars.append(t[j + 2])
            elif t[j + 1] == "as" and k[j + 4] == "s":
                self.exports[t[j + 2]] = ("from", t[j + 4], "*")
        else:
            while t[j] in ("const", "let", "var", "async", "function", "abstract", "class", "declare"):
                j += 1
            if k[j] == "i":
                self.exports[t[j]] = (j, j + 1)

    def _commonjs(self, i: int) -> None:
        s = self.src
        t = s.t
        if t[i + 1] == "=" and s.k[i + 1] == "p":
            j = i + 2
            if t[j] == "{" and t[s.end(j) + 1] not in (".", "("):
                for a, b in s.args(j):
                    if s.k[a] == "i" and (b - a == 1 or t[a + 1] == ":"):
                        self.exports[t[a]] = (a, b) if b - a == 1 else (a + 2, b)
            self.exports["default"] = (j, self.stop(j))
        elif t[i + 1] == "." and t[i + 3] == "=" and s.k[i + 3] == "p":
            self.exports[t[i + 2]] = (i + 4, self.stop(i + 4))

    def _function(self, paren: int, name_at: int) -> None:
        """``function f(..) {``, ``function (..) {`` and methods ``f(..) {``."""
        s = self.src
        t = s.t
        name = t[name_at]
        if name in ("if", "for", "while", "switch", "catch", "with"):
            return
        brace = s.m[paren] + 1
        if t[brace] == ":":                          # a declared return type
            j = brace + 1
            while j < brace + 40 and t[j] not in ("{", ";", ",", ")", ""):
                j = s.skip_generic(j) if t[j] == "<" and s.skip_generic(j) > j else j + 1
            brace = j
        if t[brace] != "{":
            return
        fn = Function(self, paren, brace + 1, s.end(brace), "" if name == "function" else name)
        start = name_at if name == "function" else name_at - 1 if t[name_at - 1] == "function" else name_at
        start -= t[start - 1] == "async"
        self._add(fn, start, brace)
        if name != "function":
            holder = self.classes.get(s.up[name_at])
            self.functions.setdefault(f"{holder}.{name}" if holder else name, fn)

    def _arrow(self, i: int) -> None:
        s = self.src
        t = s.t
        paren = s.m[i - 1] if t[i - 1] == ")" else -1
        start = paren if paren >= 0 else i - 1
        if paren < 0 and s.k[i - 1] != "i":
            j = i - 1                                  # (a): Type => needs the parenthesis before the type
            while j > i - 20 and t[j] != ")":
                j -= 1
            if t[j] != ")" or s.m[j] < 0 or t[j + 1] != ":":
                return
            paren = start = s.m[j]
        elif paren < 0 and t[i - 2] == ":" and t[i - 3] == ")" and s.m[i - 3] >= 0:
            paren = start = s.m[i - 3]
        start -= t[start - 1] == "async"
        if t[i + 1] == "{":
            self._add(Function(self, paren if paren >= 0 else i - 2, i + 2, s.end(i + 1), ""), start, i + 1)
        else:
            # a => b => c: the inner function ends where the outer one does
            same = i < self._arrow_end[0] and s.up[i] == self._arrow_end[1]
            end = self._arrow_end[0] if same else self.stop(i + 1)
            self._arrow_end = (end, s.up[i])
            self._add(Function(self, paren if paren >= 0 else i - 2, i + 1, end, ""), start, -1)

    def _add(self, fn, start: int, brace: int) -> None:
        self.lambdas[start] = fn
        if brace >= 0:
            self.by_brace[brace] = fn

    def function_at(self, a: int):
        return self.lambdas.get(a)


class Function:
    def __init__(self, file: JsFile, paren: int, a: int, b: int, name: str):
        self.file, self.a, self.b, self.name = file, a, b, name
        s = file.src
        self.params = []                              # (name, type)
        if s.t[paren] == "(" and s.m[paren] > paren:
            for x, y in s.args(paren)[:30]:
                while s.t[x] in ("private", "public", "readonly", "protected"):
                    x += 1
                typ = next((s.t[j + 1] for j in range(x, min(y, x + 4)) if s.t[j] == ":"), "")
                self.params.append((s.t[x] if s.k[x] == "i" else "", typ))
        elif s.k[paren + 1] == "i":
            self.params.append((s.t[paren + 1], ""))
        self.nodes: dict = {}                         # parameter index -> Node

    @property
    def returned(self):
        """Ranges of the expressions this function returns."""
        s = self.file.src
        if s.t[self.a - 1] != "{":
            return [(self.a, self.b)]
        out, i = [], self.a
        while i < min(self.b, self.a + 20_000) and len(out) < 5:
            if s.t[i] == "return" and s.k[i] == "i":
                out.append((i + 1, self.file.stop(i + 1)))
            if s.t[i] == "{" and i in self.file.by_brace:
                i = s.end(i)
            i += 1
        return out


class Program:
    def __init__(self, tree, res: Result):
        self.tree, self.res = tree, res
        self.files: dict = {}
        self.nodes: list = []
        self.judge = Judge(self.resolve)
        self.helpers: dict = {}                 # id of a Function -> (Function, registrations whose path is its parameter)
        self.env: dict = {}                     # while one is replayed: name -> (file, first token, end)
        self.looked = 0
        self.site = None                        # (src, token) the replayed registration counts for

    def body(self, fn, mode: str = "next") -> Body:
        return Body(fn.file.src, fn.a, fn.b, tuple(p[0] for p in fn.params), mode, fn.file, fn.name)

    def resolve(self, body: Body, i: int, first: int):
        fn = self.value(body.ref, first, i + 1) if body.ref else None
        return self.body(fn) if isinstance(fn, Function) else None

    def function_of(self, f: JsFile, a: int, b: int, depth: int = 0):
        """Function behind a middleware expression: a name, a factory call, or a function inside a wrapper call."""
        s = f.src
        if depth > 6 or a >= b:
            return None
        got = self.value(f, a, b)
        if isinstance(got, Function):
            return got
        name, j = s.dotted(a)
        if not name:
            return None
        if s.t[j] == "(":
            got, args = self.value(f, a, j), s.args(j)
            if isinstance(got, Function):
                return got
            return f.function_at(args[-1][0]) if args and got is None else None
        if "." in name or j < b:
            return None
        if name in f.values:
            return self.function_of(f, *f.values[name], depth + 1) if f.values[name][0] != a else None
        if name in f.imports:
            target = resolve_import(self.tree, s.name, f.imports[name][0])
            got = self.exported(target, f.imports[name][1]) if target else None
            if got and got[1] >= 0 and (got[0] is not f or got[1] != a):
                return self.function_of(*got, depth + 1)
        return None

    def file(self, name: str):
        if name not in self.files:
            src = self.tree.src(name)
            self.files[name] = JsFile(src) if src else None
            if src:
                self._routers(self.files[name])
        return self.files[name]

    def module(self, f: JsFile, local: str) -> str:
        """npm package behind a local name."""
        return f.imports.get(local, ("",))[0]

    # ── routers ──────────────────────────────────────────────────────────────

    def _routers(self, f: JsFile) -> None:
        s = f.src
        t, k = s.t, s.k
        for i in range(s.n):
            if k[i] != "i":
                continue
            fw = end = None
            root = False
            lib = _LIBS.get(self.module(f, t[i])) or {"express": "express", "fastify": "fastify", "Fastify": "fastify"}.get(t[i] if t[i] not in f.imports else "")
            start = i
            if t[i] == "require" and t[i + 1] == "(" and t[i + 2] in _LIBS and t[i + 3] == ")":
                fw, end = _LIBS[t[i + 2]], i + 4
            elif lib and t[i - 1] not in (".", "function", "import", "const", "let", "var"):
                fw, end = lib, i + 1
            if not fw:
                continue
            name = self.module(f, t[i]) or t[i + 2 if t[i] == "require" else i].lower()
            imported = f.imports.get(t[i], ("", ""))[1]
            member = imported if imported not in ("default", "*", "") else ""
            if t[end] == "." and k[end + 1] == "i":
                member, end = t[end + 1], end + 2
            end = s.skip_generic(end)
            if member not in ("", "Router", "default", "fastify", "Fastify"):
                continue
            if t[start - 1] == "new":
                start -= 1
                if t[end] != "(":
                    continue
            if t[end] != "(":
                continue
            root = member != "Router" and "router" not in name
            at = end
            prefix = ""
            opts = s.args(at)
            if opts and t[opts[0][0]] == "{" and name in ("koa-router", "@koa/router"):
                got = self.option(f, opts[0], "prefix")
                prefix = self.tree.string(s, *got) if got else ""
            label = self._named(f, start)
            node = Node(fw, s, i, label or t[i], root=root, prefix=prefix, style="colon")
            self.nodes.append(node)
            f.made[start] = f.made[s.end(at)] = node
            if label:
                brace = s.block_of(start)
                while label.startswith("this.") and brace >= 0 and brace not in f.classes:
                    brace = s.block_of(brace)
                f.bind(label, *(0, s.n) if brace < 0 else (brace, s.end(brace)), node)

    def _named(self, f: JsFile, start: int) -> str:
        """Name the value starting at ``start`` is assigned to."""
        s = f.src
        t, k = s.t, s.k
        j = start - 1
        if t[j] != "=" or k[j] != "p":
            return ""
        j -= 1
        for back in range(j, max(j - 12, 0), -1):         # const app: express.Express = ...
            if t[back] == ":" and k[back - 1] == "i":
                j = back - 1
                break
            if t[back] in (";", "{", "}", ")", "const", "let", "var"):
                break
        name, first = s.before(j)
        if s.up[start] in f.classes and "." not in name:
            return "this." + name
        return name

    def option(self, f: JsFile, rng: tuple, name: str):
        """Range of the value of a key in the object literal ``rng``."""
        s = f.src
        if s.t[rng[0]] != "{":
            return None
        for a, b in s.args(rng[0]):
            if s.t[a] == name and s.k[a] in "is":
                return (a + 2, b) if s.t[a + 1] == ":" else (a, b)
        return None

    # ── values ───────────────────────────────────────────────────────────────

    def exported(self, name: str, what: str, depth: int = 0):
        """``(file, first token, end)`` of what a module exports as ``what``."""
        f = self.file(name)
        if f is None or depth > 12:
            return None
        row = f.exports.get(what)
        if row is None and what == "default" and len(f.exports) == 1:
            row = None
        if row is not None:
            if row[0] != "from":
                return f, row[0], row[1]
            target = resolve_import(self.tree, name, row[1])
            return self.exported(target, row[2], depth + 1) if target and row[2] != "*" else (self.file(target), -1, -1) if target else None
        for spec in f.stars[:100]:
            target = resolve_import(self.tree, name, spec)
            got = self.exported(target, what, depth + 1) if target else None
            if got:
                return got
        return None

    def value(self, f: JsFile, a: int, b: int, depth: int = 0):
        """A Node, a Function, ``("class", file, name)`` or ``("module", file)`` for an expression, else None."""
        s = f.src
        t, k, m = s.t, s.k, s.m
        if depth > 12 or a >= b:
            return None
        while t[a] in ("await", "(") and k[a] in "ip" and (t[a] == "await" or m[a] == b - 1):
            a, b = a + 1, b - (t[a] == "(")
        if a in f.made:
            return f.made[a]
        if f.function_at(a):
            return f.function_at(a)
        if t[a] == "new" and k[a + 1] == "i":
            got = self._name(f, t[a + 1], a + 1, depth)
            j = a + 2
            if t[j] == "(":
                j = s.end(j) + 1
            return self._tail(f, got, j, b, depth)
        if t[a] in ("require", "import") and t[a + 1] == "(" and k[a + 2] == "s":
            target = resolve_import(self.tree, s.name, t[a + 2])
            return self._tail(f, self._export_value(target, "default", depth) or ("module", self.file(target)) if target else None, s.end(a + 1) + 1, b, depth)
        if k[a] != "i":
            return None
        if t[a] == "this" and t[a + 1] == "." and f.bound("this." + t[a + 2], a):
            return self._tail(f, f.bound("this." + t[a + 2], a), a + 3, b, depth)
        return self._tail(f, self._name(f, t[a], a, depth), a + 1, b, depth)

    def _export_value(self, target, what: str, depth: int):
        got = self.exported(target, what)
        if not got:
            return None
        f, a, b = got
        if a < 0:
            return ("module", f)
        if b - a == 1 and f.src.k[a] == "i":
            return self._name(f, f.src.t[a], a, depth + 1)
        if f.src.t[a] == "{" and not f.function_at(a):
            return ("module", f)
        return self.value(f, a, b, depth + 1)

    def _name(self, f: JsFile, name: str, at: int, depth: int):
        if depth > 12:
            return None
        node = f.bound(name, at)
        if node:
            return node
        if name in f.functions:
            return f.functions[name]
        if name in f.classes.values():
            return ("class", f, name)
        if name in f.imports:
            spec, what = f.imports[name]
            target = resolve_import(self.tree, f.src.name, spec)
            if not target:
                return None
            return ("module", self.file(target)) if what == "*" else self._export_value(target, what, depth + 1) or ("module", self.file(target))
        if name in f.values and f.values[name][0] != at:
            return self.value(f, *f.values[name], depth + 1)
        return None

    def _tail(self, f: JsFile, got, j: int, b: int, depth: int):
        """Follow ``.name`` and ``(...)`` after a value."""
        s = f.src
        t = s.t
        for _ in range(8):
            if got is None or j >= b:
                return got
            if t[j] == "(":
                if not isinstance(got, Function):
                    return None
                got = next((v for v in (self.value(got.file, x, y, depth + 1) for x, y in got.returned) if v is not None), None)
                j = s.end(j) + 1
            elif t[j] in (".", "?."):
                name = t[j + 1]
                j += 2
                if isinstance(got, Node):
                    if name in ("routes", "middleware", "allowedMethods") and t[j] == "(":
                        j = s.end(j) + 1
                    elif name not in ("default", "router"):
                        return None
                elif isinstance(got, tuple) and got[1] is None:
                    return None
                elif isinstance(got, tuple) and got[0] == "class":
                    file, cls = got[1], got[2]
                    brace = next((x for x, n in file.classes.items() if n == cls), -1)
                    got = file.bound("this." + name, brace + 1) or file.functions.get(f"{cls}.{name}")
                elif isinstance(got, tuple):
                    got = self._export_value(got[1].src.name, name, depth + 1)
                elif name == "bind" and t[j] == "(":
                    j = s.end(j) + 1
                elif name != "default":
                    return None
            else:
                return None
        return got

    def param_node(self, fn: Function, index: int):
        """The router a function receives as its parameter number ``index``."""
        if index >= len(fn.params):
            return None
        if index not in fn.nodes:
            name, typ = fn.params[index]
            f = fn.file
            fw = _TYPED.get(typ) or _PARAMS.get(name) or ("express" if name.endswith("Router") else "fastify" if name in _LOOSE and f.src.says("fastify") else "")
            node = None
            if name and fw:
                node = Node(fw, f.src, fn.a, fn.name or name, style="colon")
                self.nodes.append(node)
                f.bind(name, fn.a, fn.b, node)
            fn.nodes[index] = node
        return fn.nodes[index]

    # ── middleware and handlers ──────────────────────────────────────────────

    def middleware(self, f: JsFile, a: int, b: int, level: str, depth: int = 0, fw: str = "") -> list:
        s = f.src
        t, k = s.t, s.k
        if a >= b or depth > 4:
            return []
        if t[a] == "...":
            a += 1
        given = self.given(f, a, b)
        if given:
            with self.outside():
                return self.middleware(*given, level, depth + 1, fw)
        if t[a] == "[":
            return [g for x, y in s.args(a)[:30] for g in self.middleware(f, x, y, level, depth + 1, fw)]
        fn = f.function_at(a)
        if fn:
            verdict = self.judge.judge(self.body(fn, self.mode(fn, fw)))
            shown = f"inline function ({verdict.why})" if verdict.protects else "inline function"
            return [guard(self.res, shown, level, "inline", verdict)]
        name, j = s.dotted(a)
        if not name:
            return []
        shown = name
        if t[j] == "(":
            words = [t[x] for x, y in s.args(j)[:4] if y - x == 1 and k[x] == "s"]
            shown = f"{name}({', '.join(words)})"
        fn = self.function_of(f, a, b)
        if fn:
            return [guard(self.res, shown, level, name, self.judge.judge(self.body(fn, self.mode(fn, fw))))]
        if "." not in name and t[j] != "(" and (kind_of(name) in ("other", "unknown") or name in f.values and t[f.values[name][0]] == "["):
            row = f.values.get(name)
            if row and row[0] != a:
                inner = self.middleware(f, *row, level, depth + 1, fw)
                if any(g.kind != "other" for g in inner):
                    return [replace(g, name=clip(f"{name} = {g.name}", 120)) for g in inner if g.kind != "other"]
        return [guard(self.res, shown, level, name, None)]

    def mode(self, fn, fw: str) -> str:
        """A Fastify hook without ``done`` lets the request go on by returning."""
        return "hook" if fw == "fastify" and len(fn.params) < 3 else "next"

    def handler(self, f: JsFile, a: int, b: int, depth: int = 0) -> tuple:
        """``(name, file, body range or None)`` of a handler expression; wrappers such as asyncHandler(fn) are opened."""
        s = f.src
        t = s.t
        given = self.given(f, a, b)
        if given:
            with self.outside():
                return self.handler(*given, depth + 1)
        fn = f.function_at(a)
        if fn:
            return fn.name or "inline", fn.file, (fn.a, fn.b)
        if t[a] == "[" and s.m[a] == b - 1 and s.args(a):
            return self.handler(f, *s.args(a)[-1], depth + 1)
        name, j = s.dotted(a)
        if name.endswith(".bind"):
            name, j, b = name.removesuffix(".bind"), j - 2, j - 2
        if name and t[j] == "(" and depth < 4:
            inner = s.args(j)
            if len(inner) >= 1 and (f.function_at(inner[-1][0]) or s.k[inner[-1][0]] == "i" and inner[-1][1] - inner[-1][0] <= 9):
                return self.handler(f, *inner[-1], depth + 1)
            return s.raw(a, b), f, None
        got = self.value(f, a, j) if name else None
        if isinstance(got, Function):
            return name, got.file, (got.a, got.b)
        return name or s.raw(a, b), f, None

    def body_params(self, f: JsFile, rng: tuple) -> list:
        """Names read from req.query, req.body, req.headers (also by destructuring)."""
        s = f.src
        t, k = s.t, s.k
        out: dict = {}
        for i in range(rng[0], min(rng[1], rng[0] + 4000)):
            where = _SOURCES.get(t[i]) if k[i] == "i" and t[i - 1] in (".", "?.") else None
            if not where or not (t[i - 2] in ("req", "request", "ctx", "c") or t[i - 2] == "request"):
                continue
            if t[i + 1] in (".", "?.") and k[i + 2] == "i" and t[i + 3] != "(":
                out[(where, t[i + 2])] = 1
            elif t[i + 1] == "[" and k[i + 2] == "s":
                out[(where, t[i + 2])] = 1
            else:
                _, first = s.before(i)
                first -= t[first - 1] == "await"
                if t[first - 1] == "=" and t[first - 2] == "}" and s.m[first - 2] >= 0:
                    for a, b in s.args(s.m[first - 2])[:60]:
                        if k[a] == "i":
                            out[(where, t[a])] = 1
        return [{"name": n, "in": w, "type": "string", "required": False} for w, n in list(out)[:60]]

    def endpoint(self, f: JsFile, node: Node, methods: tuple, path_rng, rest: list, at: int, extra=(), text: str = "") -> None:
        s = f.src
        paths = [path_rng] if path_rng else []
        if path_rng and s.t[path_rng[0]] == "[":
            paths = s.args(path_rng[0])
        guards = list(extra)
        for a, b in rest[:-1]:
            guards += self.middleware(f, a, b, "route")
        name, body, params = "", None, []
        if rest:
            a, b = rest[-1]
            if s.t[a] == "[" and s.m[a] == b - 1:
                for x, y in s.args(a)[:-1]:
                    guards += self.middleware(f, x, y, "route")
            name, where, body = self.handler(f, a, b)
            if body:
                guards += self.judge.handler(Body(where.src, *body, ref=where))
                params = self.body_params(where, body)
        for rng in paths[:50]:
            path = None if s.k[rng[0]] == "r" else self.text(f, *rng)
            src, token = self.site or (s, at)
            node.ends.append(Endpoint(methods, path, name, src, token, guards, params, text or s.raw(*rng), body=(where.src, *body) if body else None,
                                      order=token if src is node.src else at if s is node.src else LATE))

    # ── helpers and tables that register routes ──────────────────────────────

    @contextmanager
    def outside(self):
        """What a call site gives to a helper is read without the helper's names."""
        env, self.env = self.env, {}
        try:
            yield
        finally:
            self.env = env

    def given(self, f: JsFile, a: int, b: int):
        """``(file, first token, end)`` a name of a replayed registration stands for, as ``path`` or ``row.path``."""
        if not self.env:
            return None
        name, first = f.src.before(b - 1)
        return self._given(name) if name and first == a else None

    def _given(self, name: str):
        if name in self.env:
            return self.env[name]
        root, _, key = name.partition(".")
        if root not in self.env or not key or "." in key:
            return None
        there, x, y = self.env[root]
        got = self.option(there, (x, y), key)
        return (there, *got) if got else None

    def text(self, f: JsFile, a: int, b: int):
        s = f.src
        if not self.env:
            return self.tree.string(s, a, b)
        out = []
        for x, y in s.split(a, b, "+"):
            given = self.given(f, x, y)
            if given:
                out.append(self.tree.string(given[0].src, *given[1:]))
            elif y - x == 1 and s.k[x] == "d":
                for kind, part in s.parts.get(x, ()):
                    row = self._given(part) if kind == "e" else None
                    out.append(part if kind == "s" else self.tree.string(row[0].src, *row[1:]) if row else self.tree._lookup(s, part) if re.fullmatch(r"[\w.]{1,100}", part) else None)
            else:
                out.append(self.tree.string(s, x, y))
        return None if None in out else "".join(out)

    def deferred(self, f: JsFile, node: Node, verb, path_rng, rest: list, at: int) -> bool:
        """Keep a registration whose path is a parameter of the function around it, or a field of a table row, until
        the calls or the table are known. ``verb``: the methods, or the range of the expression that gives them."""
        s = f.src
        if self.site or not path_rng or verb and isinstance(verb[0], str) and self.tree.string(s, *path_rng) is not None:
            return False
        names = {s.t[i] for i in range(*path_rng) if s.k[i] == "i" and s.t[i - 1] not in (".", "?.")}
        names |= {re.split(r"\W", part)[0] for i in range(*path_rng) for kind, part in s.parts.get(i, ()) if kind == "e"}
        row = (node, verb, path_rng, rest, at, f)
        self.looked += 1
        if self.looked > MAX_DEFERRED:
            return False
        fn = next((g for g in sorted(f.by_brace.values(), key=lambda g: g.b - g.a) if g.a <= at < g.b and names & {p[0] for p in g.params}), None) \
            or next((g for g in f.lambdas.values() if g.a <= at < g.b and names & {p[0] for p in g.params}), None)
        rows, var = self._table(f, fn, at, names)
        if rows is not None:
            for there, x, y in rows[:500]:
                self.env = self._row(there, x, y, var)
                self._replayed(row, (there.src, x))
            self.env = {}
            return bool(rows)
        if fn is None:
            return False
        self.helpers.setdefault(id(fn), (fn, []))[1].append(row)
        self.res.replayed.add((s.name, s.line(at)))
        return True

    def _table(self, f: JsFile, fn, at: int, names: set) -> tuple:
        """``(elements, loop variable)`` when the registration runs over an array written in the project."""
        s, t = f.src, f.src.t
        found = var = None
        if fn is not None:                           # rows.forEach((row) => ...)
            start = next((i for i, g in f.lambdas.items() if g is fn), -1)
            paren = s.up[start] if start >= 0 else -1
            if paren > 2 and t[paren - 1] in ("forEach", "map") and t[paren - 2] == ".":
                p = s.end(start) if t[start] == "(" else start
                found = (s.m[paren - 3], paren - 2) if t[paren - 3] == "]" else (s.before(paren - 3)[1], paren - 2)
                var = (start + 1, p) if t[start] == "(" else (start, start + 1)
        if found is None:                            # for (const row of rows) { ... }
            i = at
            for _ in range(6):
                brace = s.block_of(i)
                head = s.m[brace - 1] if brace > 0 and t[brace - 1] == ")" else -1
                if head > 0 and t[head - 1] == "for":
                    mark = next((x for x in range(head, brace) if t[x] == "of"), -1)
                    if mark > 0:
                        found, var = (mark + 1, brace - 1), (head + 1 + (t[head + 1] in ("const", "let", "var")), mark)
                        break
                if brace < 0:
                    break
                i = brace
        if found is None or not names & {t[x] for x in range(*var)}:
            return None, None
        where, a, b = f, *found
        name = t[a] if b - a == 1 and s.k[a] == "i" else ""
        if name:
            if name in f.values:
                a, b = f.values[name]
            elif name in f.imports:
                target = resolve_import(self.tree, s.name, f.imports[name][0])
                got = self.exported(target, f.imports[name][1]) if target else None
                if not got or got[1] < 0:
                    return None, None
                where, a, b = got
                if b - a == 1 and where.src.t[a] in where.values:
                    a, b = where.values[where.src.t[a]]
        if where.src.t[a] != "[":
            return None, None
        return [(where, x, y) for x, y in where.src.args(a)], [t[x] for x in range(*var)]

    def _row(self, f: JsFile, a: int, b: int, var: list) -> dict:
        """Names a loop header binds for one element: ``row``, ``{ path, handler }`` or ``[path, handler]``."""
        if var[0] == "{":
            keys = [w for w in var if re.fullmatch(r"[\w$]+", w)]
            return {k: (f, *got) for k in keys for got in [self.option(f, (a, b), k)] if got}
        if var[0] == "[" and f.src.t[a] == "[":
            return {k: (f, *r) for k, r in zip([w for w in var if re.fullmatch(r"[\w$]+", w)], f.src.args(a))}
        return {var[0]: (f, a, b)}

    def _replayed(self, row: tuple, site: tuple, node=None) -> None:
        here, verb, path_rng, rest, at, f = row
        self.site = site
        if verb and not isinstance(verb[0], str):
            a, b = verb
            while f.src.t[b - 1] == ")" and f.src.t[b - 3] in ("toLowerCase", "toUpperCase"):
                b -= 4
            word = (self.text(f, a, b) or "").lower()
            if word not in _VERBS:
                self.res.skip("express", site[0], site[1], site[0].raw(site[1], site[1] + 12), "the method is computed at run time")
                self.site = None
                return
            verb = _VERBS[word]
        self.endpoint(f, node or here, verb, path_rng, rest, at)
        self.site = None

    def replay(self) -> None:
        """Every call of a registration helper as the registration it makes."""
        names = {n for fn, _ in self.helpers.values() for n in {fn.name} | {n for n, row in fn.file.values.items() if fn.file.function_at(row[0]) is fn} if n}
        used: set = set()
        for f in [f for f in self.files.values() if f] if names else ():
            s = f.src
            for i in range(s.n):
                if s.t[i] not in names or s.t[i + 1] != "(" or s.k[i] != "i" or s.t[i - 1] == "function" or s.t[s.end(i + 1) + 1] == "{":
                    continue
                fn = self.value(f, s.before(i)[1], i + 1)
                if not isinstance(fn, Function) or id(fn) not in self.helpers or fn.file is f and fn.a <= i < fn.b:
                    continue
                args = s.args(i + 1)
                used.add(id(fn))
                for row in self.helpers[id(fn)][1]:
                    index = next((n for n, v in fn.nodes.items() if v is row[0]), None)
                    node = row[0] if index is None else self.value(f, *args[index]) if index < len(args) else None
                    if not isinstance(node, Node):
                        self.res.skip("express", s, i, s.raw(i, s.end(i + 1) + 1), "the router given to the helper was not found")
                        continue
                    self.env = {p[0]: (f, *args[n]) for n, p in enumerate(fn.params) if p[0] and n < len(args)}
                    self._replayed(row, (s, i), node)
                    self.env = {}
        for key, (fn, rows) in self.helpers.items():
            if key not in used:
                for _, _, rng, _, at, f in rows:
                    self.res.skip("express", f.src, at, f.src.raw(*rng), f"the path is a parameter of {fn.name or 'a function'}, and no call of it was found")

    # ── calls ────────────────────────────────────────────────────────────────

    def receiver(self, f: JsFile, dot: int, chain: dict):
        """Router the call after the dot at ``dot`` is made on."""
        s = f.src
        j = dot - 1
        if s.t[j] == ")":
            return chain.get(j) or f.made.get(j)
        name, first = s.before(j)
        if not name or s.t[first - 1] in (".", "?."):
            return None
        return f.bound(name, j) or (self._param(f, name, j)) or self._imported(f, name, j)

    def _imported(self, f: JsFile, name: str, at: int):
        if name in f.imports and f.imports[name][0].startswith((".", "@/", "~/")):
            got = self._name(f, name, at, 0)
            return got if isinstance(got, Node) else None
        return None

    def _param(self, f: JsFile, name: str, at: int):
        """A router that is a parameter of an enclosing function."""
        s = f.src
        j, limit = s.up[at], 300
        while j >= 0 and limit:
            fn = f.by_brace.get(j)
            if fn:
                for index, (param, _) in enumerate(fn.params):
                    if param == name:
                        return self.param_node(fn, index)
            j, limit = s.up[j], limit - 1
        return None

    def calls(self, f: JsFile) -> None:
        s = f.src
        t, k = s.t, s.k
        chain: dict = {}                              # ")" of a call -> Node, or (Node, path range, guards) of .route(path)
        for i in range(1, s.n):
            if k[i] != "i":
                continue
            if t[i - 1] in (".", "?.") and k[i - 1] == "p":
                x = t[i]
                if x not in _VERBS and x not in ("use", "route", "register", "addHook", "param", "set", "engine", "decorate", "listen", "prefix"):
                    continue
                paren = s.skip_generic(i + 1)
                if t[paren] != "(":
                    continue
                node = self.receiver(f, i - 1, chain)
                if node is None:
                    continue
                self._call(f, x, i, paren, node, chain)
            elif t[i - 1] in ("(", ",") and t[i + 1] in (")", ",") and s.up[i] >= 0 and t[s.up[i]] == "(":
                self._passed(f, i)
            elif t[i + 1] == "[" and t[s.end(i + 1) + 1] == "(" and (f.bound(t[i], i) or t[i] in _PARAMS and self._param(f, t[i], i)):
                paren = s.end(i + 1) + 1
                args = s.args(paren)
                if len(args) > 1 and self.deferred(f, f.bound(t[i], i) or self._param(f, t[i], i), (i + 2, s.end(i + 1)), args[0], args[1:], i):
                    continue
                self.res.skip("express", s, i, s.raw(i, s.end(paren) + 1), "the method is computed at run time")

    def _passed(self, f: JsFile, i: int) -> None:
        """A router given to a function that registers routes on it."""
        s = f.src
        node = f.bound(s.t[i], i) or self._param(f, s.t[i], i)
        if node is None:
            return
        paren = s.up[i]
        if s.t[paren - 1] in ("use", "register", "get", "post") and s.t[paren - 2] == ".":
            return
        if s.t[paren - 1] == ")":                    # require("./routes")(app)
            first = s.m[paren - 1]
            name, first = s.before(first - 1)
        else:
            name, first = s.before(paren - 1)
        got = self.value(f, first, paren) if name else None
        index = next((n for n, (a, b) in enumerate(s.args(paren)) if a <= i < b), 0)
        if isinstance(got, tuple) and got[0] == "class" and got[1]:
            got = got[1].functions.get(got[2] + ".constructor")
        if isinstance(got, Function):
            child = self.param_node(got, index)
            if child:
                node.mount(i, child)

    def _call(self, f: JsFile, x: str, i: int, paren: int, node, chain: dict) -> None:
        s = f.src
        t, k = s.t, s.k
        args, close = s.args(paren), s.end(paren)
        if isinstance(node, tuple):                  # router.route("/x").get(a, b).post(c)
            router, path_rng, guards = node
            if x in _VERBS:
                self.endpoint(f, router, _VERBS[x], path_rng, args, i, guards)
            chain[close] = node
            return
        chain[close] = node
        if x == "prefix" and node.fw == "koa" and len(args) == 1:
            node.prefix = self.tree.string(s, *args[0])
        elif x in _VERBS:
            if len(args) < 2 or self._looks_like_data(f, *args[-1]) and node.fw != "fastify":
                return
            if node.fw == "koa" and len(args) > 2 and k[args[1][0]] == "s":      # router.get("name", "/path", handler)
                args = args[1:]
            first = args[0]
            if k[first[0]] == "i" and self.tree.string(s, *first) is None and f.function_at(first[0]):
                return
            rest, extra = args[1:], []
            if node.fw == "fastify" and t[rest[0][0]] == "{":
                extra, handler = self._options(f, rest[0])
                rest = rest[1:] or ([handler] if handler else [])
                if not rest:
                    return
            if extra or not self.deferred(f, node, _VERBS[x], first, rest, i):
                self.endpoint(f, node, _VERBS[x], first, rest, i, extra)
        elif x == "route" and args and t[args[0][0]] == "{":
            self._fastify_route(f, node, args[0], i)
        elif x == "route" and args:
            chain[close] = (node, args[0], [])
        elif x == "addHook" and len(args) == 2 and t[args[0][0]] in _HOOKS:
            node.use(i, self.middleware(f, *args[1], "app" if node.root else "router", fw=node.fw), "all")
        elif x in ("use", "register"):
            self._use(f, node, args, i)

    def _looks_like_data(self, f: JsFile, a: int, b: int) -> bool:
        return f.src.t[a] == "{" or f.src.k[a] in "sdn" or f.src.t[a] in ("true", "false", "null", "undefined")

    def _options(self, f: JsFile, rng: tuple) -> tuple:
        guards = []
        for hook in sorted(_HOOKS):
            got = self.option(f, rng, hook)
            if got:
                guards += self.middleware(f, *got, "route", fw="fastify")
        return guards, self.option(f, rng, "handler")

    def _fastify_route(self, f: JsFile, node: Node, rng: tuple, i: int) -> None:
        s = f.src
        method, url = self.option(f, rng, "method"), self.option(f, rng, "url") or self.option(f, rng, "path")
        guards, handler = self._options(f, rng)
        if not method or not url:
            return
        names = tuple(s.t[j].upper() for j in range(*method) if s.k[j] == "s" and s.t[j].upper() in METHODS) or (ANY,)
        self.endpoint(f, node, names, url, [handler] if handler else [], i, guards)

    def _use(self, f: JsFile, node: Node, args: list, i: int) -> None:
        s = f.src
        t, k = s.t, s.k
        if not args:
            return
        prefixes, rest = [""], args
        first = args[0]
        if t[first[0]] == "[" and all(k[a] in "sd" for a, _ in s.args(first[0])):
            prefixes, rest = [self.tree.string(s, *r) for r in s.args(first[0])], args[1:]
        elif k[first[0]] in "sd" or self.tree.string(s, *first) is not None:
            prefixes, rest = [self.tree.string(s, *first)], args[1:]
        elif k[first[0]] == "r" or len(args) > 1 and isinstance(self.value(f, *args[-1]), Node) and not isinstance(self.value(f, *first), (Node, Function)) \
                and kind_of(s.dotted(first[0])[0]) == "other" and t[s.dotted(first[0])[1]] in (",", "+", "["):
            prefixes, rest = [None], args[1:]           # a prefix that cannot be read
        level = "app" if node.root else "router"
        mws, children = [], []
        opts = next((r for r in args[1:] if t[r[0]] == "{"), None)
        if opts and node.fw == "fastify":
            got = self.option(f, opts, "prefix")
            prefixes, rest = [self.tree.string(s, *got) if got else ""], args[:1]
        for a, b in rest:
            if t[a] in ("fp", "fastifyPlugin") and t[a + 1] == "(" and s.args(a + 1):
                a, b = s.args(a + 1)[0]
            got = self.value(f, a, b)
            child = got if isinstance(got, Node) else None
            if isinstance(got, Function) and node.fw == "fastify":
                child = self.param_node(got, 0)
            if child is not None and child is not node:
                children.append((child, list(mws)))
            elif node.fw != "fastify":
                mws += self.middleware(f, a, b, level)
                name = s.dotted(a)[0]
                if (got is None or isinstance(got, tuple)) and kind_of(name) == "other" and name.lower().endswith(("routes", "router")) and t[s.dotted(a)[1]] != "(":
                    self.res.skip(node.fw, s, a, "mount of " + s.raw(a, b), "no router was recognised behind this name")
        for prefix in prefixes[:20]:
            for child, before in children:
                node.mount(i, child, prefix, before)
            if not children and prefix is not None:
                node.use(i, mws, "after", prefix)


def extract(tree, res: Result) -> list:
    prog = Program(tree, res)
    for src in tree.find("js", HINT):
        prog.file(src.name)
    seen: set = set()
    while len(seen) < len(prog.files):               # resolving an import can open further files
        for name in sorted(set(prog.files) - seen):
            seen.add(name)
            if prog.files[name]:
                prog.calls(prog.files[name])
    prog.replay()
    for n in prog.nodes:
        n.mounts = [m for m in n.mounts if m[1].ends or m[1].mounts]
    return [n for n in prog.nodes if n.ends or n.mounts]
