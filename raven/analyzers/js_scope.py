"""Scopes, names and call sites of one script, read from the token stream of ``js_endpoints`` in one pass.

The structural half of ``js_calls``: it knows where functions, classes and webpack modules begin and end, which names
they define and where something is called, assigned, imported or exported. It gives no meaning to any of it.
TypeScript types are stepped over. Like the tokenizer this is no full parser: odd code yields fewer names, not an error.
"""
from __future__ import annotations

import re
from bisect import bisect_right
from functools import cached_property
from typing import Any

from .js_endpoints import _Tokens

MAX_KEYS = 80                       # names kept of one object

_CONTROL = frozenset(("if", "for", "while", "switch", "catch", "with", "function", "return", "typeof", "await", "super"))
_STATEMENT = frozenset(("const", "let", "var", "class", "export", "import", "return", "if", "for", "while", "switch", "throw", "try",
                        "function", "break", "continue", "do"))
_INFIX = frozenset(("in", "of", "instanceof", "as", "satisfies", "extends"))
_PREFIX = frozenset(("new", "typeof", "await", "void", "delete", "async", "yield", "return", "throw", "case", "else", "default"))
_SELF = frozenset(("this", "_this", "self", "that", "_self"))
_NUM = re.compile(r"\d[\w.]*")


def before_generic(mod, opener: int) -> int:
    """Last token of the callee: what is before "(" and before ``<User[]>``."""
    j, depth = opener - 1, 0
    if mod.kinds[j] != ">" or not mod.ts:
        return j
    while j > 0:
        depth += (mod.kinds[j] == ">") - (mod.kinds[j] == "<")
        j -= 1
        if not depth:
            break
    return j


class _Scope:
    """A module, function or class. ``names``: name -> [(position, visible until, op, kind, where)]."""

    __slots__ = ("mod", "start", "end", "parent", "kind", "names", "this", "params", "body", "returns", "label", "arrow", "base",
                 "methods", "exports", "module_id")

    def __init__(self, mod, start, end, parent, kind, label=""):
        self.mod, self.start, self.end, self.parent, self.kind, self.label = mod, start, end, parent, kind, label
        self.names, self.this, self.methods = {}, {}, {}
        self.params, self.body, self.returns, self.arrow, self.base, self.exports = (), -1, [], False, -1, None
        self.module_id = ""             # set for a webpack module: function(module, exports, require)


# ── one script ───────────────────────────────────────────────────────────────

class _Mod:
    """Tokens, scopes and names of one script."""

    def __init__(self, text: str, url: str, document: str, ts: bool, meter: list):
        self.text, self.url, self.document, self.ts, self.meter = text, url, document, ts, meter
        self.tok = _Tokens(text)
        self.kinds, self.vals, self.match = self.tok.kinds, self.tok.vals, self.tok.match
        self.count = self.tok.count
        self.top = _Scope(self, -1, self.count, None, "module")
        self.scopes = [self.top]
        self.starts = [-1]
        self.calls: dict = {}           # last word of the callee -> indices of "("
        self.changes: dict = {}         # variable -> [(position, member or "", method, value index)]
        self.exports: dict = {}         # name -> ("at", index) | ("name", local name) | ("from", specifier, name)
        self.stars: list = []           # export * from
        self.webpack: dict = {}         # module id -> _Scope
        self.members: dict = {}         # x.NAME = value: NAME -> [index]
        self.queries: list = []         # RTK Query: index of the function behind ``query:``
        self.imports: set = set()
        self.esm = False
        self.templates: dict = {}
        self.consumed: set = set()
        self.missing: set = set()
        self.declared: set = set()      # "=" tokens that belong to a declaration
        self.room = meter[0] + 200_000 + 12 * self.count        # steps for finding the ends of expressions: linear
        self._scan()

    # positions: a template hole is a small token stream of its own inside the scope of the template
    def scope_at(self, i: int) -> _Scope:
        s = self.scopes[bisect_right(self.starts, i) - 1]
        while s.end < i and s.parent is not None:
            s = s.parent
        return s

    # -- expression borders
    def skip(self, j: int, stop: str = ",;") -> int:
        """Index of the token that ends the expression starting at ``j``."""
        kinds, match, n = self.kinds, self.match, self.count
        start, steps = j, 0
        while j < n and steps < 20_000:
            k = kinds[j]
            steps += 1
            self.meter[0] += 1
            if k in "([{" and k:
                if k == "{" and j > start and kinds[j - 1] in ("w", "s", ")", "]") and self.vals[j - 1] not in _PREFIX | _INFIX:
                    head = j - 1                    # "class x {", "function() {": part of it. Otherwise a new statement
                    if not (kinds[head] == ")" or any(self.vals[q] == "class" for q in range(max(start, j - 6), j))):
                        return j
                end = match[j]
                if end < 0:
                    return j
                j = end + 1
                continue
            if k in ")]}" or k in stop:
                return j
            if k in ("w", "s", "t") and j > start:
                p, word = kinds[j - 1], self.vals[j]
                if (p in (")", "]", "}", "s", "t", "r") or p == "w" and self.vals[j - 1] not in _PREFIX | _INFIX) \
                        and not (k == "w" and word in _INFIX) and not (p == "w" and self.vals[j - 1] in ("function", "class", "get", "set", "static")):
                    return j                        # two operands in a row: the line ended without a semicolon
                if k == "w" and word in _STATEMENT and word not in ("function", "class", "import"):
                    return j
            j += 1
        return j

    def _type(self, j: int, ends: str) -> int:
        """Step over a TypeScript type that starts at ``j`` (after the colon)."""
        kinds, match, depth = self.kinds, self.match, 0
        for _ in range(80):
            k = kinds[j]
            if k == "":
                return j
            if k == "<":
                depth += 1
            elif k == ">" and kinds[j - 1] != "=":
                depth -= 1
            elif depth <= 0 and k in ends and not (k == "{" and kinds[j - 1] in (":", "|", "&")) and not (k == "=" and kinds[j + 1] == ">" and ")" in ends):
                return j
            if k in ("(", "[", "{"):
                if match[j] < 0:
                    return j
                j = match[j]
            j += 1
        return j

    # -- parameters and patterns
    def _pattern(self, opener: int) -> list:
        """``{a, b: c, d = 1}`` -> [(local name, key, index of the default or -1)]; nested patterns are left out."""
        kinds, vals, close, out, j = self.kinds, self.vals, self.match[opener], [], opener + 1
        while 0 < j < close and len(out) < MAX_KEYS:
            if kinds[j] in ("w", "s"):
                key, local, default = vals[j], vals[j], -1
                j += 1
                if kinds[j] == ":":
                    local = vals[j + 1] if kinds[j + 1] == "w" else ""
                    j += 2 if local else 1
                if kinds[j] == "=":
                    default = j + 1
                if local:
                    out.append((local, key, default))
            j = self.skip(j) + 1
        return out

    def _params(self, opener: int) -> tuple:
        """Parameter list as ("name", name, default), ("pick", [(local, key, default)]) or ("rest", name, -1)."""
        kinds, vals, close, out, j = self.kinds, self.vals, self.match[opener], [], opener + 1
        while j < close and len(out) < 30:
            rest = kinds[j] == "." and kinds[j + 1] == "."
            while kinds[j] in (".", "@") or kinds[j] == "w" and vals[j] in ("private", "public", "protected", "readonly") and kinds[j + 1] == "w":
                j += 1
            if kinds[j] == "{":
                out.append(("pick", self._pattern(j), -1))
                j = self.match[j] + 1 if self.match[j] > 0 else close
            else:
                out.append(("rest" if rest else "name", vals[j] if kinds[j] == "w" else "", -1))
                j += 1
            if self.ts:
                if kinds[j] == "?":
                    j += 1
                if kinds[j] == ":":
                    j = self._type(j + 1, ",=)")
            if kinds[j] == "=" and out[-1][0] == "name":
                out[-1] = ("name", out[-1][1], j + 1)
            j = self.skip(j) + 1
        return tuple(out)

    def _function(self, parent: _Scope, start: int, params: int, body: int, label: str = "", arrow: bool = False) -> _Scope:
        """New function scope. ``params``: index of "(" or of the single parameter; ``body``: first token of the body."""
        end = self.match[body] if self.kinds[body] == "{" else self.skip(body) - 1 if self.meter[0] < self.room else parent.end
        s = _Scope(self, start, end if end >= body else self.count, parent, "function", label)
        s.params = self._params(params) if self.kinds[params] == "(" else (("name", self.vals[params], -1),)
        s.body, s.arrow = body, arrow
        if self.kinds[start - 1] == ":" and self._is_module(start - 2, s):
            s.module_id = self.vals[start - 2]
            self.webpack.setdefault(s.module_id, s)
        self.scopes.append(s)
        self.starts.append(start)
        return s

    def _is_module(self, key: int, fn: _Scope) -> bool:
        """``123: (e, t, n) => {``, ``"./src/a.js": function(``, ``"aB3+": function(``: an entry of webpack's module table."""
        word = self.vals[key]
        return len(fn.params) <= 3 and self.kinds[key - 1] in ("{", ",") and (
            bool(_NUM.fullmatch(word)) or self.kinds[key] == "s" and ("/" in word or len(word) == 4))

    def _define(self, scope: _Scope, name: str, pos: int, until: int, op: str, kind: str, where: Any) -> None:
        defs = scope.names.setdefault(name, [])
        if len(defs) < 60:
            defs.append((pos, until, op, kind, where))

    def _owner(self, scope: _Scope) -> _Scope:
        """Where ``this.x`` lives: the class, or what surrounds the (constructor) function."""
        while scope.parent is not None:
            if scope.kind == "class":
                return scope
            if scope.kind == "function" and not scope.arrow:
                return scope.parent
            scope = scope.parent
        return scope

    def _after_params(self, close: int) -> int:
        """Index after an optional TypeScript return type."""
        if self.ts and self.kinds[close + 1] == ":":
            return self._type(close + 2, "{;,)=")
        return close + 1

    def _scan(self) -> None:
        """One pass: scopes, definitions, calls, imports and exports."""
        kinds, vals, match = self.kinds, self.vals, self.match
        scope, blocks, quiet = self.top, [], -1
        i, n = 0, self.count
        while i < n:
            while i > scope.end and scope.parent is not None:
                scope = scope.parent
            while blocks and i > blocks[-1]:
                blocks.pop()
            k = kinds[i]
            until = blocks[-1] if blocks else n
            if k == "{":
                if match[i] > 0:
                    blocks.append(match[i])
            elif k == "(":
                close, prev = match[i], i - 1
                if close < 0:
                    i += 1
                    continue
                if prev >= 0 and kinds[prev] == ">" and self.ts:
                    prev = before_generic(self, i)
                after = self._after_params(close)
                if kinds[after] == "=" and kinds[after + 1] == ">":
                    scope = self._function(scope, i, i, after + 2, self._label(i), True)
                    quiet = max(quiet, close)
                elif prev >= 0 and kinds[prev] in ("w", "s") and kinds[after] == "{" and vals[prev] not in _CONTROL and (
                        kinds[prev - 1] in ("{", ",", ";", "}", "*", "") or vals[prev - 1] in ("async", "get", "set", "static", "private", "public", "protected")
                        or self.ts and kinds[prev - 1] in (")", "s", "w")):
                    owner = scope                                   # a method of a class or an object literal
                    scope = self._function(scope, i, i, after, vals[prev])
                    quiet = max(quiet, close)
                    if owner.kind == "class" and blocks and blocks[-1] == match[owner.body]:
                        owner.methods.setdefault(vals[prev], scope)
                    elif owner.kind != "class" and self._is_module(prev, scope):
                        scope.module_id = vals[prev]
                        self.webpack.setdefault(vals[prev], scope)
                elif prev >= 0 and kinds[prev] in ("w", ")", "]"):
                    word = vals[prev] if kinds[prev] == "w" else vals[prev - 1] if kinds[prev - 1] in ("w", "s") else ""
                    if word and word not in _CONTROL:
                        self.calls.setdefault(word, []).append(i)
                        self._change(i, prev, word)
            elif k == "w":
                word = vals[i]
                if kinds[i + 1] == "=" and kinds[i + 2] == ">" and kinds[i - 1] != ".":
                    scope = self._function(scope, i, i, i + 3, self._label(i), True)
                elif word == "function" and kinds[i - 1] != ".":
                    j = i + 1 + (kinds[i + 1] == "*")
                    name = vals[j] if kinds[j] == "w" else ""
                    j += bool(name)
                    if kinds[j] == "(" and match[j] > 0:
                        body = self._after_params(match[j])
                        if kinds[body] == "{" and match[body] > 0:
                            outer = scope
                            label = name or self._label(i)
                            scope = self._function(scope, i, j, body, label)
                            if name:
                                self._define(outer, name, i, outer.end if outer.kind == "function" else n, "=", "function", scope)
                            quiet = max(quiet, match[j])
                            i = j                   # the "(" of a function is no call
                elif word == "class" and kinds[i - 1] != ".":
                    j = i + 1
                    name = vals[j] if kinds[j] == "w" and vals[j] not in ("extends", "implements") else ""
                    j += bool(name)
                    if kinds[j] == "<":
                        j = self._type(j, "{")
                    parent = j + 1 if vals[j] == "extends" else -1
                    while kinds[j] not in ("{", "", ";"):
                        j = match[j] + 1 if kinds[j] in ("(", "[") and match[j] > 0 else j + 1
                    if kinds[j] == "{" and match[j] > 0:
                        made = _Scope(self, i, match[j], scope, "class", name or self._label(i))
                        made.body, made.base = j, parent
                        self.scopes.append(made)
                        self.starts.append(i)
                        if name:
                            self._define(scope, name, i, scope.end, "=", "class", made)
                        self._fields(made)
                        scope = made
                elif word in ("const", "let", "var") and kinds[i - 1] != ".":
                    self._declare(scope, i, until if word != "var" else scope.end)
                elif word == "return":
                    fn = scope
                    while fn is not None and fn.kind != "function":
                        fn = fn.parent
                    if fn is not None and len(fn.returns) < 20:
                        fn.returns.append(i + 1)
                elif word == "import" and kinds[i + 1] not in ("(", "."):
                    self._import(i)
                elif word == "export" and kinds[i - 1] != ".":
                    self._export(i)
                elif word == "query" and kinds[i + 1] == ":" and len(self.queries) < 3000:
                    self.queries.append(i + 2)
            elif k == "=" and kinds[i + 1] not in ("=", ">") and i > quiet and i:
                self._assign(scope, i, until)
            i += 1
        order = sorted(range(len(self.scopes)), key=lambda q: self.starts[q])
        self.scopes, self.starts = [self.scopes[q] for q in order], [self.starts[q] for q in order]

    @cached_property
    def opens(self) -> dict:
        """Closing bracket -> opening bracket."""
        return {c: o for o, c in enumerate(self.match) if c > 0}

    @cached_property
    def lines(self) -> list:
        return [m.start() for m in re.finditer("\n", self.text)]

    @cached_property
    def braces(self) -> list:
        return [q for q in range(self.count) if self.kinds[q] == "{" and self.match[q] > 0]

    def _label(self, i: int) -> str:
        """Name given to the function or class that starts at ``i``: ``x = ``, ``x: ``."""
        kinds, j = self.kinds, i - 1
        if self.vals[j] == "async":
            j -= 1
        while kinds[j] == "(":                       # wrapped: memo(function() ...), (0, x)
            j -= 1
        if kinds[j] in ("=", ":") and kinds[j - 1] in ("w", "s"):
            return self.vals[j - 1]
        return ""

    def _declare(self, scope: _Scope, i: int, until: int) -> None:
        kinds, vals, j = self.kinds, self.vals, i + 1
        for _ in range(3000):
            if kinds[j] == "w":
                name, pattern = vals[j], None
                j += 1
            elif kinds[j] == "{" and self.match[j] > 0:
                name, pattern = "", self._pattern(j)
                j = self.match[j] + 1
            elif kinds[j] == "[" and self.match[j] > 0:          # const [params] = useSearchParams()
                name, pattern = "", [(vals[q], str(at), -1) for at, q in enumerate(
                    q for q in range(j + 1, min(self.match[j], j + 12)) if kinds[q] == "w")]
                j = self.match[j] + 1
            else:
                return
            if self.ts and kinds[j] == ":":
                j = self._type(j + 1, "=;,)")
            if kinds[j] == "=" and kinds[j + 1] != "=":
                if pattern is None:
                    self._define(scope, name, j + 1, until, "=", "at", j + 1)
                else:
                    for local, key, default in pattern:
                        self._define(scope, local, j + 1, until, "=", "pick", (j + 1, key, default))
                self.declared.add(j)
                j = self.skip(j + 1)
            elif name:
                self._define(scope, name, j, until, "", "none", -1)
            if kinds[j] != ",":
                return
            j += 1

    def _fields(self, cls: _Scope) -> None:
        """``baseUrl = "/api"`` directly in a class body."""
        kinds, vals, match = self.kinds, self.vals, self.match
        j, close = cls.body + 1, match[cls.body]
        while j < close:
            k = kinds[j]
            if k == "w":
                name, q = vals[j], j + 1
                if self.ts and kinds[q] in ("!", "?"):
                    q += 1
                if self.ts and kinds[q] == ":":
                    q = self._type(q + 1, "=;})")
                if kinds[q] == "=" and kinds[q + 1] not in ("=", ">"):
                    self.declared.add(q)
                    cls.this.setdefault(name, []).append(q + 1)
                    j = max(self.skip(q + 1), q + 1)
                    continue
            if k in ("(", "{", "[") and match[j] > 0:
                j = match[j]
            j += 1

    def _assign(self, scope: _Scope, i: int, until: int) -> None:
        """``x = v``, ``x += v``, ``x.y = v``, ``this.y = v``."""
        kinds, vals = self.kinds, self.vals
        if i in self.declared:                      # read by _declare or _fields
            return
        j, op = i - 1, "="
        if kinds[j] in ("+", "|", "&", "?") and j:
            op = "+=" if kinds[j] == "+" else "="
            while kinds[j] in ("+", "|", "&", "?"):
                j -= 1
        if kinds[j] == "]" and kinds[j - 1] == "s" and kinds[j - 2] == "[" and kinds[j - 3] == "w":
            return self._note(vals[j - 3], i, vals[j - 1], "", i + 1)
        if kinds[j] != "w" or _NUM.fullmatch(vals[j]):
            return
        name = vals[j]
        if kinds[j - 1] != ".":
            target = scope
            while target.parent is not None and name not in target.names and not any(name == p[1] for p in target.params):
                target = target.parent
            self._define(target, name, i + 1, until, op, "at", i + 1)
            return
        owner = vals[j - 2] if kinds[j - 2] == "w" else ""
        if owner in _SELF and kinds[j - 3] != ".":
            at = self._owner(scope).this.setdefault(name, [])
            if len(at) < 20:
                at.append(i + 1)
        if owner:
            self._note(owner, i, name, "", i + 1)
        if len(self.members.setdefault(name, [])) < 5:
            self.members[name].append(i + 1)

    def _note(self, name: str, pos: int, member: str, method: str, where: int) -> None:
        rows = self.changes.setdefault(name, [])
        if len(rows) < 400:
            rows.append((pos, member, method, where))

    def _change(self, opener: int, prev: int, word: str) -> None:
        """``p.append("k", v)``, ``u.searchParams.set("k", v)``, ``xhr.setRequestHeader("X", v)``, ``xhr.send(v)``."""
        kinds, vals = self.kinds, self.vals
        if word not in ("append", "set", "setRequestHeader", "send", "setBaseURL") or kinds[prev - 1] != ".":
            return
        j = prev - 2
        if vals[j] in ("searchParams", "headers", "common") and kinds[j - 1] == ".":
            j -= 2
        if kinds[j] == "w":
            self._note(vals[j], opener, "", word, opener + 1)

    def _import(self, i: int) -> None:
        kinds, vals, names, j = self.kinds, self.vals, [], i + 1
        if vals[j] == "type" and kinds[j + 1] in ("w", "{") and vals[j + 1] != "from":
            return
        for _ in range(4):
            if kinds[j] == "w" and vals[j] != "from":
                names.append((vals[j], "default"))
                j += 1
            elif kinds[j] == "*" and vals[j + 1] == "as":
                names.append((vals[j + 2], "*"))
                j += 3
            elif kinds[j] == "{" and self.match[j] > 0:
                names += [(local, name) for name, local in self._as_list(j)]
                j = self.match[j] + 1
            if kinds[j] != ",":
                break
            j += 1
        j += vals[j] == "from" and kinds[j] == "w"
        if kinds[j] != "s":
            return
        self.esm = True
        self.imports.add(vals[j])
        for local, name in names:
            self._define(self.top, local, i, self.count, "=", "import", (vals[j], name))

    def _as_list(self, opener: int) -> list:
        """``{a as b, c}`` -> [(a, b), (c, c)]."""
        kinds, vals, out, j = self.kinds, self.vals, [], opener + 1
        while j < self.match[opener] and len(out) < 2000:
            if kinds[j] in ("w", "s"):
                if vals[j + 1] == "as" and kinds[j + 1] == "w":
                    out.append((vals[j], vals[j + 2]))
                    j += 2
                else:
                    out.append((vals[j], vals[j]))
            j += 1
        return out

    def _export(self, i: int) -> None:
        kinds, vals, j = self.kinds, self.vals, i + 1
        self.esm = True
        if kinds[j] == "{" and self.match[j] > 0:
            end = self.match[j] + 1
            source = vals[end + 1] if vals[end] == "from" and kinds[end + 1] == "s" else ""
            for local, name in self._as_list(j):
                self.exports[name] = ("from", source, local) if source else ("name", local)
            if source:
                self.imports.add(source)
        elif kinds[j] == "*" and vals[j + 1] == "from" and kinds[j + 2] == "s":
            self.stars.append(vals[j + 2])
            self.imports.add(vals[j + 2])
        elif vals[j] == "default":
            name = vals[j + 2] if vals[j + 1] in ("function", "class") and kinds[j + 2] == "w" else ""
            self.exports["default"] = ("name", name) if name and name != "extends" else ("at", j + 1)
        else:
            j += vals[j] == "async"
            name = vals[j + 1]
            if vals[j] in ("const", "let", "var", "function", "class") and kinds[j + 1] == "w":
                self.exports[name] = ("name", name)


class _Hole:
    """The token stream of one ``${...}``, evaluated in the scope of its template."""

    def __init__(self, text: str, mod: Any, at: int):
        self.tok = _Tokens(text)
        self.kinds, self.vals, self.match, self.count = self.tok.kinds, self.tok.vals, self.tok.match, self.tok.count
        self.text, self.ts, self.root = text, mod.ts, mod.root if isinstance(mod, _Hole) else mod
        self.at, self.meter = mod.at if isinstance(mod, _Hole) else at, mod.meter
        self.templates, self.consumed = {}, set()

    def scope_at(self, i: int) -> _Scope:
        return self.root.scope_at(self.at)

    skip, _type = _Mod.skip, _Mod._type
    opens = cached_property(_Mod.opens.func)
