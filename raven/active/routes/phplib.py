"""PHP functions, classes and callbacks of a tree, for the extractors of code that is not built on classes alone."""
from __future__ import annotations

import re

from .behaviour import Body, Judge

MAX_FILES = 3000                    # files of one kind that are turned into tokens
_DEFINES = re.compile(r"\bfunction\s{1,9}&?\s{0,9}(\w{1,100})\s{0,9}\(")
_GLOBALS = {"$_GET": "query", "$_POST": "body", "$_REQUEST": "body", "$_FILES": "body", "$_COOKIE": "cookie"}
# Calls that change data, files or accounts, or run code.
_CHANGES = re.compile(r"""^(?:(?:update|add|delete|set)_(?:option|site_option|network_option|user_meta|post_meta|term_meta|metadata|user_option|transient|role|cap|theme_mod)|wp_(?:insert|update|delete|trash|publish|
    create|set)_\w{1,40}|wp_handle_(?:upload|sideload)|media_handle_\w{1,20}|wp_mail|activate_plugin|deactivate_plugins|delete_plugins|switch_theme|move_uploaded_file|file_put_contents|fwrite|unlink|rename|
    rmdir|mkdir|eval|exec|shell_exec|system|passthru|proc_open|mail|copy|extract|grant_super_admin|dbDelta|unserialize|maybe_unserialize)$""", re.X)
_DB_CHANGES = frozenset(("insert", "update", "delete", "replace", "query", "exec", "save", "execute"))


class Code:
    """Finds the body behind a name, and judges it."""

    def __init__(self, tree, res):
        self.tree, self.res = tree, res
        self.judge = Judge(self.resolve)
        self._spans: dict = {}
        self._where: dict = None                    # function or method name -> files
        self._classes: dict = {}                    # file -> [(name, parent, "{", end)]
        self._methods: dict = {}
        self._defs: dict = {}                       # file -> {(class, name): (paren, a, b)}

    def files(self, name: str) -> list:
        if self._where is None:
            self._where = {}
            for file, text in sorted(self.tree.texts.items()):
                if self.tree.lang(file) == "php":
                    for word in set(_DEFINES.findall(text)):
                        self._where.setdefault(word.lower(), []).append(file)
        return self._where.get(name.lower(), [])

    def classes(self, s) -> list:
        if s.name not in self._classes:
            rows = []
            for i in range(s.n):
                if s.t[i] in ("class", "trait", "interface") and s.k[i] == "i" and s.k[i + 1] == "i" and s.t[i - 1] not in ("::", "->"):
                    j = i + 2
                    parent = s.t[j + 1].rpartition("\\")[2] if s.t[j] == "extends" else ""
                    while j < i + 60 and s.t[j] not in ("{", ";", ""):
                        j += 1
                    if s.t[j] == "{":
                        rows.append((s.t[i + 1], parent, j, s.end(j)))
            self._classes[s.name] = rows
        return self._classes[s.name]

    def owner(self, s, i: int) -> tuple:
        """The class around token ``i``."""
        return next((c for c in self.classes(s) if c[2] < i < c[3]), ("", "", -1, -1))

    def defs(self, s) -> dict:
        if s.name not in self._defs:
            out: dict = {}
            for i in range(s.n):
                if s.t[i] != "function" or s.k[i] != "i":
                    continue
                at = i + 1 + (s.t[i + 1] == "&")
                if s.k[at] != "i" or s.t[at + 1] != "(":
                    continue
                j = s.end(at + 1) + 1
                while j < at + 300 and s.t[j] not in ("{", ";", ""):
                    j += 1
                if s.t[j] == "{":
                    out.setdefault((self.owner(s, i)[0].lower(), s.t[at].lower()), (at + 1, j + 1, s.end(j)))
            self._defs[s.name] = out
        return self._defs[s.name]

    def methods(self, s) -> dict:
        """Method name -> ``[(class, row)]`` of a file."""
        if s.name not in self._methods:
            out = self._methods[s.name] = {}
            for (owner, word), row in self.defs(s).items():
                if owner:
                    out.setdefault(word, []).append((owner, row))
        return self._methods[s.name]

    def body(self, s, row: tuple, name: str, mode: str = "falls") -> Body:
        paren, a, b = row
        params = tuple(next((s.t[x] for x in range(x1, x2) if s.t[x].startswith("$")), "") for x1, x2 in s.args(paren))
        return Body(s, a, b, params, mode, s, name)

    def function(self, name: str, mode: str = "falls"):
        """A plain function, when only one file defines it."""
        rows = []
        for file in self.files(name)[:20]:
            s = self.tree.src(file)
            if s and ("", name.lower()) in self.defs(s):
                rows.append((s, self.defs(s)["", name.lower()]))
        return self.body(*rows[0], name, mode) if len(rows) == 1 else None

    def method(self, cls: str, name: str, mode: str = "falls", depth: int = 0, near=None):
        """A method of a class, looked up in its parents too. Without a class: the only method of that name."""
        found = []
        for file in self.files(name)[:60]:
            s = self.tree.src(file)
            for owner, row in (self.methods(s).get(name.lower(), ()) if s else ()):
                if not cls or owner == cls.lower():
                    found.append((s, row))
        if near is not None and len(found) > 1:
            found = [f for f in found if f[0] is near] or found
        if len(found) == 1 or found and cls:
            return self.body(*found[0], name, mode)
        if cls and depth < 8:
            parent = next((p for s in self._with_class(cls) for n, p, _, _ in self.classes(s) if n.lower() == cls.lower() and p), "")
            return self.method(parent, name, mode, depth + 1) if parent else None
        return None

    def _with_class(self, cls: str) -> list:
        rx = re.compile(r"\b(?:class|trait)\s{1,9}" + re.escape(cls) + r"\b", re.I)
        key = ("php class", cls.lower())
        if key not in self.tree.cache:
            self.tree.cache[key] = [n for n, t in sorted(self.tree.texts.items()) if self.tree.lang(n) == "php" and rx.search(t)][:3]
        return [s for s in map(self.tree.src, self.tree.cache[key]) if s]

    def resolve(self, body: Body, i: int, first: int):
        s, t = body.src, body.src.t
        if t[i - 1] in ("->", "?->") and t[i - 2] == "$this" or t[i - 1] == "::" and t[i - 2] in ("self", "static", "$this"):
            return self.method(self.owner(s, i)[0], t[i])
        if t[i - 1] == "::" and s.k[i - 2] == "i":
            cls = t[i - 2].rpartition("\\")[2]
            return self.method(self.owner(s, i)[1] if cls == "parent" else cls, t[i])
        return self.function(t[i].rpartition("\\")[2]) if t[i - 1] not in ("->", "?->", "new", "function") else None

    def callback(self, s, a: int, b: int, env: dict = None, mode: str = "falls") -> tuple:
        """``(shown name, Body or None)`` of a PHP callable."""
        t, k = s.t, s.k
        if t[a] in ("function", "fn", "static"):
            a += t[a] == "static"
            brace = next((x for x in range(a, min(b, a + 200)) if t[x] in ("{", "=>")), -1)
            if brace < 0:
                return "closure", None
            params = tuple(t[y - 1] for _, y in s.args(a + 1))
            return "closure", Body(s, brace + 1, s.end(brace) if t[brace] == "{" else b, params, mode, s, "closure")
        rows = s.args(a) if t[a] == "[" else s.args(a + 1) if t[a] == "array" and t[a + 1] == "(" else []
        if len(rows) == 2:
            (x, x2), (y, y2) = rows
            name = self.text(s, y, y2, env)
            if not name:
                return s.raw(a, b, 80), None
            if t[x] in ("$this", "__CLASS__", "self", "static") or t[x] == "get_class" or t[x] == "get_called_class":
                cls = self.owner(s, a)[0]
            else:
                cls = t[x].rpartition("\\")[2] if k[x] == "s" or t[x + 1] == "::" else ""
            return f"{cls or '?'}::{name}", self.method(cls, name, mode, near=s)
        if k[a] in "sd" or k[a] == "i" and t[a].startswith("$"):
            name = self.text(s, a, b, env) or ""
            cls, _, name = name.rpartition("::")
            return (f"{cls}::{name}" if cls else name or s.raw(a, b, 80)), (self.method(cls.rpartition("\\")[2], name, mode) if cls else self.function(name.rpartition("\\")[2], mode) if name else None)
        name, j = s.dotted(a)
        if t[j] == "(" and t[j + 1] in ("...", ".."):    # $this->save(...)
            return name, self.method(self.owner(s, a)[0] if name.startswith("$this.") else "", name.rpartition(".")[2], mode)
        return s.raw(a, b, 80), None

    def text(self, s, a: int, b: int, env: dict = None):
        """A constant string; ``env`` gives values of loop variables, properties count with the value they are declared with."""
        out = []
        for x, y in s.split(a, b, "."):
            if y - x == 1 and s.k[x] == "d":
                for kind, part in s.parts.get(x, ()):
                    out.append(part if kind == "s" else self._value(s, part, env))
            elif y - x == 1 and s.k[x] == "s":
                out.append(s.t[x])
            else:
                value = self._value(s, "".join(s.t[i] for i in range(x, y)), env)
                out.append(value if value is not None else self.tree.string(s, x, y))
        return None if None in out else "".join(out)

    def _value(self, s, text: str, env):
        if env and text in env:
            return env[text]
        known = self.tree.constants(s)
        last = re.split(r"->|::", text)[-1].lstrip("$")
        return known.get("$" + last, known.get(last)) if re.fullmatch(r"\$?\w+(?:(?:->|::)\$?\w+)?", text) else None

    # ── what a body does ─────────────────────────────────────────────────────

    def spans(self, body: Body, depth: int = 1, seen=None) -> list:
        """The body and, ``depth`` steps down, the project functions it calls."""
        if seen is None:
            key = (body.src.name, body.a, depth)
            if key not in self._spans:
                self._spans[key] = self.spans(body, depth, set())
            return self._spans[key]
        out = [body]
        seen.add((body.src.name, body.a))
        s = body.src
        for i in range(body.a, min(body.b, body.a + 4000)) if depth else ():
            if s.k[i] == "i" and s.t[i + 1] == "(" and len(out) < 25:
                got = self.resolve(body, i, s.before(i)[1])
                if got and (got.src.name, got.a) not in seen:
                    out += self.spans(got, depth - 1, seen)
        return out

    def changes(self, body: Body) -> str:
        """The first call that changes something, as ``name() file:line``; empty when none was seen."""
        for part in self.spans(body):
            s, t = part.src, part.src.t
            for i in range(part.a, min(part.b, part.a + 6000)):
                if s.k[i] != "i" or t[i + 1] != "(":
                    continue
                if t[i - 1] == "->" and t[i] in _DB_CHANGES and re.search(r"(?i)db|pdo|conn|stmt|mysqli|query", t[i - 2]):
                    if t[i] not in ("query", "exec", "execute") or any(s.k[x] in "sd" and re.search(r"(?i)\b(?:insert|update|delete|replace|drop|alter|truncate)\b", t[x] or " ".join(p for _, p in s.parts.get(x, ()))) for x in range(i, s.end(i + 1))):
                        return f"{t[i - 2]}->{t[i]}() {s.name}:{s.line(i)}"
                elif t[i - 1] not in ("->", "::", "function", "new") and _CHANGES.match(t[i]):
                    return f"{t[i]}() {s.name}:{s.line(i)}"
        return ""

    def reads(self, body: Body, extra=()) -> list:
        """Names read from the superglobals, ``filter_input`` and a WP_REST_Request."""
        out: dict = {}
        for part in self.spans(body):
            s, t = part.src, part.src.t
            for i in range(part.a, min(part.b, part.a + 6000)):
                where = _GLOBALS.get(t[i])
                if where and t[i + 1] == "[" and s.k[i + 2] == "s":
                    out.setdefault(t[i + 2], where)
                elif t[i] == "filter_input" and t[i + 1] == "(" and len(s.args(i + 1)) > 1 and s.k[s.args(i + 1)[1][0]] == "s":
                    out.setdefault(t[s.args(i + 1)[1][0]], {"INPUT_GET": "query", "INPUT_COOKIE": "cookie"}.get(t[i + 2], "body"))
                elif t[i] in extra and t[i + 1] == "[" and s.k[i + 2] == "s":
                    out.setdefault(t[i + 2], "")
                elif t[i] in extra and t[i + 1] == "->" and t[i + 2] in ("get_param", "has_param", "get_header") and s.k[i + 4] == "s":
                    out.setdefault(t[i + 4], "header" if t[i + 2] == "get_header" else "")
        return [{"name": n, "in": w, "type": "string", "required": False} for n, w in list(out.items())[:60]]

    def calls(self, body: Body, names) -> str:
        """First of ``names`` that the body or a helper calls, as ``name() file:line``."""
        for part in self.spans(body):
            s = part.src
            for i in range(part.a, min(part.b, part.a + 6000)):
                if s.k[i] == "i" and s.t[i] in names and s.t[i + 1] == "(":
                    return f"{s.t[i]}() {s.name}:{s.line(i)}"
        return ""

    def sources(self, body: Body) -> set:
        """Superglobals a body touches."""
        return {p.src.t[i] for p in self.spans(body) for i in range(p.a, min(p.b, p.a + 6000)) if p.src.t[i] in _GLOBALS}
