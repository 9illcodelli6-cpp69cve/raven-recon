"""What a condition says about a value: fixed lists, numbers, patterns, resolved paths, parsed hosts, and the project's own
validators. A check that does not protect (``startsWith('/')`` alone, an unanchored pattern) changes nothing here; the
report shows it on the path."""
from __future__ import annotations

import re

from . import ir
from .calls import spell
from .clean import PART, by_characters, matching, removing, strip_delimiters
from .values import ALL, NO, State, Sym, Val, join

_IS_NUMBER = re.compile(r"^(?:is_numeric|is_int|is_integer|is_float|is_bool|ctype_digit|ctype_xdigit|ctype_alnum|ctype_alpha|isdigit|isnumeric|isdecimal|isalnum|isalpha|isidentifier|isInteger|isSafeInteger|isFinite|isInt|isNumeric|"
                        r"isUUID|isMongoId|isAlphanumeric|isAlpha|isHexadecimal|isIn|isValidObjectId|wp_is_uuid|is_uuid|isUuid|isBoolean|isDecimal|term_exists|taxonomy_exists|post_type_exists|isValidCuid)$")
_LOCAL_URL = re.compile(r"^(?:url_has_allowed_host_and_scheme|is_safe_url|is_local_url|isLocalUrl|wp_validate_redirect)$")
_FIND = frozenset(("strpos", "stripos", "mb_strpos", "indexOf", "find", "strrpos", "index", "search", "array_search"))
_SAME_TEXT = frozenset("lower upper strip trim toLowerCase toUpperCase toString strtolower strtoupper str String mb_strtolower casefold lstrip rstrip wp_unslash get strval".split())
_RESOLVE = frozenset("os.path.realpath os.path.abspath os.path.normpath realpath path.resolve path.normalize".split())


def _has_parts(x) -> bool:
    return isinstance(x, ir.Attr) and x.name == "parents"


def _start_of(x):
    """What ``x`` is the beginning of: ``s.slice(0, n)``, ``substr($s, 0, n)``, ``s[:n]``."""
    if isinstance(x, ir.Index) and isinstance(x.key, ir.Star):
        return x.obj
    if isinstance(x, ir.Call):
        name = x.func.name if isinstance(x.func, ir.Attr) else spell(x.func)
        if name in ("slice", "substring", "substr", "mb_substr", "strncmp"):
            node, rest = (x.func.obj, x.args) if isinstance(x.func, ir.Attr) else (x.args[0] if x.args else None, x.args[1:])
            if len(rest) == 2 and isinstance(rest[0], ir.Const) and rest[0].value == 0:
                return node
    return None


class Checks:
    def assume(self, x, truth: bool, st: State, depth: int = 0) -> None:
        """Take ``x`` to be true (or false) from here on in ``st``."""
        if depth > 12 or st.dead:
            return
        kind = type(x)
        if kind is ir.Op:
            self._op(x, truth, st, depth)
        elif kind is ir.Logic:
            if x.op == "??":
                self.assume(x.left, truth, st, depth + 1)
            elif (x.op == "and") == truth:
                self.assume(x.left, truth, st, depth + 1)
                self.assume(x.right, truth, st, depth + 1)
            else:
                a, b = st.copy(), st.copy()
                self.assume(x.left, truth, a, depth + 1)
                self.assume(x.left, not truth, b, depth + 1)
                self.assume(x.right, truth, b, depth + 1)
                st.take(join(a, b))
        elif kind is ir.Call:
            self._said(x, truth, st, depth)
        elif kind is ir.Set:
            self.assume(x.value, truth, st, depth + 1)
        elif kind is ir.Many and x.items:
            self.assume(x.items[-1], truth, st, depth + 1)
        elif kind in (ir.Name, ir.Attr, ir.Index):
            v = st.env.get(x.id) if kind is ir.Name else None
            if v is not None and v.cond is not None and not isinstance(v.cond, ir.Name):
                self.assume(v.cond, truth, st, depth + 1)
            if not truth:                                          # empty: nothing of the input is left in it
                self.clean_node(x, ALL, st)
        elif kind is ir.Cast:
            self.assume(x.value, truth, st, depth + 1)

    def _op(self, x, truth, st, depth):
        op, args = x.op, x.args
        if op == "not":
            self.assume(args[0], not truth, st, depth + 1)
        elif op in ("==", "!="):
            self._equal(args[0], args[1], (op == "==") == truth, st, depth)
        elif op in ("in", "not in"):
            self._in(args[0], args[1], (op == "in") == truth, st)
        elif op == "has" and truth:
            self.clean_node(args[0], ALL, st)                 # key in object
        elif op in ("isset", "empty") and truth == (op == "isset"):
            for a in args:
                if isinstance(a, ir.Index) and a.key is not None and not self.quiet(a.obj, st).taints:
                    self.clean_node(a.key, ALL, st)
        elif op in (">", ">=", "<", "<=") and len(args) == 2 and isinstance(args[0], ir.Call):
            limit = args[1].value if isinstance(args[1], ir.Const) else args[1].args[0].value if isinstance(args[1], ir.Op) and isinstance(args[1].args[0], ir.Const) else None
            if limit in (0, 1, -1, 1.0):
                found = truth == (op in (">", ">="))
                self._found(args[0], found, st, depth)

    def _equal(self, a, b, same, st, depth):
        for left, right in ((a, b), (b, a)):
            value = right.value if isinstance(right, ir.Const) else -1 if isinstance(right, ir.Op) and right.op in ("-", "+") and isinstance(right.args[0], ir.Const) else NO
            if value is NO or isinstance(value, str):
                continue
            call = left
            if isinstance(left, ir.Name):                          # the result was stored first
                v = st.env.get(left.id)
                call = v.cond if v is not None and v.cond is not None else left
            if isinstance(call, ir.Call):
                name = call.func.name if isinstance(call.func, ir.Attr) else spell(call.func)
                if name in _FIND and value == 0 and value is not False:
                    if same:                                       # indexOf(x) === 0: it starts with x
                        if isinstance(call.func, ir.Attr) and call.args:
                            self._starts(call.func.obj, call.args[0], True, st)
                        elif len(call.args) > 1:
                            self._starts(call.args[0], call.args[1], True, st)
                    return
                nothing = value is None or value is False or value == -1 or value == 0
                self._found(call, same != nothing, st, depth)
                return
            if isinstance(value, bool) and isinstance(call, (ir.Op, ir.Logic)):
                self.assume(call, same == value, st, depth + 1)
                return
            if value is None or isinstance(value, bool):
                return
        if not same:
            return
        for left, right in ((a, b), (b, a)):
            if isinstance(left, ir.Op) and left.op == "typeof" and isinstance(right, ir.Const):
                self.clean_node(left.args[0], ALL if right.value in ("number", "boolean", "bigint") else frozenset(("nosql",)) if right.value == "string" else frozenset(), st)
                return
            if isinstance(left, ir.Call) and spell(left.func).endswith(("commonpath", "commonprefix")):
                for n in left.args[0].items if left.args and isinstance(left.args[0], ir.Seq) else left.args:
                    self.clean_node(n, frozenset(("path", "include")), st)
                return
        for left, right in ((a, b), (b, a)):
            head = _start_of(left)
            if head is not None and not isinstance(right, ir.Const):   # file.slice(0, root.length) === root
                self._starts(head, right, True, st)
                return
        for left, right in ((a, b), (b, a)):
            v = self.quiet(right, st)
            if not v.taints and not v.fields and (v.const or not isinstance(right, ir.Const)):
                self.clean_node(left, ALL, st)
            elif isinstance(right, ir.Call) and spell(right.func) in ("basename", "os.path.basename", "path.basename", "secure_filename"):
                self.clean_node(left, frozenset(("path", "include")), st)
            elif isinstance(right, ir.Call) and spell(right.func) in ("parseInt", "Number", "int", "intval", "String"):
                self.clean_node(left, ALL, st)

    def _in(self, item, where, inside, st):
        v = self.quiet(where, st)
        known = {t.origin for t in self.quiet(item, st).taints}
        if v.taints and not (inside and known and all(isinstance(t.origin, Sym) and t.origin not in known or t.path and t.origin is self.sym(-1) for t in v.taints)):
            if inside and _has_parts(where):                       # base in target.parents
                self.clean_node(where.obj, frozenset(("path", "include")), st, canon=True)
            elif not inside:
                self._without(where, self.quiet(item, st).const, st)
            return
        if inside:
            self.clean_node(item, ALL, st)

    def _without(self, node, text, st) -> None:
        """``text`` does not occur in the value."""
        if text in ("..", "../", "/", "..\\", "\\"):
            self.clean_node(node, frozenset(("path", "include")), st)
        elif text in ("://", "//", ":"):
            self.clean_node(node, frozenset(("redirect", "ssrf")), st)
        elif text in ("<",):
            self.clean_node(node, frozenset(("xss",)), st)

    def _found(self, call, found, st, depth):
        """A search function found something (or not): ``strpos($x, '..') === false``."""
        name = call.func.name if isinstance(call.func, ir.Attr) else spell(call.func)
        if name not in _FIND:
            self.assume(call, found, st, depth + 1)
            return
        if isinstance(call.func, ir.Attr):
            where, item = call.func.obj, call.args[0] if call.args else None
        else:
            where, item = (call.args + [None, None])[:2]
            if name == "array_search":
                where, item = item, where
        if item is None or where is None:
            return
        if isinstance(item, ir.Regex):
            self._pattern(where, item.value, found, False, st)
            return
        self._in(item, where, found, st)

    def _pattern(self, node, rx, matched, whole, st, start=False):
        lang = self.lang
        if matched:
            self.clean_node(node, matching(rx, lang, whole, start), st)
            return
        plain = strip_delimiters(rx) if lang == "php" else rx
        kinds = removing(plain, "js")
        if re.fullmatch(r"\\?\.\\?\.(?:[/\\|()\[\]]*)", plain) or plain in (r"\.\.", r"\.\.\/", r"\.{2}"):
            kinds |= {"path", "include"}
        self.clean_node(node, kinds, st)

    def _said(self, x, truth, st, depth):
        """A call used as a condition."""
        f, args = x.func, x.args
        method = f.name if isinstance(f, ir.Attr) else ""
        full = spell(f)
        name = method or full
        target = self.quiet(f, st).ref if isinstance(f, (ir.Name, ir.Attr)) else None
        if target and target[0] in ("func", "bound", "closure"):
            self._own_check(x, target, truth, st)
            return
        if target and target[0] in ("lib", "free"):
            full = target[1]
            name = method or full.rpartition(".")[2]
        recv = f.obj if method else None
        if name in ("bool", "boolval", "Boolean") and args:
            self.assume(args[0], truth, st, depth + 1)
        elif _IS_NUMBER.match(name):
            if truth:
                whole = name not in ("ctype_xdigit",)
                node = recv if method and not args else args[0] if args else None
                if node is not None and whole:
                    self.clean_node(node, ALL, st)
        elif name in ("isNaN",) and args and not truth:
            self.clean_node(args[0], ALL, st)
        elif name in ("preg_match", "preg_match_all") and len(args) > 1:
            rx = self.quiet(args[0], st).const
            if rx:
                self._pattern(args[1], rx, truth, False, st)
        elif full in ("re.match", "re.fullmatch", "re.search") and len(args) > 1:
            rx = self.quiet(args[0], st).const
            if rx:
                self._pattern(args[1], rx, truth, full == "re.fullmatch", st, full == "re.match")
        elif method in ("match", "fullmatch", "search", "test", "exec", "matches"):
            a, b = self.quiet(recv, st), args[0] if args else None
            if b is None:
                return
            rx, node = (a.text, b) if a.typ == "regex" or self.lang == "py" and a.text else (self.quiet(b, st).text, recv)
            if rx and "\0" not in rx:
                self._pattern(node, rx, truth, method in ("fullmatch", "matches"), st, method == "match" and self.lang == "py")
        elif name == "filter_var" and truth and len(args) > 1:
            self.clean_node(args[0], self.filter_kinds(args[1]), st)
        elif name in ("in_array", "array_key_exists") and len(args) > 1:
            self._in(args[0], args[1], truth, st)
        elif name in ("str_contains",) and len(args) > 1:
            self._in(args[1], args[0], truth, st)
        elif name in ("includes", "contains", "has", "hasOwnProperty", "has_key", "__contains__", "include", "hasOwn", "ismember") and args:
            if name == "hasOwn" and len(args) > 1:
                recv, args = args[0], args[1:]
            if isinstance(recv, ir.Attr) and recv.name in ("prototype", "hasOwnProperty"):
                return
            self._in(args[0], recv, truth, st)
        elif name in ("startswith", "startsWith", "str_starts_with", "starts_with", "is_relative_to") and (method and args or len(args) > 1):
            node, start = (recv, args[0]) if method else (args[0], args[1])
            self._starts(node, start, truth, st)
        elif name in ("endswith", "endsWith", "str_ends_with", "ends_with") and truth and (method and args or len(args) > 1):
            node, end = (recv, args[0]) if method else (args[0], args[1])
            v, text = self.quiet(node, st), self.quiet(end, st)
            texts = [text.const] if text.const is not None else [f.const for f in (text.fields or {}).values()]
            if texts and all(t and t[0] == "." for t in texts) or not texts and not text.taints and any("host" in t.marks for t in v.taints):
                if any("host" in t.marks for t in v.taints):
                    self.clean_node(node, ALL, st)
                else:
                    self.clean_node(node, frozenset(("upload",)), st)
        elif _LOCAL_URL.match(name) and args and truth:
            self.clean_node(args[0], frozenset(("redirect", "ssrf")), st)
        elif name in ("some", "any", "every", "all") and truth:
            self._some(x, name, st, depth)
        elif name in ("validate_file",) and args and not truth or full.partition(".")[0] in ("path-is-inside", "is-path-inside") and len(args) > 1 and truth:
            self.clean_node(args[0], frozenset(("path", "include")), st, origin=True)

    def _some(self, x, name, st, depth):
        """``ALLOWED.some(d => host === d)``, ``any(x == d for d in ALLOWED)``, ``all(c in SAFE for c in x)``."""
        if not x.args:
            return
        a = x.args[0]
        if isinstance(a, ir.Fn) and a.func.expr and isinstance(x.func, ir.Attr):
            if name == "some" and not self.quiet(x.func.obj, st).taints:
                self.assume(a.func.body[0].value, True, st, depth + 1)
        elif isinstance(a, ir.Comp) and len(a.rounds) == 1:
            _, it, _ = a.rounds[0]
            if name == "any" and not self.quiet(it, st).taints:
                self.assume(a.value, True, st, depth + 1)
            elif name == "all" and isinstance(a.value, ir.Op) and a.value.op == "in":
                text = self.quiet(a.value.args[1], st).const
                self.clean_node(it, by_characters(set(text)) if text else ALL, st)

    def _starts(self, node, start, truth, st):
        s = self.quiet(start, st)
        v = self.quiet(node, st)
        text = s.const
        if any(not isinstance(t.origin, Sym) for t in s.taints):
            return
        if not truth:
            if text in ("//", "/\\"):
                self.clean_node(node, frozenset(("@single",)), st)
            elif text in ("..", "../") or text is None and isinstance(node, ir.Call) and "relative" in spell(node.func):
                self.clean_node(node, frozenset(("path", "include")), st, origin=True)
            return
        if text == "/":
            self.clean_node(node, frozenset(("@slash",)), st)
        elif text and re.match(r"https?://[^/]+/", text):
            self.clean_node(node, frozenset(("ssrf", "redirect")), st)
        elif text and re.match(r"https?:", text) or text == "":
            return
        elif any("canon" in t.marks for t in v.taints) or isinstance(node, ir.Call) and spell(node.func) in _RESOLVE:
            self.clean_node(node, frozenset(("path", "include")), st, origin=True)
        elif text is None:
            self.clean_node(node, frozenset(("ssrf", "redirect", "@under")), st)
        elif text and len(text) > 1 and text[0] == "/" and text[1] not in "/\\":
            self.clean_node(node, frozenset(("redirect",)), st)

    def _own_check(self, x, target, truth, st):
        """A validator of the project: what its own body makes sure of when it says yes."""
        kind, func = target[0], target[1]
        if kind == "closure":
            if func.expr and truth and len(func.params) == len(x.args):
                inner = st.copy()
                for p, a in zip(func.params, x.args):
                    if isinstance(p.name, str):
                        inner.env[p.name] = self.quiet(a, st)
                before = dict(inner.valid)
                self.assume(func.body[0].value, True, inner, 6)
                for key, kinds in inner.valid.items():
                    if kinds - before.get(key, frozenset()):
                        st.valid[key] = st.valid.get(key, frozenset()) | kinds
                for p, a in zip(func.params, x.args):
                    if isinstance(p.name, str) and inner.env[p.name].taints:
                        common = frozenset.intersection(*(t.clean for t in inner.env[p.name].taints))
                        self.clean_node(a, common, st)
            return
        s = self.summary(func)
        if s is None:
            return
        params = [p for p in func.params if p.type not in ("self", "cls")]
        names = {k: a for k, a in x.kw.items()}
        for (sym, path), kinds in ((s.truthy if truth else s.always) or {}).items():
            i = sym.index
            node = x.args[i] if 0 <= i < len(x.args) else names.get(params[i].name) if 0 <= i < len(params) else None
            if node is not None:
                self.clean_node(node, kinds, st, path)
                if "@under" in kinds:                          # it compared the start: enough when the caller resolved the path before
                    self.clean_node(node, frozenset(("path", "include")), st, path, True, True)

    # ── effect ───────────────────────────────────────────────────────────────

    def quiet(self, x, st) -> Val:
        """Value of an expression that was evaluated before: nothing is reported and nothing changes."""
        fr = self.fr
        keep, fr.quiet = fr.quiet, True
        try:
            return self.ev(x, State(dict(st.env), st.checks, st.valid))
        finally:
            fr.quiet = keep

    def clean_node(self, node, kinds, st: State, path: tuple = (), origin: bool = False, canon: bool = False) -> None:
        """The value at ``node`` is harmless for ``kinds`` from here on, and so is what was made from it."""
        if not kinds:
            return
        for name in path:
            node = ir.Attr(node.line, node, name)
        while isinstance(node, ir.Call):                           # a check on x.lower() says the same about x
            f = node.func
            name = f.name if isinstance(f, ir.Attr) else spell(f)
            if isinstance(f, ir.Attr) and name in _SAME_TEXT and not node.args:
                node = f.obj
            elif not isinstance(f, ir.Attr) and name in _SAME_TEXT and node.args:
                node = node.args[0]
            elif spell(f) in _RESOLVE and node.args:
                node, origin = node.args[-1], True
            else:
                break
        if isinstance(node, ir.Cast):
            node = node.value
        if isinstance(node, ir.Set):
            node = node.target
        rows = self.quiet(node, st).taints
        if not rows:
            return
        for t in rows:
            if canon and "canon" not in t.marks:
                continue
            part = frozenset().union(*(PART[m] for m in t.marks if m in PART)) if t.marks else frozenset()
            if part and kinds >= ALL:                              # the host or the extension was compared
                self._spread(t, part, st, True)
                key = (t.origin.id, t.path)
                st.valid[key] = st.valid.get(key, frozenset()) | part
            self._spread(t, kinds, st, origin)
            if t.pure:
                key = (t.origin.id, t.path)
                st.valid[key] = st.valid.get(key, frozenset()) | kinds
            elif t.sub and t.trail is None or t.sub and isinstance(node, (ir.Attr, ir.Index)):
                key = (t.trail or t.origin, t.path, t.sub)
                st.valid[key] = st.valid.get(key, frozenset()) | kinds
            elif isinstance(t.origin, Sym) and (origin or "canon" in t.marks or t.trail is None):
                key = (t.origin.id, t.path)
                st.valid[key] = st.valid.get(key, frozenset()) | kinds

    def _spread(self, t, kinds, st, origin) -> None:
        for name, v in st.env.items():
            if v.taints or v.fields:
                new = self._cleaned(v, t, kinds, origin, 0)
                if new is not v:
                    st.env[name] = new

    def _cleaned(self, v, t, kinds, origin, depth):
        out, changed = [], False
        for u in v.taints:
            if u.origin is t.origin and not kinds <= u.clean and (origin or u.path[:len(t.path)] == t.path and u.sub[:len(t.sub)] == t.sub and _from(u.trail, t.trail)):
                u, changed = u.but(clean=u.clean | kinds), True
            out.append(u)
        fields = v.fields
        if fields and depth < 3:
            new = None
            for k, f in fields.items():
                if f.taints or f.fields:
                    g = self._cleaned(f, t, kinds, origin, depth + 1)
                    if g is not f:
                        new = new or dict(fields)
                        new[k] = g
            if new is not None:
                fields, changed = new, True
        return v.but(taints=tuple(out), fields=fields) if changed else v


def _from(trail, start) -> bool:
    """``trail`` goes through ``start``."""
    if start is None:
        return True
    while trail is not None and trail.n >= start.n:
        if trail is start:
            return True
        trail = trail.prev
    return False


__all__ = ["Checks"]
