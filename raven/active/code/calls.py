"""What a call does: dangerous places, cleaners, text functions, callbacks, and functions of the project."""
from __future__ import annotations

import re

from . import ir, sources
from .catalog import SINKS, Ctx, maybe_sql
from .clean import CLEANERS, COPIES, FACTS, GROW, LOOKUPS, QUOTE_ONLY, STOPS, UNSLASH, matching, removing, taken
from .values import ALL, NO, NONE, State, Sym, Val, concat, dedupe, deep, merge, part

_ITER = frozenset("map forEach filter flatMap some every find findIndex sort then each tap subscribe pipe finally".split())
_SOCKET = re.compile(r"(?:^|\.)(?:socket|ws|conn|connection|client|sock|websocket|webSocket)$", re.I)
_VERBS = frozenset("get post put patch delete all use route options head any match".split())
_FORMAT = re.compile(r"\{\{|\}\}|\{([^{}:!]*)(?:![rsa])?(?::[^{}]*)?\}")
_PRINTF = re.compile(r"%(?:(\d+)\$)?[-+ 0]*(?:'.)?\d*(?:\.\d+)?([bcdeEfFgGosuxXi%])")
_KNOWN: dict = {}                   # function name -> 1 a fact about its input, 2 something looked up, 0 neither
_ZOD_CLEAN = frozenset("number enum literal nativeEnum boolean date bigint uuid cuid cuid2 ulid nanoid datetime int ip guid".split())


def spell(x, depth: int = 0) -> str:
    """A callee or receiver as short text: ``$this.db.query``, ``res.status()``."""
    if isinstance(x, ir.Name):
        return x.id
    if depth > 12:
        return ""
    if isinstance(x, ir.Attr):
        return spell(x.obj, depth + 1) + "." + x.name
    if isinstance(x, ir.Call):
        return spell(x.func, depth + 1) + "()"
    if isinstance(x, ir.Index):
        return spell(x.obj, depth + 1) + "[]"
    return ""


class Calls:
    every = ALL
    _empty = State()

    def ev_Call(self, x, st):
        v = self._call(x, st)
        return self.applied(v, st) if st.valid and v.taints else v

    def _call(self, x, st):
        f, lang = x.func, self.lang
        recv, method, text = NONE, "", ""
        if isinstance(f, ir.Attr):
            recv, method, text = self.ev(f.obj, st), f.name, spell(f.obj)
            target = self.member(recv, method, x.line) if recv.ref is not None or isinstance(recv.typ, ir.Class) or recv.fields and method in recv.fields else NONE
        elif isinstance(f, ir.Name):
            target = self.ev(f, st)
            if lang == "php" and target.const:                     # $f = 'system'; $f($x)
                target = Val(ref=("free", target.const))
        else:
            target = self.ev(f, st)
        ref = target.ref
        if ref is None and isinstance(target.typ, ir.Class) and not method:
            m = self.project.method(target.typ, "__call__" if lang == "py" else "__invoke")
            ref = ("bound", m, target) if m is not None else None
        full = ref[1] if ref and ref[0] in ("lib", "free") else ""
        if not full and not ref:
            full = f.id if isinstance(f, ir.Name) else spell(f) if method and recv.ref is None and not isinstance(recv.typ, ir.Class) else ""
        if lang == "php":
            full = full.replace("$wpdb", "wpdb")
            if target.taints and not isinstance(f, ir.Attr):       # $_GET['f']($x)
                self.emit("code", spell(f) + "()", x.line, target.taints, st)
        if isinstance(f, ir.Name) and f.id == "super" and not x.new:
            return self.parent(x, st)
        if method in ("call", "apply", "bind") and lang == "js" and recv.ref and recv.ref[0] in ("func", "bound", "closure", "lib", "partial"):
            args = [self.ev(a, st) for a in x.args]
            rest = args[1:] if method != "apply" else [self.member(args[1], str(i), x.line, None, None, True) for i in range(len(args[1].fields or ()) or 3)] if len(args) > 1 else []
            return Val(ref=("partial", recv, rest)) if method == "bind" else self.apply(recv, rest, {}, x, st)
        if ref and ref[0] == "partial":
            args = [self.ev(a, st) for a in x.args]
            return self.apply(ref[1], [*ref[2], *args], {k: self.ev(a, st) for k, a in x.kw.items()}, x, st)
        if lang == "js" and full == "require" and x.args and isinstance(x.args[0], ir.Const):
            return self.known(self.project.imported(self.fr.unit.file, str(x.args[0].value), "default"))
        if x.tagged:
            for a in x.args:
                self.ev(a, st)
            vals = [self.ev(a, st) for a in x.args] if full == "String.raw" else []
            return concat(vals) if vals else Val(typ=full)
        args = []
        for a in x.args:
            v = self.ev(a, st)
            if isinstance(a, ir.Star):
                args.append(self.element(v))
            else:
                args.append(v)
        kw = {k: self.ev(a, st) for k, a in x.kw.items()}
        if st.dead:
            return NONE
        if ref and ref[0] in ("func", "bound", "closure", "class", "many"):
            return self.own(x, ref, recv, args, kw, st, f)
        c = Ctx(lang, full, method, recv, text, args, kw, x, st)
        got = self.library(c, f, st)
        if got is None and method and recv.typ is None and all(isinstance(t.origin, Sym) for t in recv.taints) and (recv.ref is None or recv.ref[0] == "free" and "." not in recv.ref[1]) and not self.fr.quiet and any(a.taints or a.fields for a in args):
            found = self.project.methods_named(lang, method)        # the class is unknown: by name, when few have it
            if found:
                got = NONE
                for fn in found:
                    got = merge(got, self.call(fn, args, kw, recv, x.line, 1, x.args, st))
        if got is None:
            got = self.unknown(c, st)
        return got

    def apply(self, target: Val, args: list, kw: dict, x, st) -> Val:
        """Call a function value with arguments that were put together elsewhere (``partial``, ``bind``, ``apply``)."""
        ref = target.ref
        if ref[0] == "partial":
            return self.apply(ref[1], [*ref[2], *args], kw, x, st)
        if ref[0] in ("lib", "free"):
            node = ir.Call(x.line, ir.Name(x.line, ref[1]), [ir.Const(x.line, None)] * len(args))
            c = Ctx(self.lang, ref[1], "", NONE, "", args, kw, node, st)
            got = self.library(c, None, st)
            return got if got is not None else self.unknown(c, st)
        return self.own(ir.Call(x.line, x.func, [ir.Const(x.line, None)] * len(args)), ref, NONE, args, kw, st, None)

    def parent(self, x, st) -> Val:
        """``super()`` in Python is the object as its parent class; ``super(...)`` in JavaScript is the parent's constructor."""
        func = self.fr.func
        cls = func.cls if func else None
        bases = self.project.bases(cls)[1:] if cls is not None else []
        me = self.me(func) if func else ""
        obj = st.env.get(me, NONE)
        args = [self.ev(a, st) for a in x.args]
        if not bases:
            return NONE
        if self.lang == "py":
            return Val(obj.taints, obj.fields, bases[0])
        ctor = self.project.method(bases[0], "constructor")
        if ctor is not None:
            self.call(ctor, args, {}, obj, x.line, 0, x.args, st)
            if self.last_fields:
                st.env[me] = obj.but(fields={**(obj.fields or {}), **self.last_fields})
        return NONE

    # ── functions of the project ─────────────────────────────────────────────

    def own(self, x, ref, recv, args, kw, st, f) -> Val:
        kind, what = ref[0], ref[1]
        if x.new and kind in ("func", "closure") and what.cls is not None and what.name == what.cls.name:
            kind, what = "class", what.cls                         # function X() {} with a prototype
        if kind == "closure":
            return self.inline(what, st, args, x.line, None, kw, ref[2])
        if kind == "many":
            out = NONE
            for fn in what:
                out = merge(out, self.call(fn, args, kw, ref[2], x.line, 1, x.args, st))
            return out
        if kind == "class":
            if what is None:
                return NONE
            obj = Val((), None, what)
            ctor = self.project.method(what, {"py": "__init__", "php": "__construct", "js": "constructor"}[self.lang])
            fields = {}
            if ctor is not None:
                self.call(ctor, args, kw, obj, x.line, 0, x.args, st)
                fields = self.last_fields or {}
            elif self.lang == "py":                                # dataclass, pydantic, Django form
                rows = [t for a in args for t in a.taints]
                fields = dict(kw)
                for name, a in zip(what.types, args):
                    fields.setdefault(name, a)
                return Val(dedupe(rows), fields or None, what)
            return Val((), fields or None, what)
        for a in args:                                             # callbacks are read where they stand as well
            self.callback(a, [], x.line, st)
        this = ref[2] if kind == "bound" else recv if not self.project.lang(what.file) == "php" else st.env.get("$this", NONE)
        v = self.call(what, args, kw, this, x.line, 0, x.args, st)
        if self.last_fields and isinstance(f, ir.Attr):
            me = self.me(self.fr.func) if self.fr.func else ""
            if me and (isinstance(f.obj, ir.Call) and spell(f.obj.func) == "super" or isinstance(f.obj, ir.Name) and f.obj.id in ("super", "parent")):
                st.env[me] = st.env.get(me, NONE).but(fields={**(st.env.get(me, NONE).fields or {}), **self.last_fields})
                return v
            base = self.peek(f.obj, st)
            if base is not None:
                new = base.but(fields={**(base.fields or {}), **self.last_fields})
                if isinstance(f.obj, ir.Name):
                    st.env[f.obj.id] = new
                else:
                    self.put(f.obj, new, st)
        return v

    def callback(self, v: Val, args: list, line, st, rows=None) -> Val:
        if v.ref and v.ref[0] == "closure":
            return self.inline(v.ref[1], st, args, line, rows, None, v.ref[2])
        if v.ref and v.ref[0] in ("func", "bound"):
            return self.call(v.ref[1], args, {}, v.ref[2] if v.ref[0] == "bound" else NONE, line, 0, (), st)
        return NONE

    # ── libraries ────────────────────────────────────────────────────────────

    def library(self, c: Ctx, f, st):
        """Value of a library call, or None when nothing is known about it."""
        special = _SPECIAL.get((c.lang, c.ref if c.lang != "php" or "." in c.ref else c.ref.lower())) or _METHOD.get((c.lang, c.method)) or _METHOD.get(("", c.method))
        got = self.request_call(c, st)
        if got is not None:
            return got
        name = c.ref.rpartition("\\")[2] if c.lang == "php" else c.ref
        low = name.lower() if c.lang == "php" and "." not in name else name
        sunk = self.sinks(c, low, st)
        if low in STOPS[c.lang]:
            st.dead = True
            return NONE
        if special is not None:
            got = special(self, c, st)
            if got is not None:
                return got
        kinds = CLEANERS[c.lang].get(low) or c.method and CLEANERS[c.lang].get("." + c.method)
        if kinds:
            return self.cleans(c, low or c.method, kinds)
        if low in QUOTE_ONLY[c.lang] or c.method and "." + c.method in QUOTE_ONLY[c.lang]:
            v = c.args[-1] if low.startswith(("mysqli_", "pg_")) and len(c.args) > 1 else c.args[0] if c.args else NONE
            return Val(dedupe(self.noted(t, c, "escapes for a quoted SQL string").but(marks=t.marks - {"raw", "slashed"} | {"esc"}, pure=False) for t in deep(v)))
        run = self.callbacks(c, st)
        if run is not None:
            return run
        if sunk:                                                   # the command, page or query was judged; its result is something else
            return Val(typ=_TYPES.get(name) or (c.recv.typ if isinstance(c.recv.typ, str) else None) or low or c.method)
        if c.node.new or c.ref and c.ref in COPIES or low in COPIES:
            rows = [t for a in (*c.args, *c.kw.values()) for t in deep(a)]
            if c.lang == "php" and c.node.new:
                name = self.fr.unit.uses.get(name, (name,))[0]
            typ = _TYPES.get(name) or (name if c.node.new or name not in COPIES else None)
            if low in UNSLASH:
                rows = [t.but(marks=t.marks - {"slashed", "esc"} | {"raw"}) if t.marks & {"slashed", "esc"} or low == "base64_decode" else t for t in rows]
            if name in _CANON:
                rows = [t.but(marks=t.marks | {"canon"}) for t in rows]
            if name == "Object.keys" or low == "array_keys":
                rows = [t.but(path=(), pure=False) for t in rows]
            fields = c.args[0].fields if low in _SAME and c.args else None
            text = None
            if len(c.args) == 1 and c.args[0].text is not None and low in _SAME:
                text = c.args[0].text
            return Val(dedupe(t.but(pure=t.pure and low in _SAME, marks=t.marks | {"deep"} if low not in _SAME else t.marks) for t in rows), fields, typ, None, text)
        return None

    def noted(self, t, c, note):
        return t.step(self.fr.unit.file, c.node.line, f"{c.ref or c.method}(): {note}")

    def cleans(self, c, name, kinds) -> Val:
        """The result of an escaping or converting function."""
        if kinds >= ALL:
            return NONE
        vals = c.args if c.args else [c.recv]
        if c.method and "." + c.method in CLEANERS[c.lang] and c.method in ("toString",):
            vals = [c.recv]
        note = "helps against " + ", ".join(sorted(k for k in kinds if k in ALL)) + " only"
        out = [self.noted(t, c, note).but(clean=t.clean | kinds, pure=False, marks=t.marks | ({"base"} if "path" in kinds else frozenset())) for a in (*vals, *c.kw.values()) for t in deep(a)]
        text = vals[0].text if vals and len(vals) == 1 else None
        return Val(dedupe(out), None, None, None, text)

    def sinks(self, c: Ctx, name: str, st) -> bool:
        """Report outside data in the arguments that matter; True when the call is a dangerous place."""
        found = False
        table = SINKS[c.lang]
        rows = list(table.get(name) or ())
        if c.method:
            rows += table.get("." + c.method, ())
        for s in rows:
            need = False
            if s.when is not None and not s.when(c):
                if not maybe_sql(c, s):
                    continue
                need = True
            found = found or not need
            for key in s.args:
                v = c.recv if key == "recv" else c.arg(key)
                if v is None:
                    continue
                taints = [t.but(marks=t.marks | {"deep"}) for t in deep(v)] if s.deep else v.taints
                if not taints and v.fields and not s.deep:         # fetch({url}), query({text, values})
                    inner = {"ssrf": ("url", "uri", "host", "hostname", "baseURL", "CURLOPT_URL"), "sql": ("text", "sql", "query"), "redirect": ("url", "Location", "location")}.get(s.cls, ())
                    taints = [t for k in inner for t in (v.fields[k].taints if k in v.fields else ())]
                    if s.cls == "redirect" and "headers" in v.fields:
                        taints += [t for k in inner for t in (v.fields["headers"].fields or {}).get(k, NONE).taints]
                if s.cls == "nosql":
                    taints = [t for t in taints if t.pure and t.origin.kind in ("input", "")]
                elif s.cls == "template" and s.name == "render":
                    taints = [t for t in taints if t.pure and not t.path]
                if taints:
                    self.emit(s.cls, (c.recv_text + "." if c.method else "") + (c.method or name) + "()", c.node.line, dedupe(taints), st, need)
        return found

    def request_call(self, c: Ctx, st):
        """Methods that read the request: ``request.get_json()``, ``$request->input('x')``, ``req.get('Host')``."""
        lang, typ, m, line = c.lang, c.recv.typ, c.method, c.node.line
        if not m:
            kind = sources.BROWSER_CALLS.get(c.ref.rpartition(".")[2]) if lang == "js" else sources.PHP_CALLS.get(c.ref.lower()) if lang == "php" else None
            if kind:
                return self.source(f"{c.ref.rpartition('.')[2]}()", kind, line)
            if lang == "php" and c.ref == "request":
                return self.source("request()", "input", line).but(taints=self._part(self.source("request()", "input", line), c)) if c.args else Val(typ="request")
            if lang == "php" and c.ref == "filter_input":
                name = c.lit(1)
                clean = self.filter_kinds(c.src(2))
                return self.source(f"filter_input({name!r})", "input", line, clean) if clean < ALL else NONE
            return None
        if lang == "php" and c.ref in ("Input.get", "Request.input", "Request.get", "Request.query", "Request.all", "Request.post"):
            return Val(self._part(self.source(c.ref.replace(".", "::") + "()", "input", line), c))
        if lang == "php" and typ is None and re.search(r"\$this\.input$", c.recv_text) and m in ("get", "post", "get_post", "post_get", "cookie", "raw_input_stream"):
            return Val(self._part(self.source(f"$this->input->{m}()", "cookie" if m == "cookie" else "input", line), c))
        if lang == "php" and typ is None and re.search(r"(?:\.|^)(?:getRequest\(\)|request(?:\(\))?)$", c.recv_text) and m in sources.CALLS["php"]:
            typ = "request"
        if lang == "py" and m in ("get_argument", "get_query_argument", "get_body_argument", "get_arguments") and c.recv_text == "self":
            return Val(self._part(self.source(f"self.{m}()", "input", line), c))
        if typ not in ("request", "ctx"):
            return None
        if typ == "ctx" and m not in ("query",):
            return None
        key = c.args[0].const if c.args else None
        if c.recv.fields and key in c.recv.fields:
            return c.recv.fields[key]
        kind = sources.CALLS[lang].get(m)
        if kind is None:
            if m == "validate" and lang == "php":
                return self.validated(c, st)
            return None if m in ("on", "once") or "." + m in SINKS[lang] or c.ref in SINKS[lang] else NONE
        label = {"py": "request", "js": "req", "php": "$request"}[lang] + ("->" if lang == "php" else ".") + m + ("()" if lang != "php" else "")
        v = self.source(label, kind, line)
        if kind == "header" and (key or "").lower() in ("host", "referer", "referrer"):
            v = self.source(label, "input" if key.lower()[0] == "r" else kind, line)
        v = v if key is None else Val(self._part(v, c))
        if m in ("file", "files") and lang != "py":
            return Val(v.taints, None, "file")
        return v.but(taints=v.taints)

    def _part(self, v: Val, c) -> tuple:
        """The named part of a source: ``->input('id')``."""
        key = c.args[0].const if c.args else None
        return tuple(t.but(path=(key,)) for t in v.taints) if key is not None else v.taints

    def validated(self, c, st) -> Val:
        """Laravel ``$request->validate([...])``: numbers, lists and the like are fixed from here on."""
        rules = c.args[0].fields if c.args and c.args[0].fields else {}
        fields = {}
        for name, v in rules.items():
            text = v.text or " ".join(f.text or "" for f in (v.fields or {}).values())
            if re.search(r"\b(?:integer|numeric|boolean|uuid|ulid|date|alpha|alpha_dash|alpha_num|digits|ip)\b|\bin:|\bexists:|\bdigits_between", text):
                fields[name] = NONE
                st.valid["request", (name,)] = ALL
        v = self.source("$request->validate", "input", c.node.line)
        return v.but(fields=fields or None)

    def filter_kinds(self, x) -> frozenset:
        """What a PHP filter constant leaves harmless."""
        name = x.id if isinstance(x, ir.Name) else ""
        if re.search(r"VALIDATE_(?:INT|FLOAT|BOOL|BOOLEAN|IP|MAC|DOMAIN)|SANITIZE_NUMBER", name):
            return ALL
        if re.search(r"SPECIAL_CHARS|SANITIZE_STRING|SANITIZE_ENCODED", name):
            return frozenset(("xss",))
        return frozenset(("cmd",)) if "EMAIL" in name else frozenset()

    def callbacks(self, c: Ctx, st):
        """Run the callbacks among the arguments; the result when the call passes values through them."""
        rows = [(i, a) for i, a in enumerate(c.args) if a.ref and a.ref[0] in ("closure", "func", "bound")]
        m, out = c.method, None
        if c.lang == "php" and c.ref in ("array_map", "array_filter", "array_walk", "usort", "array_reduce"):
            data = c.args[1] if c.ref in ("array_map",) and len(c.args) > 1 else c.args[0] if c.args else NONE
            cb = c.args[0] if c.ref == "array_map" and c.args else c.args[1] if len(c.args) > 1 else NONE
            item = self.element(data)
            if c.ref == "array_filter" and rows:
                return self.filtered(cb, item, st)
            if cb.const:
                got = self.by_name(cb.const, item, c, st)
            elif rows:
                got = self.callback(cb, [item], c.node.line, st)
            else:
                got = item
            return Val((), {"*": got}) if c.ref == "array_map" else data
        if c.lang == "py" and c.ref in ("map", "filter") and len(c.args) > 1:
            item = self.element(c.args[1])
            if c.ref == "filter":
                return self.filtered(c.args[0], item, st)
            x = c.src(0)
            got = self.callback(c.args[0], [item], c.node.line, st) if rows else self.by_name(spell(x), item, c, st)
            return Val((), {"*": got})
        for i, a in rows:
            args, extra = [], None
            if m in _ITER:
                item = c.recv if m in ("then", "tap", "pipe", "finally") else self.element(c.recv)
                args = [item, NONE, c.recv] if m != "sort" else [item, item]
            elif m == "reduce":
                args = [c.args[1] if len(c.args) > 1 else NONE, self.element(c.recv)]
            elif m == "addEventListener" and c.lit(0) == "message":
                args = [Val((), {"data": self.source("message event data", "url", c.node.line)})]
            elif m in ("on", "once") and c.recv.typ == "request" and c.lit(0) == "data":
                args = [self.source("request body", "input", c.node.line)]
            elif m in ("on", "once") and _SOCKET.search(c.recv_text) and c.lit(0) not in ("connection", "connect", "error", "close", "disconnect", "open", "end"):
                args = [self.source(f"socket message {c.lit(0)!r}", "input", c.node.line)]
            elif m in _VERBS and c.lang == "js" and i and a.ref[0] == "closure" and len(a.ref[1].params) >= 2 and isinstance(c.args[0].text, str) and c.args[0].text[:1] in "/*":
                args = [Val(typ="request")] if len(a.ref[1].params) != 4 else [NONE, Val(typ="request")]
            elif m in ("query", "mutation", "subscription") and c.lang == "js" and a.ref[0] == "closure" and a.ref[1].params and isinstance(a.ref[1].params[0].name, ir.Map) and any(isinstance(k, ir.Const) and k.value == "input" for k, _ in a.ref[1].params[0].name.pairs):
                args = [Val((), {"input": self.shaped(self.trpc_input(c.node.func, st), self.source("input", "input", c.node.line))})]
            elif c.lang == "php" and c.recv_text.partition(".")[0] in ("Route", "$app", "$router", "$group", "$routes") and m in _VERBS and a.ref[0] == "closure":
                extra = {p.name: (f"route parameter {p.name}", "input", "path") for p in a.ref[1].params if not p.type and p.name not in ("$request", "$response", "$args", "$next", "$group", "$route")}
                extra |= {p.name: ("route parameters", "input", "path") for p in a.ref[1].params if p.name == "$args"}
            got = self.callback(a, args, c.node.line, st, extra)
            if m in ("map", "flatMap"):
                out = Val((), {"*": got}) if got is not NONE else NONE
            elif m == "then":
                out = got
            elif m == "reduce":
                out = got
        if out is not None:
            return out
        if rows and m == "filter" and (c.recv.taints or c.recv.fields):
            return self.filtered(rows[0][1], self.element(c.recv), st)
        if rows and (m in ("sort", "find", "finally", "catch", "tap") or m in ("on", "once") and c.recv.typ == "request"):
            return c.recv if m != "find" else self.element(c.recv)
        return None

    def filtered(self, cb: Val, item: Val, st) -> Val:
        """The items a filter callback lets through, with what it makes sure of."""
        func = cb.ref[1] if cb.ref and cb.ref[0] in ("closure", "func") else None
        if func is None or not func.params or not isinstance(func.params[0].name, str):
            return Val((), {"*": item})
        name, one = func.params[0].name, st.copy()
        one.env["#item"] = item
        self.assume(ir.Call(func.line, ir.Fn(func.line, func) if cb.ref[0] == "closure" else ir.Name(func.line, func.name), [ir.Name(func.line, "#item")]), True, one) if cb.ref[0] == "func" else None
        if cb.ref[0] == "closure" and len(func.body) == 1 and isinstance(func.body[0], ir.Ret) and func.body[0].value is not None:
            one.env[name] = item
            self.assume(func.body[0].value, True, one)
            return Val((), {"*": one.env[name]})
        return Val((), {"*": one.env["#item"]})

    def trpc_input(self, f, st) -> Val:
        """The schema in ``procedure.input(z.object(...)).query(...)``."""
        x = f.obj if isinstance(f, ir.Attr) else None
        while isinstance(x, ir.Call) and isinstance(x.func, ir.Attr):
            if x.func.name == "input" and x.args:
                return self.ev(x.args[0], st)
            x = x.func.obj
        return NONE

    def by_name(self, name: str, item: Val, c, st) -> Val:
        """A function given by name: ``array_map('intval', $x)``, ``map(int, xs)``."""
        ref = self.name(name, c.node.line).ref if name.isidentifier() else None
        if ref and ref[0] == "func":
            return self.call(ref[1], [item], {}, None, c.node.line)
        node = ir.Call(c.node.line, ir.Name(c.node.line, name), [ir.Const(c.node.line, None)])
        got = self.library(Ctx(c.lang, ref[1] if ref and ref[0] in ("lib", "free") else name, "", NONE, "", [item], {}, node, st), None, st)
        return item if got is None else got

    def unknown(self, c: Ctx, st) -> Val:
        """Nothing is known about the function: what its name says decides whether its input can be in the result."""
        name = c.method or c.ref.rpartition(".")[2]
        recv, rows = c.recv, []
        typ = None
        if re.search(r"querybuilder", name, re.I):
            typ = "querybuilder"
        elif isinstance(recv.typ, str) and "querybuilder" in recv.typ.lower():
            typ = recv.typ
        if name in GROW and c.method and isinstance(c.node.func, ir.Attr):
            self.grow(c, st)
        if name not in _KNOWN:
            _KNOWN[name] = 1 if FACTS.match(name) else 2 if LOOKUPS.match(name) else 0
            if len(_KNOWN) > 50_000:
                _KNOWN.clear()
                _KNOWN[name] = 0
        if _KNOWN[name] == 1:
            return Val(typ=typ) if typ else NONE
        if c.method and (recv.taints or recv.fields) and not isinstance(recv.typ, ir.Class):
            rows = [t.but(pure=False) if t.pure else t for t in (recv.taints or deep(recv))]
            if name in ("get", "pop", "fetch", "at", "getAll", "getlist", "value", "first", "last") and len(c.args) <= 2:
                key = c.args[0].const if c.args else None
                got = self.member(recv, key, c.node.line, None, st, True) if key is not None else self.element(recv)
                return merge(got, c.args[1]) if len(c.args) > 1 else got
            if name in ("values", "copy", "items", "entries", "slice", "toArray", "to_dict", "dict", "model_dump", "clone", "toObject", "flat", "reverse", "concat", "all"):
                return recv if name not in ("items", "entries") else Val((), {"*": Val((), {"0": self.element(recv, True), "1": self.element(recv)})})
            return Val(dedupe(rows), None, typ or ("path" if recv.typ == "path" else None))
        if name == "concat":
            return Val((), {"*": merge(self.element(recv), merge(*(v if not v.fields else self.element(v) for v in (c.args * 2)[:2])))}) if c.args else recv
        if _KNOWN[name] == 2:
            return Val(typ=typ or (c.ref or name)[:80])
        for a in (*c.args, *c.kw.values()):
            rows += [self.noted(t, c, "effect of this function is not known").but(cert=2, pure=False) for t in a.taints]
        return Val(dedupe(rows), None, typ or (c.ref or name)[:80] or None)

    def grow(self, c: Ctx, st) -> None:
        """``items.append(x)``, ``params.set(k, v)``: the object holds the argument from here on."""
        node = c.node.func.obj
        rows = [a for a in c.args if a.taints or a.fields or a.text is not None]
        if not rows or not isinstance(node, (ir.Name, ir.Attr)):
            return
        base = self.peek(node, st)
        if base is None or base.typ == "request":
            return
        fields = dict(base.fields or {})
        key = c.args[0].const if c.method in ("set", "setdefault", "insert", "put", "append") and len(c.args) > 1 else None
        if c.method in ("update", "extend", "merge") and rows[0].fields:
            fields.update(rows[0].fields)
            taints = rows[0].taints
        else:
            k = key if key is not None else "*"
            v = rows[-1]
            if key is not None and not (v.taints or v.fields):
                v = v
            fields[k] = merge(fields[k], v) if k in fields and k == "*" else v
            taints = ()
        new = base.but(fields=fields, taints=dedupe((*base.taints, *taints)), lit=NO)
        if isinstance(node, ir.Name):
            st.env[node.id] = new
        else:
            self.put(node, new, st)

    # ── library types ────────────────────────────────────────────────────────

    def library_member(self, obj: Val, typ: str, name: str, line: int, node, key: bool):
        """Members of request objects, uploads, parsed addresses and paths; None when the type says nothing."""
        lang = self.lang
        if typ == "request":
            if key and lang == "php":
                return self.source("$request", "input", line).but(taints=tuple(t.but(path=(name,)) for t in self.source("$request", "input", line).taints)) if name != "*" else self.source("$request", "input", line)
            kind = sources.ATTRS[lang].get(name)
            if name in ("httprequest", "raw") and lang == "py" or lang == "js" and name in ("raw", "req", "request"):
                return Val(typ="request")
            if kind is None:
                if lang == "php" and not key and name not in ("user", "session", "ip", "method", "server", "container", "app"):
                    return self.source(f"$request->{name}", "input", line)
                if obj.ref and not obj.taints:
                    return None
                return Val(self.derive(obj, name)) if obj.taints and name not in ("user", "session", "app", "method", "ip", "env", "path", "route") else NONE
            text = spell(node) if node is not None else ""
            label = text if text.endswith("." + name) and len(text) < 60 and "()" not in text else {"py": "request", "js": "req", "php": "$request"}[lang] + "." + name
            if lang == "php":
                label = label.replace(".", "->")
            v = self.source(label, kind, line)
            if obj.taints:
                v = v.but(taints=v.taints + self.derive(obj, name))
            if name in ("files", "FILES"):
                return v.but(typ="file[]")
            if name == "file":
                return v.but(typ="file")
            return v.but(typ="url") if name in ("nextUrl", "rel_url") else v
        if typ == "ctx":
            if name in ("request", "req", "http"):
                return Val(typ="request")
            kind = sources._CTX.get(name) or (sources.ATTRS["js"].get(name) if name.endswith(("Parameters", "QueryString")) or name == "body" and self._lambda(node) else None)
            return merge(self.source(f"{spell(node) or 'ctx.' + name}", kind, line), Val(self.derive(obj, name))) if kind else Val(self.derive(obj, name))
        if typ == "$globals":
            return self.ev(ir.Name(line, "$" + name), self._empty) if "$" + name in sources.SUPER else self.shared("$" + name)
        if typ == "$server":
            kind = sources.server_key(None if name == "*" else name)
            return self.source(f"$_SERVER[{name}]", kind, line) if kind else NONE
        if typ == "$file":
            return Val(typ="file")
        if typ == "file[]":
            return Val(self.derive(obj, name), None, "file")
        if typ == "file":
            if name in ("name", "originalname", "filename", "full_path", "type", "mimetype"):
                origin = obj.taints[0] if obj.taints else None
                if lang == "php" and origin is None:
                    return self.source("$_FILES[name]", "file", line)
                return Val(self.derive(obj, name)) if origin is not None else self.source(f"uploaded file {name}", "input", line)
            if lang == "js" and name in ("path", "destination", "size", "fieldname", "buffer", "stream"):
                return NONE if name != "buffer" else Val(self.derive(obj, name))
            return Val(self.derive(obj, name), None, "file") if name == "*" or name.isdigit() else Val(self.derive(obj, name)) if lang == "py" else NONE
        if typ == "url":
            if name in ("hostname", "host", "netloc", "origin"):
                return Val(tuple(t.but(marks=t.marks | {"host"}, pure=False) for t in obj.taints))
            if name in ("protocol", "scheme", "port"):
                return Val(tuple(t.but(marks=t.marks | {"scheme"}, pure=False) for t in obj.taints))
            if name in ("path", "pathname") and obj.taints:
                return Val(tuple(t.but(clean=t.clean | {"ssrf"}, marks=t.marks - {"own"}, pure=False) for t in obj.taints))
            return Val(tuple(t.but(marks=t.marks - {"own"}, pure=False) for t in obj.taints)) if obj.taints else None
        if typ == "path":
            if name in ("name", "stem"):
                return Val(tuple(t.but(clean=t.clean | {"path", "include"}, marks=t.marks | {"base"}, pure=False) for t in obj.taints))
            if name in ("suffix",):
                return Val(tuple(t.but(marks=t.marks | {"ext"}, pure=False) for t in obj.taints))
            return Val(obj.taints, None, "path") if name in ("parent", "parents") else None
        if typ == "pathinfo" and name in ("extension", "basename", "filename"):
            mark, clean = ("ext", ()) if name == "extension" else ("base", ("path", "include"))
            return Val(tuple(t.but(marks=t.marks | {mark}, clean=t.clean | set(clean), pure=False) for t in obj.taints))
        return None

    def _lambda(self, node) -> bool:
        return node is not None and spell(node).startswith("event.")

    def shaped(self, schema: Val, v: Val) -> Val:
        """``v`` after a zod schema has accepted it."""
        if schema.typ == "zod:clean":
            return NONE
        if schema.typ == "zod:array" and schema.fields:
            return Val((), {"*": self.shaped(schema.fields["*"], self.element(v))})
        if schema.typ == "zod:object" and schema.fields:
            return Val((), {k: self.shaped(s, self.member(v, k, 0, None, None, True)) for k, s in schema.fields.items()})
        return v


# ── functions with an effect of their own ────────────────────────────────────

_SAME = frozenset(("str", "unicode", "iter", "copy.copy", "copy.deepcopy", "list", "tuple", "dict", "sorted", "reversed", "strval", "trim", "wp_unslash", "stripslashes_deep", "stripslashes", "array_values", "array_reverse", "array_filter",
                   "array_slice", "array_unique", "structuredClone", "Object.values", "Promise.resolve", "Promise.all", "array_merge", "ltrim", "rtrim", "set", "Array.from"))
_CANON = frozenset("os.path.realpath os.path.abspath os.path.normpath realpath path.resolve path.normalize path.join path.posix.join wp_normalize_path".split())
_TYPES = {"pathlib.Path": "path", "pathlib.PurePath": "path", "pathlib.PosixPath": "path", "pathlib.PurePosixPath": "path", "Path": "path", "tarfile.open": "tarfile", "tarfile.TarFile": "tarfile", "URL": "url", "url.parse": "url",
          "urllib.parse.urlparse": "url", "urllib.parse.urlsplit": "url", "urlparse": "url"}


def _rows_of(*vals) -> list:
    return [t for v in vals if v is not None for t in deep(v)]


def _mark(vals, mark, clean=()) -> Val:
    return Val(dedupe(t.but(marks=t.marks | {mark}, clean=t.clean | set(clean), pure=False) for t in _rows_of(*vals)))


def _format(e, c, st):
    """``"... {} {name}".format(...)``."""
    text = c.recv.text
    if text is None or c.recv.taints:
        return concat([c.recv, *c.args, *c.kw.values()]) if c.recv.taints else Val(dedupe(_rows_of(*c.args, *c.kw.values())))
    parts, at, n = [], 0, 0
    for m in _FORMAT.finditer(text):
        parts.append(Val(text=text[at:m.start()]))
        at = m.end()
        if m[0] in ("{{", "}}"):
            parts.append(Val(text=m[0][0]))
            continue
        name, _, _ = (m[1] or "").partition(".")
        head = name.partition("[")[0]
        v = None
        if not head or head.isdigit():
            i = int(head) if head else n
            n += 1
            v = c.args[i] if i < len(c.args) else None
        else:
            v = c.kw.get(head) or e.member(c.kw.get("**", NONE), head, c.node.line)
        if v is not None:
            parts.append(Val(tuple(deep(v))) if v.fields and not v.taints else v)
    return concat([*parts, Val(text=text[at:])])


def _sprintf(e, c, st, bound: bool = False, first: int = 0):
    fmt = c.args[first] if len(c.args) > first else NONE
    args = c.args[first + 1:]
    if c.ref == "vsprintf" and args and args[0].fields:
        args = list(args[0].fields.values())
    if fmt.text is None or fmt.taints:
        return concat([fmt, *(() if bound else args)])
    parts, at, n, text = [], 0, 0, fmt.text
    for m in _PRINTF.finditer(text):
        parts.append(Val(text=text[at:m.start()]))
        at = m.end()
        if m[2] == "%":
            parts.append(Val(text="%"))
            continue
        i = int(m[1]) - 1 if m[1] else n
        n += 1
        if not bound and m[2] in "sc" and i < len(args):
            parts.append(Val(tuple(deep(args[i])), None, None, None, args[i].text))
        else:
            parts.append(Val(text="\0"))
    return concat([*parts, Val(text=text[at:])])


def _prepare(e, c, st):
    """$wpdb->prepare binds its values; only the text before them stays dangerous."""
    if not re.search(r"wpdb|db$", c.recv_text):
        return None
    return _sprintf(e, c, st, True)


def _join(e, c, st):
    if c.lang == "php":
        sep, data = (c.args[0], c.args[1]) if len(c.args) > 1 else (NONE, c.args[0] if c.args else NONE)
        if sep.fields:
            sep, data = data, sep
    elif c.lang == "js":
        sep, data = c.args[0] if c.args else NONE, c.recv
    else:
        sep, data = c.recv, c.args[0] if c.args else NONE
    if c.lang == "js" and c.ref in ("path.join",) or c.lang == "py" and c.recv_text.endswith("path"):
        return None
    rows = list((data.fields or {}).values()) if data.fields and not data.taints else [data]
    if data.fields and "*" not in data.fields and not data.taints:
        out = []
        for i, v in enumerate(rows):
            out += [sep, v] if i else [v]
        return concat(out)
    got = [Val(tuple(t.but(pure=False, marks=t.marks | {"deep"}) for t in deep(v)), None, None, None, v.text) for v in rows]
    return concat([x for v in got for x in (v, sep)]) if got else NONE


def _printf(e, c, st):
    if "#type" not in st.env:
        e.emit("xss", "printf()", c.node.line, _sprintf(e, c, st).taints, st)
    return NONE


def _regex(e, c, st):
    return Val(typ="regex", text=c.args[0].const) if c.args else NONE


def _url(e, c, st):
    """``new URL(x, base)``: the base only matters when x is relative."""
    return Val(tuple(_rows_of(*c.args[:1])), None, "url")


def _re_sub(e, c, st):
    """``re.sub(pattern, with, text)`` and ``preg_replace``."""
    rx, new, subject = (c.args + [NONE] * 3)[:3]
    rows = _rows_of(subject)
    if rx.const and (new.const is not None or new.ref) and not _rows_of(new):
        kinds = removing(rx.const, c.lang) if new.const is not None and len(new.const) < 2 and new.const in ("", "_", "-", "x") else frozenset()
        if kinds >= ALL - {"archive"}:
            return NONE
        rows = [e.noted(t, c, "removes some characters").but(clean=t.clean | kinds, pure=False) for t in rows]
        return Val(dedupe(rows), None, None, None, subject.text)
    return concat([subject, *([new] if _rows_of(new) else [])])


def _replace(e, c, st):
    """``text.replace(old, new)`` and ``str_replace(old, new, text)``."""
    if c.lang == "php":
        old, new, subject = (c.args + [NONE] * 3)[:3]
    else:
        subject, old, new = c.recv, c.args[0] if c.args else NONE, c.args[1] if len(c.args) > 1 else NONE
    entity = (new.const or "").startswith("&") or any((v.const or "").startswith("&") for v in (new.fields or {}).values()) or bool(new.ref)
    gone = [old.const or "", *((v.const or "") for v in (old.fields or {}).values())] if old.typ != "regex" else []
    if old.typ == "regex":
        kinds = removing(old.text or "", "js") if new.const in ("", "_", "-") else frozenset(("xss",)) if entity and "<" in (old.text or "") else frozenset()
        if kinds >= ALL - {"archive"}:
            return NONE
        rows = [t.but(clean=t.clean | kinds, pure=False) for t in _rows_of(subject)]
    else:
        kinds = frozenset(("xss",)) if entity and "<" in gone else frozenset()
        rows = [t.but(clean=t.clean | kinds, pure=False) for t in _rows_of(subject)]
    if old.const == "'" and new.const in ("''", "\\'"):
        rows = [e.noted(t, c, "doubles quotes").but(marks=t.marks | {"esc"}) for t in rows]
    elif rows and old.const in ("../", "..", "..\\", "<script>", "'", "<"):
        rows = [e.noted(t, c, f"removes {old.const!r} once") for t in rows]
    if c.args and new.ref:
        e.callback(new, [subject], c.node.line, st)
    extra = _rows_of(new)
    if extra:                                                       # a placeholder in a text is filled
        return concat([Val(tuple(rows), None, None, None, subject.text), new])
    return Val(dedupe(rows), None, None, None, subject.text)


def _parse_url(e, c, st):
    x = c.src(1)
    part = x.id if isinstance(x, ir.Name) else ""
    if "HOST" in part:
        return _mark(c.args[:1], "host")
    if "SCHEME" in part or "PORT" in part:
        return _mark(c.args[:1], "scheme")
    return Val(tuple(_rows_of(*c.args[:1])), None, "url")


def _pathinfo(e, c, st):
    x = c.src(1)
    part = x.id if isinstance(x, ir.Name) else ""
    if "EXTENSION" in part:
        return _mark(c.args[:1], "ext")
    if part:
        return _mark(c.args[:1], "base", ("path", "include"))
    return Val(tuple(_rows_of(*c.args[:1])), None, "pathinfo")


def _splitext(e, c, st):
    rows = _rows_of(*c.args)
    return Val((), {"0": Val(tuple(rows)), "1": _mark(c.args, "ext")}) if rows else NONE


def _extname(e, c, st):
    return _mark(c.args, "ext")


def _split(e, c, st):
    """``name.rsplit('.', 1)[1]``, ``name.split('.').pop()`` and ``end(explode('.', $name))``: the extension."""
    php = c.lang == "php"
    sep, subject = (c.args[0], c.args[1]) if php and len(c.args) > 1 else (c.args[0] if c.args else NONE, c.recv)
    rows = _rows_of(subject)
    if not rows:
        return NONE
    if sep.const == ".":
        ext = _mark([subject], "ext")
        return Val((), {"*": ext, "1": ext, "-1": ext, "0": Val(tuple(t.but(pure=False) for t in rows))})
    return Val((), {"*": Val(dedupe(t.but(pure=False) for t in rows))})


def _pop(e, c, st):
    return e.element(c.recv) if c.recv.fields and not c.args else None


def _last(e, c, st):
    return e.element(c.args[0]) if c.args and c.args[0].fields else None


def _filter_var(e, c, st):
    kinds = e.filter_kinds(c.src(1))
    if kinds >= ALL:
        return NONE
    return Val(dedupe(e.noted(t, c, "filter").but(clean=t.clean | kinds) for t in _rows_of(*c.args[:1])), None, None, None, c.args[0].text if c.args else None)


def _file_get_contents(e, c, st):
    if c.args and c.args[0].const == "php://input":
        return e.source("php://input", "input", c.node.line)
    return NONE


def _header(e, c, st):
    text = c.text(0).lower()
    if text.startswith("content-type") and "html" not in text:
        st.env["#type"] = NONE
    return NONE


def _res_type(e, c, st):
    """``res.type('json')``, ``res.setHeader('Content-Type', 'application/json')``."""
    if re.search(r"(?:^|\.)(?:res|resp|response|reply)\b", c.recv_text):
        what = c.text(1) if c.method != "type" and c.method != "contentType" else c.text(0)
        if (c.method in ("type", "contentType") or c.text(0).lower() == "content-type") and what and "html" not in what:
            st.env["#type"] = NONE
        elif c.method == "writeHead" and c.args[1:] and c.args[-1].fields and any(k.lower() == "content-type" and "html" not in (v.text or "html") for k, v in c.args[-1].fields.items()):
            st.env["#type"] = NONE
        return Val(typ="response")
    return None


def _json_dumps(e, c, st):
    return Val(dedupe(t.but(clean=t.clean | {"xss"}, pure=False) for t in _rows_of(*c.args[:1])))


def _xml_parser(e, c, st):
    off = c.lit("resolve_entities") is False
    return Val(typ="safe xml parser" if off else "xml parser")


def _resolve(e, c, st):
    """pathlib ``.resolve()``."""
    return Val(tuple(t.but(marks=t.marks | {"canon"}) for t in c.recv.taints), None, "path") if c.recv.typ == "path" else None


def _joinpath(e, c, st):
    return Val(tuple(t.but(pure=False) for t in _rows_of(c.recv, *c.args)), None, "path") if c.recv.typ == "path" else None


def _truediv(e, c, st):
    if any(a.typ == "path" or a.taints for a in c.args):
        return Val(dedupe(t.but(pure=False) for t in _rows_of(*c.args)), None, "path")
    return NONE if not any(a.typ for a in c.args) else Val(typ="path")


def _zod(e, c, st):
    """zod schemas: which fields come out as numbers, lists or dates."""
    m, typ = c.method, c.recv.typ if isinstance(c.recv.typ, str) else ""
    if m in ("parse", "parseAsync", "safeParse", "safeParseAsync") and typ.startswith("zod:"):
        v = e.shaped(c.recv, c.args[0]) if c.args else NONE
        return Val((), {"data": v}) if m.startswith("safe") else v
    if not (typ.startswith("zod:") or c.ref.startswith(("zod.", "z.", "@hono/zod"))):
        return None
    if m in _ZOD_CLEAN:
        return Val(typ="zod:clean")
    if m in ("object", "extend", "strictObject", "merge"):
        return Val((), {**(c.recv.fields or {}), **(c.args[0].fields or {} if c.args else {})}, "zod:object")
    if m == "array" and c.args:
        return Val((), {"*": c.args[0]}, "zod:array")
    if m == "regex" and c.args and c.args[0].typ == "regex" and matching(c.args[0].text or "", "js") >= ALL - {"archive"}:
        return Val(typ="zod:clean")
    return c.recv if typ.startswith("zod:") else Val(typ="zod:other")


def _promisify(e, c, st):
    return c.args[0] if c.args else NONE


def _safe(e, c, st):
    return NONE


def _intersect(e, c, st):
    return NONE if len(c.args) > 1 and not c.args[1].taints else None


def _sql_builder(e, c, st):
    """psycopg ``sql.SQL(...)``: a tainted text was reported, the result is a composed query."""
    return Val(typ="sql text")


def _extract(e, c, st):
    """Every name of the array is a variable from here on."""
    for k, v in (c.args[0].fields or {}).items() if c.args else ():
        st.env["$" + k] = v
    if c.args and c.args[0].taints:
        st.env["#any"] = Val(tuple(t.but(pure=False) for t in c.args[0].taints))
    return NONE


def _locals(e, c, st):
    return Val((), {k: v for k, v in st.env.items() if k[:1] != "#"})


def _partial(e, c, st):
    return Val(ref=("partial", c.args[0], c.args[1:])) if c.args and c.args[0].ref else None


def _from_part(e, c, st):
    """``$wpdb->esc_like``: escapes wildcards only."""
    return Val(tuple(c.args[0].taints)) if c.args else NONE


def _overlay(base: Val, over: Val) -> Val:
    """Two maps laid over each other: what ``over`` may hold wins, what only ``base`` has stays."""
    fields = {k: merge(f, Val(part(over.taints, k))) if over.taints else f for k, f in (base.fields or {}).items()}
    for k, f in (over.fields or {}).items():
        fields[k] = merge(f, fields[k]) if k == "*" and k in fields else f
    return Val(dedupe((*base.taints, *over.taints)), fields or None, over.typ if isinstance(over.typ, str) else None)


def _merge_maps(e, c, st):
    """array_merge, Object.assign, wp_parse_args, _.defaults."""
    rows = c.args[::-1] if c.ref in ("wp_parse_args", "lodash.defaults") else c.args
    out = NONE
    for v in rows:
        out = _overlay(out, v)
    return out


def _shortcode_atts(e, c, st):
    """Only the names of the defaults come through."""
    pairs, atts = (c.args + [NONE, NONE])[:2]
    if not pairs.fields:
        return None
    return Val((), {k: merge(e.member(atts, k, c.node.line, None, None, True), f) for k, f in pairs.fields.items()})


def _groups(e, c, st):
    """What a pattern takes out of a text: ``re.search(p, x)``, ``p.exec(x)``, ``x.match(p)``."""
    a = c.args[0] if c.args else NONE
    if c.lang == "py" and c.ref.startswith("re."):
        rx, subject = a, c.args[1] if len(c.args) > 1 else NONE
    elif c.recv.typ == "regex":
        rx, subject = c.recv, a
    elif a.typ == "regex" or c.lang == "js" and c.method == "match":
        rx, subject = a, c.recv
    else:
        return None
    rows = _rows_of(subject)
    kinds = taken(rx.text, c.lang) if rx.text and "\0" not in rx.text else frozenset()
    return Val(dedupe(t.but(clean=t.clean | kinds, pure=False) for t in rows)) if kinds < ALL else NONE


def _preg_match(e, c, st):
    """The third argument receives the groups."""
    node = c.src(2)
    if isinstance(node, ir.Name):
        kinds = taken(c.args[0].const, "php") if c.args[0].const else frozenset()
        rows = _rows_of(c.args[1])
        st.env[node.id] = Val(dedupe(t.but(clean=t.clean | kinds, pure=False) for t in rows)) if kinds < ALL else NONE
    return NONE


_SPECIAL = {
    ("php", "array_merge"): _merge_maps, ("php", "array_replace"): _merge_maps, ("php", "wp_parse_args"): _merge_maps, ("js", "Object.assign"): _merge_maps, ("js", "lodash.merge"): _merge_maps, ("js", "lodash.defaults"): _merge_maps,
    ("js", "lodash.extend"): _merge_maps, ("js", "lodash.assign"): _merge_maps, ("php", "shortcode_atts"): _shortcode_atts, ("php", "preg_match"): _preg_match, ("py", "re.match"): _groups, ("py", "re.search"): _groups, ("py", "re.fullmatch"): _groups,
    ("py", "re.findall"): _groups, ("php", "extract"): _extract, ("py", "locals"): _locals, ("py", "vars"): _locals, ("py", "functools.partial"): _partial,
    ("py", "re.sub"): _re_sub, ("php", "preg_replace"): _re_sub, ("php", "sprintf"): _sprintf, ("php", "vsprintf"): _sprintf,
    ("php", "printf"): _printf, ("py", "re.compile"): _regex, ("js", "RegExp"): _regex, ("js", "URL"): _url, ("php", "implode"): _join, ("php", "join"): _join, ("php", "str_replace"): _replace, ("php", "str_ireplace"): _replace, ("php", "parse_url"): _parse_url, ("php", "wp_parse_url"): _parse_url, ("php", "pathinfo"): _pathinfo,
    ("php", "explode"): _split, ("php", "end"): _last, ("php", "array_pop"): _last, ("php", "filter_var"): _filter_var, ("php", "file_get_contents"): _file_get_contents, ("php", "header"): _header,
    ("php", "array_intersect"): _intersect, ("py", "os.path.splitext"): _splitext, ("js", "path.extname"): _extname, ("py", "json.dumps"): _json_dumps, ("py", "lxml.etree.XMLParser"): _xml_parser,
    ("py", "__truediv__"): _truediv, ("js", "util.promisify"): _promisify, ("py", "sqlalchemy.text"): _sql_builder, ("py", "sqlalchemy.sql.text"): _sql_builder, ("py", "psycopg2.sql.SQL"): _sql_builder,
    ("py", "psycopg.sql.SQL"): _sql_builder,
}
_METHOD = {
    ("js", "exec"): _groups, ("js", "match"): _groups, ("js", "matchAll"): _groups, ("py", "match"): _groups, ("py", "search"): _groups, ("py", "fullmatch"): _groups, ("py", "findall"): _groups,
    ("py", "format"): _format, ("py", "join"): _join, ("js", "join"): _join, ("", "replace"): _replace, ("js", "replaceAll"): _replace, ("py", "split"): _split, ("py", "rsplit"): _split, ("js", "split"): _split, ("", "pop"): _pop,
    ("php", "prepare"): _prepare, ("js", "type"): _res_type, ("js", "contentType"): _res_type, ("js", "setHeader"): _res_type, ("js", "set"): _res_type, ("js", "header"): _res_type, ("js", "writeHead"): _res_type,
    ("py", "resolve"): _resolve, ("py", "absolute"): _resolve, ("py", "joinpath"): _joinpath, ("php", "esc_like"): _from_part,
    **{("js", m): _zod for m in ("parse", "parseAsync", "safeParse", "safeParseAsync", "object", "extend", "strictObject", "array", "regex", "string", "optional", "default", "nullable", "min", "max", "trim", "email", "url", "refine", "transform",
                                 "passthrough", "strict", "partial", "coerce", "merge", "union", "record", "any", "unknown", "positive", "nonnegative", "length", *_ZOD_CLEAN)},
}
