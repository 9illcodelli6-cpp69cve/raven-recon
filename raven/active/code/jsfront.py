"""JavaScript and TypeScript (ES modules and CommonJS, classes, decorators, JSX) to the common tree.

Tolerant: types are skipped, a statement that is not understood is listed in ``unit.odd`` and the next one is read.
"""
from __future__ import annotations

from . import ir, lex
from .parser import Base, Odd, cat, number
from .pyfront import _ctor_types

_BIN = {"??": 1, "||": 2, "&&": 3, "|": 4, "^": 5, "&": 6, "==": 7, "!=": 7, "===": 7, "!==": 7, "<": 8, ">": 8, "<=": 8, ">=": 8, "instanceof": 8, "in": 8,
        "<<": 9, "as": 8, "satisfies": 8, "+": 10, "-": 10, "*": 11, "/": 11, "%": 11, "**": 12}
_ASSIGN = frozenset("= += -= *= /= %= **= <<= >>= &= |= ^= &&= ||= ??=".split())
_MODS = frozenset("public private protected static readonly abstract override declare async accessor get set".split())
_TYPE_WORDS = frozenset("keyof typeof readonly unique infer asserts new abstract".split())
_PLAIN = frozenset("if for while do switch try throw return break continue var let const function class import export async".split())


class Js(Base):
    def __init__(self, toks, unit, ts=True, shared=None):
        super().__init__(toks, unit, shared)
        self.ts = ts

    # ── statements ───────────────────────────────────────────────────────────

    def statement(self):
        i, k, t = self.i, self.k[self.i], self.t[self.i]
        line = self.ln[i]
        if k == "p":
            if t == ";":
                self.i += 1
                return None
            if t == "{":
                return self.block()
            if t == "@":
                marks = self.decorators()
                got = self.statement()
                for d in got if isinstance(got, list) else [got]:
                    if isinstance(d, ir.Def):
                        d.what.marks = marks + d.what.marks
                return got
        if k == "i":
            nxt, nk = self.t[i + 1], self.k[i + 1]
            if nxt == ":" and nk == "p" and t not in ("default", "case"):
                self.i += 2                              # a label
                return self.statement()
            fn = getattr(self, "s_" + t, None) if t in _PLAIN else None
            if t == "let" and not (nk == "i" or nxt in ("[", "{")) or t == "async" and nxt != "function" or t == "import" and nxt in ("(", "."):
                fn = None
            if fn:
                return fn(line)
            if nk == "i" and not self.nl[i + 1]:
                if t in ("type",) and self.t[i + 2] in ("=", "<"):
                    self.i += 2
                    self.generic()
                    self.need("=")
                    self.type()
                    self.take(";")
                    return None
                if t == "interface":
                    self.i += 2
                    self.generic()
                    while self.i < self.n and not self.at("{"):
                        self.i += 1
                    self.i = self.close(self.i)
                    return None
                if t in ("enum",) or t == "const" and nxt == "enum":
                    return self.enum(line)
                if t in ("declare", "abstract"):
                    self.i += 1
                    if self.t[self.i] in ("module", "global", "namespace"):
                        while self.i < self.n and not self.at("{"):
                            self.i += 1
                        self.i = self.close(self.i)
                        return None
                    return self.statement()
                if t in ("namespace", "module"):
                    while self.i < self.n and not self.at("{"):
                        self.i += 1
                    return self.block()
            elif t == "declare" and nxt == "global":
                self.i = self.close(i + 2)
                return None
        value = self.sequence()
        self.end()
        return ir.Do(line, value)

    def close(self, i: int) -> int:
        """Index after the bracket that closes ``i``."""
        if self.m[i] < i:
            raise Odd(f"unbalanced {self.t[i]!r}")
        return self.m[i] + 1

    def end(self) -> None:
        if self.take(";") or self.at("}") or self.i >= self.n or self.nl[self.i]:
            return
        raise Odd(f"unexpected {self.t[self.i][:30]!r}")

    def block(self) -> list:
        self.need("{")
        self.deeper()
        out = self.many("}")
        self.depth -= 1
        self.take("}")
        return out

    def body(self) -> list:
        """One statement or a block, as a list."""
        if self.at("{"):
            return self.block()
        self.deeper()
        got = self.statement()
        self.depth -= 1
        return got if isinstance(got, list) else [got] if got is not None else []

    def enum(self, line):
        self.i += 2 if self.t[self.i] == "const" else 1
        name = self.t[self.i]
        self.i += 1
        pairs = []
        stop = self.close(self.i) - 1
        self.i += 1
        while self.i < stop:
            key = self.t[self.i]
            self.i += 1
            value = ir.Const(line, key)
            if self.take("="):
                value = self.expr()
            pairs.append((ir.Const(line, key), value))
            self.take(",")
        self.i = stop + 1
        return ir.Do(line, ir.Set(line, ir.Name(line, name), ir.Map(line, pairs)))

    def s_if(self, line):
        self.i += 1
        test = self.paren()
        body, other = self.body(), []
        if self.take("else"):
            other = self.body()
        return ir.If(line, test, body, other)

    def paren(self):
        self.need("(")
        x = self.sequence()
        self.need(")")
        return x

    def s_while(self, line):
        self.i += 1
        test = self.paren()
        return ir.Loop(line, None, None, test, self.body(), [])

    def s_do(self, line):
        self.i += 1
        body = self.body()
        self.need("while")
        test = self.paren()
        self.take(";")
        return [*body, ir.Loop(line, None, None, test, body, [])]

    def s_for(self, line):
        self.i += 1
        self.take("await")
        self.need("(")
        first, decl = [], False
        if not self.at(";"):
            if self.t[self.i] in ("var", "let", "const") and (self.k[self.i + 1] == "i" or self.t[self.i + 1] in "[{"):
                self.i += 1
                decl = True
                target = self.pattern()
            else:
                target = self.unary()
            if self.at("of") or self.at("in"):
                keys = self.t[self.i] == "in"
                self.i += 1
                it = self.sequence()
                self.need(")")
                return ir.Loop(line, target, it, None, self.body(), [], keys=keys)
            if decl:
                self.skip_annotation()
                value = self.expr() if self.take("=") else None
                first = [ir.Do(line, ir.Set(line, target, value, ":"))] if value is not None else []
                while self.take(","):
                    first += self._declared(line)
            else:
                first = [ir.Do(line, self.binary(self.assign(target, line), 0))]
                while self.take(","):
                    first.append(ir.Do(line, self.expr()))
        self.need(";")
        test = None if self.at(";") else self.sequence()
        self.need(";")
        step = [] if self.at(")") else [ir.Do(line, self.sequence())]
        self.need(")")
        return [*first, ir.Loop(line, None, None, test, self.body(), [], step=step)]

    def s_switch(self, line):
        self.i += 1
        subject = self.paren()
        self.need("{")
        cases = []
        while self.i < self.n and not self.at("}"):
            tests = []
            if self.take("default"):
                pass
            elif self.take("case"):
                tests = [self.expr()]
            else:
                raise Odd(f"unexpected {self.t[self.i][:30]!r} in switch")
            self.need(":")
            body = []
            while self.i < self.n and not (self.at("}") or self.at("case") or self.at("default") and self.t[self.i + 1] == ":"):
                self._one(body, "}")
            cases.append((tests, body))
        self.need("}")
        return ir.Switch(line, subject, cases)

    def s_try(self, line):
        self.i += 1
        body, handlers, final = self.block(), [], []
        if self.take("catch"):
            name = ""
            if self.take("("):
                x = self.pattern()
                name = x.id if isinstance(x, ir.Name) else ""
                self.skip_annotation()
                self.need(")")
            handlers.append((name, self.block()))
        if self.take("finally"):
            final = self.block()
        return ir.Try(line, body, handlers, final)

    def s_throw(self, line):
        self.i += 1
        x = self.sequence()
        self.end()
        return ir.Raise(line, x)

    def s_return(self, line):
        self.i += 1
        x = None
        if not (self.nl[self.i] or self.at(";") or self.at("}")):
            x = self.sequence()
        self.end()
        return ir.Ret(line, x)

    def s_break(self, line):
        kind = self.t[self.i]
        self.i += 1
        if self.k[self.i] == "i" and not self.nl[self.i]:
            self.i += 1
        self.take(";")
        return ir.Jump(line, kind)

    s_continue = s_break

    def s_var(self, line):
        if self.t[self.i] == "const" and self.t[self.i + 1] == "enum":
            return self.enum(line)
        self.i += 1
        out = self._declared(line)
        while self.take(","):
            out += self._declared(line)
        self.end()
        return out

    s_let = s_const = s_var

    def _declared(self, line) -> list:
        line = self.line()
        target = self.pattern()
        self.take("!")
        self.skip_annotation()
        if not self.take("="):
            return [ir.Do(line, ir.Set(line, target, ir.Const(line, None), ":"))] if isinstance(target, ir.Name) and not self.at("of") else []
        outer = self.outer
        if isinstance(target, ir.Name):
            self.outer = target.id
        value = self.expr()
        self.outer = outer
        if isinstance(value, ir.Fn) and isinstance(target, ir.Name) and not value.func.name:
            value.func.name = target.id
        return [ir.Do(line, ir.Set(line, target, value, ":"))]

    def s_async(self, line):
        self.i += 1
        return self.s_function(line)

    def s_function(self, line):
        fn = self.function(line)
        if not fn.func.body and self.ts and not self.t[self.i - 1] == "}":
            return None                                    # an overload signature
        return ir.Def(line, fn.func)

    def function(self, line) -> ir.Fn:
        self.need("function")
        self.take("*")
        name = ""
        if self.k[self.i] == "i":
            name = self.t[self.i]
            self.i += 1
        return ir.Fn(line, self.rest(name, line))

    def rest(self, name: str, line: int, cls=None) -> ir.Func:
        """A function from its type parameters or ``(`` on."""
        self.generic()
        params = self.params()
        returns = ""
        if self.take(":"):
            returns = self.type(True)
        f = ir.Func(name, params, [], line, line, self.unit.file, cls, returns=returns, parent=self.outer)
        if self.at("{"):
            self.inside(f)
        else:
            self.take(";")
        f.end = self.ln[max(self.i - 1, 0)]
        return f

    def inside(self, f: ir.Func) -> None:
        cls, outer = self.cls, self.outer
        self.cls, self.outer = None, f.name or outer
        try:
            f.body = self.block()
        finally:
            self.cls, self.outer = cls, outer
        self.unit.funcs.append(f)

    def params(self) -> list:
        self.need("(")
        out = []
        while not self.at(")"):
            if self.i >= self.n:
                raise Odd("parameter list without an end")
            marks = self.decorators()
            prop = False
            while self.k[self.i] == "i" and self.t[self.i] in ("public", "private", "protected", "readonly", "override") and (self.k[self.i + 1] == "i" or self.t[self.i + 1] in "[{"):
                prop = True
                self.i += 1
            rest = "*" if self.take("...") else ""
            x = self.pattern()
            self.take("?")
            type_ = self.type() if self.take(":") else ""
            default = self.expr() if self.take("=") else None
            name = x.id if isinstance(x, ir.Name) else x
            if name != "this":
                out.append(ir.Param(name, type_, default, marks + (["property"] if prop else []), rest))
            if not self.take(","):
                break
        self.need(")")
        return out

    def s_class(self, line):
        return ir.Def(line, self.klass(line))

    def klass(self, line) -> ir.Class:
        self.need("class")
        name = ""
        if self.k[self.i] == "i" and self.t[self.i] not in ("extends", "implements"):
            name = self.t[self.i]
            self.i += 1
        self.generic()
        bases = []
        if self.take("extends"):
            x = self.postfix(self.primary(), line)
            while isinstance(x, ir.Call):                      # a mixin: the class it is given
                x = x.args[0] if x.args else x.func
            bases.append(_name(x))
            self.generic()
        if self.take("implements"):
            while self.i < self.n and not self.at("{"):
                self.type()
                self.take(",")
        c = ir.Class(name or self.outer, bases, {}, line, line, self.unit.file)
        self.need("{")
        outer, self.cls = self.cls, c
        while self.i < self.n and not self.at("}"):
            start = self.i
            try:
                self.member(c)
            except Odd as exc:
                self.odd(self.line(), str(exc))
                self.skip(start, "}")
                if self.at("{"):
                    self.i = self.close(self.i)
            if self.i <= start:
                self.i = start + 1
        self.cls = outer
        self.take("}")
        c.end = self.ln[max(self.i - 1, 0)]
        ctor = c.funcs.get("constructor")
        for p in ctor.params if ctor else ():
            if "property" in p.marks and isinstance(p.name, str) and p.type:
                c.types[p.name] = p.type
        _ctor_types(c, ctor, "this")
        self.unit.classes.setdefault(c.name, c)
        return c

    def member(self, c: ir.Class) -> None:
        if self.take(";"):
            return
        marks, line = self.decorators(), self.line()
        static = False
        if self.at("get") and self.t[self.i + 1] not in ("(", "=", ";", ":", "?", "!", "<", ",", "}"):
            marks.append(ir.Name(line, "get"))
        while self.k[self.i] == "i" and self.t[self.i] in _MODS and self.t[self.i + 1] not in ("(", "=", ";", ":", "?", "!", "<", ",", "}"):
            static = static or self.t[self.i] == "static"
            self.i += 1
        if self.at("{"):                                       # static { }
            self.block()
            return
        self.take("*")
        key = self.key()
        name = str(key.value) if isinstance(key, ir.Const) else "[computed]"
        if self.at("[") and not isinstance(key, ir.Const):
            raise Odd("class member")
        self.take("?") or self.take("!")
        if self.at("(") or self.at("<"):
            f = self.rest(name, line, c)
            f.marks, f.static = marks, static
            if f.body or name not in c.funcs:
                c.funcs[name] = f
            return
        if self.take(":"):
            c.types[name] = self.type()
        if self.take("="):
            outer, self.outer = self.outer, name
            keep, self.cls = self.cls, None
            value = self.expr()
            self.outer, self.cls = outer, keep
            if isinstance(value, ir.Fn):
                value.func.name, value.func.cls, value.func.marks, value.func.static = name, c, marks, static
                c.funcs[name] = value.func
            else:
                c.values[name] = value
                if isinstance(value, ir.Call) and value.new and name not in c.types:
                    c.types[name] = _name(value.func)
        self.end()

    def decorators(self) -> list:
        out = []
        while self.at("@"):
            self.i += 1
            out.append(self.postfix(self.primary(), self.line(), False, True))
        return out

    # ── modules ──────────────────────────────────────────────────────────────

    def s_import(self, line):
        self.i += 1
        if self.t[self.i] == "type" and self.t[self.i + 1] not in ("from", ","):
            self.i += 1
        rows = []
        if self.k[self.i] == "s":
            self.i += 1
            self.end()
            return None
        if self.k[self.i] == "i" and self.t[self.i] != "from" or self.t[self.i + 1] == "from":
            rows.append((self.t[self.i], "default"))
            self.i += 1
            if self.take("="):                                 # import x = require("y")
                value = self.expr()
                self.end()
                return ir.Do(line, ir.Set(line, ir.Name(line, rows[0][0]), value))
            self.take(",")
        if self.take("*"):
            self.need("as")
            rows.append((self.t[self.i], ""))
            self.i += 1
        elif self.at("{"):
            rows += [(local, name) for name, local in self.names()]
        self.need("from")
        module = self.string()
        if self.take("with") or self.take("assert"):
            self.i = self.close(self.i)
        self.end()
        self.unit.uses.update({a: (module, b) for a, b in rows})
        return ir.Use(line, [(a, module, b) for a, b in rows])

    def string(self) -> str:
        if self.k[self.i] != "s":
            raise Odd("module name expected")
        self.i += 1
        return self.t[self.i - 1]

    def names(self) -> list:
        """``{ a, b as c }`` as ``[(a, a), (b, c)]``."""
        self.need("{")
        out = []
        while self.i < self.n and not self.at("}"):
            if self.t[self.i] == "type" and self.k[self.i + 1] in "is" and self.t[self.i + 1] != "as":
                self.i += 1
            name = self.t[self.i]
            self.i += 1
            local = name
            if self.take("as"):
                local = self.t[self.i]
                self.i += 1
            out.append((name, local))
            if not self.take(","):
                break
        self.need("}")
        return out

    def s_export(self, line):
        self.i += 1
        ex = self.unit.exports
        if self.take("="):
            ex["default"] = x = self.expr()
            self.end()
            return ir.Do(line, x)
        if self.take("default"):
            if self.t[self.i] in ("function", "class") or self.at("async") and self.t[self.i + 1] == "function" or self.at("abstract"):
                self.take("abstract")
                if self.at("class"):
                    c = self.klass(line)
                    ex["default"] = c
                    return ir.Def(line, c)
                self.take("async")
                f = self.function(line).func
                f.name = f.name or "default"
                ex["default"] = f
                return ir.Def(line, f)
            x = self.expr()
            self.end()
            ex["default"] = x.func if isinstance(x, ir.Fn) else x
            if isinstance(x, ir.Fn):
                x.func.name = x.func.name or "default"
                return ir.Def(line, x.func)
            return ir.Do(line, x)
        if self.take("*"):
            name = ""
            if self.take("as"):
                name = self.t[self.i]
                self.i += 1
            self.need("from")
            module = self.string()
            self.end()
            if name:
                ex[name] = ("from", module, "")
            else:
                ex.setdefault("*", []).append(module)
            return None
        if self.at("type") and self.t[self.i + 1] == "{":
            self.i += 1
        if self.at("{"):
            rows = self.names()
            module = ""
            if self.take("from"):
                module = self.string()
            self.end()
            for name, out in rows:
                ex[out] = ("from", module, name) if module else ir.Name(line, name)
            return None
        got = self.statement()
        for s in got if isinstance(got, list) else [got]:
            if isinstance(s, ir.Def):
                ex[s.what.name] = s.what
            elif isinstance(s, ir.Do) and isinstance(s.value, ir.Set):
                target = s.value.target
                for name in [target.id] if isinstance(target, ir.Name) else [k.value for k, _ in target.pairs if isinstance(k, ir.Const)] if isinstance(target, ir.Map) else ():
                    ex[name] = ir.Name(line, name)
        return got

    # ── types ────────────────────────────────────────────────────────────────

    def skip_annotation(self) -> str:
        return self.type() if self.take(":") else ""

    def generic(self) -> None:
        """``<T, U extends X>`` after a name, when there is one."""
        if self.at("<"):
            j = self._angle(self.i)
            if j < 0:
                raise Odd("type parameters")
            self.i = j

    def _angle(self, i: int) -> int:
        """Index after a ``<...>`` group at ``i`` that can be type arguments, else -1."""
        depth, j, t, k = 0, i, self.t, self.k
        while j < self.n and j < i + 400:
            x = t[j]
            if k[j] == "p":
                if x == "<":
                    depth += 1
                elif x == ">":
                    depth -= 1
                    if not depth:
                        return j + 1
                elif x in ("(", "[", "{"):
                    if self.m[j] < j:
                        return -1
                    j = self.m[j]
                elif x not in (",", ".", "|", "&", "?", ":", "=>", "...", "=", "-", "*") or x == "*" and depth:
                    return -1
            elif k[j] not in "insd":
                return -1
            j += 1
        return -1

    def type(self, returns: bool = False) -> str:
        """Skip a type and give its first name. ``returns``: a ``{`` after a complete type starts the body."""
        self.take("|") or self.take("&")
        name = self._type_one()
        while True:
            if self.at("|") or self.at("&"):
                self.i += 1
                other = self._type_one()
                name = name if name not in ("null", "undefined") else other
            elif self.at("extends"):
                self.i += 1
                self.type()
                self.need("?")
                self.type()
                self.need(":")
                self.type()
            elif self.at("is") and not self.nl[self.i]:
                self.i += 1
                self.type()
            else:
                return name

    def _type_one(self) -> str:
        self.deeper()
        try:
            k, x = self.k[self.i], self.t[self.i]
            name = ""
            if k == "i":
                if x in _TYPE_WORDS and (self.k[self.i + 1] in "isx" or self.t[self.i + 1] in ("(", "{", "[", "<")) and not self.nl[self.i + 1]:
                    self.i += 1
                    self._type_one()
                    return ""
                self.i += 1
                name = x
                while self.at(".") and self.k[self.i + 1] == "i":
                    name += "." + self.t[self.i + 1]
                    self.i += 2
                if self.at("<"):
                    first = self.t[self.i + 1] if self.k[self.i + 1] == "i" else ""
                    self.generic()
                    if name in ("Promise", "Partial", "Readonly", "Required") and first:
                        name = first
            elif k == "p" and x == "(":
                self.i = self.close(self.i)
                if self.take("=>"):
                    self.type()
                    name = "Function"
            elif k == "p" and x == "<":
                self.generic()
                return self._type_one()
            elif k == "p" and x in ("{", "["):
                self.i = self.close(self.i)
            elif k == "p" and x == "-" and self.k[self.i + 1] == "n":
                self.i += 2
                name = "number"
            elif k in "snd" and k:
                self.i += 1
                name = "literal"
            else:
                raise Odd(f"type at {x[:30]!r}")
            while self.at("[") and not self.nl[self.i]:
                self.i = self.close(self.i)
                name = "Array"
            return name
        finally:
            self.depth -= 1

    # ── expressions ──────────────────────────────────────────────────────────

    def sequence(self):
        x = self.expr()
        if not self.at(","):
            return x
        items = [x]
        while self.take(","):
            items.append(self.expr())
        return ir.Many(x.line, items)

    def expr(self):
        self.deeper()
        try:
            line = self.line()
            got = self.arrow(line)
            if got is not None:
                return got
            if self.at("yield"):
                self.i += 1
                every = self.take("*")
                if self.at(")") or self.at(";") or self.at("}") or self.at(",") or self.nl[self.i]:
                    return ir.Const(line, None)
                value = self.expr()
                return ir.Yield(line, ir.Star(line, value) if every else value)
            left = self.unary()
            if self.k[self.i] == "p" and self.t[self.i] in _ASSIGN:
                return self.assign(left, line)
            return self.binary(left, 0)
        finally:
            self.depth -= 1

    def assign(self, left, line):
        op = self.t[self.i]
        if op not in _ASSIGN or self.k[self.i] != "p":
            return left
        self.i += 1
        outer = self.outer
        if isinstance(left, (ir.Attr, ir.Name)):
            self.outer = left.name if isinstance(left, ir.Attr) else left.id
        value = self.expr()
        name, self.outer = self.outer, outer
        if isinstance(value, ir.Fn) and not value.func.name and isinstance(left, (ir.Attr, ir.Name)):
            value.func.name = name
        kind = "" if op == "=" else "." if op == "+=" else "|" if op in ("||=", "??=", "&&=") else "-"
        self._exported(left, value)
        self._prototype(left, value)
        return ir.Set(line, left, value, kind)

    def _prototype(self, left, value) -> None:
        """``X.prototype.name = function`` and ``X.prototype = {...}`` make X a class."""
        owner, _, rest = _name(left).partition(".prototype")
        if not rest and not _name(left).endswith(".prototype") or not owner or "." in owner or "." in rest[1:]:
            return
        rows = [(rest[1:], value)] if rest else [(str(k.value), v) for k, v in value.pairs if isinstance(k, ir.Const)] if isinstance(value, ir.Map) else []
        for name, v in rows:
            if isinstance(v, ir.Fn):
                c = self.unit.classes.setdefault(owner, ir.Class(owner, [], {}, left.line, left.line, self.unit.file))
                v.func.cls, v.func.name = c, name
                c.funcs[name] = v.func

    def _exported(self, left, value) -> None:
        """``module.exports = X``, ``module.exports.a = X``, ``exports.a = X``."""
        name = _name(left)
        x = value.func if isinstance(value, ir.Fn) else value
        if name == "module.exports":
            self.unit.exports["default"] = x
            if isinstance(value, ir.Map):
                for key, v in value.pairs:
                    if isinstance(key, ir.Const):
                        self.unit.exports.setdefault(str(key.value), v.func if isinstance(v, ir.Fn) else v)
        elif name.startswith(("module.exports.", "exports.")):
            self.unit.exports[name.rpartition(".")[2]] = x

    def binary(self, left, least):
        t, k = self.t, self.k
        while True:
            op = t[self.i]
            power = _BIN.get(op, 0) if k[self.i] in "pi" else 0
            if not power or power <= least and op != "**":
                break
            line = self.line()
            if op in ("as", "satisfies"):
                if self.nl[self.i]:
                    break
                self.i += 1
                if not self.take("const"):
                    self.type()
                continue
            self.i += 1
            if op in "<>" and t[self.i] in (op, ">=") and k[self.i] == "p":
                while t[self.i] in (op, ">="):                # shifts
                    self.i += 1
                right = self.expr() if t[self.i - 1] == ">=" else self.binary(self.unary(), 9)
                left = ir.Op(line, "-", [left, right])
                continue
            right = self.binary(self.unary(), power)
            if op == "+":
                left = cat(line, left, right)
            elif op in ("&&", "||", "??"):
                left = ir.Logic(line, {"&&": "and", "||": "or"}.get(op, op), left, right)
            else:
                left = ir.Op(line, {"===": "==", "!==": "!=", "in": "has"}.get(op, op if power in (7, 8) else "-"), [left, right])
        if least == 0 and self.at("?"):
            line = self.line()
            self.i += 1
            a = self.expr()
            self.need(":")
            b = self.expr()
            return ir.Cond(line, left, a, b)
        return left

    def unary(self):
        line, k, x = self.line(), self.k[self.i], self.t[self.i]
        if k == "p" and x in ("!", "-", "+", "~", "++", "--"):
            self.i += 1
            self.deeper()
            value = self.unary()
            self.depth -= 1
            return ir.Op(line, "not" if x == "!" else "+", [value])
        if k == "i" and x in ("typeof", "void", "delete") and self.t[self.i + 1] not in (":", ",", ")", "=", "."):
            self.i += 1
            value = self.unary()
            return ir.Op(line, x, [value])
        if k == "i" and x == "await" and self.t[self.i + 1] not in (":", ",", ")", "=", "."):
            self.i += 1
            return self.unary()
        if k == "p" and x == "<" and self.ts:
            self.generic()                                     # <T>value
            return self.unary()
        return self.postfix(self.primary(), line)

    def arrow(self, line):
        """An arrow function at the current place, or None."""
        i, t, k = self.i, self.t, self.k
        if k[i] == "i" and t[i] == "async" and not self.nl[i + 1] and (k[i + 1] == "i" and t[i + 2] == "=>" or t[i + 1] in ("(", "<")):
            i += 1
        if k[i] == "i" and t[i + 1] == "=>" and k[i + 1] == "p":
            self.i = i + 2
            return self._arrow([ir.Param(t[i])], line)
        if k[i] == "p" and t[i] == "<" and self.ts:
            j = self._angle(i)
            if j < 0 or t[j] != "(":
                return None
            i = j
        if not (k[i] == "p" and t[i] == "(") or self.m[i] < i:
            return None
        after, returns = self.m[i] + 1, ""
        if t[after] == ":" and k[after] == "p" and self.ts:
            keep, odd = self.i, len(self.unit.odd)
            self.i = after + 1
            try:
                returns = self.type(True)
                after = self.i
            except Odd:
                return None
            finally:
                self.i = keep
                del self.unit.odd[odd:]
        if t[after] != "=>" or k[after] != "p" or self.nl[after]:
            return None
        self.i = i
        params = self.params()
        self.i = after + 1
        fn = self._arrow(params, line)
        fn.func.returns = returns
        return fn

    def _arrow(self, params, line) -> ir.Fn:
        f = ir.Func("", params, [], line, line, self.unit.file, None, parent=self.outer)
        if self.at("{"):
            self.inside(f)
        else:
            cls, self.cls = self.cls, None
            x = self.expr()
            self.cls = cls
            f.body, f.expr = [ir.Ret(x.line, x)], True
            self.unit.funcs.append(f)
        f.end = self.ln[max(self.i - 1, 0)]
        return ir.Fn(line, f)

    def sub(self, toks):
        """One expression out of a token list that stood inside a string or an element."""
        p = Js(toks, self.unit, self.ts, self)
        if p.at("..."):
            p.i += 1
        if p.i >= p.n:
            return ir.Const(p.ln[0], None)
        x = p.sequence()
        if p.i < p.n:
            self.odd(p.line(), f"unexpected {p.t[p.i][:30]!r}")
        return x

    def parts(self, i) -> list:
        return [ir.Const(self.ln[i], p) if isinstance(p, str) else self.sub(p) for p in self.val[i]]

    def primary(self):
        i, k, x = self.i, self.k[self.i], self.t[self.i]
        line = self.ln[i]
        self.i += 1
        if k == "s":
            return ir.Const(line, x)
        if k == "n":
            return ir.Const(line, number(x))
        if k == "d":
            return ir.Cat(line, self.parts(i))
        if k == "r":
            return ir.Regex(line, x)
        if k == "x":
            return self.element(self.val[i], line)
        if k == "i":
            if x in ("true", "false", "null", "undefined"):
                return ir.Const(line, {"true": True, "false": False}.get(x))
            if x == "function":
                self.i = i
                return self.function(line)
            if x == "async" and self.at("function"):
                return self.function(line)
            if x == "class":
                self.i = i
                c = self.klass(line)
                return ir.Name(line, c.name)
            if x == "new":
                if self.take("."):
                    self.i += 1
                    return ir.Const(line, None)
                target = self.postfix(self.primary(), line, False)
                self.generic()
                args = self.args() if self.at("(") else []
                return ir.Call(line, target, args, {}, True)
            if x == "import" and self.at("("):
                args = self.args()
                return ir.Call(line, ir.Name(line, "import"), args)
            if x in ("case", "else", "catch", "finally", "default", "extends", "const", "enum", "return", "if", "for", "while"):
                raise Odd(f"unexpected {x!r}")
            return ir.Name(line, x)
        if k == "p":
            if x == "(":
                value = self.sequence()
                self.need(")")
                return value
            if x == "[":
                items = []
                while not self.at("]"):
                    if self.i >= self.n:
                        raise Odd("array without an end")
                    if self.take(","):
                        items.append(ir.Const(line, None))
                        continue
                    items.append(ir.Star(line, self.expr()) if self.take("...") else self.expr())
                    if not self.at("]"):
                        self.need(",")
                self.i += 1
                return ir.Seq(line, items)
            if x == "{":
                return self.object(line)
            if x == "@":
                self.i = i
                self.decorators()
                return self.primary()
        raise Odd(f"unexpected {x[:30]!r}" if x else "unexpected end")

    def key(self):
        """A property name: a Const, or the node of ``[computed]``."""
        line, k, x = self.line(), self.k[self.i], self.t[self.i]
        self.i += 1
        if k in "isn" and k:
            return ir.Const(line, x)
        if x == "[" and k == "p":
            value = self.expr()
            self.need("]")
            return value
        raise Odd(f"property name at {x[:30]!r}")

    def object(self, line) -> ir.Map:
        pairs = []
        while not self.at("}"):
            if self.i >= self.n:
                raise Odd("object without an end")
            at = self.line()
            if self.take("..."):
                pairs.append((None, self.expr()))
            else:
                while self.k[self.i] == "i" and self.t[self.i] in ("async", "get", "set") and (self.k[self.i + 1] in "isn" or self.t[self.i + 1] in ("[", "*")) and self.k[self.i + 1]:
                    self.i += 1
                self.take("*")
                plain = self.k[self.i] == "i"
                key = self.key()
                name = str(key.value) if isinstance(key, ir.Const) else ""
                if self.at("(") or self.at("<"):
                    f = self.rest(name, at)
                    pairs.append((key, ir.Fn(at, f)))
                elif self.take(":"):
                    outer, self.outer = self.outer, name or self.outer
                    value = self.expr()
                    self.outer = outer
                    if isinstance(value, ir.Fn) and not value.func.name:
                        value.func.name = name
                    pairs.append((key, value))
                elif plain:
                    value = ir.Name(at, name)
                    if self.take("="):
                        value = ir.Set(at, value, self.expr())
                    pairs.append((key, value))
                else:
                    raise Odd("object member")
            if not self.at("}"):
                self.need(",")
        self.i += 1
        return ir.Map(line, pairs)

    def pattern(self):
        """The target of a declaration or a parameter."""
        if self.at("[") or self.at("{"):
            return self.primary()
        if self.k[self.i] != "i":
            raise Odd(f"name expected at {self.t[self.i][:30]!r}")
        self.i += 1
        return ir.Name(self.ln[self.i - 1], self.t[self.i - 1])

    def args(self) -> list:
        self.need("(")
        out = []
        while not self.at(")"):
            if self.i >= self.n:
                raise Odd("argument list without an end")
            if self.at("..."):
                line = self.line()
                self.i += 1
                out.append(ir.Star(line, self.expr()))
            else:
                out.append(self.expr())
            if not self.take(","):
                break
        self.need(")")
        return out

    def postfix(self, x, line, calls: bool = True, once: bool = False):
        """Member access, calls and indexes after ``x``. ``calls`` False: as after ``new``; ``once``: a decorator takes one call."""
        while True:
            k, t, i = self.k[self.i], self.t[self.i], self.i
            line = self.ln[i]
            if k == "p":
                if t in (".", "?.") and self.k[i + 1] == "i":
                    self.i += 2
                    x = ir.Attr(self.ln[i + 1], x, self.t[i + 1])
                    continue
                if t == "?." and self.t[i + 1] in ("(", "["):
                    self.i += 1
                    continue
                if t == "(" and (calls or once):
                    x = ir.Call(x.line if isinstance(x, ir.Attr) else line, x, self.args())
                    if once:
                        return x
                    continue
                if t == "[" and not once:
                    self.i += 1
                    key = self.sequence()
                    self.need("]")
                    x = ir.Index(line, x, key)
                    continue
                if t == "!" and self.ts and not self.nl[i] and calls:
                    if self.k[i + 1] in "isndx" and self.k[i + 1] and not self.nl[i + 1] and self.t[i + 1] not in _BIN:
                        return x
                    self.i += 1
                    continue
                if t in ("++", "--") and not self.nl[i] and calls:
                    self.i += 1
                    continue
                if t == "<" and self.ts:
                    j = self._angle(i)
                    if j > 0 and (self.t[j] == "(" and self.k[j] == "p" or self.k[j] == "d" or j in self.val and self.val[j] == "`"):
                        self.i = j
                        continue
            elif calls and (k == "d" or k == "s" and self.val.get(i) == "`"):
                self.i += 1
                x = ir.Call(line, x, self.parts(i) if k == "d" else [ir.Const(line, t)], {}, tagged=True)
                continue
            return x

    def element(self, got, line) -> ir.Jsx:
        tag, attrs, children = got
        self.deeper()
        try:
            rows = []
            for name, v in attrs:
                rows.append((name, ir.Const(line, v) if isinstance(v, (str, bool)) else self.element(v, line) if isinstance(v, tuple) else self.sub(v)))
            return ir.Jsx(line, tag, rows, [ir.Const(line, c) if isinstance(c, str) else self.element(c, line) if isinstance(c, tuple) else self.sub(c) for c in children])
        finally:
            self.depth -= 1


def _name(x) -> str:
    from .pyfront import dotted
    return dotted(x)


def parse(file: str, text: str) -> ir.Unit:
    low = file.lower()
    unit = ir.Unit(file, "js", [], text.splitlines())
    ts = low.endswith((".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"))
    toks = lex.javascript(text, not low.endswith((".ts", ".mts", ".cts")))
    p = Js(toks, unit, ts or ":" in text and "@flow" in text[:2000])
    unit.body = p.many("")
    for f in unit.funcs:                                       # function X() with methods on its prototype: its constructor
        c = unit.classes.get(f.name) if f.cls is None else None
        if c is not None and "constructor" not in c.funcs:
            f.cls, c.funcs["constructor"] = c, f
    return ir.declare(unit)
