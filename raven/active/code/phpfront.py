"""PHP (pages and classes, 5.x to 8.x) to the common tree. Variables keep their dollar sign; class names are short names."""
from __future__ import annotations

from . import ir, lex
from .parser import Base, Odd, cat, number
from .pyfront import _ctor_types

_BIN = {"or": 1, "xor": 2, "and": 3, "??": 7, "||": 8, "&&": 9, "|": 10, "^": 11, "&": 12, "==": 13, "!=": 13, "===": 13, "!==": 13, "<>": 13, "<=>": 13,
        "<": 14, ">": 14, "<=": 14, ">=": 14, ".": 15, "<<": 16, ">>": 16, "+": 17, "-": 17, "*": 18, "/": 18, "%": 18, "instanceof": 20, "**": 21}
_ASSIGN = frozenset("= += -= *= /= .= %= &= |= ^= <<= >>= **= ??=".split())
_MODS = frozenset("public private protected static final abstract readonly var".split())
_KIND = {"int": "int", "integer": "int", "bool": "int", "boolean": "int", "float": "int", "double": "int", "real": "int"}
_ENDS = ("endif", "endforeach", "endfor", "endwhile", "endswitch", "enddeclare", "else", "elseif", "case", "default")
_INCLUDE = ("include", "include_once", "require", "require_once")
_STATEMENTS = frozenset("""if foreach for while do switch try throw return break continue function class interface trait enum abstract final readonly namespace use const
    global static echo declare goto unset""".split())


def short(name: str) -> str:
    return name.rpartition("\\")[2]


class Php(Base):
    def statement(self):
        k, t, line = self.k[self.i], self.t[self.i], self.line()
        if k == "h":
            self.i += 1
            return ir.Echo(line, [ir.Const(line, t)])
        if k == "p":
            if t == ";":
                self.i += 1
                return None
            if t == "{":
                return self.block()
            if t == "#[":
                marks = self.marks()
                got = self.statement()
                if isinstance(got, ir.Def):
                    got.what.marks = marks + got.what.marks
                return got
        if k == "i":
            low = t.lower()
            nxt = self.t[self.i + 1]
            if nxt == ":" and low not in ("default", "else", "case") and self.t[self.i + 2] != ":":
                self.i += 2                                # a goto label
                return None
            if low in _STATEMENTS and nxt not in ("::", "->", "\\") and not (low in ("function", "static") and self._closure()) \
                    and not (low in ("enum", "readonly") and self.k[self.i + 1] != "i") and not (low in ("unset", "declare") and nxt != "("):
                return getattr(self, "s_" + low)(line)
            if low in _ENDS and low != "default" and nxt != "(" and low not in ("else", "elseif", "case"):
                raise Odd(f"unexpected {t}")
        value = self.expr()
        self.end()
        return ir.Do(line, value)

    def _closure(self) -> bool:
        i = self.i + 1
        if self.t[self.i].lower() == "static":
            return self.t[i].lower() in ("function", "fn") or self.t[i] in ("::", "(")
        return self.t[i] == "(" or self.t[i] == "&" and self.t[i + 1] == "("

    def end(self) -> None:
        if self.take(";") or self.at("}") or self.i >= self.n or self.k[self.i] == "h":
            return
        raise Odd(f"unexpected {self.t[self.i][:30]!r}")

    def block(self) -> list:
        self.need("{")
        self.deeper()
        out = self.many("}")
        self.depth -= 1
        self.take("}")
        return out

    def until(self, *words) -> list:
        """Statements of the colon syntax up to one of ``words`` (not taken)."""
        out = []
        while self.i < self.n and not (self.k[self.i] == "i" and self.t[self.i].lower() in words):
            self._one(out)
        return out

    def body(self, *ends) -> list:
        """A block, one statement, or ``: ... endX;``."""
        if self.at("{"):
            return self.block()
        if ends and self.take(":"):
            out = self.until(*ends)
            self.i += 1
            self.take(";")
            return out
        self.deeper()
        out: list = []
        self._one(out)
        self.depth -= 1
        return out

    def paren(self):
        self.need("(")
        x = self.expr()
        self.need(")")
        return x

    # ── statements ───────────────────────────────────────────────────────────

    def s_if(self, line):
        self.i += 1
        test = self.paren()
        if self.take(":"):
            body = self.until("elseif", "else", "endif")
            other = []
            if self.word("elseif"):
                return ir.If(line, test, body, [self.s_if(self.line())])
            if self.word("else"):
                self.i += 1
                if self.word("if"):
                    return ir.If(line, test, body, [self.s_if(self.line())])
                self.take(":")
                other = self.until("endif")
            self.i += 1
            self.take(";")
            return ir.If(line, test, body, other)
        body, other = self.body(), []
        if self.word("elseif"):
            other = [self.s_if(self.line())]
        elif self.word("else"):
            self.i += 1
            other = self.body()
        return ir.If(line, test, body, other)

    def s_foreach(self, line):
        self.i += 1
        self.need("(")
        it = self.expr()
        if not self.word("as"):
            raise Odd("foreach without as")
        self.i += 1
        self.take("&")
        key, target = None, self.expr()
        if self.take("=>"):
            self.take("&")
            key, target = target, self.expr()
        self.need(")")
        return ir.Loop(line, target, it, None, self.body("endforeach"), [], key)

    def s_for(self, line):
        self.i += 1
        self.need("(")
        rows = [[], [], []]
        for n, stop in enumerate((";", ";", ")")):
            while not self.at(stop):
                rows[n].append(self.expr())
                if not self.take(","):
                    break
            self.need(stop)
        test = ir.Many(line, rows[1]) if rows[1] else None
        return [*(ir.Do(line, x) for x in rows[0]), ir.Loop(line, None, None, test, self.body("endfor"), [], step=[ir.Do(line, x) for x in rows[2]])]

    def s_while(self, line):
        self.i += 1
        test = self.paren()
        return ir.Loop(line, None, None, test, self.body("endwhile"), [])

    def s_do(self, line):
        self.i += 1
        body = self.body()
        if not self.word("while"):
            raise Odd("do without while")
        self.i += 1
        test = self.paren()
        self.take(";")
        return [*body, ir.Loop(line, None, None, test, body, [])]

    def s_switch(self, line):
        self.i += 1
        subject = self.paren()
        stop = "}" if self.take("{") else "endswitch"
        if stop != "}":
            self.need(":")
        cases = []
        done = lambda: self.at("}") if stop == "}" else self.word("endswitch")
        while self.i < self.n and not done():
            tests = []
            if self.word("case"):
                self.i += 1
                tests = [self.expr()]
            elif self.word("default"):
                self.i += 1
            elif self.k[self.i] == "h" or self.at(";"):
                self.i += 1
                continue
            else:
                raise Odd(f"unexpected {self.t[self.i][:30]!r} in switch")
            self.take(":") or self.take(";")
            body = []
            while self.i < self.n and not (done() or self.word("case") or self.word("default") and self.t[self.i + 1] in (":", ";")):
                self._one(body, "}")
            cases.append((tests, body))
        self.i += 1
        if stop != "}":
            self.take(";")
        return ir.Switch(line, subject, cases)

    def s_try(self, line):
        self.i += 1
        body, handlers, final = self.block(), [], []
        while self.word("catch"):
            self.i += 1
            stop = self.m[self.i]
            if stop < self.i:
                raise Odd("catch")
            name = next((self.t[j] for j in range(self.i, stop) if self.k[j] == "v"), "")
            self.i = stop + 1
            handlers.append((name, self.block()))
        if self.word("finally"):
            self.i += 1
            final = self.block()
        return ir.Try(line, body, handlers, final)

    def s_throw(self, line):
        self.i += 1
        x = self.expr()
        self.end()
        return ir.Raise(line, x)

    def s_return(self, line):
        self.i += 1
        x = None if self.at(";") or self.at("}") or self.i >= self.n else self.expr()
        self.end()
        return ir.Ret(line, x)

    def s_break(self, line):
        kind = self.t[self.i].lower()
        self.i += 1
        if self.k[self.i] == "n":
            self.i += 1
        self.end()
        return ir.Jump(line, kind)

    s_continue = s_break

    def s_goto(self, line):
        self.i += 2
        self.end()
        return None

    def s_unset(self, line):
        self.i += 1
        out = [ir.Do(line, ir.Set(line, x, ir.Const(line, None))) for x in self.args()[0]]
        self.end()
        return out

    def s_declare(self, line):
        self.i += 1
        self.i = self.m[self.i] + 1 if self.m[self.i] > self.i else self.i + 1
        if self.at("{"):
            return self.block()
        self.take(";")
        return None

    def s_echo(self, line):
        self.i += 1
        values = [self.expr()]
        while self.take(","):
            values.append(self.expr())
        self.end()
        return ir.Echo(line, values)

    def s_global(self, line):
        self.i += 1
        names = []
        while self.k[self.i] == "v":
            names.append(self.t[self.i])
            self.i += 1
            self.take(",")
        self.end()
        return ir.Use(line, [(n, "global", n) for n in names])

    def s_static(self, line):
        self.i += 1
        out = []
        while self.k[self.i] == "v":
            x = ir.Name(line, self.t[self.i])
            self.i += 1
            if self.take("="):
                out.append(ir.Do(line, ir.Set(line, x, self.expr())))
            if not self.take(","):
                break
        self.end()
        return out

    def s_const(self, line):
        self.i += 1
        out = []
        while self.k[self.i] == "i":
            name = self.t[self.i]
            self.i += 1
            self.need("=")
            out.append(ir.Do(line, ir.Set(line, ir.Name(line, name), self.expr())))
            if not self.take(","):
                break
        self.end()
        return out

    def s_namespace(self, line):
        self.i += 1
        if self.k[self.i] == "i":
            self.unit.namespace = self.t[self.i]
            self.i += 1
        if self.at("{"):
            return self.block()
        self.end()
        return None

    def s_use(self, line):
        self.i += 1
        if self.word("function", "const"):
            self.i += 1
        while self.k[self.i] == "i":
            name = self.t[self.i].lstrip("\\")
            self.i += 1
            if self.take("\\") and self.at("{") or self.at("{"):
                self.need("{")
                while self.k[self.i] == "i":
                    self._use(name + "\\" + self.t[self.i], True)
                    self.take(",")
                self.need("}")
            else:
                self._use(name, False)
            if not self.take(","):
                break
        self.end()
        return None

    def _use(self, name, move):
        self.i += move
        local = short(name)
        if self.word("as"):
            self.i += 1
            local = self.t[self.i]
            self.i += 1
        self.unit.uses[local] = (name, short(name))

    def marks(self) -> list:
        """Attributes ``#[A(...), B]`` as calls."""
        out = []
        while self.take("#["):
            while self.i < self.n and not self.at("]"):
                line = self.line()
                name = ir.Name(line, short(self.t[self.i]))
                self.i += 1
                args, kw = self.args() if self.at("(") else ([], {})
                out.append(ir.Call(line, name, args, kw))
                if not self.take(","):
                    break
            self.need("]")
        return out

    def s_function(self, line):
        self.i += 1
        self.take("&")
        name = self.t[self.i]
        self.i += 1
        return ir.Def(line, self.rest(name, line))

    def rest(self, name, line, cls=None) -> ir.Func:
        params = self.params()
        if self.word("use"):
            self.i = self.m[self.i + 1] + 1 if self.m[self.i + 1] > 0 else self.i + 1
        returns = self.type() if self.take(":") else ""
        f = ir.Func(name, params, [], line, line, self.unit.file, cls, returns=returns, parent=self.outer)
        if self.at("{"):
            keep, outer = self.cls, self.outer
            self.cls, self.outer = None, name or outer
            try:
                f.body = self.block()
            finally:
                self.cls, self.outer = keep, outer
        else:
            self.take(";")
        f.end = self.ln[max(self.i - 1, 0)]
        self.unit.funcs.append(f)
        return f

    def params(self) -> list:
        self.need("(")
        out = []
        while not self.at(")"):
            if self.i >= self.n:
                raise Odd("parameter list without an end")
            marks = self.marks()
            prop = False
            while self.word("public", "private", "protected", "readonly"):
                prop = True
                self.i += 1
            type_ = "" if self.k[self.i] == "v" or self.at("&") or self.at("...") else self.type()
            if self.take("&"):
                marks.append("ref")
            rest = "*" if self.take("...") else ""
            if self.k[self.i] != "v":
                raise Odd(f"parameter at {self.t[self.i][:30]!r}")
            name = self.t[self.i]
            self.i += 1
            default = self.expr() if self.take("=") else None
            if self.at("{"):
                self.i = self.m[self.i] + 1 if self.m[self.i] > 0 else self.i + 1
            out.append(ir.Param(name, type_, default, marks + (["property"] if prop else []), rest))
            if not self.take(","):
                break
        self.need(")")
        return out

    def type(self) -> str:
        """First useful name of a type."""
        name = ""
        self.take("?")
        while True:
            if self.take("("):
                name = name or self.type()
                self.need(")")
            elif self.k[self.i] == "i":
                one = short(self.t[self.i])
                name = one if name in ("", "null", "false") else name
                self.i += 1
            else:
                raise Odd(f"type at {self.t[self.i][:30]!r}")
            if self.at("|") or self.at("&") and self.k[self.i + 1] != "v" and self.t[self.i + 1] not in ("...", "&"):
                self.i += 1
                continue
            return name

    def s_class(self, line):
        while self.word("abstract", "final", "readonly"):
            self.i += 1
        self.i += 1
        name = self.t[self.i]
        self.i += 1
        return ir.Def(line, self.klass(name, line))

    s_interface = s_trait = s_enum = s_abstract = s_final = s_readonly = s_class

    def klass(self, name, line) -> ir.Class:
        c = ir.Class(name, [], {}, line, line, self.unit.file)
        if self.take(":"):
            self.type()
        while self.word("extends", "implements"):
            keep = self.word("extends")
            self.i += 1
            while self.k[self.i] == "i" and not self.word("implements"):
                if keep:
                    c.bases.append(short(self.t[self.i]))
                self.i += 1
                self.take(",")
        self.need("{")
        outer, self.cls = self.cls, c
        while self.i < self.n and not self.at("}"):
            start = self.i
            try:
                self.member(c)
            except Odd as exc:
                self.odd(self.line(), str(exc))
                self.skip(start, "}")
                if self.at("{") and self.m[self.i] > 0:
                    self.i = self.m[self.i] + 1
            if self.i <= start:
                self.i = start + 1
        self.cls = outer
        self.take("}")
        c.end = self.ln[max(self.i - 1, 0)]
        ctor = c.funcs.get("__construct")
        for p in ctor.params if ctor else ():
            if "property" in p.marks and p.type:
                c.types[p.name[1:]] = p.type
        _ctor_types(c, ctor, "$this")
        self.unit.classes.setdefault(name, c)
        return c

    def member(self, c: ir.Class) -> None:
        if self.take(";"):
            return
        marks, line, static = self.marks(), self.line(), False
        if self.word("use"):
            self.i += 1
            while self.k[self.i] == "i":
                c.bases.append(short(self.t[self.i]))
                self.i += 1
                self.take(",")
            if self.at("{"):
                self.i = self.m[self.i] + 1 if self.m[self.i] > 0 else self.i + 1
            self.take(";")
            return
        while self.k[self.i] == "i" and self.t[self.i].lower() in _MODS:
            static = static or self.t[self.i].lower() == "static"
            self.i += 1
        if self.word("case"):
            self.i += 2
            if self.take("="):
                self.expr()
            self.end()
            return
        if self.word("const"):
            self.i += 1
            if self.k[self.i + 1] == "i":
                self.type()
            while self.k[self.i] == "i":
                name = self.t[self.i]
                self.i += 1
                self.need("=")
                c.values[name] = self.expr()
                if not self.take(","):
                    break
            self.end()
            return
        if self.word("function"):
            self.i += 1
            self.take("&")
            name = self.t[self.i]
            self.i += 1
            f = self.rest(name, line, c)
            f.marks, f.static = marks, static
            c.funcs[name] = f
            return
        type_ = self.type() if self.k[self.i] != "v" else ""
        while self.k[self.i] == "v":
            name = self.t[self.i][1:]
            self.i += 1
            if type_:
                c.types[name] = type_
            if self.take("="):
                c.values[name] = self.expr()
            if self.at("{"):
                self.i = self.m[self.i] + 1 if self.m[self.i] > 0 else self.i + 1
                return
            if not self.take(","):
                break
        self.end()

    # ── expressions ──────────────────────────────────────────────────────────

    def expr(self):
        return self.binary(0)

    def binary(self, least):
        self.deeper()
        try:
            left = self.unary()
            t, k = self.t, self.k
            while True:
                op, kind = t[self.i], k[self.i]
                if kind == "i":
                    op = op.lower()
                elif kind != "p":
                    return left
                line = self.line()
                if op in _ASSIGN and kind == "p":
                    self.i += 1
                    self.take("&")
                    value = self.binary(5)
                    left = ir.Set(line, left, value, "" if op == "=" else "." if op == ".=" else "|" if op == "??=" else "-")
                    continue
                if op == "?" and least < 6:
                    self.i += 1
                    if self.take(":"):
                        left = ir.Cond(line, left, None, self.binary(6))
                        continue
                    a = self.binary(5)
                    self.need(":")
                    left = ir.Cond(line, left, a, self.binary(6))
                    continue
                power = _BIN.get(op, 0)
                if not power or power <= least and op != "??" or op == "??" and least > 7:
                    return left
                self.i += 1
                if op == "instanceof":
                    self.unary()
                    left = ir.Op(line, op, [left])
                    continue
                right = self.binary(power if op != "??" else 6)
                if op == ".":
                    left = cat(line, left, right)
                elif op in ("&&", "||", "and", "or", "??"):
                    left = ir.Logic(line, {"&&": "and", "||": "or"}.get(op, op), left, right)
                elif op == "+" and isinstance(left, (ir.Name, ir.Seq, ir.Map)) and isinstance(right, (ir.Seq, ir.Map)):
                    left = ir.Logic(line, "or", left, right)       # array union
                else:
                    left = ir.Op(line, {"===": "==", "!==": "!=", "<>": "!="}.get(op, op if power in (13, 14) else "-"), [left, right])
        finally:
            self.depth -= 1

    def unary(self):
        k, x, line = self.k[self.i], self.t[self.i], self.line()
        if k == "c":
            self.i += 1
            value = self.binary(19)
            return ir.Cast(line, _KIND.get(x, x), value)
        if k == "p":
            if x in ("!", "-", "+", "~", "++", "--"):
                self.i += 1
                return ir.Op(line, "not" if x == "!" else "+", [self.binary(19)])
            if x in ("@", "&"):
                self.i += 1
                return self.binary(19)
        if k == "i":
            low = x.lower()
            if low in _INCLUDE:
                self.i += 1
                return ir.Include(line, self.binary(4))
            if low == "print":
                self.i += 1
                return ir.Call(line, ir.Name(line, "print"), [self.binary(4)])
            if low in ("clone", "yield"):
                self.i += 1
                if low == "yield":
                    every = self.word("from") and self.take(self.t[self.i])
                    if self.at(";") or self.at(")"):
                        return ir.Const(line, None)
                value = self.binary(19 if low == "clone" else 4)
                if low == "yield" and self.take("=>"):
                    value = self.binary(4)
                return value if low == "clone" else ir.Yield(line, ir.Star(line, value) if every else value)
            if low == "throw":
                self.i += 1
                return ir.Exit(line, self.binary(0))
            if low in ("exit", "die"):
                self.i += 1
                value = None
                if self.at("("):
                    args = self.args()[0]
                    value = args[0] if args else None
                return ir.Exit(line, value, True)
        return self.postfix(self.primary())

    def args(self) -> tuple:
        """``(positional, named)``."""
        self.need("(")
        out, kw = [], {}
        while not self.at(")"):
            if self.i >= self.n:
                raise Odd("argument list without an end")
            line = self.line()
            if self.take("..."):
                if self.at(")"):
                    break
                out.append(ir.Star(line, self.expr()))
            elif self.k[self.i] == "i" and self.t[self.i + 1] == ":" and self.t[self.i + 2] != ":":
                name = self.t[self.i]
                self.i += 2
                kw[name] = self.expr()
            else:
                out.append(self.expr())
            if not self.take(","):
                break
        self.need(")")
        return out, kw

    def array(self, stop, line):
        items, pairs = [], []
        while not self.at(stop):
            if self.i >= self.n:
                raise Odd("array without an end")
            if self.take(","):
                items.append(ir.Const(line, None))
                continue
            at = self.line()
            if self.take("..."):
                pairs.append((None, self.expr()))
            else:
                self.take("&")
                x = self.expr()
                if self.take("=>"):
                    self.take("&")
                    pairs.append((x, self.expr()))
                else:
                    pairs.append((ir.Const(at, str(len(items))), x))
                    items.append(x)
            if not self.take(","):
                break
        self.need(stop)
        return ir.Seq(line, items) if len(items) >= len(pairs) else ir.Map(line, pairs)

    def parts(self, i) -> list:
        out = []
        for p in self.val[i]:
            if isinstance(p, str):
                out.append(ir.Const(self.ln[i], p))
            else:
                q = Php(p, self.unit, self)
                out.append(q.expr() if q.n else ir.Const(self.ln[i], ""))
        return out

    def primary(self):
        i, k, x, line = self.i, self.k[self.i], self.t[self.i], self.line()
        self.i += 1
        if k == "v":
            return ir.Name(line, x)
        if k == "s":
            return ir.Const(line, x)
        if k == "n":
            return ir.Const(line, number(x))
        if k == "d":
            if self.val[i][0] == lex.TICK:
                text = self.val[i]
                self.val[i] = text[1:]
                return ir.Call(line, ir.Name(line, "shell_exec"), [ir.Cat(line, self.parts(i))])
            return ir.Cat(line, self.parts(i))
        if k == "i":
            low = x.lower()
            if low in ("true", "false", "null"):
                return ir.Const(line, {"true": True, "false": False}.get(low))
            if low in ("array", "list") and self.at("("):
                self.i += 1
                return self.array(")", line)
            if low in ("isset", "empty") and self.at("("):
                return ir.Op(line, low, self.args()[0])
            if low == "static" and (self.word("function") or self.word("fn")):
                return self.primary()
            if low == "function" and (self.at("(") or self.at("&")):
                self.take("&")
                return ir.Fn(line, self.rest("", line))
            if low == "fn" and (self.at("(") or self.at("&")):
                self.take("&")
                params = self.params()
                if self.take(":"):
                    self.type()
                self.need("=>")
                value = self.expr()
                f = ir.Func("", params, [ir.Ret(value.line, value)], line, self.line(), self.unit.file, None, expr=True, parent=self.outer)
                self.unit.funcs.append(f)
                return ir.Fn(line, f)
            if low == "new":
                return self.new(line)
            if low == "match" and self.at("("):
                return self.match(line)
            if low in ("else", "elseif", "case", "as", "extends"):
                raise Odd(f"unexpected {x}")
            return ir.Name(line, short(x) if not x.startswith("namespace\\") else short(x))
        if k == "p":
            if x == "(":
                value = self.expr()
                self.need(")")
                return value
            if x == "[":
                return self.array("]", line)
            if x == "$":                                       # $$name, ${expr}
                if self.take("{"):
                    value = self.expr()
                    self.need("}")
                else:
                    value = self.primary()
                return ir.Index(line, ir.Name(line, "$GLOBALS"), value)
            if x == "#[":
                self.i = i
                self.marks()
                return self.primary()
        raise Odd(f"unexpected {x[:30]!r}" if x else "unexpected end")

    def new(self, line):
        self.marks()
        if self.word("class"):
            self.i += 1
            args, kw = self.args() if self.at("(") else ([], {})
            c = self.klass(f"class@{line}", line)
            return ir.Call(line, ir.Name(line, c.name), args, kw, True)
        if self.k[self.i] == "i":
            name = self.t[self.i].lstrip("\\")
            if "\\" in name:
                self.unit.uses.setdefault(short(name), (name, short(name)))
            target = ir.Name(line, short(name))
            self.i += 1
        elif self.at("("):
            target = self.primary()
        else:
            target = self.primary()
            while self.at("->") or self.at("::") or self.at("["):
                if self.at("["):
                    self.i += 1
                    key = self.expr()
                    self.need("]")
                    target = ir.Index(line, target, key)
                else:
                    self.i += 2
                    target = ir.Attr(line, target, self.t[self.i - 1].lstrip("$"))
        args, kw = self.args() if self.at("(") else ([], {})
        return ir.Call(line, target, args, kw, True)

    def match(self, line):
        subject = self.paren()
        self.need("{")
        rows = []
        while not self.at("}"):
            if self.i >= self.n:
                raise Odd("match without an end")
            tests = []
            if self.word("default"):
                self.i += 1
                self.take(",")
            else:
                while not self.at("=>"):
                    tests.append(self.expr())
                    if not self.take(","):
                        break
            self.need("=>")
            rows.append((tests, self.expr()))
            if not self.take(","):
                break
        self.need("}")
        out = ir.Const(line, None)
        for tests, value in reversed(rows):
            if not tests:
                out = value
                continue
            test = None
            for x in tests:
                one = x if isinstance(subject, ir.Const) else ir.Op(line, "==", [subject, x])
                test = one if test is None else ir.Logic(line, "or", test, one)
            out = ir.Cond(line, test, value, out)
        return out

    def postfix(self, x):
        while True:
            i, t, line = self.i, self.t[self.i], self.line()
            if self.k[i] != "p":
                return x
            if t in ("->", "?->", "::"):
                self.i += 1
                k, name = self.k[self.i], self.t[self.i]
                if k == "i":
                    self.i += 1
                    x = ir.Attr(line, x, name, t == "::")
                elif k == "v":
                    self.i += 1
                    x = ir.Attr(line, x, name[1:], True) if t == "::" else ir.Index(line, x, ir.Name(line, name))
                elif self.take("{"):
                    key = self.expr()
                    self.need("}")
                    x = ir.Index(line, x, key)
                elif k == "p" and name == "$":
                    self.primary()
                    x = ir.Index(line, x, ir.Const(line, None))
                else:
                    raise Odd(f"member at {name[:30]!r}")
            elif t == "(":
                args, kw = self.args()
                x = ir.Call(x.line if isinstance(x, ir.Attr) else line, x, args, kw)
            elif t == "[":
                self.i += 1
                key = None if self.at("]") else self.expr()
                self.need("]")
                x = ir.Index(line, x, key)
            elif t in ("++", "--"):
                self.i += 1
            else:
                return x


def parse(file: str, text: str) -> ir.Unit:
    unit = ir.Unit(file, "php", [], text.splitlines())
    unit.body = Php(lex.php(text), unit).many("")
    return ir.declare(unit)
