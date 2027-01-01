"""Statement and expression trees for function bodies, built on the ``solidity_lint`` token stream.

Tolerant like the lexer below it: what cannot be parsed becomes an ``opaque`` node (its
identifiers are kept) and the walk goes on with the next statement.
"""
from __future__ import annotations

from ...analyzers.solidity_lint import SolLex

MAX_DEPTH = 60
_LOCATIONS = ("memory", "storage", "calldata")
_BINARY = {"||": 1, "&&": 2, "==": 3, "!=": 3, "<": 4, ">": 4, "<=": 4, ">=": 4, "|": 5, "^": 6, "&": 7,
           "<<": 8, ">>": 8, ">>>": 8, "+": 9, "-": 9, "*": 10, "/": 10, "%": 10, "**": 11}
_ASSIGN = frozenset(("=", "+=", "-=", "*=", "/=", "%=", "|=", "&=", "^=", "<<=", ">>=", ">>>="))


class N:
    """Tree node: ``k`` kind, ``t`` token index, other attributes depend on the kind."""

    def __init__(self, k: str, t: int, **kw):
        self.k, self.t = k, t
        self.__dict__.update(kw)

    def __repr__(self):
        return "N(%s)" % ", ".join("%s=%r" % kv for kv in self.__dict__.items() if kv[0] != "t")


class _Parser:
    def __init__(self, lex: SolLex, i: int, end: int):
        self.x, self.m, self.kinds = lex.texts, lex.match, lex.kinds
        self.lex, self.i, self.end, self.depth = lex, i, end, 0

    # ── expressions ──────────────────────────────────────────────────────────
    def peek(self) -> str:
        return self.x[self.i] if self.i < self.end else ""

    def expr(self) -> N:
        """Assignment level (right associative), then ``?:``, then binary operators."""
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                raise ValueError("expression nested too deeply")
            left = self.binary(1)
            t = self.peek()
            if t == "?":
                at = self.i
                self.i += 1
                yes = self.expr()
                if self.peek() == ":":
                    self.i += 1
                no = self.expr()
                left = N("cond", at, c=left, a=yes, b=no)
                t = self.peek()
            if t in _ASSIGN:
                at = self.i
                self.i += 1
                return N("assign", at, op=t, l=left, r=self.expr())
            return left
        finally:
            self.depth -= 1

    def binary(self, floor: int) -> N:
        left = self.unary()
        while True:
            op = self.peek()
            p = _BINARY.get(op, 0)
            if p < floor or not p:
                return left
            at = self.i
            self.i += 1
            left = N("bin", at, op=op, l=left, r=self.binary(p if op == "**" else p + 1))

    def unary(self) -> N:
        t, at = self.peek(), self.i
        if t in ("!", "~", "-", "+", "++", "--", "delete"):
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise ValueError("expression nested too deeply")
            self.i += 1
            node = N("un", at, op=t, x=self.unary())
            self.depth -= 1
            return node
        return self.postfix(self.primary())

    def primary(self) -> N:
        at, t = self.i, self.peek()
        kind = self.kinds[at] if t else ""
        close = self.m[at] if t in ("(", "[") else -1
        if close > at:
            items = self.items(at, close)
            return items[0] if t == "(" and len(items) == 1 and items[0] is not None else \
                N("tuple" if t == "(" else "array", at, items=items)
        if not t or kind not in "insu":
            raise ValueError("unexpected token")
        self.i += 1
        if kind == "n":
            unit = self.peek() if self.kinds[self.i] == "u" else ""
            self.i += bool(unit)
            return N("num", at, text=t, unit=unit)
        if kind == "s":
            while self.kinds[self.i] == "s" and self.i < self.end:
                self.i += 1
            return N("str", at, text=t)
        if t == "new":
            start = self.i
            while self.i < self.end and (self.kinds[self.i] == "i" or self.peek() in (".", "[", "]")):
                self.i += 1
            return N("new", at, type="".join(self.x[start:self.i]))
        return N("id", at, name=t)

    def items(self, o: int, c: int) -> list:
        """Comma-separated expressions between brackets; empty slots are ``None``."""
        outer, self.i = self.end, o + 1
        self.end = c
        out: list = []
        try:
            while self.i < c:
                if self.peek() == ",":
                    out.append(None)
                else:
                    out.append(self.expr())
                    if self.i < c and self.peek() != ",":
                        raise ValueError("unexpected token in list")
                if self.peek() == ",":
                    self.i += 1
                    if self.i >= c:
                        out.append(None)
        finally:
            self.end, self.i = outer, c + 1
        return out

    def named(self, o: int, c: int) -> dict:
        """``{name: expr, ...}`` of call options or named arguments."""
        outer, self.i = self.end, o + 1
        self.end = c
        out: dict = {}
        try:
            while self.i < c and self.x[self.i + 1] == ":":
                name = self.peek()
                self.i += 2
                out[name] = self.expr()
                if self.peek() == ",":
                    self.i += 1
        finally:
            self.end, self.i = outer, c + 1
        return out

    def postfix(self, node: N) -> N:
        x, m = self.x, self.m
        while self.i < self.end:
            at, t = self.i, x[self.i]
            if t == ".":
                self.i += 2
                node = N("mem", at + 1, x=node, name=x[at + 1])
            elif t == "[" and m[at] > at:
                inner, slice_ = None, False
                if m[at] > at + 1:
                    outer, self.end, self.i = self.end, m[at], at + 1
                    try:
                        inner = self.expr() if self.peek() != ":" else None
                        slice_ = self.peek() == ":"
                    finally:
                        self.end = outer
                self.i = m[at] + 1
                node = N("idx", at, x=node, i=inner, slice=slice_)
            elif t == "{" and m[at] > at and x[at + 2] == ":" and node.k in ("mem", "new", "id"):
                node = N("opts", at, x=node, opts=self.named(at, m[at]))
            elif t == "(" and m[at] > at:
                names: tuple = ()
                if x[at + 1] == "{" and m[at + 1] == m[at] - 1:
                    got = self.named(at + 1, m[at + 1])
                    names, args = tuple(got), list(got.values())
                    self.i = m[at] + 1
                else:
                    args = self.items(at, m[at])
                opts: dict = {}
                if node.k == "opts":
                    node, opts = node.x, node.opts
                while node.k == "call" and node.f.k == "mem" and node.f.name in ("value", "gas") and len(node.args) == 1 \
                        and node.f.x.k in ("mem", "call", "new"):        # x.call.value(v).gas(g)(data), before 0.7
                    opts.setdefault(node.f.name, node.args[0])
                    node = node.f.x
                node = N("call", node.t, f=node, args=[a for a in args if a is not None], names=names, opts=opts,
                         end=self.i - 1)
            elif t in ("++", "--"):
                self.i += 1
                node = N("un", at, op=t, x=node)
            else:
                break
        return node

    # ── statements ───────────────────────────────────────────────────────────
    def block(self, o: int) -> list:
        """Statements between the braces at ``o``; leaves the cursor after the closing one."""
        c = self.m[o] if self.m[o] > o else self.end
        outer, self.end, self.i = self.end, min(c, self.end), o + 1
        out: list = []
        self.depth += 1
        try:
            if self.depth > MAX_DEPTH:
                raise ValueError("blocks nested too deeply")
            while self.i < self.end:
                before = self.i
                depth = self.depth
                try:
                    out.append(self.statement())
                except (ValueError, IndexError):
                    self.depth = depth
                    self.i = max(self.skip(before), before + 1)
                    out.append(N("expr", before, e=N("opaque", before, last=self.i)))
        finally:
            self.depth -= 1
            self.end, self.i = outer, c + 1
        return out

    def skip(self, i: int) -> int:
        while i < self.end and self.x[i] not in (";", "}"):
            i = self.m[i] if self.m[i] > i else i + 1
        return i + 1

    def body(self) -> list:
        """A braced block or a single statement."""
        if self.peek() == "{" and self.m[self.i] > self.i:
            return self.block(self.i)
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ValueError("statements nested too deeply")
        try:
            return [self.statement()]
        finally:
            self.depth -= 1

    def paren(self) -> N:
        o = self.i
        c = self.m[o]
        if self.peek() != "(" or c < o:
            raise ValueError("expected (")
        outer, self.end, self.i = self.end, c, o + 1
        try:
            return self.expr()
        finally:
            self.end, self.i = outer, c + 1

    def semi(self) -> None:
        if self.peek() == ";":
            self.i += 1
        elif self.i < self.end:
            raise ValueError("expected ;")

    def statement(self) -> N:
        t, at, x, m = self.peek(), self.i, self.x, self.m
        if t == "{":
            return N("block", at, body=self.block(at), unchecked=False)
        if t == "unchecked" and x[at + 1] == "{":
            return N("block", at, body=self.block(at + 1), unchecked=True)
        if t == "if":
            self.i += 1
            cond = self.paren()
            yes, no = self.body(), []
            if self.peek() == "else":
                self.i += 1
                no = self.body()
            return N("if", at, c=cond, a=yes, b=no)
        if t == "for" and x[at + 1] == "(" and m[at + 1] > at:
            c = m[at + 1]
            outer, self.end, self.i = self.end, c, at + 2
            init = cond = post = None
            try:
                if self.peek() == ";":
                    self.i += 1
                else:
                    init = self.statement()
                if self.peek() != ";":
                    cond = self.expr()
                self.semi()
                if self.i < c:
                    post = self.expr()
            finally:
                self.end, self.i = outer, c + 1
            return N("for", at, init=init, c=cond, post=post, body=self.body())
        if t == "while":
            self.i += 1
            return N("for", at, init=None, c=self.paren(), post=None, body=self.body())
        if t == "do":
            self.i += 1
            body = self.body()
            self.i += 1
            cond = self.paren()
            self.semi()
            return N("for", at, init=None, c=cond, post=None, body=body)
        if t in ("break", "continue", "throw") or (t == "_" and x[at + 1] == ";"):
            self.i += 1
            self.semi()
            return N({"_": "hole", "throw": "revert"}.get(t, t), at, e=None)
        if t in ("return", "emit") or (t == "revert" and x[at + 1] != "." and x[at + 1] != ";"):
            self.i += t != "revert" or self.kinds[at + 1] == "i"
            e = None if self.peek() == ";" else self.expr()
            self.semi()
            return N(t, at, e=e)
        if t == "try":
            return self.try_()
        if t == "assembly":
            end = self.lex.asm_end.get(at)
            if end is None:
                raise ValueError("unterminated assembly")
            self.i = end + 1
            return N("asm", at, start=m[end] + 1, end=end)
        if t == ";":
            self.i += 1
            return N("block", at, body=[], unchecked=False)
        node = self.declaration()
        if node is None:
            node = N("expr", at, e=self.expr())
        self.semi()
        return node

    def try_(self) -> N:
        at = self.i
        self.i += 1
        call = self.expr()
        names: list = []
        if self.peek() == "returns":
            names = [self.variable(a, b) for a, b in self.slots(self.i + 1)]
            self.i = self.m[self.i + 1] + 1
        arms = [self.block(self.i)]
        while self.peek() == "catch":
            self.i += 1
            while self.i < self.end and self.peek() != "{":
                self.i = self.m[self.i] + 1 if self.m[self.i] > self.i else self.i + 1
            arms.append(self.block(self.i))
        return N("try", at, e=call, vars=names, arms=arms)

    def slots(self, o: int) -> list:
        """Token ranges ``(first, last)`` of a comma-separated list in brackets."""
        out, a, j, c = [], o + 1, o + 1, self.m[o]
        while j <= c:
            if j == c or self.x[j] == ",":
                out.append((a, j - 1))
                a = j + 1
            elif self.m[j] > j:
                j = self.m[j]
            j += 1
        return out

    def variable(self, a: int, b: int):
        """``(type, name, location, token)`` for a declaration in tokens ``a..b`` or None."""
        if b < a:
            return None
        j, loc = self.type_end(a), ""
        if j < 0 or j > b + 1:
            return None
        end = j
        while j <= b and self.x[j] in _LOCATIONS:
            loc, j = self.x[j], j + 1
        name = self.x[j] if j == b and self.kinds[j] == "i" else ""
        return ("".join(self.x[a:end]) if self.x[a] != "mapping" else self.lex.excerpt(a, end - 1, 64), name, loc, j)

    def type_end(self, i: int) -> int:
        """Index after the type that starts at ``i`` or -1."""
        x, m = self.x, self.m
        if x[i] in ("mapping", "function") and m[i + 1] > i:
            i = m[i + 1] + 1
            while x[i] in ("internal", "external", "view", "pure", "payable"):
                i += 1
            if x[i] == "returns" and m[i + 1] > i:
                i = m[i + 1] + 1
        elif self.kinds[i] == "i":
            i += 1
            while x[i] == "." and self.kinds[i + 1] == "i":
                i += 2
            if x[i] == "payable" and x[i - 1] == "address":
                i += 1
        else:
            return -1
        while x[i] == "[" and m[i] > i:
            i = m[i] + 1
        return i

    def declaration(self):
        at, x = self.i, self.x
        if x[at] in ("delete", "new", "else", "catch"):
            return None
        if x[at] == "var" and x[at + 1] == "(" or x[at] == "(":
            o = at + (x[at] == "var")
            c = self.m[o]
            if c < o or x[c + 1] != "=":
                return None
            slots = self.slots(o)
            if x[at] == "var":
                names = [("", x[a], "", a) if b >= a else None for a, b in slots]
            else:
                names = [self.variable(a, b) for a, b in slots]
                if not any(v and v[1] for v in names):
                    return None
            self.i = c + 2
            return N("decl", at, vars=names, e=self.expr(), tuple=True)
        j = self.type_end(at)
        if j < 0:
            return None
        while x[j] in _LOCATIONS:
            j += 1
        if self.kinds[j] != "i" or x[j + 1] not in ("=", ";") or j >= self.end:
            return None
        var = self.variable(at, j)
        if not var or not var[1]:
            return None
        self.i = j + 1
        value = None
        if x[j + 1] == "=":
            self.i = j + 2
            value = self.expr()
        return N("decl", at, vars=[var], e=value, tuple=False)


def parse_body(lex: SolLex, open_brace: int, close: int) -> list:
    """Statements of a function or modifier body."""
    return _Parser(lex, open_brace, close + 1).block(open_brace)


def parse_expr(lex: SolLex, first: int, last: int):
    """Expression in tokens ``first..last`` or None."""
    p = _Parser(lex, first, last + 1)
    try:
        return p.expr()
    except (ValueError, IndexError):
        return None


def call_args(lex: SolLex, open_paren: int) -> list:
    """Argument expressions of a modifier or base-constructor invocation."""
    p = _Parser(lex, open_paren, lex.count)
    try:
        return [a for a in p.items(open_paren, lex.match[open_paren]) if a is not None]
    except (ValueError, IndexError):
        return []
