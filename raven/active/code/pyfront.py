"""Python source to the common tree, through the standard library's ``ast`` (parse only, nothing is run)."""
from __future__ import annotations

import ast
import warnings

from . import ir


class Front:
    def __init__(self, file: str, text: str):
        self.unit = ir.Unit(file, "py", [], text.splitlines())
        self.cls = None
        self.outer = ""
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")          # invalid escapes in the audited code are not our business
            tree = ast.parse(text)
        self.unit.body = self.block(tree.body)

    def block(self, rows) -> list:
        out = []
        for s in rows or ():
            fn = getattr(self, "s_" + type(s).__name__, None)
            if fn is None:
                self.unit.odd.append((s.lineno, type(s).__name__))
                continue
            got = fn(s)
            if isinstance(got, list):
                out += got
            elif got is not None:
                out.append(got)
        return out

    # ── statements ───────────────────────────────────────────────────────────

    def s_Expr(self, s):
        return ir.Do(s.lineno, self.e(s.value)) if not isinstance(s.value, ast.Constant) else None

    def s_Assign(self, s):
        value = self.e(s.value)
        return [ir.Do(s.lineno, ir.Set(s.lineno, self.e(t), value)) for t in s.targets]

    def s_AnnAssign(self, s):
        return ir.Do(s.lineno, ir.Set(s.lineno, self.e(s.target), self.e(s.value))) if s.value is not None else None

    def s_AugAssign(self, s):
        op = "." if isinstance(s.op, (ast.Add, ast.Mod)) else "|" if isinstance(s.op, ast.BitOr) else "-"
        return ir.Do(s.lineno, ir.Set(s.lineno, self.e(s.target), self.e(s.value), op))

    def s_Return(self, s):
        return ir.Ret(s.lineno, self.e(s.value) if s.value else None)

    def s_Raise(self, s):
        return ir.Raise(s.lineno, self.e(s.exc) if s.exc else None)

    def s_Assert(self, s):
        return ir.If(s.lineno, self.e(s.test), [], [ir.Raise(s.lineno, None)])

    def s_If(self, s):
        return ir.If(s.lineno, self.e(s.test), self.block(s.body), self.block(s.orelse))

    def s_For(self, s):
        return ir.Loop(s.lineno, self.e(s.target), self.e(s.iter), None, self.block(s.body), self.block(s.orelse))

    s_AsyncFor = s_For

    def s_While(self, s):
        return ir.Loop(s.lineno, None, None, self.e(s.test), self.block(s.body), self.block(s.orelse))

    def s_With(self, s):
        out = []
        for item in s.items:
            value = self.e(item.context_expr)
            out.append(ir.Do(s.lineno, ir.Set(s.lineno, self.e(item.optional_vars), value) if item.optional_vars else value))
        return out + self.block(s.body)

    s_AsyncWith = s_With

    def s_Try(self, s):
        return ir.Try(s.lineno, self.block(s.body) + self.block(s.orelse), [(h.name or "", self.block(h.body)) for h in s.handlers], self.block(s.finalbody))

    s_TryStar = s_Try

    def s_Match(self, s):
        cases = []
        for c in s.cases:
            tests = self._pattern(c.pattern)
            body = self.block(c.body)
            if isinstance(c.pattern, ast.MatchAs) and c.pattern.pattern is None and c.pattern.name:
                body.insert(0, ir.Do(c.pattern.lineno, ir.Set(c.pattern.lineno, ir.Name(c.pattern.lineno, c.pattern.name), self.e(s.subject))))
            cases.append((tests, body))
        return ir.Switch(s.lineno, self.e(s.subject), cases, False)

    def _pattern(self, p) -> list:
        """Constants of a case; a pattern of another form says nothing about the value."""
        if isinstance(p, ast.MatchValue):
            return [self.e(p.value)]
        if isinstance(p, ast.MatchOr):
            rows = [self._pattern(x) for x in p.patterns]
            return [x for r in rows for x in r] if all(rows) else []
        return []

    def s_Break(self, s):
        return ir.Jump(s.lineno, "break")

    def s_Continue(self, s):
        return ir.Jump(s.lineno, "continue")

    def s_Pass(self, s):
        return None

    s_Global = s_Nonlocal = s_TypeAlias = s_Pass

    def s_Delete(self, s):
        return [ir.Do(s.lineno, ir.Set(s.lineno, self.e(t), ir.Const(s.lineno, None))) for t in s.targets if isinstance(t, ast.Name)]

    def s_Import(self, s):
        rows = [(a.asname or a.name.split(".")[0], a.name if a.asname else a.name.split(".")[0], "") for a in s.names]
        self.unit.uses.update({r[0]: (r[1], r[2]) for r in rows})
        return ir.Use(s.lineno, rows)

    def s_ImportFrom(self, s):
        base = "." * (s.level or 0) + (s.module or "")
        rows = [(a.asname or a.name, base, a.name) for a in s.names]
        self.unit.uses.update({r[0]: (r[1], r[2]) for r in rows if r[0] != "*"})
        if any(r[0] == "*" for r in rows):
            self.unit.uses.setdefault("*", []).append(base)
        return ir.Use(s.lineno, rows)

    def _func(self, s, body, expr=False) -> ir.Func:
        a = s.args
        params = []
        rows = [*a.posonlyargs, *a.args]
        pad = [None] * (len(rows) - len(a.defaults)) + list(a.defaults)
        for p, d in zip(rows, pad):
            params.append(ir.Param(p.arg, self.type(p.annotation), self.e(d) if d is not None else None, self._meta(p.annotation)))
        if a.vararg:
            params.append(ir.Param(a.vararg.arg, "", None, [], "*"))
        for p, d in zip(a.kwonlyargs, a.kw_defaults):
            params.append(ir.Param(p.arg, self.type(p.annotation), self.e(d) if d is not None else None, self._meta(p.annotation)))
        if a.kwarg:
            params.append(ir.Param(a.kwarg.arg, "", None, [], "**"))
        f = ir.Func(getattr(s, "name", ""), params, [], s.lineno, s.end_lineno or s.lineno, self.unit.file, self.cls, expr=expr, parent=self.outer)
        cls, outer = self.cls, self.outer
        self.cls, self.outer = None, f.name or outer
        f.body = [ir.Ret(body.lineno, self.e(body))] if expr else self.block(body)
        self.cls, self.outer = cls, outer
        self.unit.funcs.append(f)
        return f

    def _meta(self, node) -> list:
        """FastAPI: ``Annotated[str, Query()]``."""
        if isinstance(node, ast.Subscript) and self.type(node.value) == "Annotated" and isinstance(node.slice, ast.Tuple):
            return [self.e(x) for x in node.slice.elts[1:]]
        return []

    def s_FunctionDef(self, s):
        f = self._func(s, s.body)
        f.marks = [self.e(d) for d in s.decorator_list]
        f.returns = self.type(s.returns)
        f.static = any(isinstance(d, ir.Name) and d.id == "staticmethod" for d in f.marks)
        if f.cls and not f.static and f.params:
            f.params[0].type = "self" if not any(isinstance(d, ir.Name) and d.id == "classmethod" for d in f.marks) else "cls"
        return ir.Def(s.lineno, f)

    s_AsyncFunctionDef = s_FunctionDef

    def s_ClassDef(self, s):
        c = ir.Class(s.name, [self.type(b) for b in s.bases], {}, s.lineno, s.end_lineno or s.lineno, self.unit.file)
        c.marks = [self.e(d) for d in s.decorator_list]
        outer, self.cls = self.cls, c
        rest = []
        for x in s.body:
            if isinstance(x, (ast.FunctionDef, ast.AsyncFunctionDef)):
                c.funcs[x.name] = self.s_FunctionDef(x).what
            elif isinstance(x, ast.AnnAssign) and isinstance(x.target, ast.Name):
                c.types[x.target.id] = self.type(x.annotation)
                if x.value is not None:
                    c.values[x.target.id] = self.e(x.value)
            elif isinstance(x, ast.Assign):
                for t in x.targets:
                    if isinstance(t, ast.Name):
                        c.values[t.id] = self.e(x.value)
            elif isinstance(x, ast.ClassDef):
                self.cls = None
                rest.append(self.s_ClassDef(x))
                self.cls = c
        self.cls = outer
        _ctor_types(c, c.funcs.get("__init__"), "self")
        self.unit.classes.setdefault(c.name, c)
        return [*rest, ir.Def(s.lineno, c)]

    def type(self, node) -> str:
        """The name that matters in an annotation: ``Optional[Foo]`` is Foo."""
        if node is None:
            return ""
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            left = self.type(node.value)
            return left + "." + node.attr if left else node.attr
        if isinstance(node, ast.Constant):
            return node.value.strip()[:200] if isinstance(node.value, str) else ""
        if isinstance(node, ast.Subscript):
            head = self.type(node.value).rpartition(".")[2]
            inner = node.slice.elts[0] if isinstance(node.slice, ast.Tuple) and node.slice.elts else node.slice
            return self.type(inner) if head in ("Optional", "Annotated", "Union", "ClassVar", "Final", "Required", "NotRequired") else head
        if isinstance(node, ast.BinOp):
            return self.type(node.left) or self.type(node.right)
        if isinstance(node, ast.Call):
            return self.type(node.func)
        return ""

    # ── expressions ──────────────────────────────────────────────────────────

    def e(self, x):
        fn = getattr(self, "e_" + type(x).__name__, None)
        return fn(x) if fn else ir.Many(getattr(x, "lineno", 1), [self.e(c) for c in ast.iter_child_nodes(x) if isinstance(c, ast.expr)])

    def many(self, rows) -> list:
        return [self.e(x) for x in rows]

    def e_Constant(self, x):
        v = x.value
        return ir.Const(x.lineno, v.decode("latin-1") if isinstance(v, bytes) else v if isinstance(v, (str, int, float, bool)) else None)

    def e_Name(self, x):
        return ir.Name(x.lineno, x.id)

    def e_Attribute(self, x):
        return ir.Attr(x.end_lineno, self.e(x.value), x.attr)

    def e_Subscript(self, x):
        key = ir.Star(x.lineno, ir.Const(x.lineno, None)) if isinstance(x.slice, ast.Slice) else self.e(x.slice)
        return ir.Index(x.lineno, self.e(x.value), key)

    def e_Call(self, x):
        kw, args = {}, self.many(x.args)
        for k in x.keywords:
            kw[k.arg or "**"] = self.e(k.value)
        func = self.e(x.func)
        return ir.Call(func.line if isinstance(func, ir.Attr) else x.lineno, func, args, kw)

    def e_Starred(self, x):
        return ir.Star(x.lineno, self.e(x.value))

    def e_JoinedStr(self, x):
        return ir.Cat(x.lineno, [self.e(v.value) if isinstance(v, ast.FormattedValue) else self.e(v) for v in x.values])

    def e_BinOp(self, x):
        left, right = self.e(x.left), self.e(x.right)
        if isinstance(x.op, ast.Add):
            return ir.Cat(x.lineno, [*(left.parts if isinstance(left, ir.Cat) else [left]), right])
        if isinstance(x.op, ast.Mod) and not (isinstance(left, ir.Const) and not isinstance(left.value, str)):
            return self._percent(x.lineno, left, right)
        if isinstance(x.op, ast.Div):                # pathlib joins with a slash
            return ir.Call(x.lineno, ir.Name(x.lineno, "__truediv__"), [left, right])
        if isinstance(x.op, (ast.BitOr, ast.BitAnd)):
            return ir.Logic(x.lineno, "or", left, right)
        return ir.Op(x.lineno, "-", [left, right])

    def _percent(self, line, left, right):
        """``"... %s" % x`` as text with its parts in place."""
        import re
        args = right.items if isinstance(right, ir.Seq) else [right]
        if not (isinstance(left, ir.Const) and isinstance(left.value, str)):
            return ir.Cat(line, [left, *args])
        parts, at, n = [], 0, 0
        for m in re.finditer(r"%(?:\((\w+)\))?[-#0 +]*[\d*]*(?:\.[\d*]+)?([a-zA-Z%])", left.value):
            parts.append(ir.Const(line, left.value[at:m.start()]))
            at = m.end()
            if m[2] == "%":
                parts.append(ir.Const(line, "%"))
                continue
            if m[1]:
                value = next((v for k, v in right.pairs if isinstance(k, ir.Const) and k.value == m[1]), None) if isinstance(right, ir.Map) else ir.Index(line, right, ir.Const(line, m[1]))
            else:
                value = args[n] if n < len(args) else None
                n += 1
            if value is not None:
                parts.append(ir.Op(line, "+", [value]) if m[2] in "dixXofFeEgGc" else value)
        return ir.Cat(line, [*parts, ir.Const(line, left.value[at:])])

    def e_UnaryOp(self, x):
        return ir.Op(x.lineno, "not" if isinstance(x.op, ast.Not) else "-", [self.e(x.operand)])

    def e_BoolOp(self, x):
        out = self.e(x.values[0])
        for v in x.values[1:]:
            out = ir.Logic(x.lineno, "and" if isinstance(x.op, ast.And) else "or", out, self.e(v))
        return out

    _CMP = {"Eq": "==", "NotEq": "!=", "In": "in", "NotIn": "not in", "Is": "==", "IsNot": "!=", "Lt": "<", "LtE": "<=", "Gt": ">", "GtE": ">="}

    def e_Compare(self, x):
        out, left = None, self.e(x.left)
        for op, c in zip(x.ops, x.comparators):
            right = self.e(c)
            one = ir.Op(x.lineno, self._CMP[type(op).__name__], [left, right])
            out = one if out is None else ir.Logic(x.lineno, "and", out, one)
            left = right
        return out

    def e_IfExp(self, x):
        return ir.Cond(x.lineno, self.e(x.test), self.e(x.body), self.e(x.orelse))

    def e_List(self, x):
        return ir.Seq(x.lineno, self.many(x.elts))

    e_Tuple = e_Set = e_List

    def e_Dict(self, x):
        return ir.Map(x.lineno, [(self.e(k) if k is not None else None, self.e(v)) for k, v in zip(x.keys, x.values)])

    def e_Lambda(self, x):
        return ir.Fn(x.lineno, self._func(x, x.body, True))

    def e_NamedExpr(self, x):
        return ir.Set(x.lineno, self.e(x.target), self.e(x.value))

    def _comp(self, x, value):
        return ir.Comp(x.lineno, [(self.e(g.target), self.e(g.iter), self.many(g.ifs)) for g in x.generators], value)

    def e_ListComp(self, x):
        return self._comp(x, self.e(x.elt))

    e_SetComp = e_GeneratorExp = e_ListComp

    def e_DictComp(self, x):
        return self._comp(x, self.e(x.value))

    def e_Await(self, x):
        return self.e(x.value)

    def e_Yield(self, x):
        return ir.Yield(x.lineno, self.e(x.value) if x.value else ir.Const(x.lineno, None))

    def e_YieldFrom(self, x):
        return ir.Yield(x.lineno, ir.Star(x.lineno, self.e(x.value)))


def _ctor_types(c: ir.Class, init, this: str) -> None:
    """Types of fields that the constructor fills: ``self.x = Foo()`` or ``this.x = x`` with a typed parameter."""
    if init is None:
        return
    types = {p.name: p.type for p in init.params if isinstance(p.name, str) and p.type}
    for s in init.body:
        x = s.value if isinstance(s, ir.Do) else None
        if isinstance(x, ir.Set) and isinstance(x.target, ir.Attr) and isinstance(x.target.obj, ir.Name) and x.target.obj.id == this:
            v = x.value
            if isinstance(v, ir.Logic):
                v = v.left
            name = types.get(v.id, "") if isinstance(v, ir.Name) else ""
            if isinstance(v, ir.Call) and isinstance(v.func, (ir.Name, ir.Attr)) and (v.new or this == "self"):
                name = dotted(v.func)
            if name:
                c.types.setdefault(x.target.name, name)
            if isinstance(v, (ir.Const, ir.Seq, ir.Map, ir.Call)):
                c.values.setdefault(x.target.name, v)


def dotted(x) -> str:
    """``a.b.c`` of a plain chain of names, empty for anything else."""
    parts = []
    while isinstance(x, ir.Attr):
        parts.append(x.name)
        x = x.obj
    if not isinstance(x, ir.Name):
        return ""
    return ".".join([x.id, *reversed(parts)])


def parse(file: str, text: str) -> ir.Unit:
    return ir.declare(Front(file, text).unit)
