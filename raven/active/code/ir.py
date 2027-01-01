"""One small tree for Python, PHP and JavaScript/TypeScript: what the data-flow engine reads.

It keeps what moves data (names, fields, calls, string building, branches) and drops the rest. Every node
knows its line. Each front end turns its own syntax into these nodes, so the engine has one set of rules.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(slots=True)
class Node:
    line: int


# ── expressions ──────────────────────────────────────────────────────────────

@dataclass(slots=True)
class Const(Node):
    value: object                   # str, int, float, bool or None


@dataclass(slots=True)
class Regex(Node):
    value: str


@dataclass(slots=True)
class Name(Node):
    id: str                         # PHP variables keep their dollar sign


@dataclass(slots=True)
class Attr(Node):
    obj: Node
    name: str
    static: bool = False            # PHP Class::name


@dataclass(slots=True)
class Index(Node):
    obj: Node
    key: object                     # Node, or None for PHP ``$a[]``


@dataclass(slots=True)
class Call(Node):
    func: Node
    args: list
    kw: dict = field(default_factory=dict)
    new: bool = False               # ``new X(...)``
    tagged: bool = False            # a tagged template: args are the embedded values


@dataclass(slots=True)
class Cat(Node):
    """Text built from parts."""
    parts: list


@dataclass(slots=True)
class Op(Node):
    """Arithmetic, comparison or logical not: the result is a number or a truth value."""
    op: str
    args: list


@dataclass(slots=True)
class Logic(Node):
    op: str                         # and | or | ??
    left: Node
    right: Node


@dataclass(slots=True)
class Cond(Node):
    test: Node
    a: object                       # None for ``x ?: y``
    b: Node


@dataclass(slots=True)
class Seq(Node):
    items: list


@dataclass(slots=True)
class Map(Node):
    pairs: list                     # (key Node, value); key None is a spread


@dataclass(slots=True)
class Star(Node):
    value: Node


@dataclass(slots=True)
class Set(Node):
    target: Node
    value: Node
    op: str = ""                    # "." text is added, "|" kept when set, "-" arithmetic, ":" a JavaScript declaration


@dataclass(slots=True)
class Cast(Node):
    type: str
    value: Node


@dataclass(slots=True)
class Comp(Node):
    """Comprehension: ``rounds`` is [(target, iterable, [conditions])]."""
    rounds: list
    value: Node


@dataclass(slots=True)
class Fn(Node):
    func: "Func"


@dataclass(slots=True)
class Jsx(Node):
    tag: str
    attrs: list                     # (name, Node); name "" is a spread
    children: list


@dataclass(slots=True)
class Exit(Node):
    """``die(x)``, ``exit`` or a throw used as an expression. ``out``: the value is printed."""
    value: object
    out: bool = False


@dataclass(slots=True)
class Include(Node):
    value: Node


@dataclass(slots=True)
class Yield(Node):
    value: Node


@dataclass(slots=True)
class Many(Node):
    """Several expressions evaluated in order; the value is the last one."""
    items: list


# ── statements ───────────────────────────────────────────────────────────────

@dataclass(slots=True)
class Do(Node):
    value: Node


@dataclass(slots=True)
class Ret(Node):
    value: object


@dataclass(slots=True)
class Raise(Node):
    value: object


@dataclass(slots=True)
class Echo(Node):
    values: list


@dataclass(slots=True)
class If(Node):
    test: Node
    body: list
    orelse: list


@dataclass(slots=True)
class Loop(Node):
    """``target`` and ``iter`` for a for-each, ``test`` for the others."""
    target: object
    iter: object
    test: object
    body: list
    orelse: list
    key: object = None              # the key variable of a for-each
    step: list = field(default_factory=list)
    keys: bool = False              # JavaScript for ... in: the target is a key


@dataclass(slots=True)
class Try(Node):
    body: list
    handlers: list                  # (name or "", statements)
    final: list


@dataclass(slots=True)
class Switch(Node):
    subject: Node
    cases: list                     # (tests, statements); no tests is the default
    falls: bool = True


@dataclass(slots=True)
class Jump(Node):
    kind: str                       # break | continue


@dataclass(slots=True)
class Use(Node):
    """Import rows ``(local name, module, name in the module)``; the last is "" for the module itself."""
    rows: list


# ── declarations ─────────────────────────────────────────────────────────────

@dataclass(slots=True)
class Param:
    name: object                    # str, or a pattern Node
    type: str = ""
    default: object = None
    marks: list = field(default_factory=list)       # decorators or attributes
    rest: str = ""                  # "*" | "**"


@dataclass(slots=True, eq=False)
class Func:
    name: str
    params: list
    body: list
    line: int
    end: int
    file: str = ""
    cls: object = None              # Class
    marks: list = field(default_factory=list)
    expr: bool = False              # the body is one returned expression
    static: bool = False
    returns: str = ""
    parent: str = ""                # name of the enclosing function or variable, for display

    @property
    def qual(self) -> str:
        owner = self.cls.name + "." if self.cls else ""
        return owner + (self.name or f"function at line {self.line}")


@dataclass(slots=True, eq=False)
class Class:
    name: str
    bases: list                     # names as written
    funcs: dict
    line: int
    end: int
    file: str = ""
    types: dict = field(default_factory=dict)       # field -> type name
    values: dict = field(default_factory=dict)      # field -> Node (constants, form fields)
    marks: list = field(default_factory=list)


@dataclass(slots=True)
class Def(Node):
    what: object                    # Func or Class


@dataclass
class Unit:
    """One parsed file."""
    file: str
    lang: str                       # py | php | js
    body: list
    lines: list
    funcs: list = field(default_factory=list)       # every Func, also nested ones
    classes: dict = field(default_factory=dict)
    top: dict = field(default_factory=dict)         # top-level name -> Func, Class or Node
    uses: dict = field(default_factory=dict)        # local name -> (module, name)
    exports: dict = field(default_factory=dict)     # JavaScript: exported name -> Node, Func, Class or ("from", module, name)
    namespace: str = ""
    odd: list = field(default_factory=list)         # (line, what was not understood)

    def text(self, line: int) -> str:
        return self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""


def declare(unit: Unit) -> Unit:
    """Fill the tables of ``unit`` from its statements."""
    for s in unit.body:
        _top(unit, s)
    return unit


def _names(target, value):
    """Names that an assignment gives a value, with that value: also each name of ``const { a, b: c } = value``."""
    if isinstance(target, Name):
        yield target.id, value
    elif isinstance(target, Map):
        for key, part in target.pairs:
            if isinstance(key, Const) and isinstance(key.value, str):
                yield from _names(part.target if isinstance(part, Set) else part, Attr(target.line, value, key.value))


def _top(unit, s):
    if isinstance(s, Def):
        unit.top.setdefault(s.what.name, s.what)
    elif isinstance(s, Do) and isinstance(s.value, (Set, Many)):
        for one in s.value.items if isinstance(s.value, Many) else [s.value]:
            for name, value in _names(one.target, one.value) if isinstance(one, Set) and one.op in ("", ":") else ():
                value = value.func if isinstance(value, Fn) else value
                if name in unit.top and unit.lang != "php":
                    value = Const(one.line, None) if not isinstance(unit.top[name], (Func, Class)) else unit.top[name]
                unit.top[name] = value
    elif isinstance(s, (If, Try)):
        for block in (s.body, s.orelse) if isinstance(s, If) else (s.body, *(h[1] for h in s.handlers)):
            for x in block:
                if isinstance(x, (Def, If, Try)) or unit.lang == "py":
                    _top(unit, x)
