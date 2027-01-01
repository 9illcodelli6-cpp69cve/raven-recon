"""Functions of a source file and their shape, from the tokens of ``routes.lex``. Names only: no types, no imports."""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..routes.lex import Src

_NO_FUNC = frozenset("""if for while switch catch return new else elif do function func fn def fun typeof sizeof await yield throw in of and or not with using lock
    foreach elseif unless until when match synchronized super this assert print echo isset array list unset include require case select go defer""".split())
_BEFORE_METHOD = frozenset("async static get set public private protected override readonly abstract final export default".split())
_STOP = frozenset((";", "}", ")", "]", ",", "=", "=>", ""))
MAX_FUNCS = 5_000                   # per file


@dataclass
class Func:
    name: str                       # empty for a function without a name
    a: int                          # first token, decorators included
    b: int                          # behind the last token
    head: int                       # token of the name or of the parameter list
    line: int
    end: int                        # last line
    calls: frozenset = field(default_factory=frozenset)


def functions(src: Src) -> list:
    """Functions and methods in the order they begin. Nested ones are listed too."""
    out = _python(src) if src.lang == "py" else _ruby(src) if src.lang == "rb" else _braces(src)
    for f in out:
        f.line, f.end = src.line(f.a), src.line(max(f.a, f.b - 1))
    return out


def _python(s: Src) -> list:
    out, stack, deco = [], [], -1
    for i in range(s.n):
        if not s.first[i]:
            continue
        if stack or s.t[i] in ("@", "def", "async", "class"):
            col = s.col(i)
            while stack and col <= stack[-1][0]:
                stack.pop()[1].b = i
        if s.t[i] == "@":
            deco = i if deco < 0 else deco
            continue
        d = i + (s.t[i] == "async")
        if s.t[d] == "def" and s.k[d + 1] == "i" and len(out) < MAX_FUNCS:
            f = Func(s.t[d + 1], deco if deco >= 0 else i, s.n, d + 1, 0, 0)
            out.append(f)
            stack.append((col, f))
        deco = -1
    return out


def _ruby(s: Src) -> list:
    out = []
    for i in range(s.n):
        if s.t[i] == "def" and s.k[i] == "i" and s.k[i + 1] == "i" and len(out) < MAX_FUNCS:
            at = i + 3 if s.t[i + 2] == "." and s.k[i + 3] == "i" else i + 1
            out.append(Func(s.t[at], i, s.m[i] + 1 if s.m[i] > i else min(s.n, i + 40), at, 0, 0))
    return out


def _start(s: Src, i: int) -> int:
    """First token of the declaration that holds ``i``: modifiers, types, and the lines of decorators or attributes above."""
    j = i
    for _ in range(200):
        if s.first[j]:
            p = j - 1                                # where the line above begins
            while p > 0 and j - p < 200 and not s.first[p]:
                p = s.m[p] if 0 <= s.m[p] < p and s.t[p] in (")", "]") else p - 1
            if p < 0 or s.t[p] not in ("@", "#[", "[", "#"):
                break
            j = p
            continue
        p = j - 1
        if s.k[p] == "p":
            if s.t[p] in (")", "]") and 0 <= s.m[p] < p:
                p = s.m[p]
            elif s.t[p] in (";", "{", "}", "(", "[", ",", "#[", "=", "=>", ":"):
                break
        j = p
    return j


def _body(s: Src, j: int) -> tuple:
    """``(start, end)`` of the body after a parameter list: a block, or an expression after ``=>`` or ``=``."""
    steps = 0
    while j < s.n and steps < 80:
        x = s.t[j] if s.k[j] == "p" else ""
        if x == "{":
            if s.lang == "go" and s.t[j - 1] in ("interface", "struct"):
                j = s.end(j) + 1
                continue
            return j, s.end(j) + 1
        if x == "=>" or x == "=" and s.lang == "java":
            if s.t[j + 1] == "{":
                return j + 1, s.end(j + 1) + 1
            return j + 1, _expression(s, j + 1)
        if x in (";", "}", ")", "]", ",", "="):
            return -1, -1
        j = s.end(j) + 1 if x in ("(", "[") else j + 1
        steps += 1
    return -1, -1


def _expression(s: Src, j: int) -> int:
    limit = j + 2_000
    while j < min(s.n, limit) and not (s.k[j] == "p" and s.t[j] in (";", ",", ")", "]", "}")):
        j = s.m[j] + 1 if s.m[j] > j else j + 1
    return j


def _braces(s: Src) -> list:
    out, t, k, lang = [], s.t, s.k, s.lang

    def add(name, start, head, b):
        if len(out) < MAX_FUNCS:
            out.append(Func(name, start, b, head, 0, 0))

    for i in range(s.n):
        if k[i] == "i" and (t[i] not in _NO_FUNC or lang == "go" and i and t[i - 1] == ")"):
            p = s.skip_generic(i + 1) if t[i + 1] == "<" else s.m[i + 1] + 1 if lang == "go" and t[i + 1] == "[" else i + 1
            if t[p] != "(" or s.m[p] < p:
                continue
            prev = t[i - 1] if i else ""
            if lang == "go":
                ok = prev == "func" or prev == ")" and s.m[i - 1] > 0 and t[s.m[i - 1] - 1] == "func"
            elif lang == "rs":
                ok = prev == "fn"
            elif lang == "php":
                ok = prev == "function" or prev == "&" and t[i - 2] == "function"
            elif lang == "js":
                deco = prev == ")" and 0 < s.m[i - 1] and t[s.before(s.m[i - 1] - 1)[1] - 1] == "@"
                ok = prev in ("function", "*") or (s.first[i] or deco or prev in _BEFORE_METHOD or k[i - 1] == "p" and prev in ("{", "}", ";", ",")) and t[s.m[p] + 1] in ("{", ":")
            else:
                ok = i > 0 and (k[i - 1] == "i" and prev not in ("new", "return", "throw", "else", "await", "in", "is", "as") or prev in (">", "]", "?"))
            if ok:
                a, b = _body(s, s.m[p] + 1)
                if a >= 0:
                    add(t[i], _start(s, i), i, b)
        elif lang == "js" and t[i] == "=>" and k[i] == "p":
            a = s.m[i - 1] if t[i - 1] == ")" else i - 1
            if a < 0:
                continue
            b = s.end(i + 1) + 1 if t[i + 1] == "{" else _expression(s, i + 1)
            if b - i < 12 and t[i + 1] != "{":
                continue                                   # x => x.id
            add(_named(s, a), a, a, b)
        elif lang in ("js", "php", "go") and t[i] in ("function", "func", "fn") and k[i] == "i" and t[i + 1] == "(" and s.m[i + 1] > 0:
            j = s.m[i + 1] + 1
            a, b = _body(s, j)
            if a >= 0 and not (lang == "go" and k[j] == "i" and t[j + 1] == "("):       # func (r *T) Name(...)
                add(_named(s, i), i, i, b)
    out.sort(key=lambda f: (f.a, -f.b))
    return out


def _named(s: Src, i: int) -> str:
    """``x`` for ``x = (...) =>`` and ``x: function (...)``."""
    i -= s.t[i - 1] == "async"
    return s.t[i - 2] if i >= 2 and s.t[i - 1] in ("=", ":", ":=") and s.k[i - 2] in "is" and len(s.t[i - 2]) < 100 else ""


def enclosing(funcs: list, line: int):
    """Innermost function that holds a line, or None. One without a name gives way to a named one around it."""
    best = None
    for f in funcs:
        if f.line > line:
            break
        if f.end >= line and (best is None or f.name or not best.name):
            best = f
    return best


def calls(src: Src, a: int, b: int) -> set:
    """Last names of what is called in tokens ``a`` to ``b``."""
    t, k = src.t, src.k
    return {t[i] for i in range(a, b) if t[i + 1] == "(" and k[i] == "i" and k[i + 1] == "p" and t[i] not in _NO_FUNC and len(t[i]) < 80}


_KEEP = frozenset("""if else elif for while return raise throw try except catch switch case break continue new delete await async with in not and or is
    nil null none None undefined true false True False range func function def defer go""".split())
GRAM = 4


def shape(src: Src, a: int, b: int) -> set:
    """Runs of four tokens with local names, texts and numbers made equal. What is called, member names and keywords stay."""
    t, k, row = src.t, src.k, []
    for i in range(a, min(b, a + 6_000)):
        kind = k[i]
        if kind == "i":
            x = t[i]
            row.append(x if x in _KEEP or t[i + 1] == "(" or t[i - 1] in (".", "->", "::", "?.") and i else "v")
        elif kind == "p":
            if t[i] not in (";", ","):
                row.append(t[i])
        else:
            row.append("#" + kind)
    return {hash(tuple(row[i:i + GRAM])) for i in range(max(0, len(row) - GRAM + 1))}


def likeness(a: set, b: set) -> float:
    return 2 * len(a & b) / (len(a) + len(b)) if a and b else 0.0


_WORD = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def words(name: str) -> set:
    return {w.lower() for w in _WORD.findall(name[:200])}
