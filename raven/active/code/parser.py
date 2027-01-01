"""What the two token parsers share: reading, recovery and the limits that keep damaged input cheap."""
from __future__ import annotations

from . import ir

MAX_DEPTH = 180                     # nesting of expressions and blocks
MAX_ODD = 60                        # places per file that are listed one by one


class Odd(Exception):
    """A construct the parser does not read; the statement around it is skipped."""


class Base:
    def __init__(self, toks, unit: ir.Unit, shared=None):
        self.k, self.t, self.ln, self.m, self.val, self.nl = toks.k, toks.t, toks.line, toks.m, toks.val, toks.nl
        self.n, self.i, self.unit = toks.n, 0, unit
        self.depth = shared.depth if shared else 0
        self.cls = shared.cls if shared else None
        self.outer = shared.outer if shared else ""

    def line(self) -> int:
        return self.ln[self.i]

    def at(self, x: str) -> bool:
        return self.t[self.i] == x and self.k[self.i] in "pi"

    def word(self, *names) -> bool:
        return self.k[self.i] == "i" and self.t[self.i].lower() in names

    def take(self, x: str) -> bool:
        if self.t[self.i] == x and self.k[self.i] in "pi":
            self.i += 1
            return True
        return False

    def need(self, x: str) -> None:
        if not self.take(x):
            raise Odd(f"expected {x!r} before {self.t[self.i][:30]!r}")

    def deeper(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise Odd("nested too deeply")

    def odd(self, line: int, why: str) -> None:
        if len(self.unit.odd) < MAX_ODD:
            self.unit.odd.append((line, why))
        elif len(self.unit.odd) == MAX_ODD:
            self.unit.odd.append((line, "and more after this line"))

    def many(self, stop: str) -> list:
        """Statements up to the bracket ``stop`` (not taken) or the end of the text."""
        out = []
        while self.i < self.n and not (self.t[self.i] == stop and self.k[self.i] == "p"):
            self._one(out, stop)
        return out

    def _one(self, out, stop=""):
        start, depth = self.i, self.depth
        cls, outer = self.cls, self.outer
        try:
            got = self.statement()
            if isinstance(got, list):
                out += got
            elif got is not None:
                out.append(got)
        except Odd as exc:
            self.depth, self.cls, self.outer = depth, cls, outer
            self.odd(self.ln[min(max(self.i, start), self.n)], str(exc))
            self.skip(start, stop)
        if self.i <= start:
            self.i = start + 1

    def skip(self, start: int, stop: str) -> None:
        """To the next place where a statement can start. Blocks that follow are still read."""
        i = max(self.i, start + 1)
        while i < self.n:
            x, k = self.t[i], self.k[i]
            if k == "p":
                if x == ";":
                    i += 1
                    break
                if x == stop or x == "{" or x == "}":
                    i += x == "}" and x != stop
                    break
                if x in "([" and self.m[i] > i:
                    i = self.m[i]
            i += 1
        self.i = i

    def const(self, text: str):
        return ir.Const(self.line(), text)


def number(text: str):
    try:
        return int(text.rstrip("n").replace("_", ""), 0)
    except ValueError:
        try:
            return float(text.replace("_", ""))
        except ValueError:
            return 0


def cat(line: int, left, right) -> ir.Cat:
    if isinstance(left, ir.Cat) and len(left.parts) > 50:         # a long chain is extended, not copied for each part
        left.parts.append(right)
        return left
    return ir.Cat(line, [*(left.parts if isinstance(left, ir.Cat) else [left]), right])
