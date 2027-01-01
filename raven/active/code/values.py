"""What the engine knows about a value: which outside data is in it, what was done to that data, and its shape."""
from __future__ import annotations

import re

from .catalog import ALL

MAX_TAINTS = 8
MAX_FIELDS = 60
MAX_TEXT = 1200
MAX_TRAIL = 24
NO = object()                       # "not a literal"


class Origin:
    """Where outside data enters. One object per place and expression."""
    __slots__ = ("label", "kind", "file", "line", "func")

    def __init__(self, label, kind, file, line, func):
        self.label, self.kind, self.file, self.line, self.func = label, kind, file, line, func

    @property
    def browser(self) -> bool:
        return self.kind in ("url", "own url")

    @property
    def id(self):
        return self.label


class Sym:
    """A parameter of the function being read; -1 is the object itself. Callers put their values in its place."""
    __slots__ = ("index",)
    kind, label, browser = "", "", False

    def __init__(self, index):
        self.index = index

    @property
    def id(self):
        return self


class Step:
    __slots__ = ("prev", "file", "line", "note", "n")

    def __init__(self, prev, file, line, note=""):
        self.prev, self.file, self.line, self.note, self.n = prev, file, line, note, prev.n + 1 if prev else 1

    def rows(self) -> list:
        out, s = [], self
        while s is not None:
            out.append(s)
            s = s.prev
        return out[::-1]


class Taint:
    """Outside data in a value. ``path``: which part of the origin; ``clean``: classes it can no longer harm; ``marks``: how it
    was used (cat = put into text, q / uq = inside or outside quotes there, esc, slashed, raw, canon, host, ext, base, deep);
    ``cert``: 0 every step is certain, 1 a call was matched by name only, 2 a library call without a known effect was passed;
    ``pure``: still exactly the part ``path`` of the origin; ``sub``: members taken after it was changed (``JSON.parse(x).name``)."""
    __slots__ = ("origin", "path", "trail", "clean", "marks", "cert", "pure", "sub")

    def __init__(self, origin, path=(), trail=None, clean=frozenset(), marks=frozenset(), cert=0, pure=True, sub=()):
        self.origin, self.path, self.trail, self.clean, self.marks, self.cert, self.pure, self.sub = origin, path, trail, clean, marks, cert, pure, sub

    def key(self):
        return self.origin, self.path, self.clean, self.marks, self.pure, self.sub

    def but(self, **kw):
        t = Taint(self.origin, self.path, self.trail, self.clean, self.marks, self.cert, self.pure, self.sub)
        for k, v in kw.items():
            setattr(t, k, v)
        return t

    def step(self, file, line, note=""):
        """One more place on the way; the same line is not listed twice."""
        last = self.trail
        if last is not None and last.line == line and last.file == file and (not note or last.note):
            return self
        if last is not None and last.n >= MAX_TRAIL:
            return self
        return self.but(trail=Step(last, file, line, note))

    def label(self) -> str:
        return self.origin.label + "".join(f"[{p}]" if self.origin.label.startswith("$") else f".{p}" for p in self.path + self.sub if p != "*")


class Val:
    """``fields``: known members; ``typ``: a class of the project or the name of a library type; ``ref``: a function, class or module;
    ``text``: known text with NUL for unknown parts; ``lit``: a literal; ``cond``: the expression it is the truth value of."""
    __slots__ = ("taints", "fields", "typ", "ref", "text", "lit", "cond")

    def __init__(self, taints=(), fields=None, typ=None, ref=None, text=None, lit=NO, cond=None):
        self.taints, self.fields, self.typ, self.ref, self.text, self.lit, self.cond = taints, fields, typ, ref, text, lit, cond

    def but(self, **kw):
        v = Val(self.taints, self.fields, self.typ, self.ref, self.text, self.lit, self.cond)
        for k, x in kw.items():
            setattr(v, k, x)
        return v

    @property
    def const(self):
        return self.text if self.text is not None and "\0" not in self.text else None


NONE = Val()


def dedupe(taints) -> tuple:
    taints = tuple(taints)
    if len(taints) < 2:
        return taints
    seen: dict = {}
    for t in taints:
        k = t.key()
        old = seen.get(k)
        if old is None or t.cert < old.cert:
            seen[k] = t
    return tuple(seen.values())[:MAX_TAINTS]


def part(taints, name: str) -> tuple:
    """Taints of a member of something tainted."""
    out = []
    for t in taints:
        if t.pure and len(t.path) < 4:
            t = t.but(path=t.path + (name,))
        elif len(t.sub) < 3:
            t = t.but(sub=t.sub + (name,), pure=False)
        out.append(t)
    return tuple(out)


def merge(a: Val, b: Val, depth: int = 0) -> Val:
    """The value on either of two paths."""
    if a is b or b is NONE and not a.taints and a.fields is None and a.ref is None and a.typ is None:
        return a
    fields = None
    if a.fields or b.fields:
        if depth > 4:
            return Val(dedupe([*deep(a), *deep(b)]), None, a.typ or b.typ, a.ref or b.ref)
        fields = {k: merge(f, Val(part(b.taints, k)), depth + 1) if b.taints and k not in (b.fields or ()) else f for k, f in (a.fields or {}).items()}
        for k, v in (b.fields or {}).items():
            fields[k] = merge(fields[k], v, depth + 1) if k in fields else merge(v, Val(part(a.taints, k)), depth + 1) if a.taints else v
            if len(fields) >= MAX_FIELDS:
                break
    text = a.text if a.text == b.text else a.text if a.taints and not b.taints else b.text if b.taints and not a.taints else max(a.text or "", b.text or "", key=len) or None
    return Val(dedupe((*a.taints, *b.taints)) if a.taints or b.taints else (), fields, a.typ or b.typ, a.ref or b.ref, text, a.lit if a.lit == b.lit else NO, a.cond if a.cond is b.cond else None)


def deep(v: Val, depth: int = 0) -> list:
    """Taints of the value and of everything in it."""
    out = list(v.taints)
    if v.fields and depth < 4:
        for f in v.fields.values():
            if f.taints or f.fields:
                out += deep(f, depth + 1)
    return out


def _quotes(text: str) -> bool:
    """An SQL string is open at the end of ``text``."""
    single = double = False
    i = 0
    while i < len(text):
        c = text[i]
        if c == "\\":
            i += 1
        elif c == "'" and not double:
            single = not single
        elif c == '"' and not single:
            double = not double
        i += 1
    return single or double


_LOCATION = re.compile(r"^\s*(?:location|refresh)\s*:\s*", re.I)


def _fixed_host(before: str) -> bool:
    """``before`` already decides the host of the address that follows it."""
    before = _LOCATION.sub("", before)
    if not before:
        return False
    head, sep, rest = before.partition("://")
    if sep and "\0" not in head:
        return "/" in rest or "?" in rest or "#" in rest or "\0" in rest and rest[-1:] in "/?="
    return "\0" in before or len(before) > 1 and not before.startswith(("//", "/\\")) and ":" not in before or before.startswith("?")


URLS = frozenset(("ssrf", "redirect"))
_DROPPED = frozenset(("host", "ext", "base", "canon", "scheme", "rel"))


def concat(vals: list) -> Val:
    """Text built from parts, with the position of each tainted part noted."""
    text, out = "", []
    words = any((v.text or "").replace("\0", "") for v in vals if not v.taints) or any("cat" in t.marks for v in vals for t in v.taints)
    for v in vals:
        rows = v.taints if not v.fields else dedupe(t.but(marks=t.marks | {"deep"}) for t in deep(v))
        if rows:
            quoted, fixed = _quotes(text), bool(text) and _fixed_host(text)
            for t in rows:
                marks = (t.marks - _DROPPED if words else t.marks) | {"q" if quoted else "uq"}
                out.append(t.but(marks=marks | {"cat"} if words else marks, clean=t.clean | URLS if fixed else t.clean, pure=False))
        piece = v.text if v.text is not None else "\0"
        if len(text) < MAX_TEXT:
            text += piece[:MAX_TEXT]
        elif rows:
            text = text[:200] + "\0" + text[-600:] + piece[:200]
    return Val(dedupe(out), None, None, None, text, text if "\0" not in text else NO)


class State:
    """What holds at one point of a function. ``valid``: {(origin id, path): classes} checked so far; ``checks``: conditions passed."""
    __slots__ = ("env", "checks", "valid", "dead")

    def __init__(self, env=None, checks=(), valid=None, dead=False):
        self.env, self.checks, self.valid, self.dead = env if env is not None else {}, checks, valid if valid is not None else {}, dead

    def copy(self):
        return State(dict(self.env), self.checks, dict(self.valid), self.dead)

    def take(self, other) -> None:
        self.env, self.checks, self.valid, self.dead = other.env, other.checks, other.valid, other.dead


def join(a: State, b: State) -> State:
    if a.dead:
        return b
    if b.dead:
        return a
    env = dict(a.env)
    for k, v in b.env.items():
        old = env.get(k)
        if old is None:
            env[k] = v
        elif old is not v:
            env[k] = merge(old, v)
    valid = {k: both for k in a.valid.keys() & b.valid.keys() if (both := a.valid[k] & b.valid[k])}
    return State(env, a.checks if len(a.checks) <= len(b.checks) else b.checks, valid)


def cleaned(t: Taint, cls: str) -> bool:
    """A cleaner or a check on the way fits this class."""
    c, m = t.clean, t.marks
    if cls in c or cls == "include" and "path" in c:
        return True
    if cls == "sql" and "esc" in m and "q" in m and "raw" not in m:
        return True
    return cls == "redirect" and "@slash" in c and "@single" in c


__all__ = ["ALL", "MAX_TAINTS", "NO", "NONE", "Origin", "State", "Step", "Sym", "Taint", "URLS", "Val", "cleaned", "concat", "dedupe", "deep", "join", "merge", "part"]
