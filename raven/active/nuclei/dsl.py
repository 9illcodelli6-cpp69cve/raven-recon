"""Expressions and regular expressions used inside nuclei templates.

* :func:`compile_expr` - a small Pratt parser for the DSL (``contains(body, "x") && status_code == 200``).
  There is no ``eval``: an expression can only reach the operators and the functions in ``FUNCTIONS``.
* :func:`render` - replaces ``{{...}}`` in a request or word. One pass only: text that came from a
  response is inserted as is and never expanded again.
* :func:`go_regex` - Go RE2 syntax on Python's ``re``. RE2 is linear, ``re`` backtracks, so unbounded
  repeats get a ceiling, ambiguous nested repeats are refused and a search that a (hostile) page makes
  expensive is given up after about a second.
"""
from __future__ import annotations

import base64
import hashlib
import hmac as _hmac
import html
import math
import random
import re
import string
import time
from functools import lru_cache
from itertools import islice
from typing import Any, Callable, Mapping
from urllib.parse import quote, unquote_plus

from ...reqlab import variables as _rx

MAX_EXPR = 20_000
MAX_TEXT = 65_536              # longest string a generating helper may build


class DslError(ValueError):
    """The expression or pattern cannot be read or evaluated."""


class Unresolved(DslError):
    """A variable has no value (yet)."""


# ── regular expressions ──────────────────────────────────────────────────────

MAX_PATTERN = 8000
_WORK = 300_000_000            # estimated regex steps between two looks at the clock (under a second)
MAX_SECONDS = 1.0              # then a search on one page is given up
_MIN_CAP = 128
_POSIX = {"alnum": "0-9A-Za-z", "alpha": "A-Za-z", "digit": "0-9", "lower": "a-z", "upper": "A-Z",
          "space": r"\t\n\x0b\f\r ", "blank": r"\t ", "punct": r"!-/:-@\[-`{-~", "xdigit": "0-9A-Fa-f",
          "word": r"\w", "cntrl": r"\x01-\x1f\x7f", "print": " -~", "graph": "!-~", "ascii": r"\x01-\x7f"}
_COUNT = re.compile(r"\{(\d{1,4})(,?)(\d{0,4})\}")
_FLAGS = re.compile(r"\(\?([a-zA-Z]*)(?:-([a-zA-Z]+))?([:)])")


def _code_point(p: str, i: int) -> tuple:
    """Character written as ``\\x41`` or ``\\x{1F600}`` at ``i``; returns (char, next index)."""
    m = re.compile(r"\\x(?:\{([0-9a-fA-F]{1,6})\}|([0-9a-fA-F]{2}))").match(p, i)
    if not m or int(m.group(1) or m.group(2), 16) > 0x10FFFF:
        raise DslError("bad \\x escape in regex")
    return chr(int(m.group(1) or m.group(2), 16)), m.end()


def _class(p: str, i: int) -> tuple:
    """Python form of the character class starting at ``p[i]``; returns (source, next index)."""
    out, j = ["["], i + 1
    if p.startswith("^", j):
        out.append("^")
        j += 1
    first = True
    while j < len(p):
        c = p[j]
        if c == "]" and not first:
            return "".join(out) + "]", j + 1
        first = False
        if p.startswith("[:", j):
            m = re.compile(r"\[:([a-z]+):\]").match(p, j)
            if not m or m.group(1) not in _POSIX:
                raise DslError("unsupported POSIX class in regex")
            out.append(_POSIX[m.group(1)])
            j = m.end()
        elif c == "\\":
            n = p[j + 1:j + 2]
            if n == "x":
                ch, j = _code_point(p, j)
                out.append("\\" + ch if ch in "\\]^-[&~|" else ch)
                continue
            if not n or (n.isalnum() and n not in "dwsDWSafnrtv0"):
                raise DslError("unsupported escape in regex class")
            out.append("\\" + n)
            j += 2
        else:
            literal = c in "[&~|]" or (c == "-" and p[j - 1] == "-")
            out.append("\\" + c if literal else c)
            j += 1
    raise DslError("unterminated class in regex")


def _translate(p: str, cap: int, ignore_case: bool) -> tuple:
    """(Python source with repeats capped, same pattern for the cost analysis, scans across lines)."""
    lead = _FLAGS.match(p)
    everywhere = ignore_case or bool(
        lead and lead.group(3) == ")" and "i" in lead.group(1) and not re.search(r"\(\?[a-zA-Z]*-[a-zA-Z]*i", p))
    py, ana, stack, flags = [], [], [], set()
    wide = False
    i, atom = 0, False                       # atom: something a quantifier may follow

    def emit(src: str, analysed: str = "") -> None:
        py.append(src)
        ana.append(analysed or src)

    def literal(c: str) -> None:
        src = re.escape(c)
        emit(f"(?i:{src})" if "i" in flags and not everywhere and c.isalpha() else src, src)

    while i < len(p):
        c = p[i]
        if c == "(":
            m = _FLAGS.match(p, i)
            named = re.compile(r"\(\?P?<([A-Za-z_]\w*)>").match(p, i)
            if m:
                on, off = set(m.group(1)), set(m.group(2) or "")
                if (on | off) - set("ims"):
                    raise DslError("unsupported regex flag")
                new = (flags | on) - off
                i = m.end()
                if m.group(3) == ")":
                    flags, atom = new, False
                    continue
                stack.append(flags)
                flags = new
                emit("(?:")
            elif named:
                stack.append(set(flags))
                emit(f"(?P<{named.group(1)}>")
                i = named.end()
            elif p.startswith("(?", i):
                raise DslError("look-around is not part of RE2")
            else:
                stack.append(set(flags))
                emit("(")
                i += 1
            atom = False
        elif c == ")":
            if not stack:
                raise DslError("unbalanced ) in regex")
            flags = stack.pop()
            emit(")")
            i, atom = i + 1, True
        elif c == "|":
            emit("|")
            i, atom = i + 1, False
        elif c == "[":
            src, i = _class(p, i)
            emit(f"(?i:{src})" if "i" in flags and not everywhere else src, src)
            atom = True
        elif c == ".":
            emit(r"[\s\S]" if "s" in flags else ".")
            i, atom = i + 1, True
        elif c == "^":
            emit("(?m:^)" if "m" in flags else r"\A", "^")
            i, atom = i + 1, False
        elif c == "$":
            emit("(?m:$)" if "m" in flags else r"\Z", "$")
            i, atom = i + 1, False
        elif c in "*+?" or (c == "{" and _COUNT.match(p, i)):
            if not atom:
                raise DslError("quantifier with nothing to repeat in regex")
            if c == "{":
                m = _COUNT.match(p, i)
                lo, hi, end = int(m.group(1)), m.group(3), m.end()
                if max(lo, int(hi or 0)) > 1000 or (hi and int(hi) < lo):
                    raise DslError("bad repeat count in regex")
                unbounded = bool(m.group(2)) and not hi
                shown = m.group(0)
            else:
                lo, unbounded, shown, end = int(c == "+"), c != "?", c, i + 1
            if unbounded and ana[-1] == r"[\s\S]":
                wide = True
            lazy = "?" if p.startswith("?", end) else ""
            emit((f"{{{lo},{max(lo, cap)}}}" if unbounded else shown) + lazy, shown + lazy)
            i, atom = end + len(lazy), False     # a second quantifier (a**, a++) is invalid in RE2
        elif c == "\\":
            n = p[i + 1:i + 2]
            if n == "Q":
                end = p.find("\\E", i)
                end = len(p) if end < 0 else end
                for ch in p[i + 2:end]:
                    literal(ch)
                i, atom = end + 2, end > i + 2
                continue
            if n == "x":
                ch, i = _code_point(p, i)
                literal(ch)
                atom = True
                continue
            if n in ("z", "A", "b", "B"):
                emit(r"\Z" if n == "z" else "\\" + n)
                i, atom = i + 2, False
                continue
            if n and n in "dwsDWSafnrtv0":
                emit("\\" + n)
            elif n and not n.isalnum():
                emit(re.escape(n))
            else:
                raise DslError(f"escape \\{n} is not supported in regex")
            i, atom = i + 2, True
        else:
            literal(c)
            i, atom = i + 1, True
    if stack:
        raise DslError("unclosed group in regex")
    return "".join(py), "".join(ana), wide, everywhere


def _apart(a: list, b: list, flags: int) -> bool:
    """Two alternatives that can never both match at one position."""
    for x, y in zip(a, b):
        if "group" in (x.kind, y.kind) or "anchor" in (x.kind, y.kind) or x.lo < 1 or y.lo < 1:
            return False
        if _rx._rx_disjoint(_rx._rx_mask(x, flags), _rx._rx_mask(y, flags)):
            return True
        if (x.lo, x.hi, y.lo, y.hi) != (1, 1, 1, 1):
            return False
    return False


def _check_repeats(alts: list, after, repeated: float, flags: int) -> None:
    """Refuse a repeated group unless only one way of repeating it can match (RE2 does not care, ``re``
    would backtrack exponentially). ``after``: characters that may follow these alternatives;
    ``repeated``: how often the surrounding group repeats (0 = it does not)."""
    def union(a, b):
        return None if a is None or b is None else a | b

    if repeated and len(alts) ** min(repeated, 7) > 64 and any(       # a few short repeats are harmless
            not _apart(alts[x], alts[y], flags) for x in range(len(alts)) for y in range(x)):
        raise DslError("regex repeats a group with overlapping alternatives")
    for seq in alts:
        follow = after
        for item in reversed(seq):
            first, nullable, _ = _rx._rx_cost_alts([[item]], 0, 0, 2, flags)
            if item.kind != "anchor":
                if repeated and item.lo != item.hi and not _rx._rx_disjoint(first, follow):
                    raise DslError("regex has nested quantifiers")
                if item.kind == "group":
                    loops = math.inf if item.hi is None else item.hi if item.hi > 1 else 0
                    if loops and _rx._rx_cost_alts(item.alts, 0, 0, 2, flags)[1]:
                        raise DslError("regex repeats a group that can be empty")
                    _check_repeats(item.alts, union(first, follow) if loops else follow,
                                   max(repeated, 1) * loops or repeated, flags)
                follow = union(first, follow) if nullable else first


class Rx:
    """One compiled pattern. ``search`` and ``findall`` also say whether the answer is complete."""

    def __init__(self, pattern: str, ignore_case: bool = False):
        if not pattern or len(pattern) > MAX_PATTERN:
            raise DslError("empty or oversized regex")
        self.pattern = pattern
        _, ana, self.wide, folded = _translate(pattern, 1, ignore_case)
        # Analysing with IGNORECASE whenever "i" shows up anywhere only makes the estimate stricter.
        flags = re.ASCII | (re.I if folded or re.search(r"\(\?[a-z]*i", pattern) else 0)
        try:
            alts, _ = _rx._rx_parse(ana, 0, 0)
            _check_repeats(alts, 0, 0, flags)
            prefix = _rx._rx_prefix(alts)
            cap, wanted = (65_536, 4) if prefix else (1024, 250_000)
            while True:
                cost = max(1, _rx._rx_cost_alts(alts, 0, 1, cap, flags)[2])
                if cost * wanted <= _WORK or cap <= _MIN_CAP:
                    break
                cap //= 2
            if cost > _WORK:
                raise DslError("regex has too many overlapping repeats")
            self.rx = re.compile(_translate(pattern, cap, ignore_case)[0], re.ASCII | (re.I if folded else 0))
        except DslError:
            raise
        except (ValueError, re.error, OverflowError, RecursionError) as exc:
            raise DslError(f"regex not supported: {str(exc)[:80]}") from None
        self.cap, self.attempts = cap, max(1, _WORK // cost)
        self.finder = re.compile(re.escape(prefix), flags) if prefix else None
        self.ends = r"\Z" in self.rx.pattern or "$)" in self.rx.pattern     # a cut text has a false end

    def _iter(self, text: str):
        """Matches in order. A final ``None`` means the time ran out before the end of the text."""
        if len(text) <= self.attempts:
            yield from self.rx.finditer(text)
            return
        pos, size, deadline = 0, len(text), time.monotonic() + MAX_SECONDS
        if self.finder:
            while start := self.finder.search(text, pos):
                m = self.rx.match(text, start.start())
                if m:
                    yield m
                pos = max(m.end() if m else 0, start.start() + 1)
                if time.monotonic() > deadline:
                    yield None
                    return
            return
        while True:                            # overlapping slices, each of bounded cost
            end = min(pos + self.attempts, size)
            for m in self.rx.finditer(text, pos, end):
                if m.end() == end < size and (self.ends or m.start() > end - 4096):
                    break                      # cut off by the slice: seen whole in the next one
                yield m
                pos = m.end()
            if end == size:
                return
            pos = max(pos, end - min(4096, self.attempts // 2))
            if time.monotonic() > deadline:
                yield None
                return

    def search(self, text: str) -> tuple:
        """(matched text or None, complete). Not complete = a longer look could have matched."""
        m = next(self._iter(text), False)
        if m:
            return m.group(0), True
        return None, m is False and not (self.wide and len(text) > self.cap)

    def findall(self, text: str, group: int = 0, limit: int = 50) -> list:
        if group > self.rx.groups:
            return []
        return [m.group(group) or "" for m in islice(self._iter(text), limit) if m]


@lru_cache(maxsize=20_000)
def go_regex(pattern: str, ignore_case: bool = False) -> Rx:
    return Rx(pattern, ignore_case)


# ── values ───────────────────────────────────────────────────────────────────

class Page(str):
    """Decoded response body that remembers the exact bytes, which hashes of icons and files need."""

    raw: bytes = b""

    @classmethod
    def of(cls, text: str, raw: bytes) -> "Page":
        page = cls(text)
        page.raw = raw
        return page


def bytes_of(v: Any) -> bytes:
    if isinstance(v, Page):
        if v.raw:
            return v.raw
        if "\ufffd" in v:
            raise DslError("the exact bytes of the page are not known")
    return text_of(v).encode()


@lru_cache(maxsize=64)
def murmur3_32(data: bytes, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit (public domain algorithm by Austin Appleby), unsigned."""
    mask = 0xFFFFFFFF

    def mix(k):
        k = k * 0xCC9E2D51 & mask
        return ((k << 15 | k >> 17) & mask) * 0x1B873593 & mask
    h, whole = seed & mask, len(data) & ~3
    for i in range(0, whole, 4):
        h ^= mix(int.from_bytes(data[i:i + 4], "little"))
        h = ((h << 13 | h >> 19) & mask) * 5 + 0xE6546B64 & mask
    if whole < len(data):
        h ^= mix(int.from_bytes(data[whole:], "little"))
    h ^= len(data)
    h = (h ^ h >> 16) * 0x85EBCA6B & mask
    h = (h ^ h >> 13) * 0xC2B2AE35 & mask
    return h ^ h >> 16


def mmh3(data: bytes) -> int:
    """Signed murmur3, the form favicon searches use."""
    h = murmur3_32(data)
    return h - (1 << 32) if h >> 31 else h


def text_of(v: Any) -> str:
    if isinstance(v, str):
        return v
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    if isinstance(v, (list, tuple)):
        return "[" + " ".join(text_of(x) for x in v) + "]"
    return str(v)


def _num(v: Any):
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return v
    if isinstance(v, str) and re.fullmatch(r"\s*[-+]?\d{1,18}(\.\d{1,18})?\s*", v):
        return float(v) if "." in v else int(v)
    raise DslError("not a number")


def _bool(v: Any) -> bool:
    if not isinstance(v, bool):
        raise DslError("not a boolean")
    return v


def _equal(a, b) -> bool:
    if isinstance(a, bool) or isinstance(b, bool) or (isinstance(a, str) and isinstance(b, str)):
        return text_of(a) == text_of(b)
    try:
        return _num(a) == _num(b)
    except DslError:
        return text_of(a) == text_of(b)


def _less(a, b) -> bool:
    try:
        return _num(a) < _num(b)
    except DslError:
        if isinstance(a, str) and isinstance(b, str):
            return a < b
        raise


def _bounded(s: str) -> str:
    if len(s) > MAX_TEXT:
        raise DslError("helper result is too long")
    return s


def _unicode(raw: bytes) -> str:
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise DslError("binary data is not supported") from None


_VERSION = re.compile(r"\s*v?(\d{1,9}(?:\.\d{1,9}){0,7})(?:-?([0-9A-Za-z~][\w.~-]{0,60}))?(?:\+[\w.~-]{0,60})?\s*")


def _version(text: Any) -> tuple:
    """(release numbers, pre-release key). Anything after the numbers is a pre-release, as in go-version."""
    m = _VERSION.fullmatch(text_of(text))
    if not m:
        raise DslError("not a version")
    nums = [int(n) for n in m.group(1).split(".")]
    while nums and not nums[-1]:
        nums.pop()
    return nums, [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in (m.group(2) or "").split(".") if p]


def compare_versions(version, *constraints) -> bool:
    """``compare_versions("1.2.3", ">= 1.0", "< 1.3")``: every constraint must hold.

    As in nuclei, ``5.0-beta1`` or a distribution's ``2.4.41-1ubuntu`` is never above or below a plain release:
    such a version says too little (patches are backported) to call it vulnerable."""
    have, rules = _version(version), [r for c in constraints for r in text_of(c).split(",")]
    for rule in rules:
        m = re.fullmatch(r"\s*(==|=|!=|<=|>=|<|>|)\s*([^<>=!\s]+)\s*", rule)
        if not m:
            raise DslError("bad version constraint")
        op, want = m.group(1), _version(m.group(2))
        if op in ("", "=", "==", "!="):
            ok = (have == want) != (op == "!=")
        elif have[1] and not (want[1] and have[0] == want[0]):
            ok = False
        else:
            a, b = ((nums, not pre, pre) for nums, pre in (have, want))     # 2.0-rc1 comes before 2.0
            ok = a < b if op == "<" else a <= b if op == "<=" else a > b if op == ">" else a >= b
        if not ok:
            return False
    return bool(rules)


def _rand(chars: str) -> Callable:
    def make(n=8, bad=""):
        pool = [c for c in chars if c not in text_of(bad)] or list(chars)
        return "".join(random.choices(pool, k=min(int(_num(n)), 4096)))
    return make


def _rand_base(n=8, charset=string.ascii_letters + string.digits):
    return _rand(text_of(charset) or string.ascii_letters)(n)


def _hash(name: str) -> Callable:
    return lambda s: hashlib.new(name, bytes_of(s), usedforsecurity=False).hexdigest()


def _hmac_hex(algorithm, data, key):
    if algorithm not in ("md5", "sha1", "sha256", "sha512"):
        raise DslError("unsupported hmac algorithm")
    return _hmac.new(text_of(key).encode(), text_of(data).encode(), algorithm).hexdigest()


def _matches(pattern, text) -> bool:
    found, complete = go_regex(text_of(pattern)).search(text_of(text))
    if found is None and not complete:
        raise DslError("page is too large for this regex")     # unknown must not become "!regex(...)" = true
    return found is not None


def _replace_regex(source, pattern, new):
    repl = re.sub(r"\$\{?(\d)\}?", r"\\g<\1>", text_of(new).replace("\\", "\\\\"))
    rx, source = go_regex(text_of(pattern)), text_of(source)
    if len(source) > rx.attempts:
        raise DslError("text is too long for this regex")
    try:
        return rx.rx.sub(repl, source)
    except (re.error, IndexError):
        raise DslError("bad replacement") from None


def _b64decode(s):
    s = re.sub(r"\s", "", text_of(s)).rstrip("=")
    try:
        return _unicode(base64.b64decode(s + "=" * (-len(s) % 4), validate=True))
    except ValueError as exc:
        raise DslError(str(exc)) from None


def _hex_decode(s):
    try:
        return _unicode(bytes.fromhex(text_of(s)))
    except ValueError as exc:
        raise DslError(str(exc)) from None


def _index(seq, i):
    try:
        return seq[int(_num(i))]
    except (IndexError, TypeError):
        raise DslError("index out of range") from None


def _join(sep, *items):
    flat = [y for x in items for y in (x if isinstance(x, (list, tuple)) else (x,))]
    return _bounded(text_of(sep).join(map(text_of, flat)))


def _repeat(s, n):
    s, n = text_of(s), int(_num(n))
    if n < 0 or len(s) * n > MAX_TEXT:
        raise DslError("helper result is too long")
    return s * n


def _texts(fn: Callable) -> Callable:
    return lambda *a: fn(*map(text_of, a))


def _has(one: Callable, fold: Callable) -> Callable:
    """``one(text, needle)`` over several needles. No needle is an error, not a match."""
    def check(text, *needles):
        if not needles:
            raise DslError("nothing to look for")
        return fold(one(text_of(text), text_of(n)) for n in needles)
    return check


# Names are looked up without underscores: templates use both to_lower and tolower.
FUNCTIONS: dict = {
    "contains": _has(lambda s, n: n in s, all), "containsall": _has(lambda s, n: n in s, all),
    "containsany": _has(lambda s, n: n in s, any),
    "startswith": _has(str.startswith, any), "endswith": _has(str.endswith, any),
    "linestartswith": _has(lambda s, n: any(ln.startswith(n) for ln in s.splitlines()), any),
    "lineendswith": _has(lambda s, n: any(ln.endswith(n) for ln in s.splitlines()), any),
    "equalsany": _has(lambda s, n: s == n, any),
    "regex": _matches,
    "regexall": lambda p, *t: bool(t) and all([_matches(p, x) for x in t]),
    "regexany": lambda p, *t: any([_matches(p, x) for x in t]),
    "len": lambda v: len(v) if isinstance(v, (list, tuple)) else len(getattr(v, "raw", b"") or text_of(v).encode()),
    "tolower": _texts(str.lower), "toupper": _texts(str.upper),
    "trim": _texts(lambda s, c=" ": s.strip(c)), "trimspace": _texts(str.strip),
    "trimleft": _texts(lambda s, c=" ": s.lstrip(c)), "trimright": _texts(lambda s, c=" ": s.rstrip(c)),
    "trimprefix": _texts(str.removeprefix), "trimsuffix": _texts(str.removesuffix),
    "replace": _texts(lambda s, a, b: _bounded(s.replace(a, b)) if len(s) <= MAX_TEXT else s.replace(a, b)),
    "replaceregex": _replace_regex, "reverse": _texts(lambda s: s[::-1]), "repeat": _repeat,
    "concat": lambda *a: _join("", *a), "join": _join, "index": _index,
    "split": lambda s, sep, n=-1: text_of(s).split(text_of(sep) or None, int(_num(n)) - 1 if _num(n) > 0 else -1),
    "substr": lambda s, a, b=None: text_of(s)[int(_num(a)):None if b is None else int(_num(b))],
    "base64": lambda s: base64.b64encode(bytes_of(s)).decode(), "base64decode": _b64decode,
    "base64py": lambda s: base64.encodebytes(bytes_of(s)).decode(), "mmh3": lambda s: str(mmh3(bytes_of(s))),
    "hexencode": _texts(lambda s: s.encode().hex()), "hexdecode": _hex_decode,
    "urlencode": _texts(lambda s: quote(s, safe="")), "urldecode": _texts(unquote_plus),
    "htmlescape": _texts(html.escape), "htmlunescape": _texts(html.unescape),
    "md5": _hash("md5"), "sha1": _hash("sha1"), "sha256": _hash("sha256"), "sha512": _hash("sha512"),
    "hmac": _hmac_hex, "compareversions": compare_versions,
    "randbase": _rand_base, "randstr": _rand_base,
    "randchar": lambda charset=string.ascii_letters: random.choice(text_of(charset) or "a"),
    "randint": lambda lo=0, hi=2_147_483_647: random.randint(*sorted((int(_num(lo)), int(_num(hi))))),
    "randtextalpha": _rand(string.ascii_letters), "randtextnumeric": _rand(string.digits),
    "randtextalphanumeric": _rand(string.ascii_letters + string.digits),
    "unixtime": lambda offset=0: int(time.time()) + int(_num(offset)),
    "tonumber": _num, "tostring": text_of,
    "dectohex": lambda n: format(int(_num(n)), "x"), "hextodec": _texts(lambda s: int(s, 16)),
}


# ── parser ───────────────────────────────────────────────────────────────────

_TOKEN = re.compile(r"""\s*(?:
    (?P<num>\d+(?:\.\d+)?)(?![\w.]) |
    (?P<str>"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*') |
    (?P<name>interactsh-url(?:_\d+)?|[A-Za-z_]\w*) |
    (?P<op>\|\||&&|==|!=|=~|!~|<=|>=|[-+*/%<>!(),]))""", re.X | re.S)
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "\\": "\\", '"': '"', "'": "'"}
_BINARY = {"||": 1, "&&": 2, "==": 3, "!=": 3, "<": 3, ">": 3, "<=": 3, ">=": 3, "=~": 3, "!~": 3, "in": 3,
           "+": 4, "-": 4, "*": 5, "/": 5, "%": 5}


def _add(a, b):
    if isinstance(a, str) or isinstance(b, str):
        return _bounded(text_of(a) + text_of(b))
    return _num(a) + _num(b)


def _divide(a, b):
    if not _num(b):
        raise DslError("division by zero")
    return _num(a) / _num(b)


def _member(a, b):
    if not isinstance(b, (list, tuple)):
        raise DslError("'in' needs a list")
    return any(_equal(a, x) for x in b)


_OPS: dict = {
    "==": _equal, "!=": lambda a, b: not _equal(a, b), "<": _less, ">": lambda a, b: _less(b, a),
    "<=": lambda a, b: not _less(b, a), ">=": lambda a, b: not _less(a, b), "in": _member,
    "=~": lambda a, b: _matches(b, a), "!~": lambda a, b: not _matches(b, a), "+": _add, "/": _divide,
    "-": lambda a, b: _num(a) - _num(b), "*": lambda a, b: _num(a) * _num(b),
    "%": lambda a, b: int(_num(a)) % (int(_num(b)) or 1),
}


class Expr:
    """A parsed expression: ``names`` and ``functions`` it uses, ``eval(env)`` its value."""

    def __init__(self, text: str):
        if len(text) > MAX_EXPR:
            raise DslError("expression is too long")
        self.text, self.names, self.functions = text, set(), set()
        self._tokens, pos = [], 0
        end = len(text.rstrip())
        while pos < end:
            m = _TOKEN.match(text, pos)
            if not m:
                raise DslError(f"cannot read expression at {text[pos:pos + 20]!r}")
            self._tokens.append((m.lastgroup, m.group(m.lastgroup)))
            pos = m.end()
        self._pos = 0
        try:
            self._fn = self._parse(0, 0)
        except RecursionError:
            raise DslError("expression is nested too deeply") from None
        if self._pos != len(self._tokens):
            raise DslError("unexpected text after expression")

    def eval(self, env: Mapping) -> Any:
        try:
            return self._fn(env)
        except DslError:
            raise
        except (TypeError, ValueError, OverflowError, RecursionError, MemoryError) as exc:
            raise DslError(f"{type(exc).__name__} in expression") from None

    def _peek(self) -> tuple:
        return self._tokens[self._pos] if self._pos < len(self._tokens) else ("end", "")

    def _next(self) -> tuple:
        self._pos += 1
        return self._tokens[self._pos - 1] if self._pos <= len(self._tokens) else ("end", "")

    def _take(self, op: str) -> bool:
        if self._peek() == ("op", op):
            self._pos += 1
            return True
        return False

    def _parse(self, power: int, depth: int) -> Callable:
        if depth > 60:
            raise DslError("expression is nested too deeply")
        left = self._operand(depth)
        while True:
            kind, op = self._peek()
            mine = _BINARY.get(op, 0) if kind == "op" or (kind, op) == ("name", "in") else 0
            if mine <= power:
                return left
            self._pos += 1
            left = self._binary(op, left, self._parse(mine, depth + 1))

    @staticmethod
    def _binary(op: str, a: Callable, b: Callable) -> Callable:
        if op == "&&":
            return lambda env: _bool(a(env)) and _bool(b(env))
        if op == "||":
            return lambda env: _bool(a(env)) or _bool(b(env))
        fn = _OPS[op]
        return lambda env: fn(a(env), b(env))

    def _list(self, depth: int) -> list:
        """Comma separated expressions up to the closing parenthesis."""
        items: list = []
        if self._take(")"):
            return items
        while True:
            items.append(self._parse(0, depth + 1))
            if self._take(")"):
                return items
            if not self._take(","):
                raise DslError("missing ) in expression")

    def _operand(self, depth: int) -> Callable:
        kind, tok = self._next()
        if kind == "num":
            value: Any = float(tok) if "." in tok else int(tok[:400])
            return lambda env: value
        if kind == "str":
            value = re.sub(r"\\(.)", lambda m: _ESCAPES.get(m.group(1), m.group(0)), tok[1:-1], flags=re.S)
            if "{{" not in value:
                return lambda env: value
            self._scan(value)
            return lambda env: render(value, env)
        if kind == "name":
            if self._take("("):
                fn, args = FUNCTIONS.get(tok.replace("_", "").lower()), self._list(depth)
                self.functions.add(tok)
                if fn is None:
                    raise DslError(f"helper {tok}() is not supported")
                return lambda env: fn(*(a(env) for a in args))
            if tok in ("true", "false"):
                return lambda env: tok == "true"
            self.names.add(tok)
            return lambda env: _lookup(env, tok)
        if (kind, tok) == ("op", "("):
            items = self._list(depth)
            if not items:
                raise DslError("empty parentheses in expression")
            return items[0] if len(items) == 1 else lambda env: tuple(f(env) for f in items)
        if (kind, tok) in (("op", "!"), ("op", "-")):
            inner = self._parse(5, depth + 1)
            return (lambda env: not _bool(inner(env))) if tok == "!" else (lambda env: -_num(inner(env)))
        raise DslError("incomplete expression" if kind == "end" else f"unexpected {tok!r} in expression")

    def _scan(self, text: str) -> None:
        for part in _split(text):
            if isinstance(part, Expr):
                self.names |= part.names
                self.functions |= part.functions


def _lookup(env: Mapping, name: str) -> Any:
    if name not in env:
        raise Unresolved(f"{name} has no value")
    return env[name]


@lru_cache(maxsize=20_000)
def compile_expr(text: str) -> Expr:
    return Expr(text)


# ── {{ }} ────────────────────────────────────────────────────────────────────

_MARK_END = re.compile(r"""(?:"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|[^"'}]|\}(?!\}))*?\}\}""", re.S)


@lru_cache(maxsize=20_000)
def _split(text: str) -> tuple:
    """Literal strings and :class:`Expr`. A ``{{...}}`` that is no expression over names or helpers
    (``{{7*7}}``, ``{{config.items()}}``: template-injection payloads) stays literal text."""
    out, pos = [], 0
    while True:
        start = text.find("{{", pos)
        if start < 0:
            out.append(text[pos:])
            return tuple(p for p in out if p != "")
        if len(text) > MAX_TEXT:
            raise DslError("text with expressions is too long")
        m = _MARK_END.match(text, start + 2)
        expr = None
        if m:
            try:
                expr = compile_expr(text[start + 2:m.end() - 2])
            except DslError as exc:
                if "helper" in str(exc):           # a helper we lack: refuse instead of sending its name
                    raise
        if expr is None or not (expr.names or expr.functions):
            out.append(text[pos:start + 2])
            pos = start + 2
            continue
        out += [text[pos:start], expr]
        pos = m.end()


def parts_of(text: str) -> list:
    """Expressions inside ``text``; raises :class:`DslError` for an unsupported helper."""
    return [p for p in _split(text) if isinstance(p, Expr)]


def render(text: str, env: Mapping) -> str:
    """``text`` with every ``{{expression}}`` replaced. Raises :class:`Unresolved` for a missing value."""
    if "{{" not in text:
        return text
    return "".join(p if isinstance(p, str) else text_of(p.eval(env)) for p in _split(text))
