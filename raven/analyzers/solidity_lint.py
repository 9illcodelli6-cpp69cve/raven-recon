"""Static review helper for Solidity source that is in scope of an audit or bounty program.

The module reads source text only. It never compiles, never talks to a chain, never
builds a transaction and never produces exploit input. Its single job is to point a
human auditor at lines worth reading: every result is a *review candidate* with a
reason, the detector that produced it and that detector's known false-positive modes.

How it works
------------
1. ``lex_solidity`` is a small real lexer: comments, string / ``hex`` / ``unicode``
   literals, numbers (with unit suffixes marked), identifiers and punctuation. One
   pass also matches brackets, so later stages never recurse on nesting depth.
   ``assembly { ... }`` blocks are recorded as opaque regions with a light scan for
   the Yul builtins an auditor wants listed.
2. ``parse_solidity`` builds a shallow structure on top of bracket matching: pragmas,
   imports, contracts / interfaces / libraries / abstract contracts with inheritance
   lists, state variables, functions (parameters, visibility, mutability, modifiers,
   body token range), modifiers, events, constructors, receive / fallback,
   ``using for`` and ``unchecked`` blocks.
3. ``lint_solidity`` walks every function body once, collects facts (calls, writes,
   comparisons, loops ...) and runs the detectors listed in :data:`DETECTORS`.
4. ``summarize_contracts`` returns the external surface table per contract, which is
   where a manual audit starts; ``lint_many`` runs the above over several files.

Limits (read before trusting a result)
--------------------------------------
* There is no type checker, no import resolution and no data-flow analysis. Receiver
  types are guessed from declarations visible in the same file and from naming.
  Inheritance, internal calls and modifiers are only followed inside one file.
* Ordering is textual: "call before write" means the call token comes first in the
  source, not on every execution path. Branches, early returns and loops are ignored.
* Access control and reentrancy guards are recognised by *name* (``onlyOwner``,
  ``nonReentrant`` ...) or by a ``msg.sender`` comparison. A guard with an unusual
  name is missed, and a modifier with a reassuring name is trusted without proof.
* Assembly blocks are opaque: apart from ``selfdestruct`` and ``callvalue`` nothing
  inside them counts as a call or a write for the other detectors. They are
  inventoried so that a human reads them.
* Internal-call propagation is bounded (a few rounds, overloads merged by name), and
  very large inheritance graphs fall back to direct bases (recorded in ``notes``).
* The lexer is tolerant, not validating: malformed source yields a best-effort result
  plus ``notes``. A number written ``.5`` lexes as ``.`` followed by ``5``.
* Input longer than ``MAX_INPUT_CHARS`` is truncated (``stats["truncated"]``).
* Evidence is rebuilt from tokens, so comments never appear in it; long string and
  hex literals are redacted. File names are echoed as given by the caller.
* Per-detector caps apply; when a cap is hit one extra signal says so.
* Severity never exceeds ``medium``: pattern matching alone cannot establish impact.
  Every signal has to be confirmed by reading the code before it becomes a finding.
"""
from __future__ import annotations

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import accumulate, repeat
from operator import itemgetter
from typing import Any

from raven.analyzers.base import MAX_EVIDENCE_CHARS, MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "DETECTORS",
    "DetectorDoc",
    "SolAssemblyBlock",
    "SolContract",
    "SolEvent",
    "SolFile",
    "SolFunction",
    "SolImport",
    "SolLex",
    "SolModifier",
    "SolParam",
    "SolPragma",
    "SolStateVar",
    "SolToken",
    "SolUncheckedBlock",
    "SolUsingFor",
    "lex_solidity",
    "lint_many",
    "lint_solidity",
    "parse_solidity",
    "summarize_contracts",
]

_ANALYZER = "solidity_lint"

_PAD = 8                      # sentinel tokens appended so look-ahead never needs a bounds check
_MAX_CHAIN = 48               # longest member/index chain followed backwards
_MAX_PARAMS = 128
_MAX_BASES = 32               # in-file bases followed per contract
_FAMILY_BUDGET = 60_000       # total inheritance expansion per file
_MAX_HEADER_TOKENS = 512
_EVIDENCE_TOKENS = 40
_PER_KIND_CAP = 120
_PROPAGATE_ROUNDS = 8
_MAX_FILES = 500
_MAX_TOTAL_CHARS = 8 * MAX_INPUT_CHARS
_MAX_NOTES = 50

# --------------------------------------------------------------------------
# Lexer
# --------------------------------------------------------------------------
_WS_CHARS = " \t\r\n\f\v"
_STRING_PAT = r"\"(?:[^\"\\\n]|\\[^\n])*\"?|'(?:[^'\\\n]|\\[^\n])*'?"
# Strings are matched (and left alone) so that comment markers inside them are not comments.
_COMMENT_RE = re.compile(r"(?:" + _STRING_PAT + r")|(//[^\n]*|/\*[\s\S]*?(?:\*/|\Z))")
# One token with its leading whitespace. Every alternative starts with a different
# character class and no quantifier is nested, so matching is linear.
_PART_RE = re.compile(
    r"[ \t\r\n\f\v]*(?:" + _STRING_PAT
    + r"|0[xX][0-9a-fA-F_]+|[0-9][0-9_]*(?:\.[0-9][0-9_]*)?(?:[eE][+-]?[0-9]+)?"
    r"|[A-Za-z_$][A-Za-z0-9_$]*"
    r"|>>>=|>>=|<<=|>>>|\*\*|=>|:=|->|==|!=|<=|>=|&&|\|\||\+\+|--|\+=|-=|\*=|/=|%=|\|=|&=|\^=|<<|>>"
    r"|[-+*/%&|^~!<>=?:;,.(){}\[\]]"
    r"|[^ \t\r\n\f\v]"
    r"|\Z)"        # lets trailing whitespace match once instead of backtracking from every offset
)
_FIRST_KIND = {ch: "i" for ch in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$"}
_FIRST_KIND.update({ch: "n" for ch in "0123456789"})
_FIRST_KIND.update({ch: "p" for ch in "-+*/%&|^~!<>=?:;,.(){}[]"})
_FIRST_KIND.update({'"': "s", "'": "s"})

_OPENERS = {"(": ")", "[": "]", "{": "}"}
_CLOSERS = {")": "(", "]": "[", "}": "{"}
_BRACKETS = frozenset("()[]{}")

_UNITS = frozenset((
    "wei", "gwei", "szabo", "finney", "ether", "seconds", "minutes", "hours", "days", "weeks", "years",
))
_KEYWORDS = frozenset((
    "abstract", "anonymous", "as", "assembly", "break", "calldata", "catch", "constant", "constructor",
    "continue", "contract", "delete", "do", "else", "emit", "enum", "error", "event", "external",
    "fallback", "for", "function", "if", "immutable", "import", "indexed", "interface", "internal", "is",
    "library", "mapping", "memory", "modifier", "new", "override", "payable", "pragma", "private",
    "public", "pure", "receive", "return", "returns", "revert", "storage", "struct", "throw", "transient",
    "try", "type", "unchecked", "using", "view", "virtual", "while",
))
_LEX_SPECIAL = _UNITS | frozenset(("hex", "unicode", "assembly", "unchecked"))
_KIND_NAMES = {"i": "identifier", "n": "number", "s": "string", "p": "punct", "x": "unknown", "u": "unit"}

# Yul builtins worth listing in the assembly inventory.
_YUL_NOTABLE = frozenset((
    "call", "callcode", "delegatecall", "staticcall", "create", "create2", "selfdestruct", "sstore",
    "sload", "tstore", "tload", "extcodesize", "extcodecopy", "extcodehash", "returndatacopy",
    "returndatasize", "calldatacopy", "calldataload", "callvalue", "caller", "origin", "revert",
    "return", "log0", "log1", "log2", "log3", "log4", "mstore", "mload", "keccak256",
))

_SECRET_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-+/=.:~%@"
_SECRETISH_RE = re.compile(r"[A-Za-z0-9_\-+/=.:~%@]{20,}")
_MASK_WINDOW = 600
_URL_USERINFO_RE = re.compile(r"(://)[^/@\s]{1,256}@")


def _mask_literal(text: str) -> str:
    """Redact long unbroken runs inside a literal (keys and tokens have no spaces)."""
    return _SECRETISH_RE.sub(lambda m: redact(m.group(0)), text)


def _mask_token(text: str) -> str:
    """Bounded :func:`_mask_literal` for one token of arbitrary size."""
    if len(text) > _MASK_WINDOW:
        # Cut inside a run would leave an unredacted fragment: drop the partial run.
        text = text[:_MASK_WINDOW].rstrip(_SECRET_CHARS) + "..."
    return _mask_literal(text)


def _short(text: str, limit: int = 120) -> str:
    """Length bound for identifier text (already printable ASCII from the lexer)."""
    return text if len(text) <= limit else clip(text, limit)


@dataclass(frozen=True)
class SolToken:
    """One lexed token. ``kind`` is identifier, keyword, number, unit, string, hex_string,
    unicode_string, punct or unknown."""

    kind: str
    text: str
    line: int
    col: int
    offset: int

    def to_dict(self) -> dict:
        return {"kind": self.kind, "text": clip(_mask_token(self.text), 120), "line": self.line,
                "col": self.col, "offset": self.offset}


@dataclass
class SolLex:
    """Token stream as parallel lists, with bracket matching already resolved.

    ``match[i]`` is the index of the partner bracket or ``-1``. The lists carry a few
    sentinel entries after ``count`` so neighbours can be read without range checks.
    ``code`` is the source with comments blanked out (same length as ``text``).
    """

    text: str = field(repr=False)
    code: str = field(repr=False)
    texts: list = field(repr=False)
    kinds: list = field(repr=False)
    ends: list = field(repr=False)
    match: list = field(repr=False)
    count: int = 0
    comments: int = 0
    unbalanced: int = 0
    truncated: bool = False
    asm_end: dict = field(default_factory=dict, repr=False)      # "assembly" token -> closing brace
    unchecked_at: list = field(default_factory=list, repr=False)  # "unchecked" tokens that open a block
    _bidx: list = field(default_factory=list, repr=False)
    _bparent: list = field(default_factory=list, repr=False)
    _line_starts: list = field(default_factory=list, repr=False)

    def start(self, index: int) -> int:
        """Character offset of token ``index``."""
        return self.ends[index] - len(self.texts[index])

    def enclosing(self, index: int) -> int:
        """Index of the innermost opening bracket around token ``index`` or -1."""
        k = bisect_left(self._bidx, index) - 1
        if k < 0:
            return -1
        b = self._bidx[k]
        return b if self.texts[b] in _OPENERS else self._bparent[k]

    def line_col(self, index: int) -> tuple:
        """1-based (line, column) of token ``index``."""
        if not self._line_starts:
            self._line_starts = [0] + [m.end() for m in re.finditer("\n", self.text)]
        if not 0 <= index < self.count:
            index = max(min(index, self.count - 1), 0)
        offset = self.start(index) if self.count else 0
        line = bisect_right(self._line_starts, offset)
        return line, offset - self._line_starts[line - 1] + 1

    def token(self, index: int) -> SolToken:
        if not 0 <= index < self.count:
            raise IndexError("token index out of range")
        text = self.texts[index]
        kind = _KIND_NAMES.get(self.kinds[index], "unknown")
        if kind == "identifier" and text in _KEYWORDS:
            kind = "keyword"
        elif kind == "string":
            if text.startswith("hex"):
                kind = "hex_string"
            elif text.startswith("unicode"):
                kind = "unicode_string"
        line, col = self.line_col(index)
        return SolToken(kind, text, line, col, self.start(index))

    def tokens(self) -> list:
        return [self.token(i) for i in range(self.count)]

    def excerpt(self, first: int, last: int, limit: int = _EVIDENCE_TOKENS) -> str:
        """Compact source text for tokens ``first..last`` with comments dropped and
        secret-looking literals redacted."""
        first = max(first, 0)
        last = min(last, self.count - 1, first + max(limit, 1) - 1)
        texts, kinds, ends = self.texts, self.kinds, self.ends
        parts: list = []
        prev_end = -1
        plain = True
        for k in range(first, last + 1):
            text = texts[k]
            kind = kinds[k]
            if prev_end >= 0 and ends[k] - len(text) > prev_end:
                parts.append(" ")
            prev_end = ends[k]
            if kind == "s":
                text = _mask_token(text)
                plain = False
            elif kind == "x":
                plain = False
            elif kind == "n" and len(text) >= 66:
                text = redact(text[:_MASK_WINDOW], 6)
                plain = False
            parts.append(text)
        out = "".join(parts)
        if plain and len(out) <= MAX_EVIDENCE_CHARS:
            return out                # identifiers, numbers and punctuation need no cleaning
        return clip(out)

    def to_dict(self) -> dict:
        return {"tokens": self.count, "comments": self.comments, "unbalanced_brackets": self.unbalanced,
                "truncated": self.truncated, "assembly_blocks": len(self.asm_end)}


def lex_solidity(source: Any) -> SolLex:
    """Tokenise Solidity source. Never raises on malformed text: unknown characters
    become ``unknown`` tokens and unterminated literals end at the line break."""
    if not isinstance(source, (str, bytes, bytearray)):
        raise TypeError("source must be str or bytes")
    truncated = len(source) > MAX_INPUT_CHARS
    text = bound(source)
    # Pass 1: blank out comments (same length, so offsets keep their meaning).
    pieces: list = []
    pos = 0
    comments = 0
    for m in _COMMENT_RE.finditer(text):
        if m.lastindex:
            a, b = m.span()
            pieces.append(text[pos:a])
            pieces.append(" " * (b - a))
            pos = b
            comments += 1
    if comments:
        pieces.append(text[pos:])
        code = "".join(pieces)
    else:
        code = text
    del pieces
    # Pass 2: tokens. Work stays inside the regex engine and C-level maps.
    parts = _PART_RE.findall(code)
    while parts and not parts[-1].strip(_WS_CHARS):
        parts.pop()
    ends = list(accumulate(map(len, parts)))
    texts = list(map(str.lstrip, parts, repeat(_WS_CHARS)))
    del parts
    first = defaultdict(lambda: "x", _FIRST_KIND)
    kinds = list(map(first.__getitem__, map(itemgetter(0), texts)))
    special = [k for k, t in enumerate(texts) if t in _LEX_SPECIAL]
    merged = [k for k in special if texts[k] in ("hex", "unicode") and k + 1 < len(texts)
              and kinds[k + 1] == "s" and ends[k] == ends[k + 1] - len(texts[k + 1])]
    if merged:
        # ``hex"..."`` and ``unicode"..."`` are one literal: fold the prefix into the string.
        drop = set(merged)
        for k in merged:
            texts[k + 1] = texts[k] + texts[k + 1]
        texts = [t for k, t in enumerate(texts) if k not in drop]
        kinds = [t for k, t in enumerate(kinds) if k not in drop]
        ends = [t for k, t in enumerate(ends) if k not in drop]
        special = [k for k, t in enumerate(texts) if t in _LEX_SPECIAL]
    count = len(texts)
    for k in special:
        if texts[k] in _UNITS and k and kinds[k - 1] == "n":
            kinds[k] = "u"
    # Pass 3: bracket matching over bracket tokens only.
    bidx = [k for k, t in enumerate(texts) if t in _BRACKETS]
    bparent = [-1] * len(bidx)
    match = [-1] * count
    stack: list = []
    pstack: list = []
    open_count = {"(": 0, "[": 0, "{": 0}
    cur = -1
    unbalanced = 0
    openers = _OPENERS
    closers = _CLOSERS
    for bi, idx in enumerate(bidx):
        t = texts[idx]
        if t in openers:
            bparent[bi] = cur
            stack.append(idx)
            pstack.append(cur)
            open_count[t] += 1
            cur = idx
            continue
        want = closers[t]
        if open_count[want]:
            # Pop to the nearest opener of the same type; skipped openers stay unmatched.
            while True:
                o = stack.pop()
                cur = pstack.pop()
                ot = texts[o]
                open_count[ot] -= 1
                if ot == want:
                    break
                unbalanced += 1
            match[o] = idx
            match[idx] = o
        else:
            unbalanced += 1
        bparent[bi] = cur
    unbalanced += len(stack)
    texts.extend([""] * _PAD)
    kinds.extend(["e"] * _PAD)
    ends.extend([len(text)] * _PAD)
    match.extend([-1] * _PAD)
    lex = SolLex(text=text, code=code, texts=texts, kinds=kinds, ends=ends, match=match,
                 count=count, comments=comments, unbalanced=unbalanced, truncated=truncated,
                 _bidx=bidx, _bparent=bparent)
    last_end = -1
    for k in special:
        t = texts[k]
        if t == "unchecked":
            if kinds[k] == "i" and texts[k + 1] == "{" and match[k + 1] > k:
                lex.unchecked_at.append(k)
            continue
        if t != "assembly" or k <= last_end:
            continue
        j = k + 1
        if kinds[j] == "s":
            j += 1
        if texts[j] == "(" and match[j] > j:
            j = match[j] + 1
        if texts[j] == "{" and match[j] > j:
            lex.asm_end[k] = match[j]
            last_end = match[j]
    return lex


# --------------------------------------------------------------------------
# Structure
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class SolPragma:
    name: str
    value: str
    line: int
    token: int = 0

    def to_dict(self) -> dict:
        return {"name": self.name, "value": self.value, "line": self.line}


@dataclass(frozen=True)
class SolImport:
    path: str
    symbols: tuple = ()
    alias: str = ""
    line: int = 0

    def to_dict(self) -> dict:
        return {"path": self.path, "symbols": list(self.symbols), "alias": self.alias, "line": self.line}


@dataclass(frozen=True)
class SolParam:
    type: str
    name: str = ""
    location: str = ""
    indexed: bool = False

    def to_dict(self) -> dict:
        return {"type": self.type, "name": self.name, "location": self.location, "indexed": self.indexed}


@dataclass(frozen=True)
class SolStateVar:
    name: str
    type: str
    visibility: str = "internal"
    mutability: str = ""          # "", constant, immutable, transient
    has_initializer: bool = False
    line: int = 0
    col: int = 0
    token: int = -1

    def to_dict(self) -> dict:
        return {"name": self.name, "type": self.type, "visibility": self.visibility,
                "mutability": self.mutability, "has_initializer": self.has_initializer,
                "line": self.line, "col": self.col}


@dataclass(frozen=True)
class SolFunction:
    name: str
    kind: str = "function"        # function, constructor, receive, fallback
    params: tuple = ()
    returns: tuple = ()
    visibility: str = "public"
    visibility_explicit: bool = True
    mutability: str = ""          # "", view, pure, payable
    modifiers: tuple = ()
    is_virtual: bool = False
    is_override: bool = False
    has_body: bool = False
    header_start: int = -1        # token index of the first header token
    body_start: int = -1          # token index of "{"
    body_end: int = -1            # token index of "}"
    line: int = 0
    col: int = 0
    end_line: int = 0
    contract: str = ""

    @property
    def signature(self) -> str:
        """Name plus parameter types as written (not canonicalised)."""
        return self.name + "(" + ",".join(p.type for p in self.params) + ")"

    def to_dict(self) -> dict:
        return {
            "name": self.name, "kind": self.kind, "signature": clip(self.signature, 240),
            "params": [p.to_dict() for p in self.params],
            "returns": [p.to_dict() for p in self.returns],
            "visibility": self.visibility, "visibility_explicit": self.visibility_explicit,
            "mutability": self.mutability or "nonpayable", "modifiers": list(self.modifiers),
            "virtual": self.is_virtual, "override": self.is_override, "has_body": self.has_body,
            "body_tokens": [self.body_start, self.body_end], "line": self.line, "col": self.col,
            "end_line": self.end_line, "contract": self.contract,
        }


@dataclass(frozen=True)
class SolModifier:
    name: str
    params: tuple = ()
    has_body: bool = False
    body_start: int = -1
    body_end: int = -1
    is_virtual: bool = False
    line: int = 0

    def to_dict(self) -> dict:
        return {"name": self.name, "params": [p.to_dict() for p in self.params],
                "has_body": self.has_body, "body_tokens": [self.body_start, self.body_end],
                "virtual": self.is_virtual, "line": self.line}


@dataclass(frozen=True)
class SolEvent:
    name: str
    params: tuple = ()
    anonymous: bool = False
    line: int = 0

    def to_dict(self) -> dict:
        return {"name": self.name, "params": [p.to_dict() for p in self.params],
                "anonymous": self.anonymous, "line": self.line}


@dataclass(frozen=True)
class SolUsingFor:
    library: str
    target: str
    is_global: bool = False
    line: int = 0

    def to_dict(self) -> dict:
        return {"library": self.library, "target": self.target, "global": self.is_global, "line": self.line}


@dataclass(frozen=True)
class SolUncheckedBlock:
    start: int
    end: int
    line: int
    contract: str = ""
    function: str = ""

    def to_dict(self) -> dict:
        return {"tokens": [self.start, self.end], "line": self.line, "contract": self.contract,
                "function": self.function}


@dataclass(frozen=True)
class SolAssemblyBlock:
    start: int                    # token index of "assembly"
    end: int                      # token index of the closing brace
    line: int
    flags: tuple = ()             # e.g. ("memory-safe",)
    opcodes: tuple = ()           # notable Yul builtins used, sorted
    contract: str = ""
    function: str = ""

    def to_dict(self) -> dict:
        return {"tokens": [self.start, self.end], "line": self.line, "flags": list(self.flags),
                "opcodes": list(self.opcodes), "contract": self.contract, "function": self.function}


@dataclass
class SolContract:
    name: str
    kind: str = "contract"        # contract, abstract contract, interface, library
    bases: tuple = ()
    state_vars: list = field(default_factory=list)
    functions: list = field(default_factory=list)
    modifiers: list = field(default_factory=list)
    events: list = field(default_factory=list)
    errors: list = field(default_factory=list)
    structs: list = field(default_factory=list)
    enums: list = field(default_factory=list)
    using_for: list = field(default_factory=list)
    line: int = 0
    body_start: int = -1
    body_end: int = -1

    def to_dict(self) -> dict:
        return {
            "name": self.name, "kind": self.kind, "bases": list(self.bases), "line": self.line,
            "state_vars": [v.to_dict() for v in self.state_vars],
            "functions": [f.to_dict() for f in self.functions],
            "modifiers": [m.to_dict() for m in self.modifiers],
            "events": [e.to_dict() for e in self.events],
            "errors": list(self.errors), "structs": list(self.structs), "enums": list(self.enums),
            "using_for": [u.to_dict() for u in self.using_for],
            "body_tokens": [self.body_start, self.body_end],
        }


@dataclass
class SolFile:
    """Shallow structure of one Solidity source file."""

    filename: str = ""
    pragmas: list = field(default_factory=list)
    imports: list = field(default_factory=list)
    contracts: list = field(default_factory=list)
    free_functions: list = field(default_factory=list)
    using_for: list = field(default_factory=list)
    type_names: list = field(default_factory=list)       # file-level structs / enums / value types
    assembly_blocks: list = field(default_factory=list)
    unchecked_blocks: list = field(default_factory=list)
    notes: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)
    _lex: Any = field(default=None, repr=False, compare=False)
    _analysis: Any = field(default=None, repr=False, compare=False)

    @property
    def solidity_pragma(self) -> str:
        for pragma in self.pragmas:
            if pragma.name == "solidity":
                return pragma.value
        return ""

    def contract(self, name: str) -> SolContract | None:
        for item in self.contracts:
            if item.name == name:
                return item
        return None

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "pragmas": [p.to_dict() for p in self.pragmas],
            "imports": [i.to_dict() for i in self.imports],
            "contracts": [c.to_dict() for c in self.contracts],
            "free_functions": [f.to_dict() for f in self.free_functions],
            "using_for": [u.to_dict() for u in self.using_for],
            "type_names": list(self.type_names),
            "assembly_blocks": [a.to_dict() for a in self.assembly_blocks],
            "unchecked_blocks": [u.to_dict() for u in self.unchecked_blocks],
            "notes": list(self.notes),
            "stats": dict(self.stats),
        }


_VISIBILITY = frozenset(("public", "external", "internal", "private"))
_MUTABILITY = frozenset(("pure", "view", "payable", "constant"))
_VAR_ATTRS = frozenset(("public", "private", "internal", "constant", "immutable", "transient", "override"))
_PARAM_WORDS = frozenset(("memory", "storage", "calldata", "indexed", "payable"))
_CONTRACT_WORDS = frozenset(("contract", "interface", "library"))


def _note(notes: list, text: str) -> None:
    if len(notes) < _MAX_NOTES:
        notes.append(text)


def _one_param(lex: SolLex, a: int, b: int) -> SolParam:
    texts, kinds = lex.texts, lex.kinds
    name = ""
    location = ""
    indexed = False
    end = b
    last = texts[b]
    if kinds[b] == "i" and last not in _PARAM_WORDS and b > a and texts[b - 1] != ".":
        name = last
        end = b - 1
    while end >= a and texts[end] in ("memory", "storage", "calldata", "indexed"):
        if texts[end] == "indexed":
            indexed = True
        else:
            location = texts[end]
        end -= 1
    return SolParam(type=lex.excerpt(a, end, 24) if end >= a else "", name=_short(name, 80),
                    location=location, indexed=indexed)


def _parse_params(lex: SolLex, o: int, c: int) -> tuple:
    """Parameters between the brackets at token indexes ``o`` and ``c``."""
    texts, match = lex.texts, lex.match
    out: list = []
    a = o + 1
    j = a
    while j <= c and len(out) < _MAX_PARAMS:
        t = texts[j]
        if j == c or t == ",":
            if j > a:
                out.append(_one_param(lex, a, j - 1))
            a = j + 1
        elif t in _OPENERS and j < match[j] < c:
            j = match[j]
        j += 1
    return tuple(out)


def _statement_end(lex: SolLex, i: int, limit: int) -> tuple:
    """Scan a declaration from ``i``: returns ``(end, eq)`` where ``end`` is the index
    of the terminating ``;`` (or ``limit``) and ``eq`` the first top-level ``=`` or -1."""
    texts, match = lex.texts, lex.match
    eq = -1
    while i < limit:
        t = texts[i]
        if t == ";":
            return i, eq
        if t == "=" and eq < 0:
            eq = i
        elif t in _OPENERS:
            m = match[i]
            if i < m < limit:
                i = m
        i += 1
    return limit, eq


def _dotted_names(lex: SolLex, a: int, b: int) -> list:
    """Comma-separated dotted names in tokens ``a..b`` with bracketed arguments skipped."""
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    names: list = []
    cur: list = []
    j = a
    while j <= b and len(names) < 64:
        t = texts[j]
        if kinds[j] == "i":
            cur.append(t)
        elif t == ".":
            pass
        elif t in _OPENERS and j < match[j] <= b:
            j = match[j]
        elif t == ",":
            if cur:
                names.append(_short(".".join(cur)))
            cur = []
        j += 1
    if cur:
        names.append(_short(".".join(cur)))
    return names


def _parse_using(lex: SolLex, i: int, limit: int) -> tuple:
    texts, kinds = lex.texts, lex.kinds
    end, _ = _statement_end(lex, i, limit)
    j = i + 1
    while j < end and texts[j] != "for":
        j += 1
    library = lex.excerpt(i + 1, j - 1, 16) if j > i + 1 else ""
    is_global = end > j and texts[end - 1] == "global" and kinds[end - 1] == "i"
    target_end = end - 2 if is_global else end - 1
    target = lex.excerpt(j + 1, target_end, 16) if target_end > j else ""
    return SolUsingFor(library=library, target=target, is_global=is_global, line=lex.line_col(i)[0]), end + 1


def _parse_function(lex: SolLex, i: int, limit: int, contract: SolContract | None, notes: list) -> tuple:
    """Parse a function-like member at ``i``. Returns ``(function or None, next index)``;
    ``None`` with ``next == i`` means "not a function, treat as a declaration"."""
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    word = texts[i]
    if word == "function":
        if kinds[i + 1] == "i" and texts[i + 2] == "(":
            name, kind, p = texts[i + 1], "function", i + 2
        elif texts[i + 1] == "(":
            name, kind, p = "", "fallback", i + 1
        else:
            _note(notes, "function keyword without a parameter list at line %d" % lex.line_col(i)[0])
            return None, i + 1
    else:
        name, kind, p = word, word, i + 1
    pe = match[p]
    if not p < pe < limit:
        _note(notes, "unterminated parameter list at line %d" % lex.line_col(i)[0])
        return None, i + 1
    params = _parse_params(lex, p, pe)
    visibility = ""
    mutability = ""
    mods: list = []
    returns: tuple = ()
    is_virtual = False
    is_override = False
    j = pe + 1
    steps = 0
    while j < limit and steps < _MAX_HEADER_TOKENS:
        steps += 1
        t = texts[j]
        if t == "{" or t == ";":
            break
        if kinds[j] != "i":
            if t in _OPENERS and j < match[j] < limit:
                j = match[j] + 1
                continue
            break
        if t in _VISIBILITY:
            visibility = t
        elif t in _MUTABILITY:
            mutability = "view" if t == "constant" else t
        elif t == "virtual":
            is_virtual = True
        elif t == "override":
            is_override = True
            if texts[j + 1] == "(" and j + 1 < match[j + 1] < limit:
                j = match[j + 1]
        elif t == "returns":
            if texts[j + 1] == "(" and j + 1 < match[j + 1] < limit:
                returns = _parse_params(lex, j + 1, match[j + 1])
                j = match[j + 1]
        else:
            parts = [t]
            while texts[j + 1] == "." and kinds[j + 2] == "i" and len(parts) < 8:
                parts.append(texts[j + 2])
                j += 2
            if len(mods) < 32:
                mods.append(_short(".".join(parts)))
            if texts[j + 1] == "(" and j + 1 < match[j + 1] < limit:
                j = match[j + 1]
        j += 1
    term = texts[j] if j < limit else ""
    has_body = False
    body_start = body_end = -1
    if term == "{":
        has_body = True
        body_start = j
        body_end = match[j]
        if not j < body_end <= limit:
            _note(notes, "unterminated function body at line %d" % lex.line_col(i)[0])
            body_end = limit
        nxt = body_end + 1
    elif term == ";":
        if kind == "fallback" and not name and mods:
            return None, i            # ``function (...) external name;`` is a function-typed variable
        nxt = j + 1
    else:
        if kind == "fallback" and not name:
            return None, i
        _note(notes, "function header without body or terminator at line %d" % lex.line_col(i)[0])
        nxt = _statement_end(lex, j, limit)[0] + 1
    ckind = contract.kind if contract is not None else ""
    if kind == "function" and contract is not None and name == contract.name and ckind != "interface":
        kind = "constructor"          # pre-0.5 constructor syntax
    explicit = bool(visibility)
    if not visibility:
        if contract is None:
            visibility = "internal"
        elif ckind == "interface" or kind in ("receive", "fallback"):
            visibility = "external"
        else:
            visibility = "public"
    line, col = lex.line_col(i)
    end_tok = body_end if has_body else j
    fn = SolFunction(
        name=_short(name), kind=kind, params=params, returns=returns, visibility=visibility,
        visibility_explicit=explicit, mutability=mutability, modifiers=tuple(mods),
        is_virtual=is_virtual, is_override=is_override, has_body=has_body, header_start=i,
        body_start=body_start, body_end=body_end, line=line, col=col,
        end_line=lex.line_col(min(end_tok, lex.count - 1))[0],
        contract=contract.name if contract is not None else "",
    )
    return fn, nxt


def _parse_state_var(lex: SolLex, i: int, limit: int, notes: list) -> tuple:
    texts, kinds = lex.texts, lex.kinds
    end, eq = _statement_end(lex, i, limit)
    stop = eq if eq >= 0 else end
    name_idx = -1
    k = stop - 1
    while k > i:
        if kinds[k] == "i" and texts[k] not in _VAR_ATTRS and texts[k] not in _PARAM_WORDS:
            name_idx = k
            break
        if kinds[k] != "i":
            break
        k -= 1
    if name_idx < 0:
        if stop > i:
            _note(notes, "unrecognised declaration at line %d" % lex.line_col(i)[0])
        return None, end + 1
    visibility = "internal"
    mutability = ""
    type_end = name_idx - 1
    k = i
    while k < name_idx:
        t = texts[k]
        if t in _OPENERS and k < lex.match[k] < name_idx:
            k = lex.match[k] + 1
            continue
        if kinds[k] == "i" and t in _VAR_ATTRS:
            type_end = min(type_end, k - 1)
            if t in ("public", "private", "internal"):
                visibility = t
            elif t != "override":
                mutability = t
        k += 1
    line, col = lex.line_col(name_idx)
    var = SolStateVar(name=_short(texts[name_idx]), type=lex.excerpt(i, type_end, 24) if type_end >= i else "",
                      visibility=visibility, mutability=mutability, has_initializer=eq >= 0,
                      line=line, col=col, token=name_idx)
    return var, end + 1


def _parse_contract(lex: SolLex, i: int, notes: list) -> tuple:
    texts, kinds, match, n = lex.texts, lex.kinds, lex.match, lex.count
    start = i
    kind = texts[i]
    if kind == "abstract":
        kind = "abstract contract"
        i += 1
    name = texts[i + 1] if kinds[i + 1] == "i" else ""
    j = i + 2 if name else i + 1
    steps = 0
    base_start = -1
    if texts[j] == "is":
        base_start = j + 1
    while j < n and texts[j] != "{" and texts[j] != ";" and steps < _MAX_HEADER_TOKENS:
        if texts[j] in _OPENERS and match[j] > j:
            j = match[j]
        j += 1
        steps += 1
    contract = SolContract(name=_short(name), kind=kind, line=lex.line_col(start)[0])
    if base_start > 0:
        contract.bases = tuple(_dotted_names(lex, base_start, j - 1))
    if texts[j] != "{":
        _note(notes, "contract header without a body at line %d" % contract.line)
        return None, j + 1
    body_end = match[j]
    if body_end < 0:
        _note(notes, "unterminated contract body for %s" % (contract.name or "?"))
        body_end = n
    contract.body_start = j
    contract.body_end = body_end
    i = j + 1
    while i < body_end:
        t = texts[i]
        if kinds[i] != "i":
            i = match[i] + 1 if t in _OPENERS and i < match[i] < body_end else i + 1
            continue
        if t == "function" or (t in ("constructor", "receive", "fallback") and texts[i + 1] == "("):
            fn, nxt = _parse_function(lex, i, body_end, contract, notes)
            if fn is not None:
                contract.functions.append(fn)
                i = nxt
                continue
            if nxt != i:
                i = nxt
                continue
        elif t == "modifier" and kinds[i + 1] == "i":
            mname = texts[i + 1]
            j = i + 2
            params: tuple = ()
            if texts[j] == "(" and j < match[j] < body_end:
                params = _parse_params(lex, j, match[j])
                j = match[j] + 1
            is_virtual = False
            steps = 0
            while j < body_end and texts[j] != "{" and texts[j] != ";" and steps < 32:
                if texts[j] == "virtual":
                    is_virtual = True
                elif texts[j] in _OPENERS and j < match[j] < body_end:
                    j = match[j]
                j += 1
                steps += 1
            has_body = texts[j] == "{" and j < match[j] <= body_end
            contract.modifiers.append(SolModifier(
                name=_short(mname), params=params, has_body=has_body,
                body_start=j if has_body else -1, body_end=match[j] if has_body else -1,
                is_virtual=is_virtual, line=lex.line_col(i)[0]))
            i = match[j] + 1 if has_body else _statement_end(lex, j, body_end)[0] + 1
            continue
        elif t == "event" and kinds[i + 1] == "i" and texts[i + 2] == "(":
            end, _ = _statement_end(lex, i, body_end)
            pe = match[i + 2]
            params = _parse_params(lex, i + 2, pe) if i + 2 < pe < body_end else ()
            contract.events.append(SolEvent(name=_short(texts[i + 1]), params=params,
                                            anonymous=texts[end - 1] == "anonymous", line=lex.line_col(i)[0]))
            i = end + 1
            continue
        elif t == "error" and kinds[i + 1] == "i" and texts[i + 2] == "(":
            contract.errors.append(_short(texts[i + 1]))
            i = _statement_end(lex, i, body_end)[0] + 1
            continue
        elif t in ("struct", "enum") and kinds[i + 1] == "i" and texts[i + 2] == "{":
            (contract.structs if t == "struct" else contract.enums).append(_short(texts[i + 1]))
            m = match[i + 2]
            i = m + 1 if i + 2 < m < body_end else body_end
            continue
        elif t == "using":
            item, i = _parse_using(lex, i, body_end)
            contract.using_for.append(item)
            continue
        elif t == "type" and kinds[i + 1] == "i" and texts[i + 2] == "is":
            contract.structs.append(_short(texts[i + 1]))
            i = _statement_end(lex, i, body_end)[0] + 1
            continue
        var, i = _parse_state_var(lex, i, body_end, notes)
        if var is not None:
            contract.state_vars.append(var)
    return contract, body_end + 1


def parse_solidity(source: Any, *, filename: str = "") -> SolFile:
    """Parse Solidity source into a :class:`SolFile`.

    Accepts ``str`` or ``bytes`` (anything else raises ``TypeError``). Input longer than
    ``MAX_INPUT_CHARS`` is cut and the cut is recorded in ``notes``. Malformed code never
    raises: what cannot be understood is skipped and noted.
    """
    lex = lex_solidity(source)
    texts, kinds, match, n = lex.texts, lex.kinds, lex.match, lex.count
    sf = SolFile(filename=clip(filename, 200), _lex=lex)
    notes = sf.notes
    if lex.truncated:
        _note(notes, "input truncated to %d characters" % MAX_INPUT_CHARS)
    if lex.unbalanced:
        _note(notes, "%d unbalanced bracket(s)" % lex.unbalanced)
    i = 0
    while i < n:
        t = texts[i]
        if kinds[i] != "i":
            i = match[i] + 1 if t in _OPENERS and match[i] > i else i + 1
            continue
        if t == "pragma":
            end, _ = _statement_end(lex, i, min(n, i + 64))
            if texts[end] == ";" and end > i + 1:
                value = lex.code[lex.ends[i + 1]:lex.start(end)]
                sf.pragmas.append(SolPragma(name=clip(texts[i + 1], 40), value=_mask_literal(clip(value, 120)),
                                            line=lex.line_col(i)[0], token=i))
                i = end + 1
            else:
                _note(notes, "unterminated pragma at line %d" % lex.line_col(i)[0])
                i += 1
        elif t == "import":
            end, _ = _statement_end(lex, i, min(n, i + 512))
            path = ""
            symbols: list = []
            alias = ""
            braces = 0
            for k in range(i + 1, end):
                if kinds[k] == "s" and not path:
                    path = _URL_USERINFO_RE.sub(r"\1***@", texts[k][:1000].strip("\"'")).split("?", 1)[0]
                elif texts[k] == "{":
                    braces += 1
                elif texts[k] == "}":
                    braces -= 1
                elif kinds[k] == "i" and texts[k] not in ("as", "from"):
                    if texts[k - 1] == "as":
                        if braces <= 0:
                            alias = _short(texts[k], 80)
                    elif braces > 0 and len(symbols) < 64:
                        symbols.append(_short(texts[k], 80))
            sf.imports.append(SolImport(path=clip(path, 240), symbols=tuple(symbols), alias=alias,
                                        line=lex.line_col(i)[0]))
            i = end + 1
        elif t in _CONTRACT_WORDS or (t == "abstract" and texts[i + 1] == "contract"):
            contract, i = _parse_contract(lex, i, notes)
            if contract is not None:
                sf.contracts.append(contract)
        elif t == "function":
            fn, nxt = _parse_function(lex, i, n, None, notes)
            if fn is not None:
                sf.free_functions.append(fn)
            i = nxt if nxt != i else _statement_end(lex, i, n)[0] + 1
        elif t == "using":
            item, i = _parse_using(lex, i, n)
            sf.using_for.append(item)
        elif t in ("struct", "enum") and kinds[i + 1] == "i" and texts[i + 2] == "{":
            sf.type_names.append(_short(texts[i + 1]))
            i = match[i + 2] + 1 if match[i + 2] > i else n
        elif t == "type" and kinds[i + 1] == "i" and texts[i + 2] == "is":
            sf.type_names.append(_short(texts[i + 1]))
            i = _statement_end(lex, i, n)[0] + 1
        else:
            i = _statement_end(lex, i, n)[0] + 1
    _attach_blocks(sf)
    sf.stats = {
        "chars": len(lex.text), "lines": lex.text.count("\n") + 1 if lex.text else 0,
        "tokens": lex.count, "comments": lex.comments, "contracts": len(sf.contracts),
        "functions": sum(len(c.functions) for c in sf.contracts) + len(sf.free_functions),
        "truncated": lex.truncated,
    }
    return sf


def _attach_blocks(sf: SolFile) -> None:
    """Record ``assembly`` and ``unchecked`` blocks with the function that contains them."""
    lex = sf._lex
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    spans: list = []
    for contract in sf.contracts:
        for fn in contract.functions:
            if fn.has_body:
                spans.append((fn.body_start, fn.body_end, contract.name, fn.name or fn.kind))
        for mod in contract.modifiers:
            if mod.has_body:
                spans.append((mod.body_start, mod.body_end, contract.name, mod.name))
    for fn in sf.free_functions:
        if fn.has_body:
            spans.append((fn.body_start, fn.body_end, "", fn.name))
    spans.sort()
    span_starts = [s[0] for s in spans]

    def owner(index: int) -> tuple:
        k = bisect_right(span_starts, index) - 1
        if k >= 0 and spans[k][0] < index < spans[k][1]:
            return spans[k][2], spans[k][3]
        return "", ""

    for kw in sorted(lex.asm_end):
        end = lex.asm_end[kw]
        brace = match[end]
        flags = tuple(clip(texts[k].strip("\"'"), 40) for k in range(kw + 1, brace) if kinds[k] == "s")[:4]
        opcodes = {texts[k] for k in range(brace + 1, end)
                   if texts[k + 1] == "(" and kinds[k] == "i" and texts[k] in _YUL_NOTABLE}
        cname, fname = owner(kw)
        sf.assembly_blocks.append(SolAssemblyBlock(
            start=kw, end=end, line=lex.line_col(kw)[0], flags=flags, opcodes=tuple(sorted(opcodes)),
            contract=cname, function=fname))
    for kw in lex.unchecked_at:
        cname, fname = owner(kw)
        if fname:
            sf.unchecked_blocks.append(SolUncheckedBlock(
                start=kw + 1, end=match[kw + 1], line=lex.line_col(kw)[0], contract=cname, function=fname))


# --------------------------------------------------------------------------
# Detector catalogue
# --------------------------------------------------------------------------
@dataclass(frozen=True)
class DetectorDoc:
    """What one detector matches and how it is known to be wrong."""

    kind: str
    label: str
    max_severity: str
    matches: str
    false_positives: str
    references: tuple = ()

    def to_dict(self) -> dict:
        return {"kind": self.kind, "label": self.label, "max_severity": self.max_severity,
                "matches": self.matches, "false_positives": self.false_positives,
                "references": list(self.references)}


def _swc(number: int) -> tuple:
    return ("https://swcregistry.io/docs/SWC-%d" % number,)


K_CEI = "solidity.cei-external-call-before-write"
K_UNCHECKED_CALL = "solidity.unchecked-low-level-call"
K_DELEGATECALL = "solidity.delegatecall-nonconstant-target"
K_TX_ORIGIN = "solidity.tx-origin-comparison"
K_SELFDESTRUCT = "solidity.selfdestruct-reachable"
K_PRIV_WRITE = "solidity.unprotected-privileged-write"
K_INITIALIZER = "solidity.initializer-unprotected"
K_UPGRADE_CTOR = "solidity.upgradeable-constructor-state"
K_UPGRADE_FN = "solidity.unprotected-upgrade"
K_UNCHECKED_MATH = "solidity.unchecked-arithmetic"
K_OLD_MATH = "solidity.pre-0.8-arithmetic"
K_DIV_MUL = "solidity.divide-before-multiply"
K_RANDOM = "solidity.weak-randomness"
K_BLOCK_EQ = "solidity.block-value-equality"
K_SPOT = "solidity.spot-price-read"
K_ERC20_IGNORED = "solidity.erc20-return-ignored"
K_ERC20_RAW = "solidity.erc20-raw-call"
K_APPROVE = "solidity.approve-not-zero-first"
K_LOOP = "solidity.loop-unbounded"
K_ECRECOVER = "solidity.ecrecover-zero-address"
K_REPLAY = "solidity.signature-replay"
K_PACKED = "solidity.encodepacked-collision"
K_PRAGMA_FLOAT = "solidity.pragma-floating"
K_PRAGMA_OLD = "solidity.pragma-old"
K_PRAGMA_MISSING = "solidity.pragma-missing"
K_SHADOW = "solidity.shadowed-state-variable"
K_EVENT = "solidity.missing-event"
K_ASSEMBLY = "solidity.assembly-inventory"
K_PAYABLE = "solidity.payable-no-msg-value"
K_VALUE_LOOP = "solidity.msg-value-in-loop"
K_CAPPED = "solidity.scan-capped"

DETECTORS: tuple = (
    DetectorDoc(
        K_CEI, "Checks-effects-interactions", "medium",
        "A non-view function in which an external call (low-level call, a call on a contract-typed "
        "or interface-cast receiver, a SafeERC20-style wrapper, or an in-file internal function that "
        "makes one) textually precedes a state write, and no modifier or lock variable looks like a "
        "reentrancy guard.",
        "Order is textual, so a call in one branch and a write in another are paired. Calls to trusted "
        "or immutable contracts, tokens without callbacks, guards with unusual names, and internal "
        "helpers whose callers outside this file hold a guard are all reported. Read-only calls not in "
        "the built-in view list are counted as calls.",
        _swc(107)),
    DetectorDoc(
        K_UNCHECKED_CALL, "Unchecked low-level call", "medium",
        "address.call / delegatecall / staticcall / callcode / send used as a bare statement, or "
        "assigned to a tuple with an empty first slot, or to a variable never read afterwards.",
        "The success flag may be consumed inside assembly, by a caller through a named return the "
        "lexer did not link, or deliberately ignored for best-effort notifications.",
        _swc(104)),
    DetectorDoc(
        K_DELEGATECALL, "delegatecall target", "medium",
        "delegatecall / callcode whose receiver does not resolve to a constant or immutable state "
        "variable or to address(this). Parameters and mutable storage are named in the detail.",
        "Proxies delegate to a mutable implementation slot by design; the question is who can change "
        "it. Targets validated by an allow-list elsewhere are still reported.",
        _swc(112)),
    DetectorDoc(
        K_TX_ORIGIN, "tx.origin", "medium",
        "tx.origin next to == or !=, or inside a require / if / assert condition.",
        "tx.origin == msg.sender is an externally-owned-account gate, reported at low priority. "
        "Logging or refund logic that only reads tx.origin inside a condition is included.",
        _swc(115)),
    DetectorDoc(
        K_SELFDESTRUCT, "selfdestruct", "medium",
        "selfdestruct / suicide (also inside assembly) in a function that is public or external, or "
        "that an in-file public or external function reaches through internal calls.",
        "Entry points protected by a check the name heuristics do not recognise are reported as "
        "unprotected. After EIP-6780 the opcode only removes code in the creating transaction.",
        _swc(106)),
    DetectorDoc(
        K_PRIV_WRITE, "Access control", "medium",
        "A public or external state-changing function with no access-control-looking modifier and no "
        "msg.sender check that assigns (plain = or delete) a state variable whose name contains "
        "owner, admin, paus, fee, implementation, oracle, minter, govern, guardian, treasury, signer "
        "or beacon, directly or through an in-file internal call.",
        "Names are a guess: feeGrowth, ownerOf-style mappings and per-user settings match. Checks "
        "done in a caller contract, by a role library with an unusual name, or in an imported "
        "modifier body are not seen. Writes indexed by msg.sender are skipped.",
        _swc(105)),
    DetectorDoc(
        K_INITIALIZER, "Initializer", "medium",
        "A public or external function named initialize / init / __X_init with no initializer-like "
        "modifier, no access-control check and no initialized-flag identifier in its body.",
        "One-shot protection implemented through an unusual flag name or in a base contract outside "
        "this file is missed. Internal __init helpers are ignored only when declared internal.",
        ()),
    DetectorDoc(
        K_UPGRADE_CTOR, "Upgradeable constructor", "low",
        "A contract that looks upgradeable (base name contains Upgradeable / Initializable / UUPS, or "
        "it has an initializer) whose constructor writes non-immutable state.",
        "Implementation contracts that are never used behind a proxy, and constructors that only set "
        "values meant for the implementation itself, are reported.",
        ()),
    DetectorDoc(
        K_UPGRADE_FN, "Upgrade function", "medium",
        "upgradeTo-style functions (upgradeTo, upgradeToAndCall, setImplementation, upgrade, "
        "setBeacon ...) that are public or external, or an _authorizeUpgrade override, without an "
        "access-control-looking modifier or msg.sender check.",
        "Transparent proxies route by msg.sender inside a modifier or fallback that may sit in "
        "another file; governance checks done through an unusual helper name are missed.",
        ()),
    DetectorDoc(
        K_UNCHECKED_MATH, "Unchecked arithmetic", "low",
        "Arithmetic operators (+ - * ** << and their assignment forms, ++ --) inside an unchecked "
        "block. A block holding only a counter increment is reported at info.",
        "Most unchecked blocks are deliberate and guarded by a preceding comparison that this "
        "detector does not evaluate.",
        _swc(101)),
    DetectorDoc(
        K_OLD_MATH, "Pre-0.8 arithmetic", "medium",
        "The solidity pragma admits a compiler below 0.8.0, function bodies use raw arithmetic "
        "operators, and nothing SafeMath-looking is imported, declared or attached with using-for. "
        "With SafeMath present the raw operators are reported at info.",
        "Operations bounded by earlier checks, arithmetic on constants and code compiled with a "
        "newer compiler than the pragma floor are included. Loop-header increments are skipped.",
        _swc(101)),
    DetectorDoc(
        K_DIV_MUL, "Divide before multiply", "low",
        "A division whose result is multiplied in the same expression (a / b * c, (a / b) * c, "
        "c * (a / b)), or a variable assigned from a division and later multiplied.",
        "Intentional flooring to a multiple (x / unit * unit), divisions that are exact by "
        "construction and fixed-point helpers are reported.",
        ()),
    DetectorDoc(
        K_RANDOM, "Randomness source", "medium",
        "block.timestamp / now / block.number / blockhash / block.prevrandao / block.difficulty / "
        "block.coinbase hashed with keccak256-style functions, or combined with % in the same "
        "statement.",
        "Hashing a timestamp into an identifier or salt, and day / epoch bucketing with %, are not "
        "randomness. Confidence is raised only when names such as random, seed or winner appear.",
        _swc(120)),
    DetectorDoc(
        K_BLOCK_EQ, "Block value equality", "low",
        "block.timestamp / now / block.number / blockhash / block.prevrandao directly compared "
        "with == or !=.",
        "Same-block guards (lastBlock == block.number) and deadline sentinels are legitimate uses.",
        _swc(116)),
    DetectorDoc(
        K_SPOT, "Spot price", "medium",
        "getReserves() or slot0() read in a function that also multiplies or divides, or "
        "balanceOf(address(this)) used in a multiplication or division (same statement or through "
        "one assigned variable).",
        "AMM pairs computing their own invariant, share accounting that is already donation-safe, "
        "and functions that also consult a time-weighted source are reported (the last at lower "
        "confidence).",
        ()),
    DetectorDoc(
        K_ERC20_IGNORED, "ERC-20 return value", "medium",
        "transfer(a, b) / transferFrom(a, b, c) / approve(a, b) called on a token-looking receiver "
        "as a bare statement, so the boolean result is dropped.",
        "The receiver may be an ERC-721 (transferFrom has no return value), a token known to revert "
        "on failure, or an unrelated contract with a method of the same name.",
        _swc(104)),
    DetectorDoc(
        K_ERC20_RAW, "ERC-20 raw call", "info",
        "transfer / transferFrom called directly on a token-looking receiver with the result used "
        "(require, if, assignment) instead of a SafeERC20-style wrapper.",
        "Fine for a fixed, standard-compliant token. Only tokens that return no value break here.",
        ()),
    DetectorDoc(
        K_APPROVE, "ERC-20 approve", "info",
        "approve / safeApprove with a non-zero amount and no earlier zero-amount approve in the same "
        "function.",
        "Only matters for tokens that reject non-zero to non-zero allowance changes; a reset done "
        "in another function or an allowance known to be zero is not seen.",
        ()),
    DetectorDoc(
        K_LOOP, "Loop bound", "medium",
        "A for / while / do loop bounded by the .length of a storage array whose body makes an "
        "external call or writes storage, or a loop over a caller-supplied array that makes an "
        "external call.",
        "Arrays capped elsewhere, admin-only loops and batch functions where the caller pays for its "
        "own list are reported. A bound held in a separate counter variable is missed.",
        _swc(128)),
    DetectorDoc(
        K_ECRECOVER, "ecrecover", "medium",
        "ecrecover used in a function that never compares anything with address(0).",
        "The zero check may live in the caller or the expected signer may be a non-zero immutable.",
        _swc(117)),
    DetectorDoc(
        K_REPLAY, "Signature replay", "medium",
        "A function that verifies a signature (ecrecover, recover, tryRecover, isValidSignature...) "
        "and whose header and body mention no nonce-like identifier, or neither a chain id nor a "
        "domain separator.",
        "The digest is very often built by a helper or by the caller with the nonce and domain "
        "already inside; that case is reported at reduced confidence. Libraries are skipped.",
        _swc(121)),
    DetectorDoc(
        K_PACKED, "abi.encodePacked", "low",
        "abi.encodePacked directly inside a hash call with two or more arguments that resolve to "
        "string, bytes or a dynamic array.",
        "Collisions need both values to be attacker-influenced; fixed prefixes and length-checked "
        "inputs are still reported. Arguments whose type cannot be resolved are not counted.",
        _swc(133)),
    DetectorDoc(
        K_PRAGMA_FLOAT, "Floating pragma", "info",
        "A solidity pragma that is a range (^, ~, >=, >, <, ||) rather than one exact version.",
        "Expected in libraries and interfaces meant to be imported by others.",
        _swc(103)),
    DetectorDoc(
        K_PRAGMA_OLD, "Old pragma", "low",
        "The lowest compiler version admitted by the pragma is below 0.6.0.",
        "The deployed bytecode may have been built with a newer compiler than the pragma floor.",
        _swc(102)),
    DetectorDoc(
        K_PRAGMA_MISSING, "Missing pragma", "info",
        "The file declares contracts but has no solidity version pragma.",
        "Fragments and flattened excerpts routinely omit it.",
        ()),
    DetectorDoc(
        K_SHADOW, "State variable shadowing", "low",
        "A contract declares a state variable with the same name as one declared by a base contract "
        "that is defined in the same file.",
        "Bases defined in other files are invisible. Shadowing a private base variable is legal and "
        "sometimes deliberate.",
        _swc(119)),
    DetectorDoc(
        K_EVENT, "Missing event", "info",
        "A public or external function that assigns privileged-looking state (see the access-control "
        "detector) and neither it nor its in-file callees emit an event.",
        "Events emitted by an imported base function are not seen.",
        ()),
    DetectorDoc(
        K_ASSEMBLY, "Inline assembly inventory", "info",
        "Every assembly block, with its line, enclosing function and the notable Yul builtins used.",
        "This is an inventory, not a judgement: assembly is common in libraries and proxies.",
        ()),
    DetectorDoc(
        K_PAYABLE, "Payable function", "low",
        "A payable function with a body in which neither it nor its in-file callees read msg.value "
        "(or callvalue in assembly).",
        "Payable is sometimes used purely to save gas on admin functions, and forwarders pass the "
        "value on through delegatecall or address(this).balance.",
        ()),
    DetectorDoc(
        K_VALUE_LOOP, "msg.value in a loop", "medium",
        "msg.value read inside a loop, or a delegatecall inside a loop of a payable function "
        "(batching that can reuse one payment).",
        "Loops that only compare the total against a running sum are reported.",
        ()),
    DetectorDoc(
        K_CAPPED, "Scan limits", "info",
        "A per-detector cap was reached and further hits of that kind were dropped.",
        "Not a code observation.",
        ()),
)
_DOCS = {doc.kind: doc for doc in DETECTORS}
_SEV_RANK = {"info": 0, "low": 1, "medium": 2}


# --------------------------------------------------------------------------
# Function-body facts
# --------------------------------------------------------------------------
(_H_SEMI, _H_COMMA, _H_RPAREN, _H_ASSIGN, _H_ASSIGN_ARITH, _H_LPAREN, _H_INCDEC, _H_ADDSUB, _H_MUL,
 _H_POW, _H_DIV, _H_MOD, _H_EQ, _H_MSG, _H_TX, _H_BLOCK, _H_NOW, _H_DELETE, _H_EMIT, _H_UNCHECKED,
 _H_ASM, _H_DO) = range(1, 23)
_H_DECL_MAX = _H_ASSIGN_ARITH

_HOT = {
    ";": _H_SEMI, ",": _H_COMMA, ")": _H_RPAREN, "(": _H_LPAREN,
    "=": _H_ASSIGN, "/=": _H_ASSIGN, "%=": _H_ASSIGN, "|=": _H_ASSIGN, "&=": _H_ASSIGN, "^=": _H_ASSIGN,
    ">>=": _H_ASSIGN, ">>>=": _H_ASSIGN,
    "+=": _H_ASSIGN_ARITH, "-=": _H_ASSIGN_ARITH, "*=": _H_ASSIGN_ARITH, "<<=": _H_ASSIGN_ARITH,
    "++": _H_INCDEC, "--": _H_INCDEC, "+": _H_ADDSUB, "-": _H_ADDSUB, "*": _H_MUL,
    "**": _H_POW, "<<": _H_POW, "/": _H_DIV, "%": _H_MOD, "==": _H_EQ, "!=": _H_EQ,
    "msg": _H_MSG, "tx": _H_TX, "block": _H_BLOCK, "now": _H_NOW, "delete": _H_DELETE,
    "emit": _H_EMIT, "unchecked": _H_UNCHECKED, "assembly": _H_ASM, "do": _H_DO,
}

_P_COND, _P_LOOP, _P_HASH, _P_ECRECOVER, _P_DESTRUCT, _P_BLOCKHASH, _P_SENDER, _P_IGNORE = range(1, 9)
_PLAIN = {
    "require": _P_COND, "assert": _P_COND, "if": _P_COND, "for": _P_LOOP, "while": _P_LOOP,
    "keccak256": _P_HASH, "sha3": _P_HASH, "sha256": _P_HASH, "ripemd160": _P_HASH,
    "ecrecover": _P_ECRECOVER, "selfdestruct": _P_DESTRUCT, "suicide": _P_DESTRUCT,
    "blockhash": _P_BLOCKHASH, "_msgSender": _P_SENDER, "msgSender": _P_SENDER,
}
for _word in ("return", "returns", "catch", "try", "revert", "address", "payable", "uint256", "uint",
              "int256", "uint128", "uint160", "uint8", "uint64", "uint32", "bytes32", "bytes4",
              "bytes", "string", "bool", "type", "mapping", "emit", "new", "delete", "else", "do",
              "function", "gasleft", "addmod", "mulmod", "unchecked", "assembly", "is", "in"):
    _PLAIN[_word] = _P_IGNORE

_EQ_OPS = frozenset(("==", "!="))
_NOT_TYPE = frozenset((
    "return", "delete", "emit", "new", "else", "do", "throw", "break", "continue", "revert", "is", "as",
    "try", "catch", "unchecked", "assembly", "returns", "if", "while", "for", "in", "case", "default",
    "leave", "let", "virtual", "override", "public", "external", "internal", "private", "view", "pure",
))
_RESERVED = _KEYWORDS | frozenset(("true", "false", "this", "super", "now", "msg", "tx", "block", "abi", "_"))
_BALANCE_OPS = frozenset((">=", ">", "<", "<=", "-", "+", "*", "/", "-=", "+=", "=", "++", "--"))
_ZERO_LITERALS = frozenset(("0", "0x0", "0x00"))
_BLOCK_MEMBERS = frozenset(("timestamp", "number", "prevrandao", "difficulty", "coinbase"))

_LOW_LEVEL = frozenset(("call", "delegatecall", "staticcall", "callcode", "send"))
_WRAPPERS = frozenset((
    "safeTransfer", "safeTransferFrom", "safeApprove", "safeIncreaseAllowance", "safeDecreaseAllowance",
    "forceApprove", "safeTransferETH", "sendValue", "functionCall", "functionCallWithValue",
    "functionDelegateCall", "safeBatchTransferFrom", "safeMint",
))
_PLAIN_CALLBACKS = frozenset((
    "_safeMint", "_safeTransfer", "_checkOnERC721Received", "_doSafeTransferAcceptanceCheck",
    "_doSafeBatchTransferAcceptanceCheck", "safeTransferETH",
))
_VIEW_METHODS = frozenset((
    "balanceOf", "totalSupply", "allowance", "decimals", "symbol", "name", "ownerOf", "getReserves",
    "latestRoundData", "latestAnswer", "supportsInterface", "owner", "getApproved", "isApprovedForAll",
    "token0", "token1", "factory", "slot0", "observe", "consult", "getPrice", "price",
    "convertToAssets", "convertToShares", "previewDeposit", "previewRedeem", "previewMint",
    "previewWithdraw", "totalAssets", "asset", "quote", "getAmountOut", "getAmountsOut", "getAmountIn",
    "getAmountsIn", "paused", "hasRole", "getRoleAdmin", "nonces", "DOMAIN_SEPARATOR", "getPool",
    "getPair", "functionStaticCall", "isValidSignature", "isValidSignatureNow", "recover", "tryRecover",
))
_COMMON_EXTERNAL = _VIEW_METHODS | frozenset((
    "transfer", "transferFrom", "approve", "mint", "burn", "burnFrom", "deposit", "withdraw", "redeem",
    "swap", "flash", "flashLoan", "permit", "execute", "multicall", "notifyRewardAmount", "getReward",
    "stake", "unstake", "claim", "exit", "sync", "skim", "addLiquidity", "removeLiquidity",
    "swapExactTokensForTokens", "exactInputSingle", "exactInput", "increaseAllowance",
    "decreaseAllowance", "setApprovalForAll", "onERC721Received", "onERC1155Received", "onFlashLoan",
    "uniswapV2Call", "uniswapV3SwapCallback", "depositFor", "withdrawTo", "borrow", "repay", "liquidate",
))
_VALUE_METHODS = frozenset((
    "transfer", "transferFrom", "send", "safeTransfer", "safeTransferFrom", "safeTransferETH", "sendValue",
    "mint", "burn", "burnFrom", "withdraw", "deposit", "redeem", "functionCallWithValue", "flashLoan",
    "swap", "safeMint", "safeBatchTransferFrom", "withdrawTo", "depositFor", "borrow", "repay",
))
_VALUE_PLAIN = frozenset(("_mint", "_burn", "_transfer", "_safeMint", "_safeTransfer", "_update",
                          "safeTransferETH", "_withdraw", "_deposit"))
_SIG_METHODS = frozenset(("recover", "tryRecover", "isValidSignatureNow", "isValidSignature",
                          "isValidERC1271SignatureNow", "recoverSigner"))
_SKIP_ROOTS = frozenset(("abi", "super", "type", "msg", "block", "tx", "bytes", "string", "Math",
                         "SafeMath", "Strings", "console"))
_HASH_FUNCS = frozenset(("keccak256", "sha3", "sha256", "ripemd160"))
_ERC20_ARGC = {"transfer": 2, "transferFrom": 3, "approve": 2}
_ARGC_METHODS = frozenset(_ERC20_ARGC)

_ELEMENTARY_RE = re.compile(r"(?:u?int[0-9]{0,3}|bytes[0-9]{0,2}|bool|string|address|u?fixed[0-9x]{0,7}|byte|var)\Z")
_AC_MOD_RE = re.compile(
    r"only|auth|owner|admin|role|restricted|gov|guardian|operator|minter|permission|whitelist|initializer",
    re.I)
_AC_CALL_RE = re.compile(
    r"_{0,2}(?:check|only|require|enforce|assert|validate|verify|is|has)\w{0,40}?"
    r"(?:owner|admin|role|auth|gov|access|caller|sender|guardian|operator|minter|permission)\w{0,40}\Z"
    r"|_{0,2}auth\w{0,40}\Z", re.I)
_GUARD_RE = re.compile(r"reentr|\Alock(?:ed)?\Z|\Anolock|mutex|\Anoreentry|\Aguard(?:ed)?\Z|\Asynchronized\Z", re.I)
_LOCK_VAR_RE = re.compile(r"lock|entered|reentr|mutex|_status\Z", re.I)
_PRIV_RE = re.compile(
    r"owner|admin|paus|fee|implementation|oracle|minter|govern|guardian|treasury|signer|beacon", re.I)
_INIT_FN_RE = re.compile(r"(?:initiali[sz]e\w{0,40}|init|__\w{1,60}_init(?:_unchained)?)\Z")
_INIT_MOD_RE = re.compile(r"initiali[sz]|reinit", re.I)
_INIT_FLAG_RE = re.compile(r"initiali[sz]ed|initiali[sz]ing|\b_?inited\b|\bisInit", re.I)
_UPGRADE_FN_RE = re.compile(
    r"(?:upgradeTo\w{0,30}|upgradeAndCall|setImplementation|changeImplementation|updateImplementation"
    r"|upgrade|upgradeBeaconTo\w{0,30}|setBeacon|_setImplementation|_authorizeUpgrade)\Z")
_UPGRADEABLE_BASE_RE = re.compile(r"upgradeable|initializable|uups|proxiable", re.I)
_SAFEMATH_RE = re.compile(r"safe_?math|dsmath|safecast|abdkmath|prbmath", re.I)
_SAFE_ERC20_RE = re.compile(r"safeerc20|safetransferlib|transferhelper", re.I)
_RANDOMISH_RE = re.compile(r"rand|lotter|winner|seed|\bdraw|shuffle|\bpick|raffle|dice|gambl", re.I)
_TWAP_RE = re.compile(r"cumulative|twap|\bobserve\b|\bconsult\b", re.I)
_NONCE_RE = re.compile(r"nonce|\bused\w{0,30}|isUsed|consumed|executed|processed|claimed|invalidat|cancell?ed", re.I)
_CHAIN_RE = re.compile(r"chain_?id", re.I)
_DOMAIN_RE = re.compile(r"domain_?separator|hashTypedData|eip712|typehash", re.I)
_DIGEST_PARAM_RE = re.compile(r"hash|digest", re.I)
_NFT_RE = re.compile(r"nft|721|1155|collection|punk", re.I)
_VERSION_RE = re.compile(r"(\^|~|>=|<=|>|<|=)?\s{0,4}v?([0-9]{1,4})\.([0-9]{1,4})(?:\.([0-9]{1,4}))?")

_T_EXT, _T_WRITE, _T_VALUE, _T_SENDER, _T_DESTRUCT, _T_MOVES, _T_EMIT = 1, 2, 4, 8, 16, 32, 64


class _Call:
    __slots__ = ("idx", "cls", "method", "rs", "open", "close", "view", "has_value", "conf", "rclass", "token")

    def __init__(self, idx, cls, method, rs, open_, close, view, has_value, conf, rclass):
        self.idx = idx
        self.cls = cls                # low, eth, high, wrapper
        self.method = method
        self.rs = rs                  # first token of the receiver expression
        self.open = open_
        self.close = close
        self.view = view
        self.has_value = has_value
        self.conf = conf
        self.rclass = rclass
        self.token = False            # looks like an ERC-20 transfer / transferFrom / approve


def _call_index(call: _Call) -> int:
    return call.idx


class _Facts:
    """Everything one pass over a function body collects."""

    __slots__ = (
        "s", "e", "raw_writes", "writes", "mcalls", "icalls", "called", "ext", "locals", "storage_refs",
        "sender_check", "msg_value", "tx_origin", "block_src", "arith", "muls", "divs", "mods", "semis",
        "loops", "unchecked", "emits", "selfdestruct", "ecrecover", "sig_use", "packed", "spot",
        "spot_balance", "asm", "zero_cmp", "div_vars", "erc20", "callees", "callee_set",
        "flags", "priv", "chainid", "idents", "text",
    )

    def __init__(self, s: int, e: int):
        # Rarely used collections start as shared empty tuples and become lists on
        # first use: a file with tens of thousands of tiny functions stays cheap.
        self.s = s
        self.e = e
        self.raw_writes: list = []    # (token, root token, member names, caller-scoped, operator)
        self.writes = _NONE           # (position, name, members, scoped, operator, token)
        self.mcalls: list = []        # (method token, "(" token, value option)
        self.icalls: list = []        # (name token, name)
        self.called: set = set()
        self.ext = _NONE
        self.locals: dict = {}
        self.storage_refs = _NO_NAMES
        self.sender_check = False
        self.msg_value = _NONE
        self.tx_origin = _NONE
        self.block_src = _NONE
        self.arith: list = []
        self.muls = _NONE
        self.divs = _NONE
        self.mods = _NONE
        self.semis: list = []
        self.loops = _NONE
        self.unchecked = _NONE
        self.emits = 0
        self.selfdestruct = _NONE
        self.ecrecover = _NONE
        self.sig_use = _NONE
        self.packed = _NONE
        self.spot = _NONE
        self.spot_balance = _NONE
        self.asm = _NONE
        self.zero_cmp = False
        self.div_vars = _NONE
        self.erc20 = _NONE
        self.callees = _NONE          # (call-site token, (function ids...))
        self.callee_set = _NO_NAMES
        self.flags = 0
        self.priv = _NO_NAMES
        self.chainid = False
        self.idents = None
        self.text = None


_NONE: tuple = ()
_NO_NAMES: frozenset = frozenset()


def _push(f: _Facts, name: str, value: Any) -> None:
    current = getattr(f, name)
    if current:
        current.append(value)
    else:
        setattr(f, name, [value])


def _lhs_root(lex: SolLex, j: int) -> tuple:
    """Walk back over ``root[...].member`` ending at token ``j``.

    Returns ``(root token or -1, caller-scoped, member names, tuple opener or -1)``.
    """
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    scoped = False
    members: tuple = ()
    for _ in range(_MAX_CHAIN):
        t = texts[j]
        if t == "]" or t == ")":
            o = match[j]
            if o < 0:
                return -1, scoped, members, -1
            if t == "]":
                if j - o <= 8:
                    for k in range(o + 1, j):
                        if texts[k] == "msg" or texts[k] == "_msgSender":
                            scoped = True
            elif kinds[o - 1] != "i":
                return -1, scoped, members, o
            j = o - 1
            continue
        if kinds[j] == "i":
            if texts[j - 1] == ".":
                if len(members) < 3:
                    members += (t,)
                j -= 2
                continue
            return j, scoped, members, -1
        break
    return -1, scoped, members, -1


def _expr_start(lex: SolLex, j: int) -> int:
    """First token of the postfix expression that ends at token ``j`` (bounded walk)."""
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    for _ in range(_MAX_CHAIN):
        t = texts[j]
        if t == ")" or t == "]" or t == "}":
            o = match[j]
            if o < 0:
                return j
            before = texts[o - 1]
            if kinds[o - 1] == "i" and before not in _NOT_TYPE:
                j = o - 1
            elif before in (")", "]", "}"):
                j = o - 1
                continue
            else:
                return o
        if kinds[j] in ("i", "n", "s"):
            if texts[j - 1] == ".":
                j -= 2
                continue
            if texts[j - 1] == "new":
                return j - 1
        return j
    return j


def _argc(lex: SolLex, o: int, c: int) -> int:
    """Number of top-level arguments between brackets ``o`` and ``c`` (bounded scan)."""
    if c == o + 1:
        return 0
    texts, match = lex.texts, lex.match
    count = 1
    j = o + 1
    steps = 0
    while j < c and steps < 96:
        t = texts[j]
        if t == ",":
            count += 1
        elif t in _OPENERS and match[j] > j:
            j = match[j]
        j += 1
        steps += 1
    return count


def _is_statement_start(lex: SolLex, k: int) -> bool:
    prev = lex.texts[k - 1]
    if prev in (";", "{", "}", "else", "do", ""):
        return True
    if prev == ")":
        o = lex.match[k - 1]
        return o > 0 and lex.texts[o - 1] in ("if", "for", "while")
    return False


def _scan_body(lex: SolLex, s: int, e: int) -> _Facts:
    """Single pass over the body tokens ``s+1 .. e-1`` collecting :class:`_Facts`."""
    f = _Facts(s, e)
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    asm_end = lex.asm_end
    hot = _HOT.get
    plain = _PLAIN.get
    locals_ = f.locals
    raw_writes = f.raw_writes
    called = f.called
    skip = 0
    cond_until = 0
    hash_until = 0
    cur_assign = -1
    for i in range(s + 1, e):
        code = hot(texts[i])
        if code is None or i < skip:
            continue
        if code <= _H_DECL_MAX:
            a = i - 1
            if kinds[a] == "i":
                b = texts[a - 1]
                if (kinds[a - 1] == "i" and b not in _NOT_TYPE) or b == "]":
                    nm = texts[a]
                    if nm not in _RESERVED and nm not in locals_:
                        locals_[nm] = a
                        if b == "storage":
                            f.storage_refs = f.storage_refs | {nm}
            if code == _H_SEMI:
                f.semis.append(i)
                cur_assign = -1
            elif code > _H_RPAREN:
                root, scoped, members, tup = _lhs_root(lex, i - 1)
                op = texts[i]
                if root >= 0:
                    raw_writes.append((i, root, members, scoped, op))
                    if op == "=":
                        cur_assign = root
                elif tup >= 0 and i - tup <= 64:
                    for k in range(tup + 1, i - 1):
                        if texts[k + 1] == "," or k + 1 == i - 1:
                            r2, sc2, mem2, _ = _lhs_root(lex, k)
                            if r2 > tup:
                                raw_writes.append((i, r2, mem2, sc2, op))
                if code == _H_ASSIGN_ARITH:
                    f.arith.append(i)
        elif code == _H_LPAREN:
            p = i - 1
            if kinds[p] == "i":
                name = texts[p]
                if texts[p - 1] == ".":
                    f.mcalls.append((p, i, False))
                    called.add(name)
                    continue
                pc = plain(name)
                if pc is None:
                    before = texts[p - 1]
                    if before != "emit" and before != "new" and before != "revert":
                        f.icalls.append((p, name))
                        called.add(name)
                elif pc == _P_COND:
                    if match[i] > cond_until:
                        cond_until = match[i]
                elif pc == _P_LOOP:
                    c = match[i]
                    if c > i:
                        b = c + 1
                        # A body without braces is resolved later (see _resolve_loops).
                        _push(f, "loops", (p, i, c, b, match[b] if texts[b] == "{" and match[b] > b else -1))
                elif pc == _P_HASH:
                    if match[i] > hash_until:
                        hash_until = match[i]
                elif pc == _P_ECRECOVER:
                    _push(f, "ecrecover", p)
                elif pc == _P_DESTRUCT:
                    _push(f, "selfdestruct", p)
                elif pc == _P_BLOCKHASH:
                    c = match[i]
                    eq = texts[p - 1] in _EQ_OPS or (c > 0 and texts[c + 1] in _EQ_OPS)
                    _push(f, "block_src", (p, "blockhash", eq, p < hash_until))
                elif pc == _P_SENDER:
                    c = match[i]
                    if p < cond_until or texts[p - 1] in _EQ_OPS or (c > 0 and texts[c + 1] in _EQ_OPS):
                        f.sender_check = True
            else:
                tp = texts[p]
                if tp == "}":
                    o = match[p]
                    if o > 1 and kinds[o - 1] == "i" and texts[o - 2] == ".":
                        has_value = False
                        for k in range(o + 1, min(p, o + 24)):
                            if texts[k] == "value" and texts[k + 1] == ":":
                                has_value = True
                        f.mcalls.append((o - 1, i, has_value))
                        called.add(texts[o - 1])
                elif tp == ")":
                    # Pre-0.7 option syntax: target.call.value(v).gas(g)(data)
                    o = match[p]
                    if o > 2 and texts[o - 2] == "." and texts[o - 1] in ("value", "gas"):
                        has_value = texts[o - 1] == "value"
                        q = o - 3
                        for _ in range(3):
                            if texts[q] != ")":
                                break
                            o2 = match[q]
                            if o2 > 2 and texts[o2 - 2] == "." and texts[o2 - 1] in ("value", "gas"):
                                has_value = has_value or texts[o2 - 1] == "value"
                                q = o2 - 3
                            else:
                                break
                        if kinds[q] == "i" and texts[q - 1] == ".":
                            f.mcalls.append((q, i, has_value))
                            called.add(texts[q])
        elif code == _H_ADDSUB:
            k = kinds[i - 1]
            if k == "n" or (k == "i" and texts[i - 1] != "return") or texts[i - 1] in (")", "]"):
                f.arith.append(i)
        elif code == _H_MUL:
            _push(f, "muls", i)
            f.arith.append(i)
        elif code == _H_POW:
            f.arith.append(i)
        elif code == _H_DIV:
            _push(f, "divs", i)
            if cur_assign >= 0:
                _push(f, "div_vars", (cur_assign, i))
        elif code == _H_MOD:
            _push(f, "mods", i)
        elif code == _H_EQ:
            if ((texts[i + 1] == "address" and texts[i + 2] == "(" and texts[i + 3] in _ZERO_LITERALS
                 and texts[i + 4] == ")")
                    or (texts[i - 1] == ")" and texts[i - 2] in _ZERO_LITERALS and texts[i - 3] == "("
                        and texts[i - 4] == "address")):
                f.zero_cmp = True
        elif code == _H_MSG:
            if texts[i + 1] == "." and texts[i - 1] != ".":
                member = texts[i + 2]
                if member == "sender":
                    if texts[i - 1] in _EQ_OPS or texts[i + 3] in _EQ_OPS:
                        f.sender_check = True
                    elif i < cond_until and not (texts[i - 1] == "[" and texts[i + 3] == "]"
                                                 and texts[i + 4] in _BALANCE_OPS):
                        f.sender_check = True
                elif member == "value":
                    _push(f, "msg_value", i)
        elif code == _H_TX:
            if texts[i + 1] == "." and texts[i + 2] == "origin" and texts[i - 1] != ".":
                before_eq = texts[i - 1] in _EQ_OPS
                after_eq = texts[i + 3] in _EQ_OPS
                eoa = ((after_eq and texts[i + 4] == "msg" and texts[i + 6] == "sender")
                       or (before_eq and texts[i - 2] == "sender" and texts[i - 4] == "msg"))
                _push(f, "tx_origin", (i, before_eq or after_eq or i < cond_until, eoa))
        elif code == _H_BLOCK:
            if texts[i + 1] == "." and texts[i - 1] != ".":
                member = texts[i + 2]
                if member in _BLOCK_MEMBERS:
                    eq = texts[i - 1] in _EQ_OPS or texts[i + 3] in _EQ_OPS
                    _push(f, "block_src", (i, member, eq, i < hash_until))
                elif member == "chainid":
                    f.chainid = True
        elif code == _H_NOW:
            if texts[i - 1] != "." and texts[i + 1] != "(" and kinds[i] == "i":
                eq = texts[i - 1] in _EQ_OPS or texts[i + 1] in _EQ_OPS
                _push(f, "block_src", (i, "now", eq, i < hash_until))
        elif code == _H_INCDEC:
            if kinds[i - 1] == "i" or texts[i - 1] == "]":
                root, scoped, members, _ = _lhs_root(lex, i - 1)
            else:
                j = i + 1
                if texts[j] == "(":
                    j += 1
                root, scoped, members = (j if kinds[j] == "i" else -1), False, ()
            if root >= 0:
                raw_writes.append((i, root, members, scoped, texts[i]))
            o = lex.enclosing(i)
            if not (o > 0 and texts[o] == "(" and texts[o - 1] == "for"):
                f.arith.append(i)
        elif code == _H_DELETE:
            j = i + 1
            if texts[j] == "(":
                j += 1
            if kinds[j] == "i" and kinds[i] == "i":
                raw_writes.append((i, j, (), False, "delete"))
        elif code == _H_EMIT:
            f.emits += 1
        elif code == _H_UNCHECKED:
            if texts[i + 1] == "{" and match[i + 1] > i:
                _push(f, "unchecked", (i + 1, match[i + 1]))
        elif code == _H_ASM:
            end = asm_end.get(i)
            if end:
                _push(f, "asm", i)
                skip = end + 1
        elif code == _H_DO:
            if texts[i + 1] == "{" and match[i + 1] > i:
                be = match[i + 1]
                if texts[be + 1] == "while" and texts[be + 2] == "(" and match[be + 2] > be:
                    _push(f, "loops", (i, be + 2, match[be + 2], i + 1, be))
                else:
                    _push(f, "loops", (i, be, be, i + 1, be))
    return f


def _resolve_loops(lex: SolLex, f: _Facts) -> None:
    """Find the end of loop bodies written without braces.

    Loops are visited last to first so that ``for (...) for (...) stmt;`` reuses the
    inner result instead of rescanning; any other body is a bounded scan to ``;``.
    """
    texts, match = lex.texts, lex.match
    known: dict = {}
    out: list = []
    for kw, ho, hc, b, be in reversed(f.loops):
        if be < 0:
            be = known.get(b, -1)
            if be < 0:
                be = b
                steps = 0
                while be < f.e and texts[be] != ";" and steps < 24:
                    if texts[be] in _OPENERS and match[be] > be:
                        be = match[be]
                    be += 1
                    steps += 1
        known[kw] = be
        out.append((kw, ho, hc, b, be))
    out.reverse()
    f.loops = out


def _local_type(lex: SolLex, a: int) -> str:
    """Type text of the local declared at name token ``a`` (best effort)."""
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    j = a - 1
    for _ in range(3):
        if texts[j] in _PARAM_WORDS:
            j -= 1
    suffix = ""
    for _ in range(4):
        if texts[j] != "]":
            break
        o = match[j]
        if o < 0:
            return ""
        suffix = ("[]" if o == j - 1 else "[n]") + suffix
        j = o - 1
    if texts[j] == ")":
        o = match[j]
        if o > 0 and texts[o - 1] == "mapping":
            value = texts[j - 1] if kinds[j - 1] == "i" else ""
            return "mapping(=>" + value + ")" + suffix
        return ""
    if kinds[j] == "i":
        return texts[j] + suffix
    return ""


# --------------------------------------------------------------------------
# Whole-file analysis
# --------------------------------------------------------------------------
def _version_floor(value: str) -> tuple:
    """``(lowest admitted version or None, floating)`` for a solidity pragma value."""
    parts = _VERSION_RE.findall(value[:200])
    if not parts:
        return None, bool(value.strip())
    lowers = []
    for op, major, minor, patch in parts:
        if op in ("", "^", "~", ">=", ">", "="):
            lowers.append((int(major), int(minor), int(patch or 0)))
    floor = min(lowers) if lowers else (0, 0, 0)
    pinned = len(parts) == 1 and parts[0][0] in ("", "=") and "||" not in value and "*" not in value
    return floor, not pinned


class _Analysis:
    """Per-file context shared by the detectors and the surface summary."""

    def __init__(self, sf: SolFile):
        self.sf = sf
        self.lex: SolLex = sf._lex
        lex = self.lex
        contracts = sf.contracts
        self.by_name: dict = {}
        for ci, contract in enumerate(contracts):
            self.by_name.setdefault(contract.name, ci)
        self.library_names = {c.name for c in contracts if c.kind == "library"}
        for item in list(sf.using_for) + [u for c in contracts for u in c.using_for]:
            text = item.library.replace(" ", "")
            if text.startswith("{"):
                # ``using {Lib.f, g} for T``: only dotted entries name a library.
                names = [part.split(".")[0] for part in text.strip("{}").split(",")[:16] if "." in part]
            else:
                names = [text.split(".")[-1]]
            self.library_names.update(name for name in names if name and name != "*")
        self.contract_names = {c.name for c in contracts if c.kind != "library"}
        self.type_names = set(sf.type_names)
        for contract in contracts:
            self.type_names.update(contract.structs)
            self.type_names.update(contract.enums)
        self.base_ids: list = []
        for contract in contracts:
            ids: list = []
            for base in contract.bases:
                bi = self.by_name.get(base.split(".")[-1])
                if bi is not None and bi not in ids:
                    ids.append(bi)
            self.base_ids.append(ids)
        self._family_budget = _FAMILY_BUDGET
        self.family: list = [self._family(ci) for ci in range(len(contracts))]
        if self._family_budget <= 0:
            _note(sf.notes, "inheritance expansion budget reached; later contracts use direct bases only")
        self.state: list = []
        for ci in range(len(contracts)):
            table: dict = {}
            for bi in self.family[ci]:
                for var in contracts[bi].state_vars:
                    table.setdefault(var.name, var)
            self.state.append(table)
        self.fns: list = []
        self.fn_ci: list = []
        self.own_fn: list = [dict() for _ in contracts]
        self.free_fn: dict = {}
        for ci, contract in enumerate(contracts):
            for fn in contract.functions:
                if fn.has_body:
                    self.own_fn[ci].setdefault(fn.name, []).append(len(self.fns))
                    self.fns.append(fn)
                    self.fn_ci.append(ci)
        for fn in sf.free_functions:
            if fn.has_body:
                self.free_fn.setdefault(fn.name, []).append(len(self.fns))
                self.fns.append(fn)
                self.fn_ci.append(-1)
        self.fid = {id(fn): k for k, fn in enumerate(self.fns)}
        self.ptypes: list = []
        self.returns: list = []
        self.facts: list = []
        for fn in self.fns:
            facts = _scan_body(lex, fn.body_start, fn.body_end)
            ptypes: dict = {}
            for param in fn.params + fn.returns:
                if param.name:
                    ptypes[param.name] = param.type
                    if param.location == "storage":
                        facts.storage_refs = facts.storage_refs | {param.name}
            self.ptypes.append(ptypes)
            self.returns.append({p.name for p in fn.returns if p.name})
            self.facts.append(facts)
        self.mod_facts: dict = {}
        self.mod_def: list = [dict() for _ in contracts]
        for ci, contract in enumerate(contracts):
            for mod in contract.modifiers:
                self.mod_def[ci].setdefault(mod.name, mod)
        self.asm_by_start = {block.start: block for block in sf.assembly_blocks}
        self._resolve_cache: dict = {}
        self._mod_cache: dict = {}
        self._type_cache: dict = {}
        self._priv_cache: dict = {}
        self._ac_cache: dict = {}
        self._guard_cache: dict = {}
        self._callers = None
        self._events: dict = {}
        for k in range(len(self.fns)):
            self._finalize(k)
        self._propagate()
        value = sf.solidity_pragma
        self.floor, self.floating = _version_floor(value) if value else (None, False)

    # -- structure helpers ---------------------------------------------------
    def _family(self, ci: int) -> list:
        """Contract ``ci`` followed by its in-file bases (breadth first, bounded)."""
        base_ids = self.base_ids
        order = [ci]
        if self._family_budget <= 0:
            order.extend(b for b in base_ids[ci] if b != ci)
            return order
        seen = {ci}
        k = 0
        while k < len(order) and len(order) < _MAX_BASES:
            for bi in base_ids[order[k]]:
                if bi not in seen and len(order) < _MAX_BASES:
                    seen.add(bi)
                    order.append(bi)
            k += 1
        self._family_budget -= len(order)
        return order

    def resolve(self, ci: int, name: str) -> tuple:
        """In-file function ids a call to ``name`` from contract ``ci`` may reach."""
        key = (ci, name)
        hit = self._resolve_cache.get(key)
        if hit is None:
            found: list = []
            if ci >= 0:
                for bi in self.family[ci]:
                    found.extend(self.own_fn[bi].get(name, ()))
            found.extend(self.free_fn.get(name, ()))
            hit = tuple(found[:16])
            self._resolve_cache[key] = hit
        return hit

    def events(self, ci: int) -> set:
        hit = self._events.get(ci)
        if hit is None:
            hit = set()
            if ci >= 0:
                for bi in self.family[ci]:
                    hit.update(ev.name for ev in self.sf.contracts[bi].events)
            self._events[ci] = hit
        return hit

    def type_class(self, type_text: str) -> tuple:
        """``(class, dynamic, value class)`` with class in address / value / contract /
        mapping / array."""
        hit = self._type_cache.get(type_text)
        if hit is not None:
            return hit
        text = type_text.replace(" ", "")
        if text.startswith("mapping"):
            value = text[text.rfind("=>") + 2:].rstrip(")]") if "=>" in text else ""
            match_ = re.match(r"[A-Za-z_$][A-Za-z0-9_$.]{0,80}", value)
            inner = self._base_class(match_.group(0)) if match_ else ("value", False)
            hit = ("mapping", False, inner[0])
        elif text.endswith("]"):
            inner = self._base_class(text[:text.find("[")])
            hit = ("array", text.endswith("[]"), inner[0])
        else:
            klass, dynamic = self._base_class(text)
            hit = (klass, dynamic, klass)
        self._type_cache[type_text] = hit
        return hit

    def _base_class(self, base: str) -> tuple:
        if base.endswith("payable"):
            base = base[:-7]
        base = base.split(".")[-1]
        if base == "address":
            return "address", False
        if base in ("string", "bytes"):
            return "value", True
        if _ELEMENTARY_RE.match(base) or not base:
            return "value", False
        if base in self.type_names or base in self.library_names:
            return "value", False
        if base in self.contract_names or base[:1].isupper():
            return "contract", False
        return "value", False

    def var_type(self, k: int, name: str):
        hit = self.ptypes[k].get(name)
        if hit is not None:
            return hit
        a = self.facts[k].locals.get(name)
        if a is not None:
            return _local_type(self.lex, a)
        ci = self.fn_ci[k]
        if ci >= 0:
            var = self.state[ci].get(name)
            if var is not None:
                return var.type
        return None

    def var_origin(self, k: int, name: str) -> str:
        if name in self.ptypes[k]:
            return "parameter"
        if name in self.facts[k].locals:
            return "local"
        ci = self.fn_ci[k]
        if ci >= 0:
            var = self.state[ci].get(name)
            if var is not None:
                return var.mutability or "storage"
        return "unknown"

    def is_privileged(self, name: str) -> bool:
        hit = self._priv_cache.get(name)
        if hit is None:
            hit = bool(_PRIV_RE.search(name[:120]))
            self._priv_cache[name] = hit
        return hit

    # -- per-function post-processing ---------------------------------------
    def _recv_class(self, k: int, rs: int, recv_end: int) -> str:
        lex = self.lex
        texts, kinds, match = lex.texts, lex.kinds, lex.match
        ci = self.fn_ci[k]
        root = texts[rs]
        if kinds[rs] != "i":
            return "unknown"
        if root in ("msg", "tx", "block"):
            # msg.sender / tx.origin / block.coinbase are addresses; everything else is data.
            return "address" if rs + 2 == recv_end and texts[rs + 2] in ("sender", "origin", "coinbase") else "skip"
        if root in _SKIP_ROOTS:
            return "skip"
        if root == "this":
            return "this"
        if texts[rs + 1] == "(" and match[rs + 1] == recv_end:
            if root in ("address", "payable"):
                return "address"
            if _ELEMENTARY_RE.match(root) or root in self.type_names:
                return "value"
            if self.resolve(ci, root):
                return "unknown"
            if root[:1].isupper() or root in self.contract_names:
                return "cast"
            return "unknown"
        type_text = self.var_type(k, root)
        if type_text is not None:
            klass, _, value_class = self.type_class(type_text)
            if rs == recv_end:
                return "value" if klass in ("mapping", "array") else klass
            j = rs + 1
            while j <= recv_end:
                if texts[j] == "[" and match[j] > j:
                    j = match[j] + 1
                else:
                    return "unknown"
            return value_class if klass in ("mapping", "array") else "unknown"
        if root in self.library_names or root in self.contract_names:
            return "lib"
        if root[:1].isupper() and not root.isupper():
            return "lib"
        return "unknown"

    def _finalize(self, k: int) -> None:
        """Classify the calls and writes of function ``k`` and set its direct flags."""
        lex = self.lex
        texts, kinds, match = lex.texts, lex.kinds, lex.match
        f: _Facts = self.facts[k]
        ci = self.fn_ci[k]
        ptypes = self.ptypes[k]
        locals_ = f.locals
        storage_refs = f.storage_refs
        semis = f.semis
        writes: list = []
        ext: list = []
        callees: list = []
        for tok, root, members, scoped, op in f.raw_writes:
            name = texts[root]
            if (name in locals_ or name in ptypes) and name not in storage_refs:
                continue
            pos = tok
            if op != "delete" and op != "++" and op != "--":
                n = bisect_left(semis, tok)
                if n < len(semis):
                    pos = semis[n]
            writes.append((pos, name, members, scoped, op, tok))
        if f.loops:
            _resolve_loops(lex, f)
        direct = 0
        starts: dict = {}             # closing bracket of a call -> first token of its receiver
        for p, open_, has_value in f.mcalls:
            method = texts[p]
            close = match[open_]
            if close < 0:
                continue
            recv_end = p - 2
            rs = starts.get(recv_end)
            if rs is None:
                rs = _expr_start(lex, recv_end)
            starts[close] = rs        # chained calls reuse the walk already done
            rclass = self._recv_class(k, rs, recv_end)
            if rclass == "skip":
                if texts[rs] == "abi" and method == "encodePacked":
                    o = lex.enclosing(rs)
                    if o > 0 and kinds[o - 1] == "i" and texts[o - 1] in _HASH_FUNCS:
                        _push(f, "packed", open_)
                elif texts[rs] == "super" and rs == recv_end:
                    targets = self.resolve(ci, method)
                    if targets:
                        callees.append((p, targets))
                continue
            if method in _SIG_METHODS:
                _push(f, "sig_use", p)
            if rclass == "lib":
                bi = self.by_name.get(texts[rs])
                if bi is not None and rs == recv_end:
                    targets = tuple(self.own_fn[bi].get(method, ())[:16])
                    if targets:
                        callees.append((p, targets))
                        continue
            argc = _argc(lex, open_, close) if method in _ARGC_METHODS else -1
            call = None
            if method in _LOW_LEVEL:
                if rclass != "lib":
                    call = _Call(p, "low", method, rs, open_, close, method == "staticcall", has_value,
                                 0.3 if method == "send" else 0.5, rclass)
            elif method == "transfer" and argc == 1:
                if rclass in ("address", "unknown", "this"):
                    call = _Call(p, "eth", method, rs, open_, close, False, True, 0.3, rclass)
            elif method == "push" or method == "pop":
                name = texts[rs]
                if rclass != "lib" and not ((name in locals_ or name in ptypes) and name not in storage_refs):
                    writes.append((p, name, (), False, method, p))
            elif method in _WRAPPERS:
                call = _Call(p, "wrapper", method, rs, open_, close, False,
                             has_value or method in ("sendValue", "safeTransferETH", "functionCallWithValue"),
                             0.45, rclass)
            elif rclass in ("cast", "contract", "this"):
                call = _Call(p, "high", method, rs, open_, close, method in _VIEW_METHODS, has_value, 0.5, rclass)
            elif rclass == "unknown" and method in _COMMON_EXTERNAL:
                call = _Call(p, "high", method, rs, open_, close, method in _VIEW_METHODS, has_value, 0.4, rclass)
            if call is None:
                continue
            ext.append(call)
            if call.cls == "high":
                if _ERC20_ARGC.get(method) == argc and rclass != "this":
                    call.token = True
                    _push(f, "erc20", call)
                elif method == "getReserves" or method == "slot0":
                    _push(f, "spot", call)
                elif (method == "balanceOf" and close == open_ + 5 and texts[open_ + 1] == "address"
                      and texts[open_ + 3] == "this"):
                    _push(f, "spot_balance", call)
            if call.has_value or method in _VALUE_METHODS:
                direct |= _T_MOVES
            if not call.view:
                direct |= _T_EXT
        events = None
        for p, name in f.icalls:
            targets = self.resolve(ci, name)
            if targets:
                callees.append((p, targets))
                continue
            if name in _PLAIN_CALLBACKS:
                close = match[p + 1]
                if close > p:
                    ext.append(_Call(p, "wrapper", name, p, p + 1, close, False, False, 0.4, "internal"))
                    direct |= _T_EXT
                continue
            if name[:1].isupper():
                if events is None:
                    events = self.events(ci)
                if name in events:
                    f.emits += 1      # pre-0.4.21 event syntax without ``emit``
        if ext:
            ext.sort(key=_call_index)
            f.ext = ext
        if writes:
            writes.sort()
            f.writes = writes
            direct |= _T_WRITE
        if callees:
            callees.sort()
            f.callees = callees
            reach: set = set()
            for _, targets in callees:
                reach.update(targets)
            reach.discard(k)
            if reach:
                f.callee_set = reach
        asm_ops: set = set()
        for kw in f.asm:
            asm_ops.update(self.asm_by_start[kw].opcodes)
        if f.msg_value or "callvalue" in asm_ops:
            direct |= _T_VALUE
        if f.sender_check:
            direct |= _T_SENDER
        if f.selfdestruct or "selfdestruct" in asm_ops:
            direct |= _T_DESTRUCT | _T_MOVES
        if f.emits:
            direct |= _T_EMIT
        if not direct & _T_MOVES and not _VALUE_PLAIN.isdisjoint(f.called):
            direct |= _T_MOVES
        f.flags = direct
        priv: set = set()
        for _, name, members, scoped, op, _tok in writes:
            if scoped or (op != "=" and op != "delete"):
                continue
            if self.is_privileged(name):
                priv.add(name)
            else:
                for member in members:
                    if self.is_privileged(member):
                        priv.add(name + "." + member)
                        break
        if priv:
            f.priv = priv

    def _propagate(self) -> None:
        facts = self.facts
        for _ in range(_PROPAGATE_ROUNDS):
            changed = False
            for f in facts:
                if not f.callee_set:
                    continue
                flags = f.flags
                for g in f.callee_set:
                    h = facts[g]
                    flags |= h.flags
                    if h.priv and len(f.priv) < 8 and not h.priv <= f.priv:
                        f.priv = f.priv | h.priv
                        changed = True
                if flags != f.flags:
                    f.flags = flags
                    changed = True
            if not changed:
                break

    def callers(self) -> list:
        if self._callers is None:
            table: list = [[] for _ in self.fns]
            for k, f in enumerate(self.facts):
                for g in f.callee_set:
                    table[g].append(k)
            self._callers = table
        return self._callers

    def modifier_facts(self, ci: int, name: str):
        """Facts for an in-file modifier visible from contract ``ci``, or ``None``."""
        if ci < 0:
            return None
        for bi in self.family[ci]:
            mod = self.mod_def[bi].get(name)
            if mod is not None and mod.has_body:
                key = (bi, name)
                hit = self.mod_facts.get(key)
                if hit is None:
                    hit = _scan_body(self.lex, mod.body_start, mod.body_end)
                    self.mod_facts[key] = hit
                return hit
        return None

    def _calls_look_like_checks(self, ci: int, called: set) -> bool:
        for name in called:
            if _AC_CALL_RE.match(name[:120]):
                return True
            for g in self.resolve(ci, name):
                if self.facts[g].flags & _T_SENDER:
                    return True
        return False

    def _modifier_looks_like(self, ci: int, name: str, what: str) -> bool:
        """Body-based verdict for an in-file modifier: sender check, or lock variable write."""
        key = (ci, name, what)
        hit = self._mod_cache.get(key)
        if hit is None:
            mf = self.modifier_facts(ci, name.split(".")[-1])
            if mf is None:
                hit = False
            elif what == "access":
                hit = mf.sender_check or self._calls_look_like_checks(ci, mf.called)
            else:
                hit = any(_LOCK_VAR_RE.search(self.lex.texts[w[1]][:120]) for w in mf.raw_writes)
            self._mod_cache[key] = hit
        return hit

    def has_access_control(self, k: int) -> bool:
        hit = self._ac_cache.get(k)
        if hit is None:
            fn = self.fns[k]
            f = self.facts[k]
            ci = self.fn_ci[k]
            hit = bool(f.flags & _T_SENDER)
            if not hit:
                for name in fn.modifiers:
                    if _AC_MOD_RE.search(name[:120]) or self._modifier_looks_like(ci, name, "access"):
                        hit = True
                        break
            if not hit:
                hit = self._calls_look_like_checks(ci, f.called)
            self._ac_cache[k] = hit
        return hit

    def has_guard(self, k: int) -> bool:
        hit = self._guard_cache.get(k)
        if hit is None:
            fn = self.fns[k]
            ci = self.fn_ci[k]
            hit = False
            for name in fn.modifiers:
                if _GUARD_RE.search(name[:120]) or self._modifier_looks_like(ci, name, "guard"):
                    hit = True
                    break
            if not hit:
                hit = any(_LOCK_VAR_RE.search(w[1][:120]) for w in self.facts[k].writes)
            self._guard_cache[k] = hit
        return hit

    def fn_text(self, k: int) -> str:
        f = self.facts[k]
        if f.text is None:
            fn = self.fns[k]
            f.text = " ".join(self.lex.texts[fn.header_start:min(fn.body_end, fn.header_start + 20000)])
        return f.text

    def ident_positions(self, k: int) -> dict:
        f = self.facts[k]
        if f.idents is None:
            table: dict = {}
            texts, kinds = self.lex.texts, self.lex.kinds
            for i in range(f.s + 1, f.e):
                if kinds[i] == "i":
                    table.setdefault(texts[i], []).append(i)
            f.idents = table
        return f.idents

    def label(self, k: int) -> str:
        fn = self.fns[k]
        name = fn.name or fn.kind
        return (fn.contract + "." if fn.contract else "") + name + "()"


def _analysis(sf: SolFile) -> _Analysis:
    if sf._analysis is None:
        sf._analysis = _Analysis(sf)
    return sf._analysis


# --------------------------------------------------------------------------
# Signals
# --------------------------------------------------------------------------
class _Emitter:
    def __init__(self, an: _Analysis, filename: str):
        self.an = an
        self.lex = an.lex
        self.prefix = clip(filename, 120) + ":" if filename else ""
        self.signals: list = []
        self.counts: dict = {}
        self.dropped: dict = {}

    def add(self, kind: str, tail: str, severity: str, confidence: float, token: int,
            evidence: Any = "", detail: dict | None = None, k: int = -1) -> None:
        doc = _DOCS[kind]
        seen = self.counts.get(kind, 0)
        if seen >= _PER_KIND_CAP:
            self.dropped[kind] = self.dropped.get(kind, 0) + 1
            return
        self.counts[kind] = seen + 1
        if isinstance(evidence, tuple):
            evidence = self.lex.excerpt(evidence[0], evidence[1])
        if _SEV_RANK[severity] > _SEV_RANK[doc.max_severity]:
            severity = doc.max_severity
        line, col = self.lex.line_col(token) if self.lex.count else (1, 1)
        info = {"line": line}
        if k >= 0:
            fn = self.an.fns[k]
            info["contract"] = fn.contract
            info["function"] = fn.name or fn.kind
        if detail:
            info.update(detail)
        self.signals.append(Signal(
            analyzer=_ANALYZER, kind=kind, title=clip("%s review candidate: %s" % (doc.label, tail), 200),
            severity=severity, confidence=max(0.05, min(confidence, 0.9)), evidence=evidence,
            location="%s%d:%d" % (self.prefix, line, col), detail=info, references=doc.references))


def _ev(first: int, last: int) -> tuple:
    """Token range to excerpt later, so capped signals never pay for their evidence."""
    return first, last


def _span(lex: SolLex, an: _Analysis, k: int, token: int) -> tuple:
    """Token range of the statement around ``token`` inside function ``k``."""
    semis = an.facts[k].semis
    n = bisect_left(semis, token)
    start = semis[n - 1] + 1 if n else an.facts[k].s + 1
    end = semis[n] if n < len(semis) else an.facts[k].e - 1
    if token - start > 24:
        start = token - 8
    for j in range(token - 1, start - 1, -1):
        # Drop enclosing block openers ("unchecked {", "if (...) {") from the excerpt.
        if lex.texts[j] in ("{", "}") and lex.match[j] >= 0 and not start <= lex.match[j] <= end:
            start = j + 1
            break
    return start, end


def _detect_cei(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    facts = an.facts
    for k, fn in enumerate(an.fns):
        f = facts[k]
        if fn.mutability in ("view", "pure") or fn.kind == "constructor":
            continue
        if not (f.flags & _T_EXT and f.flags & _T_WRITE):
            continue
        first = None
        for call in f.ext:
            if not call.view:
                first = (call.idx, call.method, call.conf, "", call.rs, call.close)
                break
        for site, targets in f.callees:
            if first is not None and site >= first[0]:
                break
            if any(facts[g].flags & _T_EXT for g in targets):
                first = (site, lex.texts[site], 0.4, lex.texts[site], site, lex.match[site + 1])
                break
        if first is None:
            continue
        call_pos = first[0]
        later = None
        for write in f.writes:
            if write[0] > call_pos:
                later = (write[5], write[1], "")
                break
        for site, targets in f.callees:
            if site <= call_pos:
                continue
            if later is not None and site >= later[0]:
                break
            if any(facts[g].flags & _T_WRITE for g in targets):
                later = (site, lex.texts[site] + "()", lex.texts[site])
                break
        if later is None or an.has_guard(k):
            continue
        confidence = first[2]
        if fn.visibility in ("internal", "private"):
            callers = an.callers()[k]
            if callers and all(an.has_guard(c) for c in callers):
                continue
            confidence -= 0.1
        severity = "medium" if confidence >= 0.4 else "low"
        after = "%s writes state" % clip(later[1], 60) if later[2] else "%s is written" % clip(later[1], 60)
        em.add(K_CEI, "%s() is called before %s in %s" % (clip(first[1], 60), after, an.label(k)),
            severity, confidence, call_pos, _ev(first[4], first[5]),
            {"call": first[1], "call_via_internal": first[3], "write": later[1],
             "write_via_internal": later[2], "write_line": lex.line_col(later[0])[0],
             "visibility": fn.visibility, "modifiers": list(fn.modifiers)}, k)


def _detect_low_level(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    for k, fn in enumerate(an.fns):
        f = an.facts[k]
        for call in f.ext:
            if call.cls != "low":
                continue
            method = call.method
            if method in ("delegatecall", "callcode"):
                target = texts[call.rs]
                if target in ("address", "payable") and texts[call.rs + 1] == "(":
                    target = texts[call.rs + 2]
                origin = "expression" if kinds[call.rs] != "i" else an.var_origin(k, target)
                if target != "this" and origin not in ("constant", "immutable"):
                    confidence = {"parameter": 0.6, "storage": 0.5, "transient": 0.5, "local": 0.45}.get(origin, 0.4)
                    em.add(K_DELEGATECALL, "%s target %s comes from %s in %s" % (
                        method, clip(target, 60), origin, an.label(k)),
                        "medium", confidence, call.idx, _ev(call.rs, call.close),
                        {"target": clip(target, 80), "target_origin": origin, "method": method}, k)
            reason = ""
            rs = call.rs
            if _is_statement_start(lex, rs) and texts[call.close + 1] == ";":
                reason = "result is discarded"
            elif texts[rs - 1] == "=":
                b = rs - 2
                var = ""
                if texts[b] == ")":
                    o = match[b]
                    if o >= 0:
                        j = o + 1
                        while j < b and texts[j] != ",":
                            j += 1
                        if kinds[j - 1] == "i" and j - 1 > o:
                            var = texts[j - 1]
                        else:
                            reason = "success slot of the tuple is empty"
                elif kinds[b] == "i":
                    var = texts[b]
                if var and var not in an.returns[k]:
                    positions = an.ident_positions(k).get(var, ())
                    if bisect_right(positions, call.close) >= len(positions):
                        reason = "success flag %s is never read" % clip(var, 40)
            if reason:
                severity = "low" if method == "staticcall" else "medium"
                em.add(K_UNCHECKED_CALL, "%s in %s: %s" % (method, an.label(k), reason),
                       severity, 0.6, call.idx, _ev(rs, call.close + 1),
                       {"method": method, "reason": reason, "sends_value": call.has_value}, k)


def _detect_tx_origin(an: _Analysis, em: _Emitter) -> None:
    for k in range(len(an.fns)):
        f = an.facts[k]
        for token, compared, eoa in f.tx_origin:
            if not compared:
                continue
            if eoa:
                em.add(K_TX_ORIGIN, "tx.origin compared with msg.sender in %s (EOA-only gate)" % an.label(k),
                       "low", 0.4, token, _span(an.lex, an, k, token), {"eoa_check": True}, k)
            else:
                em.add(K_TX_ORIGIN, "tx.origin used in a comparison in %s" % an.label(k),
                       "medium", 0.6, token, _span(an.lex, an, k, token), {"eoa_check": False}, k)


def _entry_points(an: _Analysis, k: int) -> list:
    """Public / external functions that reach function ``k`` through in-file calls."""
    callers = an.callers()
    seen = {k}
    queue = [k]
    out: list = []
    while queue and len(seen) <= 64:
        g = queue.pop()
        if an.fns[g].visibility in ("public", "external") and an.fns[g].kind != "constructor":
            out.append(g)
        for c in callers[g]:
            if c not in seen:
                seen.add(c)
                queue.append(c)
    return sorted(out)


def _detect_selfdestruct(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    for k in range(len(an.fns)):
        f = an.facts[k]
        sites = list(f.selfdestruct)
        for kw in f.asm:
            if "selfdestruct" in an.asm_by_start[kw].opcodes:
                sites.append(kw)
        if not sites:
            continue
        entries = _entry_points(an, k)
        unprotected = [g for g in entries if not an.has_access_control(g)]
        names = [an.label(g) for g in entries[:8]]
        for token in sorted(sites):
            if unprotected:
                em.add(K_SELFDESTRUCT, "selfdestruct reachable from %s with no access-control-looking check" % (
                    an.label(unprotected[0])), "medium", 0.6, token, _span(lex, an, k, token),
                    {"entry_points": names, "unprotected": [an.label(g) for g in unprotected[:8]]}, k)
            elif entries:
                em.add(K_SELFDESTRUCT, "selfdestruct reachable from %s (entry points look restricted)" % names[0],
                       "low", 0.4, token, _span(lex, an, k, token), {"entry_points": names, "unprotected": []}, k)
            else:
                em.add(K_SELFDESTRUCT, "selfdestruct in %s with no public entry point in this file" % an.label(k),
                       "info", 0.3, token, _span(lex, an, k, token), {"entry_points": [], "unprotected": []}, k)


def _is_state_changing_entry(fn: SolFunction) -> bool:
    return (fn.visibility in ("public", "external") and fn.mutability not in ("view", "pure")
            and fn.kind != "constructor")


def _detect_access(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    contracts = an.sf.contracts
    for k, fn in enumerate(an.fns):
        f = an.facts[k]
        ci = an.fn_ci[k]
        is_init = bool(_INIT_FN_RE.match(fn.name[:120]))
        is_upgrade = bool(_UPGRADE_FN_RE.match(fn.name[:120]))
        if is_upgrade and (fn.name == "_authorizeUpgrade" or _is_state_changing_entry(fn)):
            if not an.has_access_control(k):
                em.add(K_UPGRADE_FN, "%s has no access-control-looking modifier or msg.sender check" % an.label(k),
                       "medium", 0.6, fn.header_start, _ev(fn.header_start, fn.body_start),
                       {"visibility": fn.visibility, "modifiers": list(fn.modifiers)}, k)
            continue
        if not _is_state_changing_entry(fn):
            continue
        if is_init:
            guarded = (any(_INIT_MOD_RE.search(m[:120]) for m in fn.modifiers) or an.has_access_control(k)
                       or bool(_INIT_FLAG_RE.search(an.fn_text(k))))
            if not guarded and f.flags & _T_WRITE:
                em.add(K_INITIALIZER, "%s is callable by anyone and has no initializer-like guard" % an.label(k),
                       "medium", 0.55, fn.header_start, _ev(fn.header_start, fn.body_start),
                       {"visibility": fn.visibility, "modifiers": list(fn.modifiers),
                        "privileged_writes": sorted(f.priv)[:8]}, k)
            continue
        if not f.priv:
            continue
        names = sorted(f.priv)[:8]
        if not an.has_access_control(k):
            token = fn.header_start
            for write in f.writes:
                if write[1] in f.priv or write[1].split(".")[0] in {n.split(".")[0] for n in f.priv}:
                    token = write[5]
                    break
            em.add(K_PRIV_WRITE, "%s writes %s with no access-control-looking modifier or msg.sender check" % (
                an.label(k), clip(", ".join(names), 80)), "medium", 0.5, token,
                _span(lex, an, k, token) if token != fn.header_start else _ev(fn.header_start, fn.body_start),
                {"variables": names, "visibility": fn.visibility, "modifiers": list(fn.modifiers)}, k)
        if not f.flags & _T_EMIT and fn.kind == "function":
            em.add(K_EVENT, "%s changes %s without emitting an event" % (an.label(k), clip(", ".join(names), 80)),
                   "info", 0.4, fn.header_start, _ev(fn.header_start, fn.body_start),
                   {"variables": names}, k)
    for ci, contract in enumerate(contracts):
        if contract.kind in ("interface", "library"):
            continue
        has_initializer = any(_INIT_FN_RE.match(fn.name[:120]) and fn.kind == "function"
                              and any(_INIT_MOD_RE.search(m[:120]) for m in fn.modifiers)
                              for fn in contract.functions)
        if not has_initializer and not any(_UPGRADEABLE_BASE_RE.search(b[:120]) for b in contract.bases):
            continue
        for fn in contract.functions:
            k = an.fid.get(id(fn), -1)
            if fn.kind != "constructor" or k < 0:
                continue
            f = an.facts[k]
            written: list = []
            token = -1
            for write in f.writes:
                var = an.state[ci].get(write[1])
                if var is not None and var.mutability in ("immutable", "constant"):
                    continue
                written.append(write[1])
                if token < 0:
                    token = write[5]
            via = [lex.texts[site] for site, targets in f.callees
                   if any(an.facts[g].flags & _T_WRITE for g in targets)]
            if not written and not via:
                continue
            if token < 0:
                token = fn.header_start
            em.add(K_UPGRADE_CTOR, "constructor of upgradeable-looking %s writes state (%s)" % (
                contract.name, clip(", ".join(sorted(set(written + via))[:6]), 80)),
                "low", 0.5, token, _span(lex, an, k, token),
                {"variables": sorted(set(written))[:8], "via_internal": sorted(set(via))[:8],
                 "bases": list(contract.bases)[:8]}, k)


def _detect_arithmetic(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    texts = lex.texts
    for k in range(len(an.fns)):
        f = an.facts[k]
        for o, c in f.unchecked:
            lo = bisect_right(f.arith, o)
            hi = bisect_left(f.arith, c)
            if hi <= lo:
                continue
            ops = sorted({texts[i] for i in f.arith[lo:hi][:64]})
            counter = c - o - 1 <= 4 and all(op in ("++", "--", "+=", "-=") for op in ops)
            if counter:
                em.add(K_UNCHECKED_MATH, "counter step inside unchecked block in %s" % an.label(k),
                       "info", 0.3, o - 1, _ev(o - 1, c), {"operators": ops, "count": hi - lo,
                                                                    "counter_pattern": True}, k)
            else:
                em.add(K_UNCHECKED_MATH, "%d arithmetic operation(s) inside unchecked block in %s" % (
                    hi - lo, an.label(k)), "low", 0.45, o - 1, _ev(o - 1, c),
                    {"operators": ops, "count": hi - lo, "counter_pattern": False}, k)
    if an.floor is None or an.floor >= (0, 8, 0):
        return
    sf = an.sf
    safemath = any(_SAFEMATH_RE.search(item.path) or any(_SAFEMATH_RE.search(s) for s in item.symbols)
                   for item in sf.imports)
    safemath = safemath or any(_SAFEMATH_RE.search(name) for name in an.library_names)
    per_contract: dict = {}
    for k, fn in enumerate(an.fns):
        f = an.facts[k]
        if f.arith:
            entry = per_contract.setdefault(an.fn_ci[k], [0, [], k])
            entry[0] += len(f.arith)
            if len(entry[1]) < 5:
                entry[1].append(f.arith[0])
    for ci in sorted(per_contract):
        total, samples, k = per_contract[ci]
        name = sf.contracts[ci].name if ci >= 0 else "free functions"
        detail = {"operators": total, "pragma": sf.solidity_pragma, "safemath_in_scope": safemath,
                  "sample_lines": [lex.line_col(t)[0] for t in samples], "contract": name}
        if safemath:
            em.add(K_OLD_MATH, "%d raw arithmetic operator(s) in %s alongside SafeMath (pragma %s)" % (
                total, name, sf.solidity_pragma), "info", 0.3, samples[0], _span(lex, an, k, samples[0]), detail)
        else:
            em.add(K_OLD_MATH, "%d raw arithmetic operator(s) in %s under pragma %s with no SafeMath-looking library" % (
                total, name, sf.solidity_pragma), "medium", 0.45, samples[0], _span(lex, an, k, samples[0]), detail)


def _operand_end(lex: SolLex, j: int) -> int:
    """Last token of the operand starting at token ``j`` or -1."""
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    if texts[j] in ("-", "+", "!", "~"):
        j += 1
    if texts[j] == "(":
        end = match[j]
        if end < 0:
            return -1
    elif kinds[j] in ("i", "n"):
        end = j
        if kinds[j + 1] == "u":
            end += 1
    else:
        return -1
    for _ in range(16):
        nxt = texts[end + 1]
        if nxt == "." and kinds[end + 2] == "i":
            end += 2
        elif (nxt == "(" or nxt == "[") and match[end + 1] > end:
            end = match[end + 1]
        else:
            break
    return end


def _detect_div_mul(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    for k in range(len(an.fns)):
        f = an.facts[k]
        if not f.divs or not f.muls:
            continue
        hits: list = []
        for d in f.divs:
            end = _operand_end(lex, d + 1)
            if end < 0:
                continue
            nxt = texts[end + 1]
            if nxt == "*":
                hits.append((d, "result multiplied in the same expression", 0.5))
            elif nxt == ")":
                o = lex.enclosing(d)
                if o > 0 and match[o] == end + 1 and (kinds[o - 1] != "i" or texts[o - 1] in _NOT_TYPE):
                    if texts[end + 2] == "*" or texts[o - 1] == "*":
                        hits.append((d, "parenthesised quotient is multiplied", 0.5))
        if not hits and f.div_vars:
            idents = an.ident_positions(k)
            for root, d in f.div_vars[:32]:
                name = texts[root]
                positions = idents.get(name, ())
                for pos in positions[bisect_right(positions, d):][:32]:
                    if texts[pos + 1] == "*" or (texts[pos - 1] == "*" and texts[pos + 1] != "("):
                        hits.append((pos, "%s holds a quotient and is multiplied later" % clip(name, 40), 0.35))
                        break
                if hits:
                    break
        if hits:
            token, reason, confidence = hits[0]
            em.add(K_DIV_MUL, "%s in %s" % (reason, an.label(k)), "low", confidence, token,
                   _span(lex, an, k, token), {"occurrences": len(hits), "reason": reason}, k)


def _statement_has(positions: list, semis: list, token: int) -> bool:
    n = bisect_left(semis, token)
    lo = semis[n - 1] if n else -1
    hi = semis[n] if n < len(semis) else 1 << 60
    m = bisect_right(positions, lo)
    return m < len(positions) and positions[m] < hi


def _detect_block_values(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    for k, fn in enumerate(an.fns):
        f = an.facts[k]
        if not f.block_src:
            continue
        ci = an.fn_ci[k]
        random_hit = None
        eq_hit = None
        randomish = None
        for token, name, eq, in_hash in f.block_src:
            if name == "now":
                if "now" in f.locals or (ci >= 0 and "now" in an.state[ci]):
                    continue
                if an.floor is not None and an.floor >= (0, 7, 0):
                    continue
            if eq and eq_hit is None and name != "coinbase" and name != "difficulty":
                eq_hit = (token, name)
            modulo = _statement_has(f.mods, f.semis, token)
            if not in_hash and not modulo:
                continue
            if randomish is None:
                randomish = bool(_RANDOMISH_RE.search(an.fn_text(k)))
            strong = name in ("blockhash", "prevrandao", "difficulty", "coinbase")
            if in_hash:
                confidence = 0.6 if (modulo or randomish) else (0.45 if strong else 0.3)
            elif strong or randomish:
                confidence = 0.55 if randomish else 0.45
            else:
                continue
            if random_hit is None or confidence > random_hit[2]:
                random_hit = (token, name, confidence, in_hash, modulo)
        if random_hit is not None:
            token, name, confidence, in_hash, modulo = random_hit
            label = "blockhash" if name == "blockhash" else ("now" if name == "now" else "block." + name)
            how = "hashed" if in_hash else "reduced with %"
            em.add(K_RANDOM, "%s is %s in %s" % (label, how, an.label(k)),
                   "medium" if confidence >= 0.55 else "low", confidence, token, _span(lex, an, k, token),
                   {"source": label, "hashed": in_hash, "modulo": modulo}, k)
        if eq_hit is not None:
            token, name = eq_hit
            label = "blockhash" if name == "blockhash" else ("now" if name == "now" else "block." + name)
            em.add(K_BLOCK_EQ, "%s compared with == or != in %s" % (label, an.label(k)),
                   "low", 0.35 if name == "number" else 0.5, token, _span(lex, an, k, token), {"source": label}, k)


def _detect_spot_price(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    texts, kinds = lex.texts, lex.kinds
    for k, fn in enumerate(an.fns):
        f = an.facts[k]
        if f.spot and fn.name not in ("getReserves", "slot0"):
            call = f.spot[0]
            has_math = bool(f.muls or f.divs)
            confidence = 0.5 if has_math else 0.35
            twap = bool(_TWAP_RE.search(an.fn_text(k)))
            if twap:
                confidence = 0.25
            em.add(K_SPOT, "%s() read in %s%s" % (call.method, an.label(k),
                                                 " together with multiplication or division" if has_math else ""),
                   "medium" if confidence >= 0.5 else "low", confidence, call.idx,
                   _ev(call.rs, call.close),
                   {"source": call.method, "pricing_math": has_math, "twap_hint": twap,
                    "reads": len(f.spot)}, k)
        for call in f.spot_balance:
            how = ""
            if _statement_has(f.muls, f.semis, call.idx) or _statement_has(f.divs, f.semis, call.idx):
                how = "used in multiplication or division in the same statement"
            elif texts[call.rs - 1] == "=" and kinds[call.rs - 2] == "i":
                name = texts[call.rs - 2]
                positions = an.ident_positions(k).get(name, ())
                for pos in positions[bisect_right(positions, call.close):][:32]:
                    if texts[pos + 1] in ("*", "/") or texts[pos - 1] in ("*", "/"):
                        how = "assigned to %s, which is later multiplied or divided" % clip(name, 40)
                        break
            if how:
                em.add(K_SPOT, "balanceOf(address(this)) %s in %s" % (how, an.label(k)),
                       "medium", 0.4, call.idx, _span(lex, an, k, call.idx),
                       {"source": "balanceOf(address(this))", "pricing_math": True, "twap_hint": False,
                        "reads": len(f.spot_balance)}, k)
                break


def _detect_erc20(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    texts, match = lex.texts, lex.match
    sf = an.sf
    safe_lib = any(_SAFE_ERC20_RE.search(name) for name in an.library_names) or any(
        _SAFE_ERC20_RE.search(item.path) for item in sf.imports)
    for k in range(len(an.fns)):
        f = an.facts[k]
        zero_seen = False
        approve_hit = None
        for call in f.ext:
            method = call.method
            if method == "approve" or method == "safeApprove":
                if call.cls == "high" and not call.token:
                    continue
                second = -1
                j = call.open + 1
                limit = min(call.close, call.open + 64)
                while j < limit:
                    if texts[j] == ",":
                        second = j + 1
                        break
                    if texts[j] in _OPENERS and match[j] > j:
                        j = match[j]
                    j += 1
                if second < 0:
                    continue
                if call.close == second + 1 and texts[second] in _ZERO_LITERALS:
                    zero_seen = True
                elif not zero_seen and approve_hit is None:
                    approve_hit = call
        if approve_hit is not None:
            em.add(K_APPROVE, "%s with a non-zero amount and no zero-first reset in %s" % (
                approve_hit.method, an.label(k)), "info", 0.4, approve_hit.idx,
                _ev(approve_hit.rs, approve_hit.close), {"method": approve_hit.method}, k)
        for call in f.erc20:
            receiver = lex.excerpt(call.rs, call.idx - 2, 12)
            if _NFT_RE.search(receiver):
                continue
            ignored = _is_statement_start(lex, call.rs) and texts[call.close + 1] == ";"
            detail = {"method": call.method, "receiver": receiver, "safe_erc20_in_scope": safe_lib}
            if ignored:
                em.add(K_ERC20_IGNORED, "%s() result is dropped in %s" % (call.method, an.label(k)),
                       "medium", call.conf, call.idx, _ev(call.rs, call.close + 1), detail, k)
            elif call.method != "approve":
                em.add(K_ERC20_RAW, "%s() called directly rather than through a SafeERC20-style wrapper in %s" % (
                    call.method, an.label(k)), "info", 0.4, call.idx, _ev(call.rs, match[call.open]),
                    detail, k)


def _count_between(positions: list, lo: int, hi: int) -> int:
    return bisect_left(positions, hi) - bisect_right(positions, lo)


def _detect_loops(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    texts, kinds = lex.texts, lex.kinds
    for k, fn in enumerate(an.fns):
        f = an.facts[k]
        if not f.loops:
            continue
        ext_positions = [c.idx for c in f.ext if not c.view]
        write_positions = [w[5] for w in f.writes]
        for site, targets in f.callees:
            if any(an.facts[g].flags & _T_EXT for g in targets):
                ext_positions.append(site)
            if any(an.facts[g].flags & _T_WRITE for g in targets):
                write_positions.append(site)
        ext_positions.sort()
        write_positions.sort()
        delegate_positions = [c.idx for c in f.ext if c.method == "delegatecall"]
        flagged_until = -1
        value_done = False
        for kw, ho, hc, bs, be in f.loops:
            if not value_done and be > kw:
                inside = _count_between(f.msg_value, kw, be + 1)
                if inside:
                    token = f.msg_value[bisect_right(f.msg_value, kw)]
                    em.add(K_VALUE_LOOP, "msg.value is read inside a loop in %s" % an.label(k),
                           "medium", 0.6, token, _span(lex, an, k, token), {"variant": "msg.value"}, k)
                    value_done = True
                elif fn.mutability == "payable" and _count_between(delegate_positions, kw, be + 1):
                    token = delegate_positions[bisect_right(delegate_positions, kw)]
                    em.add(K_VALUE_LOOP, "delegatecall inside a loop of payable %s" % an.label(k),
                           "medium", 0.5, token, _span(lex, an, k, token), {"variant": "delegatecall"}, k)
                    value_done = True
            if kw < flagged_until:
                continue
            bound_name = ""
            for j in range(ho + 1, min(hc, ho + 64)):
                if texts[j] == "length" and texts[j - 1] == "." and kinds[j - 2] in ("i", "p"):
                    root = _expr_start(lex, j - 2)
                    if kinds[root] == "i":
                        bound_name = texts[root]
                        break
            if not bound_name:
                continue
            origin = an.var_origin(k, bound_name)
            declared = an.var_type(k, bound_name) or ""
            if declared.endswith("]") and not declared.endswith("[]"):
                continue      # fixed-size array: the bound is a compile-time constant
            ext_n = _count_between(ext_positions, ho, be + 1)
            write_n = _count_between(write_positions, hc, be + 1)
            detail = {"bound": clip(bound_name, 80) + ".length", "bound_origin": origin,
                      "external_calls": ext_n, "storage_writes": write_n}
            if origin in ("storage", "unknown", "transient"):
                what = "storage array" if origin != "unknown" else "array not declared in this file"
                if ext_n:
                    em.add(K_LOOP, "loop over %s %s makes external calls in %s" % (
                        what, clip(bound_name, 60), an.label(k)), "medium", 0.5, kw, _ev(kw, hc), detail, k)
                    flagged_until = be
                elif write_n:
                    em.add(K_LOOP, "loop over %s %s writes storage in %s" % (
                        what, clip(bound_name, 60), an.label(k)), "low", 0.45, kw, _ev(kw, hc), detail, k)
                    flagged_until = be
            elif ext_n and origin in ("parameter", "local"):
                em.add(K_LOOP, "loop over caller-supplied %s makes external calls in %s" % (
                    clip(bound_name, 60), an.label(k)), "low", 0.35, kw, _ev(kw, hc), detail, k)
                flagged_until = be


def _detect_signatures(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    contracts = an.sf.contracts
    for k, fn in enumerate(an.fns):
        f = an.facts[k]
        if f.ecrecover and not f.zero_cmp:
            token = f.ecrecover[0]
            em.add(K_ECRECOVER, "ecrecover result is used in %s without an address(0) comparison" % an.label(k),
                   "medium", 0.5, token, _span(lex, an, k, token), {}, k)
        if not (f.ecrecover or f.sig_use):
            continue
        ci = an.fn_ci[k]
        if ci >= 0 and contracts[ci].kind == "library":
            continue
        text = an.fn_text(k)
        has_nonce = bool(_NONCE_RE.search(text))
        has_chain = f.chainid or bool(_CHAIN_RE.search(text))
        has_domain = bool(_DOMAIN_RE.search(text))
        if has_nonce and (has_chain or has_domain):
            continue
        digest_param = any(_DIGEST_PARAM_RE.search(p.name) for p in fn.params)
        if not has_nonce and not (has_chain or has_domain):
            severity, confidence, what = "medium", 0.45, "no nonce, chain id or domain separator"
        elif not has_nonce:
            severity, confidence, what = "low", 0.4, "no nonce-like identifier"
        else:
            severity, confidence, what = "low", 0.35, "no chain id or domain separator"
        if digest_param:
            confidence -= 0.1
        if fn.mutability in ("view", "pure"):
            confidence -= 0.1
        token = (f.ecrecover or f.sig_use)[0]
        em.add(K_REPLAY, "signature verified in %s with %s in the same function" % (an.label(k), what),
               severity if confidence >= 0.4 else "low", confidence, token, _span(lex, an, k, token),
               {"nonce": has_nonce, "chain_id": has_chain, "domain_separator": has_domain,
                "digest_passed_in": digest_param}, k)


def _detect_packed(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    texts, kinds, match = lex.texts, lex.kinds, lex.match
    for k in range(len(an.fns)):
        f = an.facts[k]
        for o in f.packed:
            c = match[o]
            if c < 0:
                continue
            dynamic: list = []
            a = o + 1
            j = a
            limit = min(c, o + 256)
            while j <= limit:
                if j == c or texts[j] == ",":
                    b = j - 1
                    if b == a and kinds[a] == "i":
                        type_text = an.var_type(k, texts[a])
                        if type_text is not None:
                            klass, dyn, _ = an.type_class(type_text)
                            if dyn:
                                dynamic.append(texts[a])
                    elif b >= a + 2 and texts[a] == "msg" and texts[a + 2] == "data":
                        dynamic.append("msg.data")
                    elif (b >= a + 3 and texts[a] in ("bytes", "string") and texts[a + 1] == "("
                          and match[a + 1] == b and kinds[a + 2] != "s"):
                        dynamic.append(lex.excerpt(a, b, 8))
                    a = j + 1
                elif texts[j] in _OPENERS and match[j] > j:
                    j = match[j]
                j += 1
            if len(dynamic) >= 2:
                em.add(K_PACKED, "abi.encodePacked hashes %d dynamic arguments in %s" % (len(dynamic), an.label(k)),
                       "low", 0.55, o - 1, _ev(o - 3, c),
                       {"dynamic_arguments": [clip(d, 60) for d in dynamic[:8]]}, k)


def _declaration_start(lex: SolLex, token: int) -> int:
    for j in range(token - 1, max(token - 16, -1), -1):
        if lex.texts[j] in (";", "{", "}"):
            return j + 1
    return max(token - 3, 0)


def _detect_file_level(an: _Analysis, em: _Emitter) -> None:
    sf = an.sf
    lex = an.lex
    solidity = [p for p in sf.pragmas if p.name == "solidity"]
    if not solidity:
        if sf.contracts:
            em.add(K_PRAGMA_MISSING, "no solidity version pragma in a file that declares %d contract(s)" % (
                len(sf.contracts)), "info", 0.9, 0, "", {"contracts": len(sf.contracts)})
    else:
        pragma = solidity[0]
        token = pragma.token
        if an.floating:
            only_abstract = bool(sf.contracts) and all(c.kind in ("interface", "library") for c in sf.contracts)
            em.add(K_PRAGMA_FLOAT, "solidity pragma %s is a range" % pragma.value, "info",
                   0.5 if only_abstract else 0.8, token, "pragma solidity " + pragma.value,
                   {"pragma": pragma.value, "only_interfaces_or_libraries": only_abstract})
        if an.floor is not None and an.floor < (0, 6, 0):
            em.add(K_PRAGMA_OLD, "solidity pragma %s admits compiler %d.%d.%d" % ((pragma.value,) + an.floor),
                   "low", 0.7, token, "pragma solidity " + pragma.value,
                   {"pragma": pragma.value, "floor": "%d.%d.%d" % an.floor})
    for ci, contract in enumerate(sf.contracts):
        family = an.family[ci]
        if len(family) < 2 or not contract.state_vars:
            continue
        inherited: dict = {}
        for bi in family[1:]:
            for var in sf.contracts[bi].state_vars:
                inherited.setdefault(var.name, (sf.contracts[bi].name, var))
        for var in contract.state_vars:
            hit = inherited.get(var.name)
            if hit is None:
                continue
            base_name, base_var = hit
            em.add(K_SHADOW, "%s.%s shadows the state variable declared in %s" % (
                contract.name, var.name, base_name), "low", 0.4 if base_var.visibility == "private" else 0.7,
                var.token, _ev(_declaration_start(lex, var.token), var.token + 1),
                {"contract": contract.name, "variable": var.name, "base": base_name,
                 "base_visibility": base_var.visibility, "base_line": base_var.line})
    if sf.assembly_blocks:
        blocks = sf.assembly_blocks
        notable = sorted({op for b in blocks for op in b.opcodes
                          if op in ("delegatecall", "call", "callcode", "selfdestruct", "sstore", "create",
                                    "create2", "tstore", "staticcall")})
        em.add(K_ASSEMBLY, "%d assembly block(s) to read by hand%s" % (
            len(blocks), " (uses " + ", ".join(notable) + ")" if notable else ""),
            "info", 0.9, blocks[0].start, _ev(blocks[0].start, min(blocks[0].end, blocks[0].start + 16)),
            {"blocks": [b.to_dict() for b in blocks[:40]], "count": len(blocks), "notable_opcodes": notable})


def _detect_payable(an: _Analysis, em: _Emitter) -> None:
    lex = an.lex
    for k, fn in enumerate(an.fns):
        if fn.mutability != "payable" or fn.kind != "function":
            continue
        f = an.facts[k]
        if f.flags & _T_VALUE:
            continue
        forwards = any(c.method == "delegatecall" for c in f.ext)
        em.add(K_PAYABLE, "%s is payable but msg.value is never read" % an.label(k),
               "low", 0.3 if forwards else 0.4, fn.header_start, _ev(fn.header_start, fn.body_start),
               {"forwards_with_delegatecall": forwards, "visibility": fn.visibility}, k)


_DETECTOR_FUNCS = (
    _detect_file_level, _detect_cei, _detect_low_level, _detect_tx_origin, _detect_selfdestruct,
    _detect_access, _detect_arithmetic, _detect_div_mul, _detect_block_values, _detect_spot_price,
    _detect_erc20, _detect_loops, _detect_signatures, _detect_packed, _detect_payable,
)


def lint_solidity(source_or_file: Any, *, filename: str = "") -> list:
    """Run every detector in :data:`DETECTORS` and return sorted review signals.

    ``source_or_file`` is source text (``str`` / ``bytes``) or a :class:`SolFile` from
    :func:`parse_solidity`. Severity is ``medium`` at most. The result is deterministic.
    """
    if isinstance(source_or_file, SolFile):
        sf = source_or_file
        if sf._lex is None:
            raise ValueError("SolFile was not produced by parse_solidity")
    else:
        sf = parse_solidity(source_or_file, filename=filename)
    an = _analysis(sf)
    em = _Emitter(an, clip(filename, 200) if filename else sf.filename)
    for detect in _DETECTOR_FUNCS:
        detect(an, em)
    if em.dropped:
        total = sum(em.dropped.values())
        em.signals.append(Signal(
            analyzer=_ANALYZER, kind=K_CAPPED,
            title="Scan limits review candidate: %d further hit(s) were dropped after the per-detector cap" % total,
            severity="info", confidence=1.0, location=em.prefix + "1:1",
            detail={"dropped": dict(sorted(em.dropped.items())), "cap": _PER_KIND_CAP}))
    return sort_signals(em.signals)


def _moves_value(an: _Analysis, fn: SolFunction) -> bool:
    if fn.mutability == "payable":
        return True
    k = an.fid.get(id(fn), -1)
    return k >= 0 and bool(an.facts[k].flags & _T_MOVES)


def summarize_contracts(sol_file: Any) -> dict:
    """External surface per contract: the table a manual audit starts from.

    Returns ``{contract name: {...}}``. ``external_surface`` lists every public or
    external function (and receive / fallback) in source order with visibility,
    mutability, modifiers and ``moves_value`` (payable, or the body or an in-file
    callee sends ether, moves tokens, mints, burns or self-destructs: a name-based
    guess). A repeated contract name gets a ``#2`` style suffix.
    """
    sf = sol_file if isinstance(sol_file, SolFile) else parse_solidity(sol_file)
    if sf._lex is None:
        raise ValueError("SolFile was not produced by parse_solidity")
    an = _analysis(sf)
    out: dict = {}
    for ci, contract in enumerate(sf.contracts):
        surface: list = []
        internal = 0
        for fn in contract.functions:
            if fn.kind == "constructor":
                continue
            if fn.visibility not in ("public", "external"):
                internal += 1
                continue
            surface.append({
                "function": fn.name or fn.kind, "kind": fn.kind, "signature": clip(fn.signature, 240),
                "visibility": fn.visibility, "mutability": fn.mutability or "nonpayable",
                "modifiers": list(fn.modifiers), "moves_value": _moves_value(an, fn),
                "has_body": fn.has_body, "line": fn.line,
            })
        key = contract.name or "?"
        n = 2
        while key in out:
            key = "%s#%d" % (contract.name or "?", n)
            n += 1
        out[key] = {
            "kind": contract.kind, "bases": list(contract.bases), "line": contract.line,
            "external_surface": surface,
            "state_changing": sum(1 for row in surface if row["mutability"] in ("nonpayable", "payable")),
            "payable": sum(1 for row in surface if row["mutability"] == "payable"),
            "internal_functions": internal,
            "has_constructor": any(fn.kind == "constructor" for fn in contract.functions),
            "public_state": [v.name for v in contract.state_vars if v.visibility == "public"],
            "state_variables": len(contract.state_vars),
            "in_file_bases": [sf.contracts[bi].name for bi in an.family[ci][1:]],
        }
    return out


def lint_many(files: dict) -> dict:
    """Lint several sources: ``{name: source}`` in, a JSON-serialisable report out.

    Files are handled independently (no cross-file inheritance) in sorted name order.
    At most ``500`` files and ``8 * MAX_INPUT_CHARS`` characters in total are read;
    the rest is listed under ``skipped``. A value that is not ``str`` / ``bytes`` is
    reported under that file's ``error`` instead of raising.
    """
    if not isinstance(files, dict):
        raise TypeError("files must be a dict of name -> source")
    report: dict = {"files": {}, "skipped": [], "notes": []}
    by_severity = {"info": 0, "low": 0, "medium": 0}
    by_kind: dict = {}
    budget = _MAX_TOTAL_CHARS
    total = 0
    ordered = sorted(files.items(), key=lambda item: str(item[0]))
    for position, (raw_name, source) in enumerate(ordered):
        name = clip(raw_name, 200) or "?"
        if name in report["files"]:
            name = "%s#%d" % (name, position)
        if position >= _MAX_FILES or budget <= 0:
            if len(report["skipped"]) < 200:
                report["skipped"].append(name)
            continue
        if not isinstance(source, (str, bytes, bytearray)):
            report["files"][name] = {"error": "source must be str or bytes", "signals": [], "contracts": {},
                                     "notes": [], "stats": {}}
            continue
        budget -= min(len(source), MAX_INPUT_CHARS)
        sf = parse_solidity(source, filename=name)
        signals = lint_solidity(sf)
        for signal in signals:
            by_severity[signal.severity] = by_severity.get(signal.severity, 0) + 1
            by_kind[signal.kind] = by_kind.get(signal.kind, 0) + 1
        total += len(signals)
        report["files"][name] = {
            "error": "", "signals": [s.to_dict() for s in signals], "contracts": summarize_contracts(sf),
            "notes": list(sf.notes), "stats": dict(sf.stats),
        }
    if report["skipped"]:
        report["notes"].append("%d file(s) skipped by the file-count or size budget" % (
            len(ordered) - len(report["files"])))
    report["totals"] = {"files": len(report["files"]), "signals": total, "by_severity": by_severity,
                        "by_kind": dict(sorted(by_kind.items()))}
    return report
