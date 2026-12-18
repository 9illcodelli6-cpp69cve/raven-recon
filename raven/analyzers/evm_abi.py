"""Offline reader of Ethereum-style contract ABI JSON for source that is in scope of an audit.

The module reads an ABI (or a Foundry / Hardhat / Truffle build artifact that carries
one) and maps the contract's external surface, so that an auditor knows which
functions to read first in the source. It never talks to a chain, never builds, signs
or encodes a transaction, never produces calldata for a call and never produces
exploit input. Every result is a *review candidate* with a reason, never a verdict.

How it works
------------
1. ``keccak256`` is a small pure-Python Keccak-256 (original Keccak padding ``0x01``,
   which is what the EVM uses; ``hashlib.sha3_256`` pads differently). It exists only
   to derive 4-byte selectors and event topics from signatures.
2. ``parse_abi`` validates entries and builds canonical signatures with tuple
   components expanded (``foo((uint256,address)[],bytes)``), function selectors,
   event ``topic0`` values and custom error selectors.
3. ``surface_table`` / ``to_markdown`` give the per-function table a manual audit
   starts from.
4. ``review_abi`` ranks neutral review candidates (privileged-looking names, payable
   functions, initializers, generic call shapes, ``receive`` / ``fallback``, partial
   standard interfaces, setters without a matching event, selector collisions).
5. ``compare_abis`` lists selector clashes between two ABIs (proxy versus
   implementation) and the surface difference between two versions of one contract.
6. ``lookup_selector`` and ``decode_selector`` map a selector, or the first four bytes
   of a calldata hex string, back to a signature of the ABI. Arguments are never
   decoded and never echoed.

Limits (read before trusting a result)
--------------------------------------
* An ABI lists names and types only. Access control, modifiers and behaviour are not
  visible in it; they have to be read in the source.
* Candidates are name and shape heuristics. A privileged function with an unusual
  name is not seen, and a familiar name proves nothing about what the code does.
* Interface detection compares selectors and event topics. It does not show that the
  behaviour follows the standard.
* Nothing is checked against deployed bytecode. The ABI may be stale or incomplete.
* Types that are not elementary ABI types (library ABIs carry names such as
  ``Lib.Set storage``) are hashed as written and recorded in ``notes``.
* Caps: ``MAX_ABI_CHARS`` of text, ``MAX_ENTRIES`` entries, ``MAX_TUPLE_DEPTH`` tuple
  levels, ``MAX_PARAMS`` type nodes per entry, ``MAX_SIGNATURE_CHARS`` per signature.
  Entries beyond a cap are left out and ``truncated`` is set.
* Invalid entries are skipped and counted (``strict=True`` raises instead). Notes and
  error messages never repeat rejected input.
* Severity never exceeds ``medium``: an ABI alone cannot establish impact.
"""
from __future__ import annotations

import json
import re
import struct
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache
from typing import Any

from raven.analyzers.base import Signal, clip, sort_signals

__all__ = [
    "ANALYZER",
    "MAX_ABI_CHARS",
    "MAX_ENTRIES",
    "MAX_TUPLE_DEPTH",
    "MAX_PARAMS",
    "MAX_SIGNATURE_CHARS",
    "MAX_HASH_BYTES",
    "MAX_CANDIDATES",
    "MAX_DIFF_ROWS",
    "MAX_SIGNALS",
    "AbiParam",
    "AbiFunction",
    "AbiEvent",
    "AbiError",
    "AbiParse",
    "ReviewCandidate",
    "InterfaceMatch",
    "SelectorCollision",
    "AbiReview",
    "SelectorClash",
    "SurfaceChange",
    "AbiComparison",
    "SelectorMatch",
    "CalldataSelector",
    "keccak256",
    "function_selector",
    "event_topic",
    "parse_abi",
    "surface_table",
    "review_abi",
    "find_selector_collisions",
    "compare_abis",
    "lookup_selector",
    "decode_selector",
    "to_signals",
    "to_markdown",
]

ANALYZER = "evm_abi"

MAX_ABI_CHARS = 2_000_000
MAX_ENTRIES = 5_000
MAX_TUPLE_DEPTH = 16
MAX_PARAMS = 256                  # type nodes (parameters plus tuple components) per entry
MAX_SIGNATURE_CHARS = 4_096
MAX_HASH_BYTES = 4 * MAX_SIGNATURE_CHARS
MAX_NAME_CHARS = 128
MAX_CANDIDATES = 500
MAX_DIFF_ROWS = 1_000
MAX_SIGNALS = 200
MAX_CALLDATA_CHARS = 2_000_000
_MAX_NOTES = 40

_LIMITS = (
    "An ABI lists names and types only: access control, modifiers and behaviour have to be read in the source.",
    "Candidates are name and shape heuristics: an unusual name is not seen and a familiar name proves nothing.",
    "Interface detection compares selectors and event topics; it does not show that behaviour follows the standard.",
    "Nothing was checked against deployed bytecode or a chain; the ABI may be stale or incomplete.",
)
_SELECTOR_LIMITS = (
    "Only the first four bytes are read; arguments are never decoded or echoed.",
    "A selector match names a signature of this ABI; a proxy or fallback may route the call elsewhere.",
    "Different signatures can share a selector, so a match is not proof of which function was meant.",
)


# --------------------------------------------------------------------------- Keccak-256

_M64 = (1 << 64) - 1
_RATE = 136                                         # bytes, Keccak-256
_LANES = struct.Struct("<25Q")
_PLANE = (1 << 320) - 1                             # one row of five lanes
_FULL = (1 << 1600) - 1
_EACH_ROW = sum(1 << (320 * y) for y in range(5))   # replicates a row into all five rows
_BIT0 = sum(1 << (64 * x) for x in range(5))        # lowest bit of every lane in a row
_LANE0 = _M64 * _EACH_ROW                           # lane x=0 of every row
_LANE01 = ((1 << 128) - 1) * _EACH_ROW              # lanes x=0,1 of every row


def _keccak_tables() -> tuple[tuple[int, ...], tuple[tuple[int, int, int], ...]]:
    """Round constants (LFSR) and the combined rho/pi table ``(source, left, right)``."""
    constants, lfsr = [], 1
    for _ in range(24):
        value = 0
        for j in range(7):
            if lfsr & 1:
                value |= 1 << ((1 << j) - 1)
            lfsr <<= 1
            if lfsr & 0x100:
                lfsr ^= 0x171
        constants.append(value)
    rotation = [0] * 25
    x, y = 1, 0
    for t in range(24):
        rotation[x + 5 * y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    gather: list[tuple[int, int, int]] = [(0, 0, 64)] * 25
    for x in range(5):
        for y in range(5):
            source = x + 5 * y
            gather[y + 5 * ((2 * x + 3 * y) % 5)] = (source, rotation[source], 64 - rotation[source])
    return tuple(constants), tuple(gather)


_ROUND_CONSTANTS, _RHO_PI = _keccak_tables()


def _keccak_f(state: int) -> int:
    """Keccak-f[1600] on the state held as one 1600-bit integer (lane ``x + 5y`` at bit ``64(x + 5y)``).

    Theta and chi act on whole rows with wide-integer operations; rho and pi work on
    the 25 unpacked 64-bit lanes.
    """
    pack, unpack, from_bytes = _LANES.pack, _LANES.unpack, int.from_bytes
    for constant in _ROUND_CONSTANTS:
        # theta: column parities, then d[x] = c[x-1] ^ rol(c[x+1], 1) applied to every row
        c = (state ^ state >> 320 ^ state >> 640 ^ state >> 960 ^ state >> 1280) & _PLANE
        e = (c >> 64 | c << 256) & _PLANE
        state ^= ((c << 64 | c >> 256) & _PLANE ^ (e << 1 & (_PLANE ^ _BIT0) | e >> 63 & _BIT0)) * _EACH_ROW
        # rho + pi
        lanes = unpack(state.to_bytes(200, "little"))
        b = from_bytes(pack(*[((v := lanes[i]) << left | v >> right) & _M64 for i, left, right in _RHO_PI]), "little")
        # chi: a[x] = b[x] ^ (~b[x+1] & b[x+2]) inside each row, then iota
        b1 = b >> 64 & (_FULL ^ (_LANE0 << 256)) | (b & _LANE0) << 256
        b2 = b >> 128 & (_FULL ^ (_LANE01 << 192)) | (b & _LANE01) << 192
        state = b ^ (b2 & ~b1 & _FULL) ^ constant
    return state


def _sponge(data: bytes, suffix: int) -> bytes:
    """Absorb ``data`` with the given domain suffix (0x01 Keccak, 0x06 SHA-3) and squeeze 32 bytes."""
    padded = bytearray(data)
    padded.append(suffix)
    padded.extend(b"\x00" * (-len(padded) % _RATE))
    padded[-1] |= 0x80
    state = 0
    for offset in range(0, len(padded), _RATE):
        state = _keccak_f(state ^ int.from_bytes(padded[offset:offset + _RATE], "little"))
    return state.to_bytes(200, "little")[:32]


def keccak256(data: bytes | str) -> bytes:
    """Keccak-256 digest (original padding, as used by the EVM) of at most ``MAX_HASH_BYTES`` bytes."""
    if isinstance(data, str):
        if len(data) > MAX_HASH_BYTES:
            raise ValueError(f"hash input is longer than {MAX_HASH_BYTES} bytes")
        data = data.encode("utf-8", "surrogatepass")
    elif isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    elif not isinstance(data, bytes):
        raise ValueError("keccak256 expects bytes or str")
    if len(data) > MAX_HASH_BYTES:
        raise ValueError(f"hash input is longer than {MAX_HASH_BYTES} bytes")
    return _sponge(data, 0x01)


@lru_cache(maxsize=8192)
def _cached_hash_hex(signature: str) -> str:
    return _sponge(signature.encode("utf-8", "surrogatepass"), 0x01).hex()


def _hash_hex(signature: str) -> str:
    if not isinstance(signature, str):
        raise ValueError("signature must be a string")
    if not signature or len(signature) > MAX_SIGNATURE_CHARS:
        raise ValueError(f"signature must be 1 to {MAX_SIGNATURE_CHARS} characters")
    # Only short signatures are cached, so hostile input cannot grow the cache much.
    if len(signature) <= 160:
        return _cached_hash_hex(signature)
    return _sponge(signature.encode("utf-8", "surrogatepass"), 0x01).hex()


def function_selector(signature: str) -> str:
    """``0x`` plus the first four bytes of the Keccak-256 of a canonical signature, hashed as given."""
    return "0x" + _hash_hex(signature)[:8]


def event_topic(signature: str) -> str:
    """``0x`` plus the full Keccak-256 of a canonical event signature (``topic0``), hashed as given."""
    return "0x" + _hash_hex(signature)


# --------------------------------------------------------------------------- data model

@dataclass(frozen=True)
class AbiParam:
    """One parameter: canonical type (tuples expanded) and its declared name, if usable."""

    name: str
    type: str
    indexed: bool = False

    def to_dict(self) -> dict:
        return {"name": self.name, "type": self.type, "indexed": self.indexed}


@dataclass(frozen=True)
class AbiFunction:
    """One external function (or the constructor, which has no selector)."""

    name: str
    signature: str
    selector: str
    mutability: str                       # pure | view | nonpayable | payable
    inputs: tuple[AbiParam, ...] = ()
    outputs: tuple[AbiParam, ...] = ()

    @property
    def state_changing(self) -> bool:
        return self.mutability in ("nonpayable", "payable")

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "signature": self.signature,
            "selector": self.selector,
            "stateMutability": self.mutability,
            "inputs": [p.to_dict() for p in self.inputs],
            "outputs": [p.to_dict() for p in self.outputs],
        }


@dataclass(frozen=True)
class AbiEvent:
    name: str
    signature: str
    signature_hash: str                   # Keccak-256 of the signature
    anonymous: bool = False
    inputs: tuple[AbiParam, ...] = ()

    @property
    def topic0(self) -> str:
        """The first log topic; empty for anonymous events, which do not emit it."""
        return "" if self.anonymous else self.signature_hash

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "signature": self.signature,
            "topic0": self.topic0,
            "signature_hash": self.signature_hash,
            "anonymous": self.anonymous,
            "inputs": [p.to_dict() for p in self.inputs],
        }


@dataclass(frozen=True)
class AbiError:
    name: str
    signature: str
    selector: str
    inputs: tuple[AbiParam, ...] = ()

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "signature": self.signature,
            "selector": self.selector,
            "inputs": [p.to_dict() for p in self.inputs],
        }


@dataclass(frozen=True)
class AbiParse:
    """The validated external surface read from one ABI."""

    contract_name: str = ""
    functions: tuple[AbiFunction, ...] = ()
    events: tuple[AbiEvent, ...] = ()
    errors: tuple[AbiError, ...] = ()
    constructor: AbiFunction | None = None
    has_receive: bool = False
    has_fallback: bool = False
    fallback_payable: bool = False
    entries_seen: int = 0
    skipped: int = 0
    truncated: bool = False
    measured: str = "names, types and mutability declared in the ABI JSON; selectors and topics derived from them"
    notes: tuple[str, ...] = ()
    limits: tuple[str, ...] = _LIMITS

    def to_dict(self) -> dict:
        return {
            "contract_name": self.contract_name,
            "functions": [f.to_dict() for f in self.functions],
            "events": [e.to_dict() for e in self.events],
            "errors": [e.to_dict() for e in self.errors],
            "constructor": self.constructor.to_dict() if self.constructor else None,
            "has_receive": self.has_receive,
            "has_fallback": self.has_fallback,
            "fallback_payable": self.fallback_payable,
            "entries_seen": self.entries_seen,
            "skipped": self.skipped,
            "truncated": self.truncated,
            "measured": self.measured,
            "notes": list(self.notes),
            "limits": list(self.limits),
        }


@dataclass(frozen=True)
class ReviewCandidate:
    """One thing worth reading in the source, with the reason it was listed."""

    kind: str                             # stable id, e.g. "privileged-name"
    title: str
    reason: str
    severity: str = "info"                # review priority: info | low | medium
    score: int = 0                        # ordering inside one severity
    confidence: float = 0.5
    category: str = ""
    signature: str = ""
    selector: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "title": self.title,
            "reason": self.reason,
            "severity": self.severity,
            "score": self.score,
            "confidence": self.confidence,
            "category": self.category,
            "signature": self.signature,
            "selector": self.selector,
        }


@dataclass(frozen=True)
class InterfaceMatch:
    """A standard interface whose selector set is fully or partly present."""

    name: str
    status: str                           # full | partial
    present: int
    required: int
    missing_functions: tuple[str, ...] = ()
    missing_events: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "present": self.present,
            "required": self.required,
            "missing_functions": list(self.missing_functions),
            "missing_events": list(self.missing_events),
        }


@dataclass(frozen=True)
class SelectorCollision:
    """Several different signatures of one ABI that hash to the same selector."""

    selector: str
    kind: str                             # function | error
    signatures: tuple[str, ...]

    def to_dict(self) -> dict:
        return {"selector": self.selector, "kind": self.kind, "signatures": list(self.signatures)}


@dataclass(frozen=True)
class AbiReview:
    contract_name: str = ""
    candidates: tuple[ReviewCandidate, ...] = ()
    interfaces: tuple[InterfaceMatch, ...] = ()
    collisions: tuple[SelectorCollision, ...] = ()
    upgradeable_markers: tuple[str, ...] = ()
    truncated: bool = False
    measured: str = "function names, mutability, parameter types, selectors and event topics of one ABI"
    notes: tuple[str, ...] = ()
    limits: tuple[str, ...] = _LIMITS

    def to_dict(self) -> dict:
        return {
            "contract_name": self.contract_name,
            "candidates": [c.to_dict() for c in self.candidates],
            "interfaces": [i.to_dict() for i in self.interfaces],
            "collisions": [c.to_dict() for c in self.collisions],
            "upgradeable_markers": list(self.upgradeable_markers),
            "truncated": self.truncated,
            "measured": self.measured,
            "notes": list(self.notes),
            "limits": list(self.limits),
        }


@dataclass(frozen=True)
class SelectorClash:
    """One selector that maps to different signatures in two ABIs."""

    selector: str
    signatures_a: tuple[str, ...]
    signatures_b: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "selector": self.selector,
            "signatures_a": list(self.signatures_a),
            "signatures_b": list(self.signatures_b),
        }


@dataclass(frozen=True)
class SurfaceChange:
    """One difference between two versions: added | removed | mutability | inputs | outputs."""

    change: str
    name: str
    signature: str
    selector: str
    before: str = ""
    after: str = ""

    def to_dict(self) -> dict:
        return {
            "change": self.change,
            "name": self.name,
            "signature": self.signature,
            "selector": self.selector,
            "before": self.before,
            "after": self.after,
        }


@dataclass(frozen=True)
class AbiComparison:
    label_a: str = "a"
    label_b: str = "b"
    clashes: tuple[SelectorClash, ...] = ()
    shared: tuple[str, ...] = ()          # signatures present in both ABIs
    added: tuple[SurfaceChange, ...] = ()
    removed: tuple[SurfaceChange, ...] = ()
    changed_mutability: tuple[SurfaceChange, ...] = ()
    changed_inputs: tuple[SurfaceChange, ...] = ()
    changed_outputs: tuple[SurfaceChange, ...] = ()
    events_added: tuple[str, ...] = ()
    events_removed: tuple[str, ...] = ()
    errors_added: tuple[str, ...] = ()
    errors_removed: tuple[str, ...] = ()
    truncated: bool = False
    measured: str = "function selectors, signatures, mutability and output types of two ABIs; event and error signatures"
    notes: tuple[str, ...] = ()
    limits: tuple[str, ...] = _LIMITS

    def to_dict(self) -> dict:
        return {
            "label_a": self.label_a,
            "label_b": self.label_b,
            "clashes": [c.to_dict() for c in self.clashes],
            "shared": list(self.shared),
            "added": [c.to_dict() for c in self.added],
            "removed": [c.to_dict() for c in self.removed],
            "changed_mutability": [c.to_dict() for c in self.changed_mutability],
            "changed_inputs": [c.to_dict() for c in self.changed_inputs],
            "changed_outputs": [c.to_dict() for c in self.changed_outputs],
            "events_added": list(self.events_added),
            "events_removed": list(self.events_removed),
            "errors_added": list(self.errors_added),
            "errors_removed": list(self.errors_removed),
            "truncated": self.truncated,
            "measured": self.measured,
            "notes": list(self.notes),
            "limits": list(self.limits),
        }


@dataclass(frozen=True)
class SelectorMatch:
    kind: str                             # function | error | event
    name: str
    signature: str
    selector: str

    def to_dict(self) -> dict:
        return {"kind": self.kind, "name": self.name, "signature": self.signature, "selector": self.selector}


@dataclass(frozen=True)
class CalldataSelector:
    """The selector of a calldata hex string and the ABI signatures it matches. No arguments."""

    selector: str = ""
    matches: tuple[SelectorMatch, ...] = ()
    argument_bytes: int = 0
    whole_words: bool = True              # argument length is a multiple of 32 bytes
    measured: str = "the first four bytes of the calldata and the byte length of the rest"
    notes: tuple[str, ...] = ()
    limits: tuple[str, ...] = _SELECTOR_LIMITS

    def to_dict(self) -> dict:
        return {
            "selector": self.selector,
            "matches": [m.to_dict() for m in self.matches],
            "argument_bytes": self.argument_bytes,
            "whole_words": self.whole_words,
            "measured": self.measured,
            "notes": list(self.notes),
            "limits": list(self.limits),
        }


# --------------------------------------------------------------------------- parsing

class _EntryError(ValueError):
    """A rejected ABI entry. The message is fixed text and never repeats the input."""

    def __init__(self, message: str, cap: bool = False):
        super().__init__(message)
        self.cap = cap


_MUTABILITIES = ("pure", "view", "nonpayable", "payable")
_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,%d}" % (MAX_NAME_CHARS - 1))
_TYPE_RE = re.compile(r"([A-Za-z_$][A-Za-z0-9_.$ ]{0,159})((?:\[[0-9]{0,10}\]){0,16})")
_SIZED_RE = re.compile(r"(u?int|bytes|u?fixed)([1-9][0-9]{0,2})(?:x([0-9]{1,2}))?")
_SIZED_LOOKALIKE_RE = re.compile(r"(?:u?int|bytes|u?fixed)[0-9x]{1,12}")
_LIBRARY_TYPE_RE = re.compile(
    r"(?:(?:contract|enum|struct) )?[A-Za-z_$][A-Za-z0-9_$]{0,63}(?:\.[A-Za-z_$][A-Za-z0-9_$]{0,63})?(?: storage)?"
)
_PLAIN_TYPES = frozenset(("address", "bool", "string", "bytes", "function"))


def _elementary(base: str) -> str | None:
    """Canonical spelling of an elementary type, or ``None``."""
    if base in _PLAIN_TYPES:
        return base
    if base == "address payable":
        return "address"
    if base in ("uint", "int"):
        return base + "256"
    if base in ("fixed", "ufixed"):
        return base + "128x18"
    m = _SIZED_RE.fullmatch(base)
    if not m:
        return None
    kind, size, places = m.group(1), int(m.group(2)), m.group(3)
    if kind == "bytes":
        return base if places is None and 1 <= size <= 32 else None
    if not (8 <= size <= 256 and size % 8 == 0):
        return None
    if kind in ("uint", "int"):
        return base if places is None else None
    return base if places is not None and int(places) <= 80 and str(int(places)) == places else None


def _canonical_type(param: Any, depth: int, ctx: list) -> str:
    """Canonical type string of one parameter object; ``ctx`` is ``[node budget, non-elementary seen]``."""
    if not isinstance(param, dict):
        raise _EntryError("a parameter is not an object")
    ctx[0] -= 1
    if ctx[0] < 0:
        raise _EntryError(f"more than {MAX_PARAMS} parameters and tuple components", cap=True)
    raw = param.get("type")
    if not isinstance(raw, str):
        raise _EntryError("a parameter has no type string")
    m = _TYPE_RE.fullmatch(raw) if len(raw) <= 400 else None
    if not m:
        raise _EntryError("a parameter type is not a recognised ABI type")
    base, suffix = m.group(1), m.group(2)
    if base == "tuple":
        components = param.get("components")
        if not isinstance(components, list):
            raise _EntryError("a tuple has no components list")
        if depth >= MAX_TUPLE_DEPTH:
            raise _EntryError(f"tuple nesting deeper than {MAX_TUPLE_DEPTH}", cap=True)
        return "(" + ",".join(_canonical_type(c, depth + 1, ctx) for c in components[:MAX_PARAMS + 1]) + ")" + suffix
    canonical = _elementary(base)
    if canonical is None:
        if _SIZED_LOOKALIKE_RE.fullmatch(base) or not _LIBRARY_TYPE_RE.fullmatch(base):
            raise _EntryError("a parameter type is not a recognised ABI type")
        ctx[1] = True
        canonical = base
    return canonical + suffix


def _identifier(value: Any) -> str:
    return value if isinstance(value, str) and _IDENT_RE.fullmatch(value) else ""


def _params(raw: Any, ctx: list, events: bool = False) -> tuple[AbiParam, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise _EntryError("inputs or outputs is not a list")
    out = []
    for param in raw[:MAX_PARAMS + 1]:
        kind = _canonical_type(param, 0, ctx)
        out.append(AbiParam(_identifier(param.get("name")), kind, events and param.get("indexed") is True))
    return tuple(out)


def _mutability(entry: dict, ctx: list) -> str:
    declared = entry.get("stateMutability")
    if isinstance(declared, str) and declared in _MUTABILITIES:
        return declared
    if declared is not None:
        ctx[2] = True
    # Legacy compilers wrote two booleans instead of stateMutability.
    if entry.get("constant") is True:
        return "view"
    if entry.get("payable") is True:
        return "payable"
    return "nonpayable"


def _signature(name: str, inputs: tuple[AbiParam, ...]) -> str:
    signature = name + "(" + ",".join(p.type for p in inputs) + ")"
    if len(signature) > MAX_SIGNATURE_CHARS:
        raise _EntryError(f"signature longer than {MAX_SIGNATURE_CHARS} characters", cap=True)
    return signature


def _parse_entry(entry: Any, ctx: list) -> tuple[str, Any]:
    if not isinstance(entry, dict):
        raise _EntryError("entry is not an object")
    kind = entry.get("type", "function")
    if not isinstance(kind, str) or kind not in ("function", "event", "error", "constructor", "receive", "fallback"):
        raise _EntryError("entry type is not one of function, event, error, constructor, receive, fallback")
    if kind == "receive":
        return kind, True
    if kind == "fallback":
        return kind, _mutability(entry, ctx) == "payable"
    if kind == "constructor":
        inputs = _params(entry.get("inputs"), ctx)
        mutability = _mutability(entry, ctx)
        return kind, AbiFunction("constructor", _signature("constructor", inputs), "", mutability, inputs)
    name = _identifier(entry.get("name"))
    if not name:
        raise _EntryError("entry name is not a plain identifier")
    inputs = _params(entry.get("inputs"), ctx, events=kind == "event")
    signature = _signature(name, inputs)
    digest = _hash_hex(signature)
    if kind == "event":
        return kind, AbiEvent(name, signature, "0x" + digest, entry.get("anonymous") is True, inputs)
    if kind == "error":
        return kind, AbiError(name, signature, "0x" + digest[:8], inputs)
    outputs = _params(entry.get("outputs"), ctx)
    return kind, AbiFunction(name, signature, "0x" + digest[:8], _mutability(entry, ctx), inputs, outputs)


def _loads(text: str) -> Any:
    if len(text) > MAX_ABI_CHARS:
        raise ValueError(f"ABI text is longer than {MAX_ABI_CHARS} characters")
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        raise ValueError("ABI text is not valid JSON") from None


def _load(source: Any) -> tuple[list, str]:
    """Return the raw entry list and a contract name from text, a list or a build artifact."""
    if isinstance(source, (bytes, bytearray)):
        if len(source) > MAX_ABI_CHARS:
            raise ValueError(f"ABI text is longer than {MAX_ABI_CHARS} characters")
        source = bytes(source).decode("utf-8", "replace")
    if isinstance(source, str):
        source = _loads(source)
    name = ""
    if isinstance(source, dict):
        name = _identifier(source.get("contractName")) or _identifier(source.get("contract_name"))
        abi = source.get("abi")
        if abi is None and isinstance(source.get("output"), dict):
            abi = source["output"].get("abi")          # solc metadata shape
        if isinstance(abi, str):                       # some exports keep the ABI as a JSON string
            abi = _loads(abi)
        if not isinstance(abi, list):
            raise ValueError('artifact has no "abi" list')
        source = abi
    if not isinstance(source, list):
        raise ValueError("ABI must be JSON text, a list of entries or an artifact with an \"abi\" list")
    return source, name


def parse_abi(source: Any, *, strict: bool = False, max_entries: int = MAX_ENTRIES) -> AbiParse:
    """Validate an ABI and return its external surface.

    ``source`` is ABI JSON text, a list of entries, or a build artifact dict with an
    ``"abi"`` key (Foundry, Hardhat and Truffle shapes). Malformed input raises
    ``ValueError``. An invalid entry is skipped and counted, or raises with
    ``strict=True``. Output order does not depend on the order of the entries.
    """
    if isinstance(source, AbiParse):
        return source
    if isinstance(max_entries, bool) or not isinstance(max_entries, int):
        raise ValueError("max_entries must be an integer")
    max_entries = max(1, min(max_entries, MAX_ENTRIES))
    entries, contract_name = _load(source)

    functions: dict[str, AbiFunction] = {}
    events: dict[str, AbiEvent] = {}
    errors: dict[str, AbiError] = {}
    constructor: AbiFunction | None = None
    has_receive = has_fallback = fallback_payable = False
    truncated = len(entries) > max_entries
    skipped = duplicates = extra_constructors = 0
    skip_reasons: dict[str, list[int]] = {}
    ctx_flags = [False, False]                         # non-elementary type seen, unknown stateMutability seen

    for index, entry in enumerate(entries[:max_entries]):
        ctx = [MAX_PARAMS, False, False]
        try:
            kind, item = _parse_entry(entry, ctx)
        except _EntryError as exc:
            if strict:
                raise ValueError(f"ABI entry {index}: {exc}") from None
            skipped += 1
            truncated = truncated or exc.cap
            skip_reasons.setdefault(str(exc), []).append(index)
            continue
        ctx_flags[0] = ctx_flags[0] or ctx[1]
        ctx_flags[1] = ctx_flags[1] or ctx[2]
        if kind == "receive":
            has_receive = True
        elif kind == "fallback":
            has_fallback, fallback_payable = True, fallback_payable or item
        elif kind == "constructor":
            if constructor is None:
                constructor = item
            else:
                extra_constructors += 1
        else:
            table = functions if kind == "function" else events if kind == "event" else errors
            if item.signature in table:
                duplicates += 1
            else:
                table[item.signature] = item

    notes = []
    if truncated and len(entries) > max_entries:
        notes.append(f"only the first {max_entries} of {len(entries)} entries were read")
    for reason in sorted(skip_reasons)[:_MAX_NOTES]:
        where = skip_reasons[reason]
        notes.append(f"entries skipped: {len(where)}, reason: {reason} (first at index {where[0]})")
    if duplicates:
        notes.append(f"{duplicates} entries repeat a signature already listed and were merged")
    if extra_constructors:
        notes.append(f"{extra_constructors} extra constructor entries ignored")
    if ctx_flags[0]:
        notes.append("non-elementary parameter types observed (library ABI?); they are hashed as written")
    if ctx_flags[1]:
        notes.append("unknown stateMutability values observed; legacy constant/payable flags were used instead")

    def ordered(table: dict) -> tuple:
        return tuple(sorted(table.values(), key=lambda item: (item.name.lower(), item.signature)))

    return AbiParse(
        contract_name=contract_name,
        functions=ordered(functions),
        events=ordered(events),
        errors=ordered(errors),
        constructor=constructor,
        has_receive=has_receive,
        has_fallback=has_fallback,
        fallback_payable=fallback_payable,
        entries_seen=min(len(entries), max_entries),
        skipped=skipped,
        truncated=truncated,
        notes=tuple(notes),
    )


def surface_table(abi: Any) -> list[dict]:
    """One row per function: name, signature, selector, stateMutability, inputs, outputs."""
    return [f.to_dict() for f in parse_abi(abi).functions]


# --------------------------------------------------------------------------- review candidates

_WORD_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_ATOM_SPLIT_RE = re.compile(r"[(),\[\]]+")

_EXACT_CATEGORY = {
    "transferownership": "ownership", "renounceownership": "ownership", "acceptownership": "ownership",
    "grantrole": "ownership", "revokerole": "ownership", "renouncerole": "ownership",
    "setimplementation": "upgrade", "upgradeto": "upgrade", "upgradetoandcall": "upgrade", "changeadmin": "upgrade",
    "selfdestruct": "destroy", "delegatecall": "generic-call", "multicall": "multicall",
}
_FIRST_WORD_CATEGORY = {
    "upgrade": "upgrade",
    "initialize": "initializer", "reinitialize": "initializer", "init": "initializer",
    "execute": "generic-call", "exec": "generic-call",
    "multicall": "multicall",
    "delegate": "delegate",
    "pause": "pause", "unpause": "pause",
    "mint": "funds", "burn": "funds", "withdraw": "funds", "sweep": "funds", "rescue": "funds",
    "recover": "funds", "skim": "funds", "emergency": "funds",
    "set": "config", "update": "config",
    "kill": "destroy", "destroy": "destroy",
}
_UPGRADE_WORDS = frozenset(("implementation", "beacon", "logic"))
_OWNER_WORDS = frozenset(("owner", "admin", "governor", "governance", "guardian", "role"))
_DESTROY_WORDS = frozenset(("selfdestruct", "destruct", "destroy", "kill"))

# category -> (severity, score, what to read)
_CATEGORY_PLAN = {
    "upgrade": ("medium", 90, "it looks like it changes the code the contract runs"),
    "destroy": ("medium", 85, "the name suggests it can disable or remove the contract"),
    "generic-call": ("medium", 80, "the name suggests it forwards a call chosen by the caller"),
    "ownership": ("low", 70, "it looks like it changes who holds a privileged role"),
    "funds": ("low", 65, "it looks like it moves or creates value; a user-facing withdraw is a common false positive"),
    "delegate": ("low", 58, "the name may mean a delegated call or plain vote delegation"),
    "multicall": ("low", 57, "batched calls reuse msg.sender and msg.value; read how each inner call is authorised"),
    "pause": ("low", 55, "it looks like it switches the contract on or off"),
    "config": ("low", 50, "it looks like it changes a stored parameter"),
}

# Standard signatures that carry an address and bytes but are not a generic call.
_TOKEN_CALLBACK_SHAPES = frozenset((
    "safeTransferFrom(address,address,uint256,bytes)",
    "safeTransferFrom(address,address,uint256,uint256,bytes)",
    "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)",
    "onERC721Received(address,address,uint256,bytes)",
    "onERC1155Received(address,address,uint256,uint256,bytes)",
    "onERC1155BatchReceived(address,address,uint256[],uint256[],bytes)",
))

_UPGRADE_FUNCTIONS = ("upgradeTo(address)", "upgradeToAndCall(address,bytes)", "proxiableUUID()")
_UPGRADE_EVENTS = (
    "Upgraded(address)", "Initialized(uint8)", "Initialized(uint64)",
    "AdminChanged(address,address)", "BeaconUpgraded(address)",
)

# name, required functions, groups where one member is enough, events
_INTERFACES = (
    ("ERC-20",
     ("totalSupply()", "balanceOf(address)", "transfer(address,uint256)", "allowance(address,address)",
      "approve(address,uint256)", "transferFrom(address,address,uint256)"),
     (),
     ("Transfer(address,address,uint256)", "Approval(address,address,uint256)")),
    ("ERC-721",
     ("balanceOf(address)", "ownerOf(uint256)", "safeTransferFrom(address,address,uint256,bytes)",
      "safeTransferFrom(address,address,uint256)", "transferFrom(address,address,uint256)",
      "approve(address,uint256)", "setApprovalForAll(address,bool)", "getApproved(uint256)",
      "isApprovedForAll(address,address)"),
     (),
     ("Transfer(address,address,uint256)", "Approval(address,address,uint256)",
      "ApprovalForAll(address,address,bool)")),
    ("ERC-1155",
     ("balanceOf(address,uint256)", "balanceOfBatch(address[],uint256[])", "setApprovalForAll(address,bool)",
      "isApprovedForAll(address,address)", "safeTransferFrom(address,address,uint256,uint256,bytes)",
      "safeBatchTransferFrom(address,address,uint256[],uint256[],bytes)"),
     (),
     ("TransferSingle(address,address,address,uint256,uint256)",
      "TransferBatch(address,address,address,uint256[],uint256[])", "ApprovalForAll(address,address,bool)",
      "URI(string,uint256)")),
    ("ERC-4626",
     ("asset()", "totalAssets()", "convertToShares(uint256)", "convertToAssets(uint256)", "maxDeposit(address)",
      "previewDeposit(uint256)", "deposit(uint256,address)", "maxMint(address)", "previewMint(uint256)",
      "mint(uint256,address)", "maxWithdraw(address)", "previewWithdraw(uint256)",
      "withdraw(uint256,address,address)", "maxRedeem(address)", "previewRedeem(uint256)",
      "redeem(uint256,address,address)"),
     (),
     ("Deposit(address,address,uint256,uint256)", "Withdraw(address,address,address,uint256,uint256)")),
    ("Ownable",
     ("owner()", "transferOwnership(address)"),
     (),
     ("OwnershipTransferred(address,address)",)),
    ("AccessControl",
     ("hasRole(bytes32,address)", "getRoleAdmin(bytes32)", "grantRole(bytes32,address)",
      "revokeRole(bytes32,address)", "renounceRole(bytes32,address)"),
     (),
     ("RoleGranted(bytes32,address,address)", "RoleRevoked(bytes32,address,address)",
      "RoleAdminChanged(bytes32,bytes32,bytes32)")),
    ("UUPS",
     ("proxiableUUID()",),
     (("upgradeTo(address)", "upgradeToAndCall(address,bytes)"),),
     ("Upgraded(address)",)),
    ("Pausable",
     ("paused()",),
     (),
     ("Paused(address)", "Unpaused(address)")),
)


@lru_cache(maxsize=1)
def _interface_tables() -> tuple:
    """The interface table with selectors and topics attached (hashed once, on first use)."""
    out = []
    for name, required, groups, events in _INTERFACES:
        out.append((
            name,
            tuple((s, function_selector(s)) for s in required),
            tuple(tuple((s, function_selector(s)) for s in group) for group in groups),
            tuple((s, event_topic(s)) for s in events),
        ))
    return tuple(out)


def _words(name: str) -> tuple[str, ...]:
    return tuple(w.lower() for w in _WORD_RE.findall(name))


def _category(name: str, words: tuple[str, ...]) -> str:
    """Privileged-looking category of a function name, or ``""``."""
    if not words:
        return ""
    exact = _EXACT_CATEGORY.get(name.lower().lstrip("_"))
    if exact:
        return exact
    if _DESTROY_WORDS.intersection(words) or ("self" in words and "destruct" in words):
        return "destroy"
    if name.startswith("_") and words[-1] == "init":       # __Ownable_init style
        return "initializer"
    category = _FIRST_WORD_CATEGORY.get(words[0], "")
    if category == "config":
        rest = frozenset(words[1:])
        if rest & _UPGRADE_WORDS:
            return "upgrade"
        if rest & _OWNER_WORDS:
            return "ownership"
    return category


def _upgradeable_markers(parsed: AbiParse) -> tuple[str, ...]:
    signatures = {f.signature for f in parsed.functions}
    events = {e.signature for e in parsed.events}
    markers = [s for s in _UPGRADE_FUNCTIONS if s in signatures]
    markers += [s + " event" for s in _UPGRADE_EVENTS if s in events]
    return tuple(markers)


def _detect_interfaces(parsed: AbiParse) -> tuple[InterfaceMatch, ...]:
    selectors = {f.selector for f in parsed.functions}
    topics = {e.signature_hash for e in parsed.events}
    found = []
    for name, required, groups, events in _interface_tables():
        missing = [s for s, selector in required if selector not in selectors]
        missing += [" or ".join(s for s, _ in group) for group in groups
                    if not any(selector in selectors for _, selector in group)]
        present = len(required) - sum(1 for s, selector in required if selector not in selectors)
        missing_events = tuple(s for s, topic in events if topic not in topics)
        if not missing:
            status = "partial" if missing_events else "full"
        elif present == len(required) or (len(required) >= 3 and present * 3 >= len(required) * 2):
            status = "partial"
        else:
            continue
        found.append(InterfaceMatch(name, status, present, len(required), tuple(missing), missing_events))
    return tuple(found)


def _collisions(parsed: AbiParse) -> tuple[SelectorCollision, ...]:
    out = []
    for kind, items in (("function", parsed.functions), ("error", parsed.errors)):
        by_selector: dict[str, list[str]] = defaultdict(list)
        for item in items:
            by_selector[item.selector].append(item.signature)
        out += [SelectorCollision(selector, kind, tuple(sorted(signatures)))
                for selector, signatures in by_selector.items() if len(signatures) > 1]
    return tuple(sorted(out, key=lambda c: (c.kind, c.selector)))


def find_selector_collisions(abi: Any) -> tuple[SelectorCollision, ...]:
    """Different signatures inside one ABI that share a 4-byte selector (functions and errors apart)."""
    return _collisions(parse_abi(abi))


def _function_candidates(fn: AbiFunction, markers: tuple[str, ...], no_constructor_args: bool,
                         event_names: tuple[str, ...]) -> list[ReviewCandidate]:
    out = []
    words = _words(fn.name)
    category = _category(fn.name, words)

    def add(kind: str, title: str, reason: str, severity: str, score: int, confidence: float, cat: str = "") -> None:
        out.append(ReviewCandidate(kind, title, reason, severity, score, confidence, cat, fn.signature, fn.selector))

    if category == "initializer":
        if markers:
            add("initializer", f"{fn.name} looks like an initializer and the ABI has upgradeable markers",
                "check by hand that it cannot be called twice or by anyone; markers: " + ", ".join(markers[:4]),
                "medium", 88, 0.6, category)
        else:
            hint = "; no constructor arguments are declared" if no_constructor_args else ""
            add("initializer", f"{fn.name} looks like an initializer",
                "check by hand that it cannot be called twice or by anyone" + hint, "low", 60, 0.4, category)
    elif category:
        severity, score, what = _CATEGORY_PLAN[category]
        add("privileged-name", f"{fn.name} is state-changing and has a privileged-looking name ({category})",
            "read the access control of this function in the source; " + what, severity, score, 0.5, category)

    if fn.mutability == "payable":
        add("payable-function", f"{fn.name} is payable",
            "read how msg.value is accounted for and whether value can be left behind", "low", 45, 0.9)

    if fn.signature not in _TOKEN_CALLBACK_SHAPES:
        atoms = set(_ATOM_SPLIT_RE.split(fn.signature[len(fn.name):]))
        if "address" in atoms and "bytes" in atoms:
            strong = category in ("generic-call", "multicall", "delegate", "upgrade")
            add("generic-call-shape", f"{fn.name} takes an address and arbitrary bytes",
                "generic call shape: read which targets and data are accepted and who may call it",
                "medium" if strong else "low", 78 if strong else 62, 0.5)

    if category == "config":
        stem = "".join(words[1:])
        if stem and not any(stem in name for name in event_names):
            add("setter-without-event", f"no event name mentions what {fn.name} changes",
                "weak signal: a change here may be hard to follow off-chain; check in the source whether it emits",
                "info", 20, 0.3, category)
    return out


def _clamp(value: Any, upper: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an integer")
    return max(1, min(value, upper))


def review_abi(abi: Any, *, max_candidates: int = MAX_CANDIDATES) -> AbiReview:
    """Rank what to read first in the source. Candidates are review priorities, never findings."""
    limit = _clamp(max_candidates, MAX_CANDIDATES, "max_candidates")
    parsed = parse_abi(abi)
    markers = _upgradeable_markers(parsed)
    no_constructor_args = parsed.constructor is None or not parsed.constructor.inputs
    event_names = tuple(e.name.lower() for e in parsed.events)
    candidates: list[ReviewCandidate] = []
    for fn in parsed.functions:
        if fn.state_changing:
            candidates += _function_candidates(fn, markers, no_constructor_args, event_names)

    if parsed.has_receive:
        candidates.append(ReviewCandidate(
            "receive-present", "receive() is present", "plain value transfers are accepted; read what it does",
            "info", 30, 0.9, signature="receive()"))
    if parsed.has_fallback:
        payable = parsed.fallback_payable
        candidates.append(ReviewCandidate(
            "fallback-present", "fallback() is present and " + ("payable" if payable else "not payable"),
            "read what the fallback does with unknown selectors (forwarding, delegation) in the source",
            "low" if payable else "info", 40 if payable else 35, 0.9, signature="fallback()"))

    interfaces = _detect_interfaces(parsed)
    for match in interfaces:
        if match.status != "partial":
            continue
        missing = list(match.missing_functions) + [s + " event" for s in match.missing_events]
        candidates.append(ReviewCandidate(
            "partial-interface", f"{match.name} surface is partial: {len(missing)} members not seen",
            "not seen: " + ", ".join(missing[:8]) + ("" if len(missing) <= 8 else " ...")
            + "; compare with the source whether this is intended, integrations may expect the full standard",
            "low", 52, 0.6, match.name))

    collisions = _collisions(parsed)
    for collision in collisions:
        candidates.append(ReviewCandidate(
            "selector-collision", f"{len(collision.signatures)} {collision.kind} signatures share {collision.selector}",
            "signatures: " + clip(", ".join(collision.signatures), 240)
            + "; read in the source which one the dispatcher reaches",
            "medium", 95, 0.95, collision.kind, collision.signatures[0], collision.selector))

    order = {"medium": 0, "low": 1, "info": 2}
    candidates.sort(key=lambda c: (order[c.severity], -c.score, c.signature, c.kind, c.title))
    notes = list(parsed.notes)
    truncated = parsed.truncated or len(candidates) > limit
    if len(candidates) > limit:
        notes.append(f"only the first {limit} of {len(candidates)} candidates are listed")
    return AbiReview(
        contract_name=parsed.contract_name,
        candidates=tuple(candidates[:limit]),
        interfaces=interfaces,
        collisions=collisions,
        upgradeable_markers=markers,
        truncated=truncated,
        notes=tuple(notes),
    )


# --------------------------------------------------------------------------- comparison

def _label(value: Any, default: str) -> str:
    text = clip(value, 40) if isinstance(value, str) else ""
    return text or default


def compare_abis(a: Any, b: Any, *, label_a: str = "a", label_b: str = "b",
                 max_rows: int = MAX_DIFF_ROWS) -> AbiComparison:
    """Selector clashes between two ABIs and the surface difference from ``a`` to ``b``.

    For a proxy and its implementation read ``clashes`` (same selector, different
    signature) and ``shared`` (the proxy's own function is reached first). For two
    versions of one contract read the added / removed / changed lists.
    """
    limit = _clamp(max_rows, MAX_DIFF_ROWS, "max_rows")
    pa, pb = parse_abi(a), parse_abi(b)
    by_sig_a = {f.signature: f for f in pa.functions}
    by_sig_b = {f.signature: f for f in pb.functions}
    by_sel_a: dict[str, set[str]] = defaultdict(set)
    by_sel_b: dict[str, set[str]] = defaultdict(set)
    for f in pa.functions:
        by_sel_a[f.selector].add(f.signature)
    for f in pb.functions:
        by_sel_b[f.selector].add(f.signature)

    clashes = tuple(
        SelectorClash(selector, tuple(sorted(by_sel_a[selector])), tuple(sorted(by_sel_b[selector])))
        for selector in sorted(set(by_sel_a) & set(by_sel_b)) if by_sel_a[selector] != by_sel_b[selector]
    )
    shared = sorted(set(by_sig_a) & set(by_sig_b))

    changed_mutability, changed_outputs = [], []
    for signature in shared:
        fa, fb = by_sig_a[signature], by_sig_b[signature]
        if fa.mutability != fb.mutability:
            changed_mutability.append(
                SurfaceChange("mutability", fa.name, signature, fa.selector, fa.mutability, fb.mutability))
        out_a, out_b = ",".join(p.type for p in fa.outputs), ",".join(p.type for p in fb.outputs)
        if out_a != out_b:
            changed_outputs.append(SurfaceChange("outputs", fa.name, signature, fa.selector, out_a, out_b))

    gone: dict[str, list[AbiFunction]] = defaultdict(list)
    new: dict[str, list[AbiFunction]] = defaultdict(list)
    for signature in sorted(set(by_sig_a) - set(by_sig_b)):
        gone[by_sig_a[signature].name].append(by_sig_a[signature])
    for signature in sorted(set(by_sig_b) - set(by_sig_a)):
        new[by_sig_b[signature].name].append(by_sig_b[signature])
    changed_inputs, added, removed = [], [], []
    for name in sorted(set(gone) | set(new)):
        # One overload gone and one new under the same name reads as a changed parameter list.
        if len(gone[name]) == 1 and len(new[name]) == 1:
            fa, fb = gone[name][0], new[name][0]
            changed_inputs.append(SurfaceChange("inputs", name, fb.signature, fb.selector, fa.signature, fb.signature))
            continue
        removed += [SurfaceChange("removed", name, f.signature, f.selector, f.mutability, "") for f in gone[name]]
        added += [SurfaceChange("added", name, f.signature, f.selector, "", f.mutability) for f in new[name]]

    def names(left: tuple, right: tuple) -> list[str]:
        return sorted({item.signature for item in left} - {item.signature for item in right})

    lists = {
        "shared": shared, "added": added, "removed": removed, "changed_mutability": changed_mutability,
        "changed_inputs": changed_inputs, "changed_outputs": changed_outputs,
        "events_added": names(pb.events, pa.events), "events_removed": names(pa.events, pb.events),
        "errors_added": names(pb.errors, pa.errors), "errors_removed": names(pa.errors, pb.errors),
    }
    notes = [f"{label}: {note}" for label, parsed in (("a", pa), ("b", pb)) for note in parsed.notes][:_MAX_NOTES]
    truncated = pa.truncated or pb.truncated or len(clashes) > limit
    for key in sorted(lists):
        if len(lists[key]) > limit:
            truncated = True
            notes.append(f"{key}: only the first {limit} of {len(lists[key])} rows are listed")
    return AbiComparison(
        label_a=_label(label_a, "a"),
        label_b=_label(label_b, "b"),
        clashes=clashes[:limit],
        truncated=truncated,
        notes=tuple(notes),
        **{key: tuple(rows[:limit]) for key, rows in lists.items()},
    )


# --------------------------------------------------------------------------- selector lookup

_SELECTOR_RE = re.compile(r"(?:0[xX])?([0-9a-fA-F]{8}|[0-9a-fA-F]{64})")
_HEX_RE = re.compile(r"[0-9a-fA-F]*")


def _matches(parsed: AbiParse, wanted: str) -> tuple[SelectorMatch, ...]:
    if len(wanted) == 66:
        return tuple(SelectorMatch("event", e.name, e.signature, e.signature_hash)
                     for e in parsed.events if e.signature_hash == wanted)
    found = [SelectorMatch("function", f.name, f.signature, f.selector) for f in parsed.functions
             if f.selector == wanted]
    found += [SelectorMatch("error", e.name, e.signature, e.selector) for e in parsed.errors if e.selector == wanted]
    return tuple(found)


def lookup_selector(abi: Any, selector: str) -> tuple[SelectorMatch, ...]:
    """Signatures of the ABI for a 4-byte selector (functions, errors) or a 32-byte event topic."""
    m = _SELECTOR_RE.fullmatch(selector) if isinstance(selector, str) and len(selector) <= 66 else None
    if not m:
        raise ValueError("selector must be 8 hex digits (or 64 for an event topic), with or without 0x")
    return _matches(parse_abi(abi), "0x" + m.group(1).lower())


def decode_selector(abi: Any, calldata: Any) -> CalldataSelector:
    """Name the function a calldata hex string selects. Only the selector is read and reported."""
    if isinstance(calldata, (bytes, bytearray)):
        if len(calldata) > MAX_CALLDATA_CHARS // 2:
            raise ValueError(f"calldata is longer than {MAX_CALLDATA_CHARS // 2} bytes")
        head, size = bytes(calldata[:4]).hex(), len(calldata)
    elif isinstance(calldata, str):
        text = calldata.strip() if len(calldata) <= MAX_CALLDATA_CHARS + 64 else calldata
        if text[:2] in ("0x", "0X"):
            text = text[2:]
        if len(text) > MAX_CALLDATA_CHARS:
            raise ValueError(f"calldata is longer than {MAX_CALLDATA_CHARS} hex characters")
        if len(text) % 2 or not _HEX_RE.fullmatch(text):
            raise ValueError("calldata must be a hex string with an even number of digits")
        head, size = text[:8].lower(), len(text) // 2
    else:
        raise ValueError("calldata must be a hex string or bytes")
    parsed = parse_abi(abi)
    if size < 4:
        note = ("empty calldata: receive() or fallback() handles it" if size == 0
                else "shorter than four bytes: no selector, fallback() handles it")
        return CalldataSelector(notes=(note,), argument_bytes=0)
    selector = "0x" + head
    matches = _matches(parsed, selector)
    notes = []
    if not matches:
        notes.append("selector not seen in this ABI" + ("; fallback() is present" if parsed.has_fallback else ""))
    elif len(matches) > 1:
        notes.append("several signatures of this ABI share the selector")
    arguments = size - 4
    return CalldataSelector(selector, matches, arguments, arguments % 32 == 0, notes=tuple(notes))


# --------------------------------------------------------------------------- signals and Markdown

def _review_signals(review: AbiReview) -> list[Signal]:
    signals = [
        Signal(ANALYZER, f"{ANALYZER}.{c.kind}", c.title, c.severity, c.confidence, c.signature,
               c.selector or c.signature or c.category,
               {"reason": c.reason, "category": c.category, "review_candidate": True})
        for c in review.candidates
    ]
    signals += [
        Signal(ANALYZER, f"{ANALYZER}.interface-observed", f"{m.name} selector set observed", "info", 0.8,
               f"{m.present}/{m.required} functions", m.name, {"interface": m.to_dict()})
        for m in review.interfaces if m.status == "full"
    ]
    return signals


def _comparison_signals(cmp: AbiComparison) -> list[Signal]:
    pair = f"{cmp.label_a} -> {cmp.label_b}"
    signals = [
        Signal(ANALYZER, f"{ANALYZER}.selector-clash",
               f"selector {c.selector} maps to different signatures in {cmp.label_a} and {cmp.label_b}", "medium", 0.95,
               " | ".join(c.signatures_a) + " vs " + " | ".join(c.signatures_b), c.selector,
               {"reason": "read in the source which contract answers this selector first", "clash": c.to_dict()})
        for c in cmp.clashes
    ]
    for c in cmp.changed_mutability:
        wider = c.after in ("nonpayable", "payable") and c.before != "payable"
        signals.append(Signal(
            ANALYZER, f"{ANALYZER}.mutability-changed", f"{c.name} mutability differs: {c.before} -> {c.after}",
            "low" if wider else "info", 0.9, c.signature, c.selector,
            {"reason": "read what the newer version writes or accepts", "pair": pair}))
    for c in cmp.changed_inputs:
        signals.append(Signal(
            ANALYZER, f"{ANALYZER}.inputs-changed", f"{c.name} parameter list differs", "info", 0.8,
            f"{c.before} -> {c.after}", c.selector, {"reason": "callers built for the older list no longer match",
                                                     "pair": pair}))
    for c in cmp.changed_outputs:
        signals.append(Signal(
            ANALYZER, f"{ANALYZER}.outputs-changed", f"{c.name} return types differ", "info", 0.8,
            f"({c.before}) -> ({c.after})", c.selector, {"pair": pair}))
    for c in cmp.removed:
        signals.append(Signal(
            ANALYZER, f"{ANALYZER}.function-removed", f"{c.name} not seen in {cmp.label_b}", "info", 0.9,
            c.signature, c.selector, {"pair": pair}))
    for c in cmp.added:
        category = _category(c.name, _words(c.name)) if c.after in ("nonpayable", "payable") else ""
        signals.append(Signal(
            ANALYZER, f"{ANALYZER}.function-added",
            f"{c.name} added in {cmp.label_b}" + (f" with a privileged-looking name ({category})" if category else ""),
            "low" if category else "info", 0.9 if not category else 0.5, c.signature, c.selector,
            {"reason": "read the new function and its access control in the source", "pair": pair}))
    return signals


def to_signals(result: Any, *, max_signals: int = MAX_SIGNALS) -> list[Signal]:
    """Bounded, sorted review signals from an ``AbiReview``, an ``AbiComparison`` or anything ``parse_abi`` reads."""
    limit = _clamp(max_signals, 1_000, "max_signals")
    if isinstance(result, AbiComparison):
        signals, truncated = _comparison_signals(result), result.truncated
    else:
        review = result if isinstance(result, AbiReview) else review_abi(result)
        signals, truncated = _review_signals(review), review.truncated
    signals = sort_signals(signals)
    if truncated or len(signals) > limit:
        signals = signals[:limit - 1] + [Signal(
            ANALYZER, f"{ANALYZER}.truncated", "a cap was reached; the listing is incomplete", "info", 1.0,
            f"{min(len(signals), limit - 1)} signals listed", "", {"max_signals": limit})]
    return signals


def _cell(value: Any, limit: int = 120) -> str:
    return clip(value, limit).replace("|", "/").replace("`", "'")


def to_markdown(abi: Any, *, max_rows: int = 200) -> str:
    """Compact Markdown surface table (state-changing functions first)."""
    limit = _clamp(max_rows, MAX_ENTRIES, "max_rows")
    parsed = parse_abi(abi)
    rank = {"payable": 0, "nonpayable": 1, "view": 2, "pure": 3}
    rows = sorted(parsed.functions, key=lambda f: (rank[f.mutability], f.name.lower(), f.signature))
    lines = [
        f"### ABI surface: {_cell(parsed.contract_name) or 'contract'}",
        "",
        f"{len(parsed.functions)} functions, {len(parsed.events)} events, {len(parsed.errors)} errors; "
        f"receive: {'yes' if parsed.has_receive else 'no'}; fallback: "
        + (("payable" if parsed.fallback_payable else "non-payable") if parsed.has_fallback else "no"),
        "",
        "| Function | Selector | Mutability | Returns |",
        "|---|---|---|---|",
    ]
    for f in rows[:limit]:
        returns = ",".join(p.type for p in f.outputs)
        lines.append(f"| `{_cell(f.signature)}` | `{f.selector}` | {f.mutability} | {_cell(returns, 80) or '-'} |")
    if len(rows) > limit:
        lines.append(f"| ... {len(rows) - limit} more functions not shown | | | |")
    if parsed.constructor is not None:
        lines += ["", f"Constructor: `{_cell(parsed.constructor.signature)}` ({parsed.constructor.mutability})"]
    if parsed.truncated or parsed.skipped:
        lines += ["", f"Incomplete: truncated={str(parsed.truncated).lower()}, skipped entries={parsed.skipped}."]
    lines += ["", "Names and types only; read access control and behaviour in the source."]
    return "\n".join(lines) + "\n"
