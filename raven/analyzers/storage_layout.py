"""Offline reader and differ of Solidity storage layouts for upgrade reviews.

A smart-contract auditor reviewing upgradeable contracts that are in scope of an audit
or bounty program produces the compiler's storage layout locally (``solc
--storage-layout``, ``forge inspect <C> storage-layout --json`` or a build artifact
with a ``storageLayout`` key) and pastes it in. This module turns that JSON into a
resolved slot map, compares two versions of it and lists *review candidates*: places
where a human should read both implementations side by side.

The module never compiles, never reads files, never talks to a chain and never builds
a transaction. It does no hashing, so no hash-derived slot is ever computed.

What is produced
----------------
* ``parse_layout``: every variable with slot, byte offset, size, slots spanned, type
  label and declaring contract; a packing view per slot (which variables share a slot
  and the unused bytes); struct members and static array extents expanded one level;
  the total slots used; ``__gap`` arrays and the gap size per contract in the
  inheritance order as given by the ``contract`` field.
* ``diff_layouts``: candidates with a reason, both sides' details, a priority and what
  to verify by hand (removed, inserted, moved, replaced, type changed, renamed, order
  swapped, packing changed, gap arithmetic, inheritance order, append-only, fewer slots).
* ``review_layout``: observations on one layout (named owner / admin / implementation /
  initialized variables in a packed slot, initializer flags and their slot, very large
  static arrays, structs containing mappings, auditor-supplied unstructured slots).
* ``to_signals`` for the review and the diff, ``to_dict`` everywhere, and compact
  Markdown tables.

Limits (read before trusting a result)
--------------------------------------
* A layout shows where data lives, not what the code does with it. Every candidate is
  a place to read, never a finding. Priorities are review order.
* Variables are matched by declaring contract and name, then by position. A rename
  combined with a type change is reported as a replacement at that position.
* Inheritance order and contract renames are inferred from the order of the
  ``contract`` field only.
* Gap arithmetic uses each contract's slot footprint (first slot to last slot, gap
  included). A contract whose first variable packs into the previous contract's last
  slot is counted with that shared slot.
* Mappings, dynamic arrays, ``bytes`` and ``string`` are the one slot they occupy;
  their data slots are not computed. Enum members are not part of a layout.
* ERC-7201 namespaced layouts live outside the sequential layout. They are only read
  or diffed when the auditor passes each namespace's layout separately.
* Well-known unstructured slots are not derived here. The auditor may paste slot
  numbers; they are compared as numbers and taken as given.
* Caps: 20,000 storage entries, 20,000 types, struct depth 16, bounded output rows;
  ``truncated`` is set when a cap is hit. Text input above ``MAX_LAYOUT_CHARS`` is
  rejected. Numbers at or above 2**53 are emitted as decimal strings in ``to_dict``.
* A variable label that is not a Solidity identifier is masked in output. A label that
  is identifier-shaped is echoed as given.
"""
from __future__ import annotations

import json
import re
from bisect import bisect_right
from dataclasses import dataclass, field, replace
from typing import Any

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "MAX_ENTRIES",
    "MAX_TYPES",
    "MAX_STRUCT_DEPTH",
    "MAX_SLOT_DIGITS",
    "MAX_LAYOUT_CHARS",
    "MAX_CANDIDATES",
    "MAX_SIGNALS",
    "TypeInfo",
    "TypeMember",
    "Variable",
    "SlotUse",
    "ContractRegion",
    "StorageLayout",
    "DiffCandidate",
    "LayoutDiff",
    "ReviewItem",
    "LayoutReview",
    "parse_layout",
    "diff_layouts",
    "review_layout",
    "to_signals",
    "slot_table_markdown",
    "diff_table_markdown",
]

ANALYZER = "storage_layout"

MAX_ENTRIES = 20_000
MAX_TYPES = 20_000
MAX_STRUCT_DEPTH = 16
MAX_SLOT_DIGITS = 80
MAX_LAYOUT_CHARS = 8 * MAX_INPUT_CHARS
MAX_STRUCT_MEMBERS = 2_000
MAX_EXPANDED_ROWS = 50_000
MAX_CANDIDATES = 2_000
MAX_REVIEW_ITEMS = 2_000
MAX_KNOWN_SLOTS = 256
MAX_SIGNALS = 200
MAX_TABLE_ROWS = 400
MAX_NOTES = 50
MAX_LISTED = 10
LARGE_ARRAY_SLOTS = 1_024

_MAX_SLOT = 2**256 - 1
_MAX_TYPE_BYTES = 32 * 2**256
_SEQUENTIAL_LIMIT = 2**64
_JSON_SAFE = 2**53
_MAX_ID_CHARS = 512
_PRIORITY_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}

_DEC_RE = re.compile(r"[0-9]{1,80}")
_HEX_RE = re.compile(r"0[xX][0-9a-fA-F]{1,64}")
_IDENT_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,255}")
_GAP_RE = re.compile(r"_{1,8}gap(?:_[A-Za-z0-9_$]{0,64})?", re.IGNORECASE)
_ELEMENTARY_RE = re.compile(r"t_(uint|int|bytes)([0-9]{1,3})")
_INT_LABEL_RE = re.compile(r"(u?)int([0-9]{1,3})")
_ARRAY_LEN_RE = re.compile(r"\[([0-9]{1,80})\]$")
_SENSITIVE_PARTS = ("owner", "admin", "implementation", "initializ")
_INIT_FLAGS = ("initialized", "initializing")

_LAYOUT_LIMITS = (
    "Measured: the compiler storage-layout JSON as pasted; nothing is compiled, read "
    "from disk or fetched from a chain.",
    "Mappings, dynamic arrays, bytes and string are shown as the one slot they occupy; "
    "hash-derived data slots are not computed.",
    "Struct members and static array extents are expanded one level by default (depth cap 16).",
    "ERC-7201 namespaced layouts are only read or diffed when each namespace's layout is "
    "passed separately.",
    "Immutable and constant variables do not use storage and are absent from a layout.",
)
_DIFF_LIMITS = (
    "Variables are matched by declaring contract and name, then by position; a rename "
    "combined with a type change is reported as a replacement.",
    "Inheritance order and contract renames are inferred from the order of the contract "
    "field, not from source.",
    "Gap arithmetic uses each contract's slot footprint (first slot to last slot, gap "
    "included); a first variable packed into the previous contract's last slot is counted "
    "with that shared slot.",
    "Enum member lists and the code reading each slot are not visible in a layout; a "
    "candidate is a place to read, not a finding.",
    "ERC-7201 namespaced layouts are only diffed when each namespace's layout is passed "
    "separately.",
)
_REVIEW_LIMITS = (
    "Name-based observations follow naming conventions only; an unusual name is not seen.",
    "Supplied unstructured slots are compared as numbers; no hashing is done and a pasted "
    "value is taken as given.",
    "Whether an initializer is protected is decided by code, which a layout does not show.",
    "ERC-7201 namespaced layouts are only reviewed when each namespace's layout is passed "
    "separately.",
)


# --------------------------------------------------------------------------- helpers

def _num(value: int) -> int | str:
    """JSON-safe number: plain int below 2**53, decimal string above."""
    return value if -_JSON_SAFE < value < _JSON_SAFE else str(value)


def _uint(value: Any, what: str, *, maximum: int, allow_hex: bool = False) -> int:
    """Parse a non-negative integer from an int or a short digit string; never echo the value."""
    if isinstance(value, bool):
        raise ValueError(f"{what} must be a non-negative integer")
    if isinstance(value, int):
        number = value
        if number < 0:
            raise ValueError(f"{what} must be a non-negative integer")
    elif isinstance(value, str):
        if len(value) > MAX_SLOT_DIGITS + 16:
            raise ValueError(f"{what} has too many digits")
        text = value.strip()
        if _DEC_RE.fullmatch(text):
            number = int(text)
        elif allow_hex and _HEX_RE.fullmatch(text):
            number = int(text, 16)
        else:
            raise ValueError(f"{what} must be a non-negative integer")
    else:
        raise ValueError(f"{what} must be a non-negative integer")
    if number > maximum:
        raise ValueError(f"{what} is out of range")
    return number


def _var_label(value: Any) -> str:
    """Variable names are identifiers; anything else is masked, not echoed."""
    text = str(value)[:1024]
    if _IDENT_RE.fullmatch(text):
        return text
    cleaned = clip(text, 256)
    return redact(cleaned) if len(cleaned) >= 16 else clip(cleaned, 64)


def _type_key(value: Any, what: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{what} must be a non-empty string")
    return value[:_MAX_ID_CHARS]


def _short_contract(contract: str) -> str:
    return contract.rsplit(":", 1)[-1] if contract else ""


def _infer_type(type_id: str) -> tuple[str, str, int, bool]:
    """(label, encoding, bytes, known) for a type id that is absent from the types table."""
    match = _ELEMENTARY_RE.fullmatch(type_id)
    if match:
        base, bits = match.group(1), int(match.group(2))
        if base == "bytes" and 1 <= bits <= 32:
            return f"bytes{bits}", "inplace", bits, True
        if base != "bytes" and 8 <= bits <= 256 and bits % 8 == 0:
            return f"{base}{bits}", "inplace", bits // 8, True
    if type_id == "t_bool":
        return "bool", "inplace", 1, True
    if type_id == "t_address":
        return "address", "inplace", 20, True
    if type_id == "t_address_payable":
        return "address payable", "inplace", 20, True
    if type_id == "t_string_storage":
        return "string", "bytes", 32, True
    if type_id == "t_bytes_storage":
        return "bytes", "bytes", 32, True
    if type_id.startswith("t_mapping("):
        return "mapping", "mapping", 32, True
    if type_id.startswith("t_array(") and type_id.endswith("dyn_storage"):
        return "dynamic array", "dynamic_array", 32, True
    if type_id.startswith("t_contract("):
        return "contract", "inplace", 20, True
    if type_id.startswith("t_enum("):
        return "enum", "inplace", 1, True
    return clip(type_id, 200) or "unknown", "inplace", 32, False


def _kind(type_id: str, label: str, encoding: str, has_members: bool, has_base: bool) -> str:
    if encoding == "mapping":
        return "mapping"
    if encoding == "dynamic_array":
        return "dynamic_array"
    if encoding == "bytes":
        return "bytes"
    if has_members or label.startswith("struct ") or type_id.startswith("t_struct("):
        return "struct"
    if has_base or type_id.startswith("t_array(") or label.endswith("]"):
        return "static_array"
    if label.startswith("enum ") or type_id.startswith("t_enum("):
        return "enum"
    if label.startswith("contract ") or type_id.startswith("t_contract("):
        return "contract"
    return "value"


def _slots_for(encoding: str, size: int) -> int:
    if encoding != "inplace":
        return 1
    return max(1, (size + 31) // 32)


def _note(notes: list[str], text: str) -> None:
    if len(notes) < MAX_NOTES and text not in notes:
        notes.append(text)


def _md(value: Any, limit: int = 80) -> str:
    return clip(value, limit).replace("\\", "/").replace("|", "/").replace("`", "'")


# --------------------------------------------------------------------------- data model

@dataclass(frozen=True)
class TypeMember:
    """One struct member as written in the types table (slot relative to the struct)."""

    label: str
    slot: int
    offset: int
    type_id: str

    def to_dict(self) -> dict:
        return {"label": self.label, "slot": _num(self.slot), "offset": self.offset,
                "type": clip(self.type_id, 200)}


@dataclass(frozen=True)
class TypeInfo:
    """One entry of the compiler's ``types`` table."""

    type_id: str
    label: str
    encoding: str
    size: int
    kind: str
    members: tuple[TypeMember, ...] = ()
    base: str = ""
    key: str = ""
    value: str = ""
    members_truncated: bool = False

    def to_dict(self) -> dict:
        out: dict[str, Any] = {
            "type": clip(self.type_id, 200),
            "label": self.label,
            "encoding": self.encoding,
            "bytes": _num(self.size),
            "kind": self.kind,
        }
        if self.members:
            out["members"] = [m.to_dict() for m in self.members]
            out["members_truncated"] = self.members_truncated
        for name in ("base", "key", "value"):
            ref = getattr(self, name)
            if ref:
                out[name] = clip(ref, 200)
        return out


@dataclass(frozen=True)
class Variable:
    """A resolved storage variable, or an expanded struct member (``path`` is dotted)."""

    label: str
    slot: int
    offset: int
    size: int
    slots: int
    type_id: str
    type_label: str
    encoding: str
    kind: str
    contract: str
    index: int = 0
    path: str = ""
    is_gap: bool = False
    ast_id: int | None = None
    children: tuple["Variable", ...] = ()
    children_truncated: bool = False
    extent: dict | None = None

    @property
    def end_slot(self) -> int:
        """First slot after the variable."""
        return self.slot + self.slots

    @property
    def contract_name(self) -> str:
        return _short_contract(self.contract)

    def brief(self) -> dict:
        return {
            "label": self.path or self.label,
            "slot": _num(self.slot),
            "offset": self.offset,
            "bytes": _num(self.size),
            "slots": _num(self.slots),
            "type": self.type_label,
            "kind": self.kind,
            "contract": self.contract,
        }

    def to_dict(self) -> dict:
        out = self.brief()
        out["encoding"] = self.encoding
        out["is_gap"] = self.is_gap
        if self.ast_id is not None:
            out["ast_id"] = self.ast_id
        if self.extent is not None:
            out["extent"] = dict(self.extent)
        if self.children or self.children_truncated:
            out["children"] = [c.to_dict() for c in self.children]
            out["children_truncated"] = self.children_truncated
        return out


@dataclass(frozen=True)
class SlotUse:
    """Packing view of one starting slot: who shares it and how many bytes are unused."""

    slot: int
    variables: tuple[Variable, ...]
    used_bytes: int
    unused_bytes: int
    spans: int = 1
    overlap: bool = False

    def to_dict(self) -> dict:
        return {
            "slot": _num(self.slot),
            "spans": _num(self.spans),
            "used_bytes": self.used_bytes,
            "unused_bytes": self.unused_bytes,
            "overlap": self.overlap,
            "variables": [
                {"label": v.label, "offset": v.offset, "bytes": _num(v.size), "contract": v.contract}
                for v in self.variables
            ],
        }


@dataclass(frozen=True)
class ContractRegion:
    """Slots declared by one contract, in the inheritance order given by the input."""

    contract: str
    name: str
    order: int
    first_slot: int
    end_slot: int
    variables: int
    gap_slots: int
    gap_labels: tuple[str, ...] = ()
    gap_start: int | None = None

    @property
    def footprint(self) -> int:
        return self.end_slot - self.first_slot

    @property
    def used_slots(self) -> int:
        """Footprint minus the reserved gap."""
        return max(self.footprint - self.gap_slots, 0)

    def to_dict(self) -> dict:
        return {
            "contract": self.contract,
            "name": self.name,
            "order": self.order,
            "first_slot": _num(self.first_slot),
            "end_slot": _num(self.end_slot),
            "footprint_slots": _num(self.footprint),
            "used_slots": _num(self.used_slots),
            "gap_slots": _num(self.gap_slots),
            "gap_labels": list(self.gap_labels),
            "variables": self.variables,
        }


@dataclass(frozen=True)
class StorageLayout:
    """Resolved slot map of one contract's sequential storage."""

    variables: tuple[Variable, ...] = ()
    types: dict = field(default_factory=dict)
    slots: tuple[SlotUse, ...] = ()
    contracts: tuple[ContractRegion, ...] = ()
    total_slots: int = 0
    truncated: bool = False
    notes: tuple[str, ...] = ()
    limits: tuple[str, ...] = _LAYOUT_LIMITS
    measured: str = "compiler storage-layout JSON supplied by the auditor"

    @property
    def gaps(self) -> tuple[Variable, ...]:
        return tuple(v for v in self.variables if v.is_gap)

    def to_dict(self) -> dict:
        return {
            "measured": self.measured,
            "total_slots": _num(self.total_slots),
            "variable_count": len(self.variables),
            "variables": [v.to_dict() for v in self.variables],
            "slots": [s.to_dict() for s in self.slots],
            "contracts": [c.to_dict() for c in self.contracts],
            "gaps": [
                {"contract": v.contract, "label": v.label, "slot": _num(v.slot),
                 "gap_slots": _num(v.slots), "type": v.type_label}
                for v in self.gaps
            ],
            "type_count": len(self.types),
            "truncated": self.truncated,
            "notes": list(self.notes),
            "limits": list(self.limits),
        }

    def to_markdown(self, max_rows: int = MAX_TABLE_ROWS) -> str:
        return slot_table_markdown(self, max_rows=max_rows)


@dataclass(frozen=True)
class DiffCandidate:
    """One upgrade-safety review candidate. ``priority`` is review order, not a verdict."""

    kind: str
    priority: str
    reason: str
    verify: str
    label: str = ""
    contract: str = ""
    old: dict | None = None
    new: dict | None = None
    detail: dict = field(default_factory=dict)
    confidence: float = 0.9
    position: tuple = (0, 0)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "priority": self.priority,
            "reason": self.reason,
            "verify": self.verify,
            "label": self.label,
            "contract": self.contract,
            "old": dict(self.old) if self.old is not None else None,
            "new": dict(self.new) if self.new is not None else None,
            "detail": dict(self.detail),
            "confidence": self.confidence,
        }


@dataclass(frozen=True)
class LayoutDiff:
    """Result of comparing an old and a new layout."""

    candidates: tuple[DiffCandidate, ...] = ()
    summary: dict = field(default_factory=dict)
    old_total_slots: int = 0
    new_total_slots: int = 0
    append_only: bool = False
    identical: bool = False
    truncated: bool = False
    notes: tuple[str, ...] = ()
    limits: tuple[str, ...] = _DIFF_LIMITS
    measured: str = ("positions, sizes and type shapes of two compiler storage layouts, "
                     "compared variable by variable")

    def to_dict(self) -> dict:
        return {
            "measured": self.measured,
            "old_total_slots": _num(self.old_total_slots),
            "new_total_slots": _num(self.new_total_slots),
            "append_only": self.append_only,
            "identical": self.identical,
            "summary": dict(self.summary),
            "candidates": [c.to_dict() for c in self.candidates],
            "truncated": self.truncated,
            "notes": list(self.notes),
            "limits": list(self.limits),
        }

    def to_signals(self, limit: int = MAX_SIGNALS) -> list[Signal]:
        return to_signals(self, limit=limit)

    def to_markdown(self, max_rows: int = MAX_TABLE_ROWS) -> str:
        return diff_table_markdown(self, max_rows=max_rows)


@dataclass(frozen=True)
class ReviewItem:
    """One observation on a single layout."""

    kind: str
    priority: str
    title: str
    verify: str
    label: str = ""
    contract: str = ""
    slot: int = 0
    offset: int = 0
    detail: dict = field(default_factory=dict)
    confidence: float = 0.8

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "priority": self.priority,
            "title": self.title,
            "verify": self.verify,
            "label": self.label,
            "contract": self.contract,
            "slot": _num(self.slot),
            "offset": self.offset,
            "detail": dict(self.detail),
            "confidence": self.confidence,
        }


@dataclass(frozen=True)
class LayoutReview:
    """Observations on one layout plus the facts they were drawn from."""

    items: tuple[ReviewItem, ...] = ()
    total_slots: int = 0
    variable_count: int = 0
    contracts: tuple[ContractRegion, ...] = ()
    truncated: bool = False
    notes: tuple[str, ...] = ()
    limits: tuple[str, ...] = _REVIEW_LIMITS
    measured: str = ("variable names, types, slots and packing of one compiler storage "
                     "layout, plus slot numbers supplied by the auditor")

    def to_dict(self) -> dict:
        return {
            "measured": self.measured,
            "total_slots": _num(self.total_slots),
            "variable_count": self.variable_count,
            "contracts": [c.to_dict() for c in self.contracts],
            "items": [i.to_dict() for i in self.items],
            "truncated": self.truncated,
            "notes": list(self.notes),
            "limits": list(self.limits),
        }

    def to_signals(self, limit: int = MAX_SIGNALS) -> list[Signal]:
        return to_signals(self, limit=limit)


# --------------------------------------------------------------------------- parsing

def _load(source: Any) -> Any:
    if isinstance(source, dict):
        return source
    if isinstance(source, (str, bytes, bytearray)):
        if len(source) > MAX_LAYOUT_CHARS:
            raise ValueError("layout text is too large")
        text = bound(source, MAX_LAYOUT_CHARS).strip()
        if not text:
            raise ValueError("layout text is empty")
        if not text.startswith("{"):
            # solc prints a header line before the JSON object; keep only the object.
            start, end = text.find("{"), text.rfind("}")
            if start < 0 or end <= start:
                raise ValueError("layout text does not contain a JSON object")
            text = text[start:end + 1]
        try:
            return json.loads(text)
        except (ValueError, RecursionError):
            raise ValueError("layout text is not valid JSON") from None
    raise ValueError("layout must be JSON text or a dict")


def _locate(data: Any, level: int = 0) -> dict:
    if not isinstance(data, dict):
        raise ValueError("layout must be a JSON object")
    if "storage" in data:
        return data
    for key in ("storageLayout", "storage-layout", "storage_layout"):
        if key in data:
            if level >= 3:
                raise ValueError("layout is nested too deeply")
            inner = data[key]
            if isinstance(inner, (str, bytes, bytearray)):
                inner = _load(inner)
            return _locate(inner, level + 1)
    raise ValueError('no "storage" list found in the layout')


def _parse_members(raw: Any, what: str) -> tuple[tuple[TypeMember, ...], bool]:
    if raw is None:
        return (), False
    if not isinstance(raw, list):
        raise ValueError(f"{what}.members must be a list")
    members: list[TypeMember] = []
    for position, entry in enumerate(raw[:MAX_STRUCT_MEMBERS]):
        where = f"{what}.members[{position}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{where} must be an object")
        label = entry.get("label")
        if not isinstance(label, str) or not label:
            raise ValueError(f"{where}.label must be a non-empty string")
        members.append(TypeMember(
            label=_var_label(label),
            slot=_uint(entry.get("slot", 0), f"{where}.slot", maximum=_MAX_SLOT),
            offset=_uint(entry.get("offset", 0), f"{where}.offset", maximum=31),
            type_id=_type_key(entry.get("type"), f"{where}.type"),
        ))
    return tuple(members), len(raw) > MAX_STRUCT_MEMBERS


def _parse_types(raw: Any) -> tuple[dict[str, TypeInfo], bool]:
    if raw is None:
        return {}, False
    if not isinstance(raw, dict):
        raise ValueError('"types" must be an object')
    types: dict[str, TypeInfo] = {}
    truncated = False
    for count, (raw_id, entry) in enumerate(raw.items()):
        if count >= MAX_TYPES:
            truncated = True
            break
        type_id = _type_key(raw_id, "types key")
        what = f"types[{count}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{what} must be an object")
        guess_label, guess_encoding, guess_size, _known = _infer_type(type_id)
        label = entry.get("label")
        label = clip(label, 200) if isinstance(label, str) and label else guess_label
        encoding = entry.get("encoding")
        if not isinstance(encoding, str) or not encoding:
            encoding = guess_encoding
        elif encoding not in ("inplace", "mapping", "dynamic_array", "bytes"):
            encoding = clip(encoding, 40)
        if "numberOfBytes" in entry and entry["numberOfBytes"] is not None:
            size = _uint(entry["numberOfBytes"], f"{what}.numberOfBytes", maximum=_MAX_TYPE_BYTES)
            if size < 1:
                raise ValueError(f"{what}.numberOfBytes must be at least 1")
        else:
            size = guess_size
        members, cut = _parse_members(entry.get("members"), what)
        truncated = truncated or cut
        refs = {}
        for name in ("base", "key", "value"):
            ref = entry.get(name)
            if ref is None:
                refs[name] = ""
            else:
                refs[name] = _type_key(ref, f"{what}.{name}")
        types[type_id] = TypeInfo(
            type_id=type_id,
            label=label,
            encoding=encoding,
            size=size,
            kind=_kind(type_id, label, encoding, bool(members), bool(refs["base"])),
            members=members,
            base=refs["base"],
            key=refs["key"],
            value=refs["value"],
            members_truncated=cut,
        )
    return types, truncated


def _array_extent(info: TypeInfo, types: dict[str, TypeInfo], slot: int, slots: int) -> dict:
    match = _ARRAY_LEN_RE.search(info.label)
    base = types.get(info.base) if info.base else None
    extent: dict[str, Any] = {
        "length": _num(int(match.group(1))) if match else None,
        "first_slot": _num(slot),
        "last_slot": _num(slot + slots - 1),
        "slots": _num(slots),
    }
    if base is not None:
        extent["element_type"] = base.label
        extent["element_bytes"] = _num(base.size)
    return extent


def _expand(types: dict[str, TypeInfo], info: TypeInfo, parent: Variable, depth: int,
            level: int, state: dict) -> tuple[tuple[Variable, ...], bool]:
    """Struct members with absolute slots, ``depth`` levels deep and never past the cap."""
    if depth <= 0 or info.kind != "struct" or not info.members:
        return (), False
    if level >= MAX_STRUCT_DEPTH:
        state["truncated"] = True
        return (), True
    children: list[Variable] = []
    cut = info.members_truncated
    for position, member in enumerate(info.members):
        if state["budget"] <= 0:
            state["truncated"] = True
            cut = True
            break
        state["budget"] -= 1
        child_info = types.get(member.type_id)
        if child_info is None:
            label, encoding, size, _known = _infer_type(member.type_id)
            kind = _kind(member.type_id, label, encoding, False, False)
        else:
            label, encoding, size, kind = (child_info.label, child_info.encoding,
                                           child_info.size, child_info.kind)
        slot = parent.slot + member.slot
        slots = _slots_for(encoding, size)
        child = Variable(
            label=member.label, slot=slot, offset=member.offset, size=size, slots=slots,
            type_id=member.type_id, type_label=label, encoding=encoding, kind=kind,
            contract=parent.contract, index=position,
            path=f"{parent.path or parent.label}.{member.label}",
            extent=(_array_extent(child_info, types, slot, slots)
                    if child_info is not None and kind == "static_array" else None),
        )
        if child_info is not None and kind == "struct" and depth > 1:
            grand, grand_cut = _expand(types, child_info, child, depth - 1, level + 1, state)
            if grand or grand_cut:
                child = replace(child, children=grand, children_truncated=grand_cut)
        children.append(child)
    return tuple(children), cut


def _slot_views(variables: list[Variable], notes: list[str]) -> tuple[SlotUse, ...]:
    views: list[SlotUse] = []
    covered_until = 0
    start = 0
    count = len(variables)
    while start < count:
        slot = variables[start].slot
        end = start
        while end < count and variables[end].slot == slot:
            end += 1
        group = variables[start:end]
        overlap = slot < covered_until
        used = 0
        cursor = 0
        spans = 1
        for var in group:
            width = min(var.size, 32) if var.encoding == "inplace" else 32
            if var.offset < cursor:
                overlap = True
            cursor = max(cursor, var.offset + width)
            used += width
            spans = max(spans, var.slots)
            covered_until = max(covered_until, var.end_slot)
        used = min(used, 32)
        if overlap:
            _note(notes, "some entries overlap the same bytes; check that the JSON holds one "
                         "contract's layout")
        views.append(SlotUse(slot=slot, variables=tuple(group), used_bytes=used,
                             unused_bytes=32 - used, spans=spans, overlap=overlap))
        start = end
    return tuple(views)


def parse_layout(source: Any, *, expand_depth: int = 1) -> StorageLayout:
    """Parse compiler storage-layout JSON (text, dict or build artifact) into a slot map.

    Raises ``ValueError`` with a short message for malformed input. The message never
    echoes input values.
    """
    if isinstance(source, StorageLayout):
        return source
    if isinstance(expand_depth, bool) or not isinstance(expand_depth, int):
        raise ValueError("expand_depth must be an integer")
    depth = max(0, min(expand_depth, MAX_STRUCT_DEPTH))
    raw = _locate(_load(source))
    storage = raw.get("storage")
    if storage is None:
        storage = []
    if not isinstance(storage, list):
        raise ValueError('"storage" must be a list')
    types, truncated = _parse_types(raw.get("types"))
    notes: list[str] = []
    if expand_depth > MAX_STRUCT_DEPTH:
        truncated = True
    if len(storage) > MAX_ENTRIES:
        truncated = True
        _note(notes, f"only the first {MAX_ENTRIES} storage entries were read")
    state = {"budget": MAX_EXPANDED_ROWS, "truncated": False}

    variables: list[Variable] = []
    order: list[str] = []
    regions: dict[str, dict] = {}
    for index, entry in enumerate(storage[:MAX_ENTRIES]):
        where = f"storage[{index}]"
        if not isinstance(entry, dict):
            raise ValueError(f"{where} must be an object")
        raw_label = entry.get("label")
        if not isinstance(raw_label, str) or not raw_label:
            raise ValueError(f"{where}.label must be a non-empty string")
        label = _var_label(raw_label)
        slot = _uint(entry.get("slot"), f"{where}.slot", maximum=_MAX_SLOT)
        offset = _uint(entry.get("offset", 0), f"{where}.offset", maximum=31)
        raw_type = entry.get("type")
        if raw_type is not None and not isinstance(raw_type, str):
            raise ValueError(f"{where}.type must be a string")
        type_id = (raw_type or "")[:_MAX_ID_CHARS]
        contract = entry.get("contract")
        if contract is not None and not isinstance(contract, str):
            raise ValueError(f"{where}.contract must be a string")
        contract = clip(contract, 200) if contract else ""
        ast_id = entry.get("astId")
        if isinstance(ast_id, bool) or not isinstance(ast_id, int) or abs(ast_id) >= _JSON_SAFE:
            ast_id = None

        info = types.get(type_id)
        if info is not None:
            type_label, encoding, size, kind = info.label, info.encoding, info.size, info.kind
        else:
            type_label, encoding, size, known = (
                _infer_type(type_id) if type_id else ("unknown", "inplace", 32, False))
            kind = _kind(type_id, type_label, encoding, False, False)
            if not known:
                kind = "unknown"
                size = 32 - offset
                _note(notes, "a variable's type is absent from the types table; its size is assumed")
        slots = _slots_for(encoding, size)
        if slots > 1 or encoding != "inplace":
            if offset:
                raise ValueError(f"{where}.offset must be 0 for a type that fills whole slots")
        elif offset + size > 32:
            raise ValueError(f"{where}: offset plus size exceeds one slot")
        if slot + slots - 1 > _MAX_SLOT:
            raise ValueError(f"{where}: variable extends past the last storage slot")

        is_gap = bool(_GAP_RE.fullmatch(label)) and kind == "static_array"
        if _GAP_RE.fullmatch(label) and not is_gap:
            _note(notes, "a variable is named like a gap but is not a static array; it is "
                         "treated as a regular variable")
        var = Variable(
            label=label, slot=slot, offset=offset, size=size, slots=slots, type_id=type_id,
            type_label=type_label, encoding=encoding, kind=kind, contract=contract,
            index=index, is_gap=is_gap, ast_id=ast_id,
            extent=(_array_extent(info, types, slot, slots)
                    if info is not None and kind == "static_array" else None),
        )
        if info is not None and kind == "struct" and depth > 0:
            children, cut = _expand(types, info, var, depth, 0, state)
            if children or cut:
                var = replace(var, children=children, children_truncated=cut)
        variables.append(var)

        region = regions.get(contract)
        if region is None:
            order.append(contract)
            region = regions[contract] = {"first": slot, "end": slot + slots, "count": 0,
                                          "gap": 0, "labels": [], "gap_start": None}
        region["first"] = min(region["first"], slot)
        region["end"] = max(region["end"], slot + slots)
        region["count"] += 1
        if is_gap:
            region["gap"] += slots
            if len(region["labels"]) < MAX_LISTED:
                region["labels"].append(label)
            if region["gap_start"] is None:
                region["gap_start"] = slot

    variables.sort(key=lambda v: (v.slot, v.offset, v.index))
    contracts = tuple(
        ContractRegion(
            contract=name, name=_short_contract(name), order=position,
            first_slot=regions[name]["first"], end_slot=regions[name]["end"],
            variables=regions[name]["count"], gap_slots=regions[name]["gap"],
            gap_labels=tuple(regions[name]["labels"]), gap_start=regions[name]["gap_start"],
        )
        for position, name in enumerate(order)
    )
    if state["truncated"]:
        _note(notes, "struct expansion stopped at a cap; not every member is listed")
    total = max((v.end_slot for v in variables), default=0)
    if total > _SEQUENTIAL_LIMIT:
        _note(notes, "the layout contains slots at or above 2**64, so it is not a plain "
                     "sequential layout")
    slots_view = _slot_views(variables, notes)
    return StorageLayout(
        variables=tuple(variables),
        types=types,
        slots=slots_view,
        contracts=contracts,
        total_slots=total,
        truncated=truncated or state["truncated"],
        notes=tuple(notes),
    )


# --------------------------------------------------------------------------- type shapes

def _norm_label(label: str) -> str:
    """Drop the declaring-contract qualifier so ``enum A.S`` and ``enum B.S`` compare equal."""
    for prefix in ("enum ", "struct "):
        if label.startswith(prefix):
            return prefix + label[len(prefix):].rsplit(".", 1)[-1]
    return label


class _Shapes:
    """Structural type signatures as small integers, shared by both sides of a diff."""

    def __init__(self) -> None:
        self._table: dict[tuple, int] = {}
        self.cut = False

    def _intern(self, key: tuple) -> int:
        return self._table.setdefault(key, len(self._table))

    def of_type(self, types: dict[str, TypeInfo], cache: dict[str, int], type_id: str,
                depth: int, stack: set) -> int:
        hit = cache.get(type_id)
        if hit is not None:
            return hit
        info = types.get(type_id)
        if info is None:
            label, encoding, size, _known = _infer_type(type_id)
            return self._intern(("v", label, size, encoding))
        if depth >= MAX_STRUCT_DEPTH or type_id in stack:
            self.cut = True
            return self._intern(("cut", _norm_label(info.label), info.size))
        stack.add(type_id)
        if info.kind == "struct":
            key: tuple = ("s", info.size, tuple(
                (m.label, m.slot, m.offset, self.of_type(types, cache, m.type_id, depth + 1, stack))
                for m in info.members))
        elif info.kind == "static_array":
            key = ("a", info.size, self.of_type(types, cache, info.base, depth + 1, stack)
                   if info.base else _norm_label(info.label))
        elif info.kind == "dynamic_array":
            key = ("d", self.of_type(types, cache, info.base, depth + 1, stack)
                   if info.base else _norm_label(info.label))
        elif info.kind == "mapping":
            key = ("m",
                   self.of_type(types, cache, info.key, depth + 1, stack) if info.key else info.label,
                   self.of_type(types, cache, info.value, depth + 1, stack) if info.value else info.label)
        else:
            key = ("v", _norm_label(info.label), info.size, info.encoding)
        stack.discard(type_id)
        result = self._intern(key)
        cache[type_id] = result
        return result

    def of_var(self, layout: StorageLayout, cache: dict[str, int], var: Variable) -> int:
        if var.type_id in layout.types:
            return self.of_type(layout.types, cache, var.type_id, 0, set())
        return self._intern(("v", _norm_label(var.type_label), var.size, var.encoding))


def _int_parts(label: str) -> tuple[str, int] | None:
    match = _INT_LABEL_RE.fullmatch(label)
    if not match:
        return None
    return ("uint" if match.group(1) else "int"), int(match.group(2))


def _member_rows(layout: StorageLayout, var: Variable) -> list[tuple]:
    info = layout.types.get(var.type_id)
    if info is None:
        return []
    rows = []
    for member in info.members:
        sub = layout.types.get(member.type_id)
        label = sub.label if sub is not None else _infer_type(member.type_id)[0]
        rows.append((member.label, member.slot, member.offset, _norm_label(label)))
    return rows


def _classify_type_change(old_layout: StorageLayout, new_layout: StorageLayout,
                          old: Variable, new: Variable, shapes: _Shapes,
                          old_cache: dict, new_cache: dict) -> tuple[str, str, str, str, dict]:
    """(change, priority, reason, verify, detail) for two differing types at one variable."""
    name = old.label
    detail: dict[str, Any] = {"old_type": old.type_label, "new_type": new.type_label,
                              "old_bytes": _num(old.size), "new_bytes": _num(new.size)}
    if old.encoding != new.encoding:
        return ("encoding-changed", "high",
                f"type of {name} differs in storage encoding: {old.kind} in the old layout, "
                f"{new.kind} in the new layout",
                "Check by hand what the new code reads from this slot: the old implementation "
                "stored its data under the other encoding.", detail)
    if old.kind == "struct" and new.kind == "struct":
        old_rows, new_rows = _member_rows(old_layout, old), _member_rows(new_layout, new)
        prefix = len(old_rows) <= len(new_rows) and new_rows[:len(old_rows)] == old_rows
        detail["old_members"] = [r[0] for r in old_rows[:MAX_LISTED * 2]]
        detail["new_members"] = [r[0] for r in new_rows[:MAX_LISTED * 2]]
        if prefix and len(new_rows) > len(old_rows):
            detail["appended_members"] = [r[0] for r in new_rows[len(old_rows):][:MAX_LISTED]]
            priority = "high" if new.size != old.size else "medium"
            return ("struct-members-appended", priority,
                    f"struct type of {name} has members appended at its end",
                    "Check by hand that nothing is stored directly after this struct "
                    "(a following variable or a neighbouring array element) in the slots "
                    "the new members use.", detail)
        first = next((i for i, (a, b) in enumerate(zip(old_rows, new_rows)) if a != b),
                     min(len(old_rows), len(new_rows)))
        detail["first_differing_member"] = first
        return ("struct-members-changed", "high",
                f"struct member list of {name} differs from member {first} on",
                "Compare the struct definitions member by member and check by hand which "
                "old member each new member reads.", detail)
    if old.size != new.size:
        return ("size-changed", "high",
                f"type of {name} differs in size: {old.size} bytes in the old layout, "
                f"{new.size} bytes in the new layout",
                "Check by hand how the stored old value is read at the new width and whether "
                "neighbouring bytes or slots are now covered.", detail)
    old_int, new_int = _int_parts(old.type_label), _int_parts(new.type_label)
    if old_int and new_int and old_int[1] == new_int[1] and old_int[0] != new_int[0]:
        return ("signedness-changed", "medium",
                f"type of {name} differs in signedness at the same width",
                "Check by hand how large stored values are interpreted by the new code "
                "(the top bit changes meaning).", detail)
    kinds = {old.kind, new.kind}
    if "enum" in kinds and (old_int or new_int):
        return ("enum-integer", "low",
                f"type of {name} differs between an enum and an integer; the size is "
                "compatible, the semantics differ",
                "Check by hand that every stored value is valid for the new type and that "
                "comparisons mean the same in both versions.", detail)
    if old.kind == "mapping" and new.kind == "mapping":
        old_info, new_info = old_layout.types.get(old.type_id), new_layout.types.get(new.type_id)
        key_same = (old_info is not None and new_info is not None
                    and shapes.of_type(old_layout.types, old_cache, old_info.key, 1, set())
                    == shapes.of_type(new_layout.types, new_cache, new_info.key, 1, set()))
        if not key_same:
            return ("mapping-key-changed", "high",
                    f"key type of mapping {name} differs",
                    "Check by hand whether entries written by the old implementation are "
                    "still found by the new key encoding.", detail)
        return ("mapping-value-changed", "medium",
                f"value type of mapping {name} differs",
                "Compare the value types and check by hand how existing entries are read "
                "by the new code.", detail)
    if kinds <= {"contract", "value"} and {old.type_label.split(" ")[0], new.type_label.split(" ")[0]} <= {
            "address", "contract"}:
        return ("size-compatible", "info",
                f"type of {name} differs between address-like types of the same size",
                "Confirm the change is intentional; the stored bytes are read the same way.",
                detail)
    if old.kind == "static_array" and new.kind == "static_array":
        return ("array-element-changed", "high",
                f"element type of static array {name} differs at the same total size",
                "Check by hand how elements written by the old implementation line up with "
                "the new element type.", detail)
    return ("type-label-changed", "medium",
            f"type of {name} differs at the same size: {clip(old.type_label, 60)} in the old "
            f"layout, {clip(new.type_label, 60)} in the new layout",
            "Check by hand that stored old values are valid for the new type.", detail)


# --------------------------------------------------------------------------- diff

def _contract_keys(layout: StorageLayout) -> dict[str, str]:
    """Full contract string -> diff key (short name when it is unique in the layout)."""
    counts: dict[str, int] = {}
    for region in layout.contracts:
        counts[region.name] = counts.get(region.name, 0) + 1
    return {r.contract: (r.name if counts[r.name] == 1 else r.contract) for r in layout.contracts}


def _pair_contracts(old_keys: list[str], new_keys: list[str]) -> tuple[dict[str, str], list[tuple[str, str]]]:
    new_set = set(new_keys)
    pair = {key: key for key in old_keys if key in new_set}
    renamed: list[tuple[str, str]] = []
    taken = set(pair.values())
    if len(old_keys) == len(new_keys):
        for old_key, new_key in zip(old_keys, new_keys):
            if old_key not in pair and new_key not in taken:
                pair[old_key] = new_key
                taken.add(new_key)
                renamed.append((old_key, new_key))
    left_old = [k for k in old_keys if k not in pair]
    left_new = [k for k in new_keys if k not in taken]
    if len(left_old) == 1 and len(left_new) == 1:
        pair[left_old[0]] = left_new[0]
        renamed.append((left_old[0], left_new[0]))
    return pair, renamed


def _tail_position(variables: list[Variable]) -> tuple[int, int]:
    """Last byte position used by the given variables (slot, byte)."""
    tail = (-1, -1)
    for var in variables:
        last_byte = var.offset + var.size - 1 if var.slots == 1 and var.encoding == "inplace" else 31
        tail = max(tail, (var.end_slot - 1, last_byte))
    return tail


def diff_layouts(old: Any, new: Any, *, max_candidates: int = MAX_CANDIDATES) -> LayoutDiff:
    """Compare two layouts and list upgrade-safety review candidates.

    ``old`` and ``new`` accept anything ``parse_layout`` accepts, or parsed layouts.
    """
    if isinstance(max_candidates, bool) or not isinstance(max_candidates, int):
        raise ValueError("max_candidates must be an integer")
    max_candidates = max(1, min(max_candidates, MAX_CANDIDATES))
    old_layout, new_layout = parse_layout(old), parse_layout(new)
    shapes = _Shapes()
    old_cache: dict[str, int] = {}
    new_cache: dict[str, int] = {}
    found: list[DiffCandidate] = []
    notes: list[str] = []

    def add(kind: str, priority: str, reason: str, verify: str, *, var: Variable | None = None,
            old_var: Variable | None = None, new_var: Variable | None = None,
            detail: dict | None = None, confidence: float = 0.9, label: str = "",
            contract: str = "", position: tuple | None = None) -> None:
        anchor = var or new_var or old_var
        found.append(DiffCandidate(
            kind=kind, priority=priority, reason=reason, verify=verify,
            label=label or (anchor.label if anchor else ""),
            contract=contract or (anchor.contract if anchor else ""),
            old=old_var.brief() if old_var else None,
            new=new_var.brief() if new_var else None,
            detail=detail or {}, confidence=confidence,
            position=position or ((anchor.slot, anchor.offset) if anchor else (-1, -1)),
        ))

    # -- contracts: pairing, order, added and removed
    old_ckey, new_ckey = _contract_keys(old_layout), _contract_keys(new_layout)
    old_keys = [old_ckey[r.contract] for r in old_layout.contracts]
    new_keys = [new_ckey[r.contract] for r in new_layout.contracts]
    pair, renamed_contracts = _pair_contracts(old_keys, new_keys)
    paired_new = set(pair.values())
    old_sequence = [pair[k] for k in old_keys if k in pair]
    new_sequence = [k for k in new_keys if k in paired_new]
    order_changed = old_sequence != new_sequence
    if order_changed:
        add("inheritance-order-changed", "high",
            "contracts appear in a different order in the two layouts",
            "Compare the inheritance lists of both versions by hand; base contracts are laid "
            "out in linearisation order, so a different order places their variables at "
            "different slots.",
            detail={"old_order": old_keys[:MAX_LISTED * 3], "new_order": new_keys[:MAX_LISTED * 3]},
            confidence=0.7, label="inheritance order")
    for old_key, new_key in renamed_contracts:
        add("contract-renamed", "info",
            f"contract {old_key} in the old layout lines up with {new_key} in the new layout",
            "Confirm by hand that the new contract is the successor of the old one.",
            detail={"old_contract": old_key, "new_contract": new_key}, confidence=0.6,
            label=new_key, contract=new_key)
    last_paired_index = max((i for i, k in enumerate(new_keys) if k in paired_new), default=-1)
    for position, key in enumerate(new_keys):
        if key in paired_new:
            continue
        region = new_layout.contracts[position]
        before = position < last_paired_index
        add("contract-added-before-existing" if before else "contract-added-at-end",
            "medium" if before else "info",
            f"contract {key} is new in the chain and declares storage "
            + ("before existing contracts" if before else "after all existing contracts"),
            ("Check by hand whether the slots of the contracts after it stayed the same "
             "(for example through a reduced gap)." if before
             else "Confirm the new contract only adds storage after the existing variables."),
            detail={"first_slot": _num(region.first_slot), "footprint_slots": _num(region.footprint)},
            confidence=0.7, label=key, contract=region.contract,
            position=(region.first_slot, 0))
    for position, key in enumerate(old_keys):
        if key not in pair:
            region = old_layout.contracts[position]
            add("contract-removed", "medium",
                f"contract {key} declares storage in the old layout and is not seen in the new layout",
                "Check by hand whether its slots are still occupied by data and what the new "
                "layout places there.",
                detail={"first_slot": _num(region.first_slot), "footprint_slots": _num(region.footprint)},
                confidence=0.7, label=key, contract=region.contract,
                position=(region.first_slot, 0))

    # -- variable matching (gap arrays are handled by the gap arithmetic below)
    old_vars = [v for v in old_layout.variables if not v.is_gap]
    new_vars = [v for v in new_layout.variables if not v.is_gap]
    old_to_new = [-1] * len(old_vars)
    new_to_old = [-1] * len(new_vars)
    renamed_vars: set[int] = set()
    cross_contract: set[int] = set()

    by_key: dict[tuple[str, str], list[int]] = {}
    for index, var in enumerate(new_vars):
        by_key.setdefault((new_ckey.get(var.contract, var.contract), var.label), []).append(index)
    cursor: dict[tuple[str, str], int] = {}
    for index, var in enumerate(old_vars):
        old_key = old_ckey.get(var.contract, var.contract)
        key = (pair.get(old_key, old_key), var.label)
        queue = by_key.get(key)
        taken = cursor.get(key, 0)
        if queue and taken < len(queue):
            cursor[key] = taken + 1
            old_to_new[index] = queue[taken]
            new_to_old[queue[taken]] = index

    free_old: dict[str, list[int]] = {}
    free_new: dict[str, list[int]] = {}
    for index, var in enumerate(old_vars):
        if old_to_new[index] < 0:
            free_old.setdefault(var.label, []).append(index)
    for index, var in enumerate(new_vars):
        if new_to_old[index] < 0:
            free_new.setdefault(var.label, []).append(index)
    for label, olds in free_old.items():
        news = free_new.get(label)
        if news and len(olds) == 1 and len(news) == 1:
            old_to_new[olds[0]] = news[0]
            new_to_old[news[0]] = olds[0]
            cross_contract.add(olds[0])

    new_at = {(v.slot, v.offset): i for i, v in enumerate(new_vars)}
    replaced: dict[int, int] = {}
    replaced_new: set[int] = set()
    for index, var in enumerate(old_vars):
        if old_to_new[index] >= 0:
            continue
        other = new_at.get((var.slot, var.offset))
        if other is None or new_to_old[other] >= 0 or other in replaced_new:
            continue
        same = (shapes.of_var(old_layout, old_cache, var)
                == shapes.of_var(new_layout, new_cache, new_vars[other]))
        if same:
            old_to_new[index] = other
            new_to_old[other] = index
            renamed_vars.add(index)
        else:
            replaced[index] = other
            replaced_new.add(other)

    # -- order swaps among matched variables
    matched = [(i, old_to_new[i]) for i in range(len(old_vars)) if old_to_new[i] >= 0]
    swapped: set[int] = set()
    for (first_old, first_new), (second_old, second_new) in zip(matched, matched[1:]):
        if first_new > second_new:
            swapped.update((first_old, second_old))
            a, b = old_vars[first_old], old_vars[second_old]
            add("order-swapped", "high",
                f"variables {a.label} and {b.label} appear in the opposite order in the new layout",
                "Compare the declaration order in both versions by hand; each name now "
                "reads the slot or bytes the other one used.",
                old_var=a, new_var=new_vars[first_new],
                detail={"other": b.label, "other_old": b.brief(), "other_new": new_vars[second_new].brief()})

    # -- matched variables: moved, type changed, renamed
    counts = {"unchanged": 0, "added": 0, "removed": 0, "moved": 0, "type_changed": 0,
              "renamed": 0, "replaced": len(replaced), "swapped": len(swapped)}
    moved_new: list[int] = []
    for old_index, new_index in matched:
        o, n = old_vars[old_index], new_vars[new_index]
        same_place = (o.slot, o.offset) == (n.slot, n.offset)
        same_shape = (shapes.of_var(old_layout, old_cache, o)
                      == shapes.of_var(new_layout, new_cache, n))
        if old_index in renamed_vars:
            counts["renamed"] += 1
            add("variable-renamed", "info",
                f"variable {o.label} is named {n.label} in the new layout, with the same type "
                "at the same position",
                "Confirm the rename is intentional and the stored value keeps its meaning.",
                old_var=o, new_var=n, detail={"old_label": o.label, "new_label": n.label},
                confidence=0.7)
            continue
        if same_place and same_shape:
            counts["unchanged"] += 1
            if old_index in cross_contract:
                add("declaring-contract-changed", "info",
                    f"variable {o.label} is declared by a different contract in the new layout, "
                    "at the same position",
                    "Confirm the variable was moved between contracts on purpose.",
                    old_var=o, new_var=n, confidence=0.7)
            continue
        if not same_place:
            counts["moved"] += 1
            moved_new.append(new_index)
            if old_index not in swapped:
                delta = n.slot - o.slot
                add("variable-moved", "high",
                    f"existing variable {o.label} is at a different slot or offset in the new layout",
                    "Check by hand which data the new code reads at the new position; data "
                    "written by the old implementation stays at the old position.",
                    old_var=o, new_var=n,
                    detail={"slot_delta": _num(delta), "offset_delta": n.offset - o.offset})
        if not same_shape:
            counts["type_changed"] += 1
            change, priority, reason, verify, detail = _classify_type_change(
                old_layout, new_layout, o, n, shapes, old_cache, new_cache)
            detail["change"] = change
            detail["same_position"] = same_place
            add("type-changed", priority, reason, verify, old_var=o, new_var=n, detail=detail)
    moved_new.sort()

    for old_index, new_index in sorted(replaced.items()):
        o, n = old_vars[old_index], new_vars[new_index]
        add("variable-replaced", "high",
            f"position of {o.label} holds a different variable ({n.label}) with a different "
            "type in the new layout",
            "Check by hand what the new code reads there; the bytes written under the old "
            "variable are still in that slot.",
            old_var=o, new_var=n,
            detail={"old_type": o.type_label, "new_type": n.type_label})

    for index, var in enumerate(old_vars):
        if old_to_new[index] < 0 and index not in replaced:
            counts["removed"] += 1
            add("variable-removed", "high",
                f"variable {var.label} is in the old layout and not seen in the new layout",
                "Check by hand whether variables declared after it kept their slots and "
                "whether its old slot is reused by the new code.",
                old_var=var)

    # -- new variables: in a gap, appended, inserted or between
    gap_ranges: dict[str, list[tuple[int, int]]] = {}
    for var in old_layout.variables:
        if var.is_gap:
            old_key = old_ckey.get(var.contract, var.contract)
            gap_ranges.setdefault(pair.get(old_key, old_key), []).append((var.slot, var.end_slot))
    last_existing = max((n for _, n in matched), default=-1)
    last_existing = max([last_existing, *replaced_new])
    old_tail = _tail_position(old_vars)
    all_appended = True
    for index, var in enumerate(new_vars):
        if new_to_old[index] >= 0 or index in replaced_new:
            continue
        counts["added"] += 1
        key = new_ckey.get(var.contract, var.contract)
        in_gap = any(start <= var.slot and var.end_slot <= end for start, end in gap_ranges.get(key, ()))
        if in_gap:
            all_appended = False
            add("variable-added-in-gap", "info",
                f"new variable {var.label} uses slots that the old layout reserved as a gap",
                "See the gap arithmetic for this contract and confirm the gap shrank by the "
                "slots this variable uses.",
                new_var=var)
        elif index > last_existing and (var.slot, var.offset) > old_tail:
            add("variable-appended", "info",
                f"new variable {var.label} is appended after all existing variables",
                "Confirm the initial value is set by the upgrade path where the code expects one.",
                new_var=var)
        else:
            all_appended = False
            after = len(moved_new) - bisect_right(moved_new, index)
            if after:
                names = [new_vars[i].label for i in moved_new[bisect_right(moved_new, index):][:MAX_LISTED]]
                add("variable-inserted", "high",
                    f"new variable {var.label} sits before existing variables; {after} existing "
                    "variable(s) after it are at a different slot or offset",
                    "Compare the position of each listed existing variable in both versions by "
                    "hand; data written by the old implementation stays at the old positions.",
                    new_var=var, detail={"shifted_count": after, "shifted": names})
            else:
                add("variable-added-between", "low",
                    f"new variable {var.label} sits between existing variables; no existing "
                    "variable changed position",
                    "Check by hand that the bytes it occupies were unused before (padding of a "
                    "packed slot) and were never written.",
                    new_var=var)

    # -- packing inside a slot
    old_slots = {view.slot: view for view in old_layout.slots}
    old_index_of = {id(v): i for i, v in enumerate(old_vars)}
    for view in new_layout.slots:
        before = old_slots.get(view.slot)
        if before is None or (len(before.variables) < 2 and len(view.variables) < 2):
            continue
        if before.spans > 1 or view.spans > 1:
            continue
        old_shape = [(v.offset, v.size) for v in before.variables]
        new_shape = [(v.offset, v.size) for v in view.variables]
        if old_shape == new_shape:
            continue
        kept = True
        for var in before.variables:
            old_index = old_index_of.get(id(var))
            target = old_to_new[old_index] if old_index is not None else -1
            if target < 0 or (new_vars[target].slot, new_vars[target].offset, new_vars[target].size) != (
                    var.slot, var.offset, var.size):
                kept = False
                break
        detail = {"slot": _num(view.slot),
                  "old": [{"label": v.label, "offset": v.offset, "bytes": _num(v.size)}
                          for v in before.variables[:MAX_LISTED]],
                  "new": [{"label": v.label, "offset": v.offset, "bytes": _num(v.size)}
                          for v in view.variables[:MAX_LISTED]],
                  "old_unused_bytes": before.unused_bytes, "new_unused_bytes": view.unused_bytes}
        if kept:
            add("packing-changed", "info",
                f"slot {view.slot} keeps its existing variables and has previously unused bytes "
                "occupied in the new layout",
                "Check by hand that the newly used bytes were never written by the old code.",
                detail=detail, label=f"slot {view.slot}", position=(view.slot, 0),
                contract=view.variables[0].contract)
        else:
            add("packing-changed", "medium",
                f"packing inside slot {view.slot} differs between the layouts",
                "Compare byte offsets of every variable in this slot in both versions by hand.",
                detail=detail, label=f"slot {view.slot}", position=(view.slot, 0),
                contract=view.variables[0].contract)

    # -- gap arithmetic per paired contract
    new_regions = {new_ckey[r.contract]: r for r in new_layout.contracts}
    gap_issue = False
    for region in old_layout.contracts:
        old_key = old_ckey[region.contract]
        other = new_regions.get(pair.get(old_key, ""))
        if other is None or (region.gap_slots == 0 and other.gap_slots == 0):
            continue
        used_old, used_new = region.used_slots, other.used_slots
        consumed = used_new - used_old
        expected = region.gap_slots - consumed
        arithmetic = (f"old: {used_old} used + {region.gap_slots} gap = {region.footprint} slots; "
                      f"new: {used_new} used + {other.gap_slots} gap = {other.footprint} slots; "
                      f"expected new gap = {region.gap_slots} - ({consumed}) = {expected}")
        detail = {"old_gap_slots": _num(region.gap_slots), "new_gap_slots": _num(other.gap_slots),
                  "old_used_slots": _num(used_old), "new_used_slots": _num(used_new),
                  "newly_consumed_slots": _num(consumed), "expected_new_gap_slots": _num(expected),
                  "old_footprint_slots": _num(region.footprint),
                  "new_footprint_slots": _num(other.footprint), "arithmetic": arithmetic}
        common = {"detail": detail, "label": "__gap", "contract": other.contract,
                  "position": (other.gap_start if other.gap_start is not None else other.first_slot, 0),
                  "confidence": 0.8}
        name = other.name or "(unnamed)"
        if region.gap_slots == 0:
            add("gap-added", "info", f"contract {name} has a gap in the new layout only",
                "Confirm the gap sits after the contract's existing variables.", **common)
        elif other.gap_slots == 0:
            gap_issue = True
            add("gap-removed", "medium", f"contract {name} has no gap in the new layout",
                "Check by hand that the contract's slot footprint is unchanged and that "
                "contracts after it start at the same slot.", **common)
        elif other.gap_slots > region.gap_slots:
            gap_issue = True
            add("gap-grown", "medium",
                f"gap of contract {name} is larger in the new layout ({region.gap_slots} to "
                f"{other.gap_slots} slots)",
                "Check by hand that the contract's slot footprint is unchanged; a larger gap "
                "is only neutral when the same number of slots was freed in this contract.",
                **common)
        elif other.gap_slots == expected:
            if consumed:
                add("gap-reduced-as-expected", "info",
                    f"gap of contract {name} shrank by the {consumed} slot(s) newly used in it",
                    "Confirm the new variables sit in the slots the gap reserved.", **common)
        elif other.gap_slots > expected:
            gap_issue = True
            add("gap-not-reduced", "medium",
                f"gap of contract {name} is not reduced by the {consumed} slot(s) newly used in "
                f"that contract (gap {other.gap_slots}, expected {expected})",
                "Check by hand where contracts that inherit from it start their storage in "
                "both versions; the footprint of this contract grew.", **common)
        else:
            gap_issue = True
            add("gap-footprint-smaller", "medium",
                f"contract {name} covers fewer slots in the new layout (gap {other.gap_slots}; "
                f"{expected} would keep its footprint)",
                "Check by hand where contracts that inherit from it start their storage in "
                "both versions; the footprint of this contract shrank.", **common)

    # -- whole-layout observations
    if new_layout.total_slots < old_layout.total_slots:
        add("fewer-slots", "medium",
            f"new layout uses fewer slots than the old layout ({new_layout.total_slots} "
            f"against {old_layout.total_slots})",
            "Check by hand what happens to data in the slots that are no longer declared.",
            detail={"old_total_slots": _num(old_layout.total_slots),
                    "new_total_slots": _num(new_layout.total_slots)},
            label="total slots", position=(new_layout.total_slots, 0))
    disturbed = (counts["removed"] or counts["moved"] or counts["type_changed"] or counts["replaced"]
                 or counts["swapped"] or order_changed or gap_issue
                 or any(c.priority != "info" for c in found))
    append_only = bool(counts["added"]) and all_appended and not disturbed
    if append_only:
        add("append-only", "info",
            f"{counts['added']} new variable(s) are appended at the end only: append-only, "
            "the pattern upgrades expect",
            "Confirm the upgrade path initialises the new variables where the code expects it.",
            label="layout", position=(old_layout.total_slots, 0),
            detail={"appended": counts["added"]})
    identical = not found and len(old_layout.variables) == len(new_layout.variables)

    if shapes.cut:
        _note(notes, "type comparison stopped at the struct depth cap for at least one type")
    for layout, side in ((old_layout, "old"), (new_layout, "new")):
        if layout.truncated:
            _note(notes, f"the {side} layout was truncated at a cap")
    found.sort(key=lambda c: (-_PRIORITY_RANK[c.priority], c.kind, c.position, c.label, c.reason))
    truncated = old_layout.truncated or new_layout.truncated or shapes.cut
    if len(found) > max_candidates:
        truncated = True
        _note(notes, f"{len(found)} candidates were produced; the list was cut to {max_candidates}")
        found = found[:max_candidates]
    return LayoutDiff(
        candidates=tuple(found),
        summary=counts,
        old_total_slots=old_layout.total_slots,
        new_total_slots=new_layout.total_slots,
        append_only=append_only,
        identical=identical,
        truncated=truncated,
        notes=tuple(notes),
    )


# --------------------------------------------------------------------------- single review

def _parse_known_slots(raw: Any) -> tuple[list[tuple[str, int]], bool]:
    if raw is None:
        return [], False
    if not isinstance(raw, (list, tuple)):
        raise ValueError("known_slots must be a list of {name, slot} objects")
    out: list[tuple[str, int]] = []
    for position, entry in enumerate(raw[:MAX_KNOWN_SLOTS]):
        if not isinstance(entry, dict):
            raise ValueError(f"known_slots[{position}] must be an object")
        name = entry.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"known_slots[{position}].name must be a non-empty string")
        slot = _uint(entry.get("slot"), f"known_slots[{position}].slot", maximum=_MAX_SLOT,
                     allow_hex=True)
        out.append((clip(name, 80), slot))
    return out, len(raw) > MAX_KNOWN_SLOTS


def _mapping_path(types: dict[str, TypeInfo], type_id: str, depth: int, stack: set,
                  cache: dict[str, str], state: dict) -> str:
    """Dotted member path to a mapping inside a struct reachable from ``type_id`` ('' if none)."""
    if type_id in cache:
        return cache[type_id]
    info = types.get(type_id)
    if info is None or type_id in stack:
        return ""
    if depth >= MAX_STRUCT_DEPTH:
        state["cut"] = True
        return ""
    stack.add(type_id)
    result = ""
    if info.kind == "struct":
        for member in info.members:
            sub = types.get(member.type_id)
            if sub is not None and sub.kind == "mapping":
                result = member.label
                break
        if not result:
            for member in info.members:
                inner = _mapping_path(types, member.type_id, depth + 1, stack, cache, state)
                if inner:
                    result = f"{member.label}.{inner}"
                    break
    elif info.kind in ("static_array", "dynamic_array") and info.base:
        inner = _mapping_path(types, info.base, depth + 1, stack, cache, state)
        result = f"[].{inner}" if inner else ""
    elif info.kind == "mapping" and info.value:
        inner = _mapping_path(types, info.value, depth + 1, stack, cache, state)
        result = f"[key].{inner}" if inner else ""
    stack.discard(type_id)
    cache[type_id] = result
    return result


def review_layout(layout: Any, known_slots: Any = None, *,
                  large_array_slots: int = LARGE_ARRAY_SLOTS) -> LayoutReview:
    """Observations on one layout that help an auditor decide what to read first.

    ``known_slots`` is an optional list of ``{"name", "slot"}`` for unstructured-storage
    slots the auditor pastes in (decimal or ``0x`` hex). Nothing is hashed here.
    """
    if isinstance(large_array_slots, bool) or not isinstance(large_array_slots, int) or large_array_slots < 1:
        raise ValueError("large_array_slots must be a positive integer")
    parsed = parse_layout(layout)
    supplied, cut_known = _parse_known_slots(known_slots)
    items: list[ReviewItem] = []
    notes: list[str] = list(parsed.notes)
    state = {"cut": False}
    path_cache: dict[str, str] = {}

    saw_init_flag = False
    for view in parsed.slots:
        if view.overlap:
            first = view.variables[0]
            items.append(ReviewItem(
                kind="layout-overlap", priority="low",
                title=f"entries at slot {view.slot} overlap bytes of another entry",
                verify="Check that the pasted JSON is one contract's compiler output and not "
                       "several layouts merged.",
                label=first.label, contract=first.contract, slot=view.slot, offset=first.offset,
                detail={"variables": [v.label for v in view.variables[:MAX_LISTED]]},
                confidence=0.6))
        for var in view.variables:
            lowered = var.label.lower()
            bare = lowered.lstrip("_")
            if bare in _INIT_FLAGS and var.kind == "value" and var.size <= 8:
                saw_init_flag = True
                items.append(ReviewItem(
                    kind="initializer-flag", priority="info",
                    title=f"initializer flag {var.label} ({var.type_label}) observed at slot "
                          f"{var.slot}, offset {var.offset}",
                    verify="Read the initializer and any reinitializer by hand and check which "
                           "code paths set or test this flag, including on the implementation "
                           "contract itself.",
                    label=var.label, contract=var.contract, slot=var.slot, offset=var.offset,
                    detail={"type": var.type_label, "bytes": var.size,
                            "shares_slot_with": [v.label for v in view.variables[:MAX_LISTED + 1]
                                                 if v is not var][:MAX_LISTED]}))
            if len(view.variables) > 1 and any(part in lowered for part in _SENSITIVE_PARTS):
                items.append(ReviewItem(
                    kind="sensitive-name-packed", priority="info",
                    title=f"variable {var.label} shares packed slot {view.slot} with other data",
                    verify="Check by hand that writes to the neighbouring variables in this slot "
                           "(including assembly writes of the whole slot) leave this value as is.",
                    label=var.label, contract=var.contract, slot=var.slot, offset=var.offset,
                    detail={"type": var.type_label, "bytes": var.size,
                            "unused_bytes": view.unused_bytes,
                            "shares_slot_with": [
                                {"label": v.label, "offset": v.offset, "bytes": _num(v.size)}
                                for v in view.variables[:MAX_LISTED + 1] if v is not var][:MAX_LISTED]},
                    confidence=0.6))
    for var in parsed.variables:
        if var.kind == "static_array" and var.slots >= large_array_slots:
            items.append(ReviewItem(
                kind="large-static-array", priority="low",
                title=f"static array {var.label} spans {var.slots} slots",
                verify="Check by hand how the contract iterates or copies this array and whether "
                       "variables declared after it are where the code expects them.",
                label=var.label, contract=var.contract, slot=var.slot, offset=var.offset,
                detail={"slots": _num(var.slots), "is_gap": var.is_gap, "type": var.type_label,
                        "threshold_slots": large_array_slots}))
        if var.type_id in parsed.types and var.kind in ("struct", "static_array", "dynamic_array", "mapping"):
            path = _mapping_path(parsed.types, var.type_id, 0, set(), path_cache, state)
            if path:
                items.append(ReviewItem(
                    kind="struct-contains-mapping", priority="low",
                    title=f"variable {var.label} holds a struct that contains a mapping "
                          f"(member path {clip(path, 120)})",
                    verify="Check by hand how the struct is deleted, copied or re-initialised; "
                           "a mapping member keeps its entries when the struct is deleted.",
                    label=var.label, contract=var.contract, slot=var.slot, offset=var.offset,
                    detail={"member_path": clip(path, 200), "type": var.type_label}))
    if not saw_init_flag:
        _note(notes, "no variable named initialized or initializing was observed in this "
                     "layout; an initializer flag may live in namespaced storage")

    # -- auditor-supplied unstructured slots, compared as numbers only
    starts = [v.slot for v in parsed.variables]
    reach: list[int] = []
    high = 0
    for var in parsed.variables:
        high = max(high, var.end_slot)
        reach.append(high)
    sequential = parsed.total_slots <= _SEQUENTIAL_LIMIT
    for name, slot in supplied:
        position = bisect_right(starts, slot) - 1
        overlap = position >= 0 and reach[position] > slot
        detail: dict[str, Any] = {"name": name, "slot": str(slot), "slot_hex": hex(slot),
                                  "overlap": bool(overlap),
                                  "layout_end_slot": _num(parsed.total_slots)}
        if overlap:
            holder = None
            for index in range(position, max(position - 64, -1), -1):
                candidate = parsed.variables[index]
                if candidate.slot <= slot < candidate.end_slot:
                    holder = candidate
                    break
            if holder is not None:
                detail["variable"] = holder.brief()
            items.append(ReviewItem(
                kind="unstructured-slot-overlap", priority="medium",
                title=f"supplied slot {name} lies inside a regular variable region of this layout",
                verify="Check the pasted slot number first; if it is right, read by hand which "
                       "code writes the regular variable and which code writes the supplied slot.",
                label=holder.label if holder else name,
                contract=holder.contract if holder else "", slot=slot, detail=detail))
        else:
            if sequential:
                detail["explanation"] = (
                    "Variables allocated in declaration order end before slot "
                    f"{parsed.total_slots}; sequential slots stay below 2**64 and cannot "
                    "reach a hash-derived slot. No overlap is observed and none is inferred.")
            else:
                detail["explanation"] = (
                    "No variable region of this layout covers the supplied slot. The layout "
                    "itself has slots at or above 2**64, so it is not a plain sequential layout; "
                    "the comparison is by number only.")
            items.append(ReviewItem(
                kind="unstructured-slot-clear", priority="info",
                title=f"supplied slot {name} is outside every regular variable region of this layout",
                verify="Nothing to verify for the sequential layout; read the code that writes "
                       "this slot as usual.",
                label=name, slot=slot, detail=detail))
    if cut_known:
        _note(notes, f"only the first {MAX_KNOWN_SLOTS} supplied slots were compared")
    if state["cut"]:
        _note(notes, "the search for mappings inside structs stopped at the struct depth cap")

    items.sort(key=lambda i: (-_PRIORITY_RANK[i.priority], i.kind, i.slot, i.offset, i.label))
    truncated = parsed.truncated or cut_known or state["cut"]
    if len(items) > MAX_REVIEW_ITEMS:
        truncated = True
        _note(notes, f"{len(items)} observations were produced; the list was cut to {MAX_REVIEW_ITEMS}")
        items = items[:MAX_REVIEW_ITEMS]
    return LayoutReview(
        items=tuple(items),
        total_slots=parsed.total_slots,
        variable_count=len(parsed.variables),
        contracts=parsed.contracts,
        truncated=truncated,
        notes=tuple(notes[:MAX_NOTES]),
    )


# --------------------------------------------------------------------------- signals

def _place(brief: dict | None) -> str:
    if not brief:
        return "-"
    return f"slot {brief['slot']}+{brief['offset']} {clip(brief['type'], 60)} ({brief['bytes']}B)"


def to_signals(result: Any, *, limit: int = MAX_SIGNALS) -> list[Signal]:
    """Bounded, sorted review signals for a ``LayoutReview`` or a ``LayoutDiff``.

    A ``StorageLayout`` (or raw layout data) is reviewed first with default settings.
    """
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise ValueError("limit must be an integer")
    limit = max(0, min(limit, MAX_SIGNALS))
    if isinstance(result, (StorageLayout, dict, str, bytes, bytearray)):
        result = review_layout(result)
    signals: list[Signal] = []
    if isinstance(result, LayoutDiff):
        for candidate in result.candidates:
            where = _short_contract(candidate.contract)
            signals.append(Signal(
                analyzer=ANALYZER,
                kind=f"{ANALYZER}.diff.{candidate.kind}",
                title=clip(f"Review candidate: {candidate.reason}", 200),
                severity=candidate.priority,
                confidence=candidate.confidence,
                evidence=f"old: {_place(candidate.old)} | new: {_place(candidate.new)}",
                location=clip(f"{where}.{candidate.label}" if where else candidate.label, 160),
                detail={"verify": candidate.verify, "old": candidate.old, "new": candidate.new,
                        **candidate.detail},
            ))
    elif isinstance(result, LayoutReview):
        for item in result.items:
            where = _short_contract(item.contract)
            signals.append(Signal(
                analyzer=ANALYZER,
                kind=f"{ANALYZER}.review.{item.kind}",
                title=clip(f"Observed: {item.title}", 200),
                severity=item.priority,
                confidence=item.confidence,
                evidence=f"slot {item.slot} offset {item.offset}",
                location=clip(f"{where}.{item.label}" if where else item.label, 160),
                detail={"verify": item.verify, **item.detail},
            ))
    else:
        raise ValueError("to_signals expects a layout review, a layout diff or a layout")
    return sort_signals(signals)[:limit]


# --------------------------------------------------------------------------- markdown

def _slot_cell(var: Variable) -> str:
    return str(var.slot) if var.slots <= 1 else f"{var.slot}-{var.end_slot - 1}"


def slot_table_markdown(layout: Any, *, max_rows: int = MAX_TABLE_ROWS) -> str:
    """Compact Markdown slot table (one row per variable, expanded members indented)."""
    parsed = parse_layout(layout)
    if isinstance(max_rows, bool) or not isinstance(max_rows, int):
        raise ValueError("max_rows must be an integer")
    max_rows = max(1, min(max_rows, MAX_TABLE_ROWS))
    shared = {view.slot: view for view in parsed.slots if len(view.variables) > 1}
    lines = ["| Slot | Offset | Bytes | Variable | Type | Contract | Note |",
             "|---:|---:|---:|---|---|---|---|"]
    rows = 0
    total_rows = 0

    def emit(var: Variable, depth: int) -> None:
        nonlocal rows, total_rows
        total_rows += 1
        if rows < max_rows:
            rows += 1
            notes = []
            if var.is_gap:
                notes.append(f"gap, {var.slots} slots")
            elif var.slots > 1:
                notes.append(f"{var.slots} slots")
            if depth == 0 and var.slot in shared:
                notes.append(f"packed, {shared[var.slot].unused_bytes} bytes unused")
            name = ("&nbsp;&nbsp;" * depth) + "`" + _md(var.path or var.label) + "`"
            lines.append(f"| {_slot_cell(var)} | {var.offset} | {var.size} | {name} | "
                         f"{_md(var.type_label)} | {_md(var.contract_name, 60)} | {', '.join(notes)} |")
        for child in var.children:
            emit(child, depth + 1)

    for variable in parsed.variables:
        emit(variable, 0)
    if total_rows > rows:
        lines.append(f"| … | | | {total_rows - rows} more rows not shown | | | |")
    lines.append("")
    lines.append(f"Total slots used: {parsed.total_slots}. Variables: {len(parsed.variables)}."
                 + (" Input was truncated at a cap." if parsed.truncated else ""))
    return "\n".join(lines)


def diff_table_markdown(diff: Any, *, max_rows: int = MAX_TABLE_ROWS) -> str:
    """Compact Markdown table of diff candidates, highest review priority first."""
    if not isinstance(diff, LayoutDiff):
        raise ValueError("diff_table_markdown expects a LayoutDiff")
    if isinstance(max_rows, bool) or not isinstance(max_rows, int):
        raise ValueError("max_rows must be an integer")
    max_rows = max(1, min(max_rows, MAX_TABLE_ROWS))
    lines = ["| Priority | Kind | Variable | Old | New | Reason |",
             "|---|---|---|---|---|---|"]
    for candidate in diff.candidates[:max_rows]:
        lines.append(f"| {candidate.priority} | {candidate.kind} | `{_md(candidate.label, 60)}` | "
                     f"{_md(_place(candidate.old), 90)} | {_md(_place(candidate.new), 90)} | "
                     f"{_md(candidate.reason, 200)} |")
    if len(diff.candidates) > max_rows:
        lines.append(f"| … | | {len(diff.candidates) - max_rows} more candidates not shown | | | |")
    if not diff.candidates:
        lines.append("| - | - | - | - | - | no differences observed |")
    lines.append("")
    lines.append(f"Slots used: {diff.old_total_slots} (old), {diff.new_total_slots} (new). "
                 "Candidates are places to read, not findings."
                 + (" Output was truncated at a cap." if diff.truncated else ""))
    return "\n".join(lines)
