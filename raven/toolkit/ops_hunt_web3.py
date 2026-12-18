"""Toolkit operations for contract ABI and storage layout review.

Group ``analyzers``: the ABI reader (``raven.analyzers.evm_abi``) and the storage
layout reader and differ (``raven.analyzers.storage_layout``).

Contract of every operation in this module:

* It only READS, COMPARES, CAPS and MASKS a document the operator pasted in: ABI
  JSON (or a build artifact that carries one) and compiler storage-layout JSON.
  Nothing is fetched, sent, stored or compiled, no file is opened, and no chain,
  node or block explorer is contacted.
* No transaction and no calldata is built, signed or encoded.  The only hashing
  is the wrapped module's local Keccak-256 of a signature text, which gives a
  4-byte selector or an event topic.  A calldata hex string is read for its first
  four bytes only: its arguments are never decoded and never returned.
* A document arrives as ``text`` (pasted JSON text) or as ``json`` (the decoded
  value), never both.  Parameters are data, never paths.  The registry caps a
  text parameter; a decoded value is measured here against the same cap and a
  nesting limit before the wrapped module sees it.
* Every structured result says what was ``measured`` and carries ``notes`` and
  ``limits`` for what the measurement cannot show.  Rows, candidates and signals
  are review candidates for a person who reads the source: a place to look
  first, never a verdict.
* Output is bounded: lists are paged or capped, long strings are cut, one result
  has a total size budget and every cut is counted in ``output_cuts``.
* Returned strings go through ``raven.reportkit.export.redact_text`` (bearer
  tokens, JWT-shaped strings, vendor-prefixed keys, ``name=value`` pairs with a
  sensitive name).  This is best effort: ABI and layout documents are source
  metadata, and an identifier-shaped name is returned as written.
* The workspace scope and the clock are not used: the wrapped functions take
  neither.

Notes on the wrapped modules (they are not changed here)
    * ``parse_abi(...).to_dict()`` and ``parse_layout(...).to_dict()`` render every
      entry, which can be larger than the registry's output limit; the wrapper
      renders the requested page only.
    * ``function_selector`` and ``event_topic`` hash any text as given.  The
      wrapper accepts only text shaped like ``name(type,...)`` and adds a note
      when it does not look canonical (spaces, ``uint`` / ``int`` aliases).
    * ``compare_abis`` and ``review_layout`` repeat a label or a slot name the
      caller supplies in their output; the wrapper accepts plain short labels
      and names only.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from raven.analyzers import evm_abi, storage_layout
from raven.analyzers.base import clip
from raven.reportkit.export import redact_text

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_ABI_CAP = evm_abi.MAX_ABI_CHARS          # pasted ABI or artifact; the reader's own limit
_LAYOUT_CAP = 3_000_000                   # pasted storage layout; two of them fit one call
_CALLDATA_CAP = 200_000                   # hex characters; only the first eight are read
_SIGNATURE_CAP = evm_abi.MAX_SIGNATURE_CHARS
_SELECTOR_CAP = 80
_LABEL_CAP = 40
_KNOWN_SLOTS_CAP = 40_000                 # decoded list of pasted slot numbers
_MAX_JSON_DEPTH = 64                      # nesting accepted in a decoded document

_OUTPUT_BUDGET = 1_200_000                # serialized characters of one result, below the registry cap
_TEXT_CHARS = 600_000                     # characters of one Markdown result
_STRING_CHARS = 1_000                     # characters kept per string
_KEY_CHARS = 200
_LIST_ITEMS = 2_000                       # entries kept per nested list or mapping
_MAX_DEPTH = 24
_MASK_MARGIN = 256                        # extra characters read past a cut, so a split value is seen
_MIN_MASK_CHARS = 8                       # shorter strings cannot hold a credential-shaped value
_JSON_SAFE = 2 ** 53

_DEFAULT_LIMIT = 100
_MAX_LIMIT = 500
_MAX_OFFSET = 1_000_000
_MAX_ABI_ROWS = 1_000                     # rows of an ABI Markdown table
_EMBEDDED_SIGNALS = 50                    # signals returned next to a comparison or a diff
_MAX_LARGE_ARRAY = 1_000_000_000

_WITHHELD = "[withheld]"
_TOO_DEEP = "…[nested too deeply]"
_BUDGET_MARK = "…[output budget reached]"
_TEXT_MARK = "\n\n…[output cut at the size limit]\n"

_SELECTOR_RE = re.compile(r"(?:0[xX])?([0-9a-fA-F]{8}|[0-9a-fA-F]{64})")
# name(type,...) with nothing but identifier, type and separator characters.
_SIGNATURE_RE = re.compile(r"[A-Za-z_$][A-Za-z0-9_$]{0,127}\([A-Za-z0-9_$.,()\[\] ]{0,3960}\)")
_ATOM_SPLIT_RE = re.compile(r"[(),\[\] ]+")
_LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._\-]{0,%d}" % (_LABEL_CAP - 1))
_SLOT_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._:\-]{0,79}")
_ALIASES = {"uint": "uint256", "int": "int256", "fixed": "fixed128x18", "ufixed": "ufixed128x18",
            "byte": "bytes1"}

_ABI_NOTE = ("Read offline from the supplied ABI; no chain, node or explorer was contacted and no "
             "transaction or calldata was built. An ABI lists names and types only, so every row "
             "is a review candidate for reading the source, never a verdict.")
_SELECTOR_NOTE = ("Derived offline with a local Keccak-256 of the text as given; nothing was looked "
                  "up on a chain or in a signature database and no transaction or calldata was "
                  "built. Different signatures can share a selector.")
_LOOKUP_NOTE = ("Compared offline with the selectors and topics derived from the supplied ABI; "
                "only a selector or topic was read, arguments were never decoded or returned, and "
                "no chain was contacted. A match is a review candidate, not proof of which "
                "function was meant.")
_LAYOUT_NOTE = ("Read offline from the supplied storage layout; nothing was compiled, read from "
                "disk or fetched from a chain, and no transaction or calldata was built. A layout "
                "shows where data lives, not what the code does: every entry is a review candidate "
                "for reading both implementations by hand, never a verdict.")
_SELECTOR_MEASURED = "the Keccak-256 of the signature text exactly as given"
_SELECTOR_LIMITS = (
    "The text is hashed as given: a parameter name, a space or a type alias changes the result.",
    "A selector is four bytes, so different signatures can share one.",
    "Nothing is looked up on a chain or in a signature database.",
)
_LOOKUP_MEASURED = ("a 4-byte selector or a 32-byte event topic, compared with the selectors and "
                    "topics derived from the supplied ABI")

_ABI_LISTS = ("functions", "events", "errors")
_REVIEW_LISTS = ("interfaces", "collisions", "candidates")
_COMPARE_LISTS = ("clashes", "changed_mutability", "changed_inputs", "changed_outputs", "added",
                  "removed", "events_added", "events_removed", "errors_added", "errors_removed",
                  "shared")
_LAYOUT_LISTS = ("contracts", "gaps", "variables", "slots")


# --------------------------------------------------------------------------- bounding and masking

class _Cuts:
    """Size budget of one result, with counts of what was cut and what was masked."""

    __slots__ = ("items", "strings", "masked", "left")

    def __init__(self, budget: int = _OUTPUT_BUDGET) -> None:
        self.items = 0
        self.strings = 0
        self.masked = 0
        self.left = budget

    def mask(self, text: str) -> str:
        """Credential-shaped content of one string masked."""
        if len(text) < _MIN_MASK_CHARS:
            return text
        try:
            masked, count = redact_text(text)
        except Exception:            # never return a value the redactor could not read
            self.masked += 1
            return _WITHHELD
        if count:
            self.masked += count
            return masked
        return text

    def fit(self, text: str) -> str:
        """``text`` cut to what is left of the budget; the cost is charged."""
        if self.left <= 0:
            self.strings += 1
            return _BUDGET_MARK
        cost = len(json.dumps(text, ensure_ascii=False))
        if cost > self.left:
            # One character serialises to at most six, so this cannot overshoot.
            self.strings += 1
            text = text[:max(0, self.left // 6)] + _BUDGET_MARK
            cost = len(json.dumps(text, ensure_ascii=False))
        self.left -= cost
        return text

    def text(self, value: str, chars: int = _STRING_CHARS) -> str:
        """Masked, cut and budgeted copy of one string."""
        # Masking reads past the cut, so a value split by the cut is still recognised.
        window = self.mask(value[:chars * 2 + _MASK_MARGIN])
        if len(value) > chars:
            self.strings += 1
            window = window[:chars] + f"…[+{len(value) - chars} chars]"
        return self.fit(window)

    def to_dict(self) -> Dict[str, int]:
        return {"items": self.items, "strings": self.strings}


def _shrink(value: Any, cuts: _Cuts, depth: int = 0) -> Any:
    """Bounded, masked copy of JSON-safe data: strings, lists and mappings are cut and counted."""
    if isinstance(value, str):
        return cuts.text(value)
    if value is None or isinstance(value, bool):
        cuts.left -= 5
        return value
    if isinstance(value, int):
        if value.bit_length() > 4_096:
            return cuts.fit("…[large integer]")
        if not -_JSON_SAFE < value < _JSON_SAFE:
            return cuts.fit(str(value))          # decimal text, as the layout reader does
        cuts.left -= value.bit_length() // 3 + 2
        return value
    if isinstance(value, float):
        cuts.left -= 24
        return value if math.isfinite(value) else None
    if depth >= _MAX_DEPTH:
        cuts.items += 1
        return _TOO_DEEP
    cuts.left -= 2                               # the brackets of this container
    if isinstance(value, Mapping):
        out: Dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= _LIST_ITEMS or cuts.left <= 0:
                cuts.items += len(value) - index
                break
            name = str(key)[:_KEY_CHARS]
            cuts.left -= len(json.dumps(name, ensure_ascii=False)) + 4
            out[name] = _shrink(item, cuts, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        kept: List[Any] = []
        for index, item in enumerate(value):
            if index >= _LIST_ITEMS or cuts.left <= 0:
                cuts.items += len(value) - index
                break
            cuts.left -= 2
            kept.append(_shrink(item, cuts, depth + 1))
        return kept
    return cuts.text(str(value)[:_STRING_CHARS * 2])


def _page(entries: Sequence[Any], cuts: _Cuts) -> List[Any]:
    """Render entries until the size budget is used up; entries left out are counted."""
    out: List[Any] = []
    for index, entry in enumerate(entries):
        if cuts.left <= 0:
            cuts.items += len(entries) - index
            break
        shown = _shrink(entry, cuts)
        if cuts.left <= 0 and index:
            # The budget ran out inside this entry: leave it out instead of returning half of it.
            cuts.items += len(entries) - index
            break
        out.append(shown)
    return out


def _assemble(data: Mapping[str, Any], lists: Tuple[str, ...], cuts: _Cuts) -> Dict[str, Any]:
    """Bounded copy of a result: the short facts first, so a size budget only ever cuts the lists."""
    payload: Dict[str, Any] = {key: _shrink(value, cuts) for key, value in data.items()
                               if key not in lists}
    for key in lists:
        if key in data:
            payload[key] = _page(data[key], cuts)
    return payload


def _finish(payload: Dict[str, Any], cuts: _Cuts, note: str) -> Dict[str, Any]:
    payload["masked_values"] = cuts.masked
    payload["output_cuts"] = cuts.to_dict()
    payload["note"] = note
    return payload


def _page_info(offset: int, limit: int, payload: Mapping[str, Any],
               totals: Mapping[str, int]) -> Dict[str, Any]:
    return {"offset": offset, "limit": limit,
            "returned": {key: len(payload.get(key) or ()) for key in totals},
            "total": dict(totals)}


def _markdown(text: Any) -> str:
    """One Markdown result, masked and cut to the size limit."""
    text = str(text)
    cut = len(text) > _TEXT_CHARS
    try:
        text = redact_text(text[:_TEXT_CHARS + _MASK_MARGIN])[0]
    except Exception:
        return _WITHHELD
    return text[:_TEXT_CHARS] + _TEXT_MARK if cut else text


def _signal_rows(signals: Any, cuts: _Cuts) -> List[Any]:
    return _page([signal.to_dict() for signal in signals], cuts)


# --------------------------------------------------------------------------- parameters

def _int_in(params: Mapping[str, Any], name: str, low: int, high: int) -> int:
    value = params.get(name)
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ToolkitError(f"parameter {name!r} must be between {low} and {high}")
    return value


def _paging(params: Mapping[str, Any]) -> Tuple[int, int]:
    return _int_in(params, "offset", 0, _MAX_OFFSET), _int_in(params, "limit", 1, _MAX_LIMIT)


def _given(params: Mapping[str, Any], name: str) -> Optional[str]:
    value = params.get(name)
    if not isinstance(value, str) or not value.strip():
        return None
    return value


def _measure(value: Any, cap: int, label: str) -> None:
    """Refuse a decoded document that is larger or deeper than a pasted text may be."""
    size = 0
    stack: List[Tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, str):
            size += len(item) + 2
        elif isinstance(item, (Mapping, list, tuple)):
            if depth >= _MAX_JSON_DEPTH:
                raise ToolkitError(f"{label} is nested too deeply", "too_large")
            size += 2 + len(item)
            if size <= cap:
                if isinstance(item, Mapping):
                    for key, child in item.items():
                        size += len(str(key)) + 3
                        stack.append((child, depth + 1))
                else:
                    stack.extend((child, depth + 1) for child in item)
        else:
            size += 8
        if size > cap:
            raise ToolkitError(f"{label} is too large (limit {cap} characters)", "too_large")


def _source(params: Mapping[str, Any], what: str, cap: int, *, text: str = "text",
            data: str = "json", arrays: bool = False) -> Any:
    """The document of one ``text`` / ``json`` parameter pair: exactly one of them is given."""
    pasted = _given(params, text)
    decoded = params.get(data)
    if pasted is not None and decoded is not None:
        raise ToolkitError(f"give the {what} as {text!r} or as {data!r}, not both")
    if decoded is not None:
        if not isinstance(decoded, (dict, list) if arrays else dict):
            raise ToolkitError(f"parameter {data!r} must be a JSON object"
                               + (" or array" if arrays else ""))
        _measure(decoded, cap, f"parameter {data!r}")
        return decoded
    if pasted is None:
        raise ToolkitError(f"missing the {what}: give {text!r} (JSON text) or {data!r}",
                           "missing_parameter")
    return pasted


def _has_source(params: Mapping[str, Any], text: str, data: str) -> bool:
    return _given(params, text) is not None or params.get(data) is not None


def _message(error: Any) -> str:
    """An error of a wrapped module as one short line."""
    text = clip(str(error), 240)
    try:
        return redact_text(text)[0] or "the input was rejected"
    except Exception:
        return "the input was rejected"


def _call(func: Callable[..., Any], *args: Any, **kwargs: Any) -> Any:
    """Run a wrapped function; its rejections become short ``invalid_input`` messages."""
    try:
        return func(*args, **kwargs)
    except ToolkitError:
        raise
    except ValueError as exc:
        raise ToolkitError(_message(exc)) from None
    except (TypeError, KeyError, IndexError, ArithmeticError):
        # Not a documented rejection: say so without repeating anything from the input.
        raise ToolkitError("the document has an unexpected shape and could not be read") from None


def _abi(params: Mapping[str, Any], text: str = "text", data: str = "json") -> Any:
    source = _source(params, "ABI", _ABI_CAP, text=text, data=data, arrays=True)
    return _call(evm_abi.parse_abi, source)


def _layout(params: Mapping[str, Any], text: str = "text", data: str = "json",
            expand_depth: int = 1) -> Any:
    source = _source(params, "storage layout", _LAYOUT_CAP, text=text, data=data)
    return _call(storage_layout.parse_layout, source, expand_depth=expand_depth)


def _label(params: Mapping[str, Any], name: str, default: str) -> str:
    value = params.get(name)
    if value is None or value == "":
        return default
    if not isinstance(value, str) or not _LABEL_RE.fullmatch(value):
        raise ToolkitError(f"parameter {name!r} must be 1 to {_LABEL_CAP} letters, digits, spaces, "
                           "dots, dashes or underscores")
    return value


def _known_slots(params: Mapping[str, Any]) -> Optional[List[Dict[str, Any]]]:
    """Slot numbers the auditor pasted, with plain short names; the numbers are checked by the reader."""
    raw = params.get("known_slots")
    if raw is None:
        return None
    limit = storage_layout.MAX_KNOWN_SLOTS
    if not isinstance(raw, list) or len(raw) > limit:
        raise ToolkitError(f"parameter 'known_slots' must be a list of at most {limit} "
                           "{name, slot} objects")
    _measure(raw, _KNOWN_SLOTS_CAP, "parameter 'known_slots'")
    out: List[Dict[str, Any]] = []
    for position, entry in enumerate(raw):
        if not isinstance(entry, Mapping):
            raise ToolkitError(f"known_slots[{position}] must be an object with name and slot")
        name = entry.get("name")
        if not isinstance(name, str) or not _SLOT_NAME_RE.fullmatch(name):
            raise ToolkitError(f"known_slots[{position}].name must be 1 to 80 letters, digits, "
                               "spaces, dots, colons, dashes or underscores")
        slot = entry.get("slot")
        if isinstance(slot, bool) or not isinstance(slot, (int, str)):
            raise ToolkitError(f"known_slots[{position}].slot must be a number or a digit string")
        out.append({"name": name, "slot": slot})
    return out


# --------------------------------------------------------------------------- evm_abi

def _abi_facts(parsed: Any) -> Dict[str, Any]:
    return {"contract_name": parsed.contract_name, "functions": len(parsed.functions),
            "events": len(parsed.events), "errors": len(parsed.errors),
            "skipped": parsed.skipped, "truncated": bool(parsed.truncated)}


def _run_evm_abi_surface(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset, limit = _paging(params)
    parsed = _abi(params)
    rows = _call(evm_abi.surface_table, parsed)
    cuts = _Cuts()
    totals = {"functions": len(rows), "events": len(parsed.events), "errors": len(parsed.errors)}
    data: Dict[str, Any] = {
        "contract_name": parsed.contract_name,
        "counts": totals,
        "has_receive": parsed.has_receive,
        "has_fallback": parsed.has_fallback,
        "fallback_payable": parsed.fallback_payable,
        "entries_seen": parsed.entries_seen,
        "skipped": parsed.skipped,
        "truncated": bool(parsed.truncated),
        "measured": parsed.measured,
        "notes": list(parsed.notes),
        "limits": list(parsed.limits),
        "constructor": parsed.constructor.to_dict() if parsed.constructor is not None else None,
        "functions": rows[offset:offset + limit],
        "events": [event.to_dict() for event in parsed.events[offset:offset + limit]],
        "errors": [error.to_dict() for error in parsed.errors[offset:offset + limit]],
    }
    payload = _assemble(data, _ABI_LISTS, cuts)
    payload["page"] = _page_info(offset, limit, payload, totals)
    return _finish(payload, cuts, _ABI_NOTE)


def _run_evm_abi_review(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(params, "max_candidates", 1, evm_abi.MAX_CANDIDATES)
    review = _call(evm_abi.review_abi, _abi(params), max_candidates=limit)
    cuts = _Cuts()
    data = review.to_dict()
    data["counts"] = {key: len(data[key]) for key in _REVIEW_LISTS}
    return _finish(_assemble(data, _REVIEW_LISTS, cuts), cuts, _ABI_NOTE)


def _run_evm_abi_signals(params: Dict[str, Any], ctx: OpContext) -> List[Any]:
    limit = _int_in(params, "max_signals", 1, evm_abi.MAX_SIGNALS)
    review = _call(evm_abi.review_abi, _abi(params))
    return _signal_rows(_call(evm_abi.to_signals, review, max_signals=limit), _Cuts())


def _run_evm_abi_compare(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(params, "max_rows", 1, evm_abi.MAX_DIFF_ROWS)
    label_a, label_b = _label(params, "label_a", "a"), _label(params, "label_b", "b")
    first = _abi(params, "a_text", "a_json")
    second = _abi(params, "b_text", "b_json")
    comparison = _call(evm_abi.compare_abis, first, second, label_a=label_a, label_b=label_b,
                       max_rows=limit)
    signals = _call(evm_abi.to_signals, comparison, max_signals=_EMBEDDED_SIGNALS)
    cuts = _Cuts()
    data = comparison.to_dict()
    data["listed"] = {key: len(data[key]) for key in _COMPARE_LISTS}
    data["abi_a"], data["abi_b"] = _abi_facts(first), _abi_facts(second)
    payload = _assemble(data, _COMPARE_LISTS, cuts)
    payload["signals"] = _signal_rows(signals, cuts)
    return _finish(payload, cuts, _ABI_NOTE)


def _signature_notes(text: str) -> List[str]:
    notes: List[str] = []
    if " " in text:
        notes.append("the text holds a space: a canonical signature has no spaces and no parameter "
                     "names, so this hash may not be the one a compiler derives")
    atoms = _ATOM_SPLIT_RE.split(text[text.index("(") + 1:])
    aliases = sorted({atom for atom in atoms if atom in _ALIASES})
    if aliases:
        notes.append("type alias observed (" + ", ".join(aliases) + "): a canonical signature "
                     "writes the full type, for example " + _ALIASES[aliases[0]])
    return notes


def _run_evm_abi_selector(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    text = (_given(params, "signature") or "").strip()
    if not text:
        raise ToolkitError("parameter 'signature' is empty")
    if not _SIGNATURE_RE.fullmatch(text):
        raise ToolkitError("parameter 'signature' must look like name(type,...), for example "
                           "transfer(address,uint256)")
    depth = 0
    for char in text:
        depth += (char == "(") - (char == ")")
        if depth < 0:
            break
    if depth != 0:
        raise ToolkitError("parameter 'signature' has unbalanced parentheses")
    notes = _signature_notes(text)
    cuts = _Cuts()
    payload = _shrink({
        "signature": text,
        "function_selector": _call(evm_abi.function_selector, text),
        "event_topic": _call(evm_abi.event_topic, text),
        "canonical_shape": not notes,
        "measured": _SELECTOR_MEASURED,
        "notes": notes + ["a custom error uses the same four bytes as a function with this signature"],
        "limits": list(_SELECTOR_LIMITS),
    }, cuts)
    return _finish(payload, cuts, _SELECTOR_NOTE)


def _run_evm_abi_lookup(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    selector, calldata = _given(params, "selector"), _given(params, "calldata")
    if (selector is None) == (calldata is None):
        if selector is None:
            raise ToolkitError("missing the value to look up: give 'selector' or 'calldata'",
                               "missing_parameter")
        raise ToolkitError("give 'selector' or 'calldata', not both")
    wanted = ""
    if selector is not None:
        shaped = _SELECTOR_RE.fullmatch(selector.strip())
        if not shaped:
            raise ToolkitError("parameter 'selector' must be 8 hex digits (or 64 for an event "
                               "topic), with or without 0x")
        wanted = "0x" + shaped.group(1).lower()
    parsed = _abi(params)
    if selector is not None:
        matches = _call(evm_abi.lookup_selector, parsed, wanted)
        notes: List[str] = []
        if not matches:
            notes.append("not seen in this ABI"
                         + ("; fallback() is present" if parsed.has_fallback and len(wanted) == 10 else ""))
        elif len(matches) > 1:
            notes.append("several signatures of this ABI share the selector")
        data: Dict[str, Any] = {
            "input": "topic" if len(wanted) == 66 else "selector",
            "selector": wanted,
            "matches": [found.to_dict() for found in matches],
            "measured": _LOOKUP_MEASURED,
            "notes": notes,
            "limits": list(evm_abi.CalldataSelector().limits),
        }
    else:
        # The reader takes the first four bytes and the length; the rest is never returned.
        data = _call(evm_abi.decode_selector, parsed, calldata).to_dict()
        data["input"] = "calldata"
    data["match_count"] = len(data["matches"])
    data["abi"] = _abi_facts(parsed)
    cuts = _Cuts()
    return _finish(_assemble(data, ("matches",), cuts), cuts, _LOOKUP_NOTE)


def _run_evm_abi_markdown(params: Dict[str, Any], ctx: OpContext) -> str:
    limit = _int_in(params, "max_rows", 1, _MAX_ABI_ROWS)
    return _markdown(_call(evm_abi.to_markdown, _abi(params), max_rows=limit))


# --------------------------------------------------------------------------- storage_layout

def _run_storage_layout_slots(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset, limit = _paging(params)
    depth = _int_in(params, "expand_depth", 0, storage_layout.MAX_STRUCT_DEPTH)
    parsed = _layout(params, expand_depth=depth)
    gaps = parsed.gaps
    totals = {"contracts": len(parsed.contracts), "gaps": len(gaps),
              "variables": len(parsed.variables), "slots": len(parsed.slots)}
    window = slice(offset, offset + limit)
    data: Dict[str, Any] = {
        "measured": parsed.measured,
        "total_slots": parsed.total_slots,
        "variable_count": len(parsed.variables),
        "type_count": len(parsed.types),
        "expand_depth": depth,
        "truncated": bool(parsed.truncated),
        "notes": list(parsed.notes),
        "limits": list(parsed.limits),
        "contracts": [region.to_dict() for region in parsed.contracts[window]],
        "gaps": [{"contract": gap.contract, "label": gap.label, "slot": gap.slot,
                  "gap_slots": gap.slots, "type": gap.type_label} for gap in gaps[window]],
        "variables": [variable.to_dict() for variable in parsed.variables[window]],
        "slots": [view.to_dict() for view in parsed.slots[window]],
    }
    cuts = _Cuts()
    payload = _assemble(data, _LAYOUT_LISTS, cuts)
    payload["page"] = _page_info(offset, limit, payload, totals)
    return _finish(payload, cuts, _LAYOUT_NOTE)


def _review(params: Mapping[str, Any]) -> Any:
    large = _int_in(params, "large_array_slots", 1, _MAX_LARGE_ARRAY)
    slots = _known_slots(params)
    return _call(storage_layout.review_layout, _layout(params), slots, large_array_slots=large)


def _run_storage_layout_review(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    offset, limit = _paging(params)
    review = _review(params)
    totals = {"contracts": len(review.contracts), "items": len(review.items)}
    window = slice(offset, offset + limit)
    data: Dict[str, Any] = {
        "measured": review.measured,
        "total_slots": review.total_slots,
        "variable_count": review.variable_count,
        "truncated": bool(review.truncated),
        "notes": list(review.notes),
        "limits": list(review.limits),
        "contracts": [region.to_dict() for region in review.contracts[window]],
        "items": [item.to_dict() for item in review.items[window]],
    }
    cuts = _Cuts()
    payload = _assemble(data, ("contracts", "items"), cuts)
    payload["page"] = _page_info(offset, limit, payload, totals)
    return _finish(payload, cuts, _LAYOUT_NOTE)


def _run_storage_layout_signals(params: Dict[str, Any], ctx: OpContext) -> List[Any]:
    limit = _int_in(params, "max_signals", 1, storage_layout.MAX_SIGNALS)
    return _signal_rows(_call(storage_layout.to_signals, _review(params), limit=limit), _Cuts())


def _diff(params: Mapping[str, Any], old: Tuple[str, str], limit: int) -> Any:
    before = _layout(params, *old)
    after = _layout(params, "new_text", "new_json")
    return _call(storage_layout.diff_layouts, before, after, max_candidates=limit)


def _run_storage_layout_diff(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    limit = _int_in(params, "max_candidates", 1, storage_layout.MAX_CANDIDATES)
    diff = _diff(params, ("old_text", "old_json"), limit)
    signals = _call(storage_layout.to_signals, diff, limit=_EMBEDDED_SIGNALS)
    cuts = _Cuts()
    data = diff.to_dict()
    data["candidate_count"] = len(data["candidates"])
    payload = _assemble(data, ("candidates",), cuts)
    payload["signals"] = _signal_rows(signals, cuts)
    return _finish(payload, cuts, _LAYOUT_NOTE)


def _run_storage_layout_markdown(params: Dict[str, Any], ctx: OpContext) -> str:
    limit = _int_in(params, "max_rows", 1, storage_layout.MAX_TABLE_ROWS)
    if _has_source(params, "new_text", "new_json"):
        diff = _diff(params, ("text", "json"), storage_layout.MAX_CANDIDATES)
        return _markdown(_call(storage_layout.diff_table_markdown, diff, max_rows=limit))
    return _markdown(_call(storage_layout.slot_table_markdown, _layout(params), max_rows=limit))


# --------------------------------------------------------------------------- examples

def _fn(name: str, mutability: str, inputs: Sequence[Tuple[str, str]],
        outputs: Sequence[str] = ()) -> Dict[str, Any]:
    return {"type": "function", "name": name, "stateMutability": mutability,
            "inputs": [{"name": label, "type": kind} for label, kind in inputs],
            "outputs": [{"name": "", "type": kind} for kind in outputs]}


_EX_TRANSFER_EVENT = {
    "type": "event", "name": "Transfer", "anonymous": False,
    "inputs": [{"name": "from", "type": "address", "indexed": True},
               {"name": "to", "type": "address", "indexed": True},
               {"name": "value", "type": "uint256", "indexed": False}]}
_EX_ABI = [
    _fn("transfer", "nonpayable", (("to", "address"), ("amount", "uint256")), ("bool",)),
    _fn("setOwner", "nonpayable", (("newOwner", "address"),)),
    _fn("balanceOf", "view", (("account", "address"),), ("uint256",)),
    _EX_TRANSFER_EVENT,
]
_EX_ABI_NEW = [
    _fn("transfer", "payable", (("to", "address"), ("amount", "uint256")), ("bool",)),
    _fn("balanceOf", "view", (("account", "address"),), ("uint256",)),
    _fn("setFeeRecipient", "nonpayable", (("recipient", "address"),)),
    _EX_TRANSFER_EVENT,
]
_EX_ABI_TEXT = json.dumps(_EX_ABI)

_EX_TYPES = {
    "t_address": {"encoding": "inplace", "label": "address", "numberOfBytes": "20"},
    "t_bool": {"encoding": "inplace", "label": "bool", "numberOfBytes": "1"},
    "t_uint256": {"encoding": "inplace", "label": "uint256", "numberOfBytes": "32"},
    "t_mapping(t_address,t_uint256)": {
        "encoding": "mapping", "key": "t_address", "label": "mapping(address => uint256)",
        "numberOfBytes": "32", "value": "t_uint256"},
    "t_array(t_uint256)48_storage": {
        "encoding": "inplace", "label": "uint256[48]", "numberOfBytes": "1536", "base": "t_uint256"},
}


def _var(label: str, slot: int, offset: int, type_id: str) -> Dict[str, Any]:
    return {"astId": slot * 10 + offset + 1, "contract": "src/Vault.sol:Vault", "label": label,
            "offset": offset, "slot": str(slot), "type": type_id}


_EX_LAYOUT = {
    "storage": [
        _var("_initialized", 0, 0, "t_bool"),
        _var("owner", 0, 1, "t_address"),
        _var("totalSupply", 1, 0, "t_uint256"),
        _var("balances", 2, 0, "t_mapping(t_address,t_uint256)"),
        _var("__gap", 3, 0, "t_array(t_uint256)48_storage"),
    ],
    "types": _EX_TYPES,
}
_EX_LAYOUT_NEW = {
    "storage": [
        _var("_initialized", 0, 0, "t_bool"),
        _var("owner", 0, 1, "t_address"),
        _var("feeRate", 1, 0, "t_uint256"),
        _var("totalSupply", 2, 0, "t_uint256"),
        _var("balances", 3, 0, "t_mapping(t_address,t_uint256)"),
        _var("__gap", 4, 0, "t_array(t_uint256)48_storage"),
    ],
    "types": _EX_TYPES,
}
_EX_LAYOUT_TEXT = json.dumps(_EX_LAYOUT)
_EX_KNOWN_SLOTS = [{"name": "pasted.config.slot", "slot": "0x2"}]


# --------------------------------------------------------------------------- registry entries

def _op(name: str, title: str, summary: str, run: Callable[[Dict[str, Any], OpContext], Any],
        params: Tuple[Param, ...], tags: Tuple[str, ...], example: Mapping[str, Any],
        returns: str = "json") -> Operation:
    return Operation(id=f"{_GROUP}.{name}", title=title, summary=summary, run=run, params=params,
                     returns=returns, tags=tags, example=example)


def _abi_params(prefix: str = "", which: str = "Contract ABI") -> Tuple[Param, Param]:
    return (
        Param(prefix + "text", "text", max_chars=_ABI_CAP,
              description=f"{which} as pasted JSON text (an entry list or a build artifact with "
                          "an abi key); give this or the json form."),
        Param(prefix + "json", "json", max_chars=_ABI_CAP,
              description=f"{which} as decoded JSON (array of entries or artifact object); give "
                          "this or the text form."),
    )


def _layout_params(prefix: str = "", which: str = "Compiler storage layout") -> Tuple[Param, Param]:
    return (
        Param(prefix + "text", "text", max_chars=_LAYOUT_CAP,
              description=f"{which} as pasted JSON text (solc or forge storage-layout output, or "
                          "an artifact with a storageLayout key); give this or the json form."),
        Param(prefix + "json", "json", max_chars=_LAYOUT_CAP,
              description=f"{which} as a decoded JSON object; give this or the text form."),
    )


def operations() -> List[Operation]:
    """The operations of this module, in a stable order."""
    abi = _abi_params()
    layout = _layout_params()
    limit = Param("limit", "integer", default=_DEFAULT_LIMIT,
                  description=f"Maximum entries returned per list (1 to {_MAX_LIMIT}).")
    offset = Param("offset", "integer", default=0,
                   description="Entries to skip before the returned page (for paging).")
    known_slots = Param("known_slots", "json", max_chars=_KNOWN_SLOTS_CAP,
                        description="Optional list of {name, slot} for unstructured storage slots "
                                    "you pasted (decimal or 0x hex); compared as numbers, nothing "
                                    "is hashed.")
    large_array = Param("large_array_slots", "integer", default=storage_layout.LARGE_ARRAY_SLOTS,
                        description="Static arrays spanning at least this many slots are listed "
                                    "as large.")
    return [
        _op("evm_abi_surface", "ABI surface",
            "Lists the external surface of a pasted contract ABI (functions with selectors, "
            "events with topics, custom errors) offline; it never talks to a chain, builds no "
            "transaction or calldata, and every row is a review candidate for reading the source.",
            _run_evm_abi_surface, abi + (offset, limit),
            ("abi", "evm", "surface", "web3"), {"text": _EX_ABI_TEXT}),
        _op("evm_abi_review", "ABI review",
            "Ranks what to read first in the source behind a pasted contract ABI (privileged-"
            "looking names, payable functions, initializers, partial interfaces, selector "
            "collisions) offline; it never talks to a chain, builds no transaction or calldata, "
            "and returns review candidates, never a verdict.",
            _run_evm_abi_review,
            abi + (Param("max_candidates", "integer", default=_DEFAULT_LIMIT,
                         description=f"Maximum candidates returned (1 to {evm_abi.MAX_CANDIDATES})."),),
            ("abi", "evm", "review", "web3"), {"json": _EX_ABI}),
        _op("evm_abi_signals", "ABI review signals",
            "Turns the review of a pasted contract ABI into a bounded, sorted signal list "
            "offline; it never talks to a chain, builds no transaction or calldata, and each "
            "signal is a review candidate with a reason, never a verdict.",
            _run_evm_abi_signals,
            abi + (Param("max_signals", "integer", default=_DEFAULT_LIMIT,
                         description=f"Maximum signals returned (1 to {evm_abi.MAX_SIGNALS})."),),
            ("abi", "evm", "signals", "review"), {"text": _EX_ABI_TEXT}, returns="signals"),
        _op("evm_abi_compare", "Compare two ABIs",
            "Compares two pasted contract ABIs offline (proxy and implementation, or two "
            "versions): selector clashes and added, removed or changed functions, events and "
            "errors; it never talks to a chain, builds no transaction or calldata, and returns "
            "review candidates.",
            _run_evm_abi_compare,
            _abi_params("a_", "First ABI (proxy or older version)")
            + _abi_params("b_", "Second ABI (implementation or newer version)")
            + (Param("label_a", "string", default="a", max_chars=_LABEL_CAP,
                     description="Short display label for the first ABI, such as proxy or v1."),
               Param("label_b", "string", default="b", max_chars=_LABEL_CAP,
                     description="Short display label for the second ABI, such as implementation or v2."),
               Param("max_rows", "integer", default=200,
                     description=f"Maximum rows per list (1 to {evm_abi.MAX_DIFF_ROWS}).")),
            ("abi", "evm", "diff", "proxy"),
            {"a_json": _EX_ABI, "b_json": _EX_ABI_NEW, "label_a": "v1", "label_b": "v2"}),
        _op("evm_abi_selector", "Signature to selector",
            "Derives the 4-byte selector and the event topic of one signature text offline with "
            "a local Keccak-256; it never talks to a chain, builds no transaction or calldata, "
            "and the value is a review candidate to compare by hand, since signatures can share "
            "a selector.",
            _run_evm_abi_selector,
            (Param("signature", "string", required=True, max_chars=_SIGNATURE_CAP,
                   description="Canonical signature text such as transfer(address,uint256); it is "
                               "hashed as given."),),
            ("abi", "selector", "keccak", "evm"), {"signature": "transfer(address,uint256)"}),
        _op("evm_abi_lookup", "Selector lookup",
            "Names the signatures of a pasted contract ABI that match a 4-byte selector, a "
            "32-byte event topic or the first four bytes of a calldata hex string, offline; "
            "arguments are never decoded or returned, it never talks to a chain, builds no "
            "transaction or calldata, and a match is a review candidate.",
            _run_evm_abi_lookup,
            abi + (Param("selector", "string", max_chars=_SELECTOR_CAP,
                         description="Selector (8 hex digits) or event topic (64 hex digits), with "
                                     "or without 0x; give this or calldata."),
                   Param("calldata", "text", max_chars=_CALLDATA_CAP,
                         description="Captured calldata hex string or its start; only the first "
                                     "four bytes are read and the rest is never returned.")),
            ("abi", "selector", "lookup", "evm"),
            {"text": _EX_ABI_TEXT, "selector": "0xa9059cbb"}),
        _op("evm_abi_markdown", "ABI surface table",
            "Renders the functions of a pasted contract ABI as a compact Markdown table "
            "(state-changing first) offline; it never talks to a chain, builds no transaction "
            "or calldata, and the rows are review candidates for reading the source.",
            _run_evm_abi_markdown,
            abi + (Param("max_rows", "integer", default=200,
                         description=f"Maximum table rows (1 to {_MAX_ABI_ROWS})."),),
            ("abi", "evm", "markdown", "table"), {"json": _EX_ABI}, returns="text"),
        _op("storage_layout_slots", "Storage slot map",
            "Resolves a pasted compiler storage layout into a slot map (slot, offset, size, "
            "packing, gaps, per-contract regions) offline; it never talks to a chain, builds no "
            "transaction or calldata, computes no hash-derived slot, and the rows are review "
            "candidates.",
            _run_storage_layout_slots,
            layout + (Param("expand_depth", "integer", default=1,
                            description="Levels of struct members expanded under a variable "
                                        f"(0 to {storage_layout.MAX_STRUCT_DEPTH})."),
                      offset, limit),
            ("storage", "layout", "slots", "upgrade"), {"text": _EX_LAYOUT_TEXT}),
        _op("storage_layout_review", "Storage layout review",
            "Lists observations on one pasted compiler storage layout (packed owner or "
            "initializer variables, large arrays, structs holding mappings, supplied slot "
            "numbers inside a variable region) offline; it never talks to a chain, builds no "
            "transaction or calldata, and returns review candidates, never a verdict.",
            _run_storage_layout_review, layout + (known_slots, large_array, offset, limit),
            ("storage", "layout", "review", "upgrade"),
            {"json": _EX_LAYOUT, "known_slots": _EX_KNOWN_SLOTS}),
        _op("storage_layout_signals", "Storage layout signals",
            "Turns the review of one pasted compiler storage layout into a bounded, sorted "
            "signal list offline; it never talks to a chain, builds no transaction or calldata, "
            "and each signal is a review candidate with what to verify by hand.",
            _run_storage_layout_signals,
            layout + (known_slots, large_array,
                      Param("max_signals", "integer", default=_DEFAULT_LIMIT,
                            description=f"Maximum signals returned (1 to {storage_layout.MAX_SIGNALS}).")),
            ("storage", "layout", "signals", "review"), {"text": _EX_LAYOUT_TEXT},
            returns="signals"),
        _op("storage_layout_diff", "Compare storage layouts",
            "Compares two pasted compiler storage layouts of an upgradeable contract offline "
            "(inserted, moved, removed or retyped variables, gap arithmetic, packing) and lists "
            "what differs; it never talks to a chain, builds no transaction or calldata, and "
            "returns review candidates with what to verify by hand.",
            _run_storage_layout_diff,
            _layout_params("old_", "Older storage layout")
            + _layout_params("new_", "Newer storage layout")
            + (Param("max_candidates", "integer", default=200,
                     description=f"Maximum candidates returned (1 to {storage_layout.MAX_CANDIDATES})."),),
            ("storage", "layout", "diff", "upgrade"),
            {"old_json": _EX_LAYOUT, "new_json": _EX_LAYOUT_NEW}),
        _op("storage_layout_markdown", "Storage layout table",
            "Renders one pasted compiler storage layout as a Markdown slot table, or the "
            "differences to a newer layout as a Markdown table, offline; it never talks to a "
            "chain, builds no transaction or calldata, and the rows are review candidates.",
            _run_storage_layout_markdown,
            layout + _layout_params("new_", "Optional newer storage layout (when given, the "
                                            "table lists what differs from the first one)")
            + (Param("max_rows", "integer", default=200,
                     description=f"Maximum table rows (1 to {storage_layout.MAX_TABLE_ROWS})."),),
            ("storage", "layout", "markdown", "table"), {"text": _EX_LAYOUT_TEXT},
            returns="text"),
    ]
