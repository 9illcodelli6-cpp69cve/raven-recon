"""Offline HTTP header workbench for the Repeater/Decoder panels.

Signals are review priorities, never verdicts: this module emits no signals at
all. Like :mod:`raven.reqlab.cookie_editor` and :mod:`raven.reqlab.encoders` it
is a pure text/data transform — a bench where a researcher takes apart a *header
block* they ALREADY captured against an authorized, in-scope target, edits it,
and reassembles it. Nothing is ever sent, resolved, read from disk or written,
and the module never crafts a header or a value of its own.

This bench handles a HEADER BLOCK only — the field lines of one message. It does
not parse a request/response start line or a body; :mod:`raven.reqlab.http_raw`
owns the full-message layer.

What it does

* :func:`parse` splits a raw header block (``Name: value`` lines, obsolete line
  folding handled) into ordered :class:`HeaderField` pairs, keeping the written
  name case and the value exactly as captured. It adds plain, neutral *review
  notes* — never verdicts — a human may want to check: a header sent more than
  once, a singleton header that is unsafe to repeat, an obsolete/deprecated
  header, and malformed lines (no colon, whitespace before the colon, a name
  that is not a token). A note is a review priority, not a statement that
  anything is wrong.
* :func:`build` rebuilds a header block from ordered name/value pairs the
  researcher supplies, stripping CR, LF and NUL from every field so a rebuilt
  block can never carry an injected line break.
* :func:`diff` compares two header blocks and reports the headers added, removed
  and changed between them, with the VALUES of credential-bearing headers masked.

Limits, by design

* Pure standard library (``re``, ``dataclasses``, ``typing``) plus the ``raven``
  package. No sockets, no filesystem, no subprocess, no ``eval`` or ``exec``, no
  ``pickle``, no network.
* **Defensive: nothing here raises on bad input.** Malformed, wrongly typed or
  oversized input is coerced to what can be handled and the reason is recorded as
  a ``kind: message`` note (kinds come from :data:`NOTE_KINDS`); a result object
  is always returned.
* Everything is bounded: :data:`MAX_HEADERS` fields per call,
  :data:`MAX_NAME_CHARS` and :data:`MAX_VALUE_CHARS` per field, and
  :data:`MAX_INPUT` characters of input text. Anything past a cap is dropped or
  clipped and a note records it.
* CR, LF and NUL are stripped from every field on :func:`build`, so a rebuilt
  block can carry no line break of its own; the removal is noted. A round trip is
  otherwise exact for a canonically written block (``Name: value`` lines):
  parsing then building reproduces each field.
* A note records only structural facts, counts and header NAMES (clipped) — never
  a header VALUE, which may be a credential. ``to_dict(redact=True)`` (the
  default) masks the values of credential-bearing headers with the base
  ``redact`` helper for safe display; the dataclass fields keep the real value so
  the researcher can edit it.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Optional, Union

from raven.analyzers.base import MAX_INPUT_CHARS, clip, redact
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "MAX_HEADERS",
    "MAX_NAME_CHARS",
    "MAX_VALUE_CHARS",
    "MAX_INPUT",
    "SINGLETON_HEADERS",
    "OBSOLETE_HEADERS",
    "NOTE_KINDS",
    "HeaderField",
    "HeaderChange",
    "HeaderBlock",
    "BuildResult",
    "HeaderDiff",
    "is_sensitive_header",
    "parse",
    "build",
    "diff",
]

Text = Union[str, bytes, bytearray, memoryview]

MAX_HEADERS = 1000                   # header fields parsed / built per call
MAX_NAME_CHARS = 4096                # characters kept in one header name
MAX_VALUE_CHARS = 65_536             # characters kept in one header value
MAX_INPUT = MAX_INPUT_CHARS          # characters of input text accepted per block

# A header name that needs no quoting (RFC 9110 field-name = token). A leading
# colon is tolerated for HTTP/2-style pseudo-headers a researcher may have pasted.
_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
# Control characters including CR/LF/NUL, excluding TAB (0x09).
_CTL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")

# Substrings that mark a header as credential-bearing (value masked for display).
_SENSITIVE_NAME_PARTS = (
    "token", "secret", "passw", "api-key", "apikey", "api_key",
    "session", "credential", "signature", "authorization", "cookie",
)

# Singleton headers: RFC 9110 defines these as carrying one value, so a second
# occurrence is a review priority (request smuggling / response splitting angles).
SINGLETON_HEADERS = frozenset({
    "host", "content-length", "content-type", "content-location", "content-range",
    "content-encoding", "authorization", "proxy-authorization", "user-agent",
    "referer", "from", "location", "date", "expires", "last-modified", "age",
    "retry-after", "max-forwards", "etag", "server",
})

# Obsolete / deprecated headers: present only for the researcher's attention.
OBSOLETE_HEADERS = frozenset({
    "content-md5", "pragma", "warning", "x-xss-protection", "public-key-pins",
    "public-key-pins-report-only", "expect-ct", "x-content-security-policy",
    "x-webkit-csp", "tk", "p3p",
})

# Every machine id that can start a note ("kind: message"). A note never contains
# a header VALUE — only structural facts, counts and header names.
NOTE_KINDS = frozenset({
    # input handling, shared by parse / build / diff
    "input-ignored", "empty-input", "input-truncated", "headers-truncated",
    "name-truncated", "value-truncated", "control-characters",
    # parse structure
    "line-without-colon", "whitespace-before-colon", "empty-name",
    "invalid-header-name", "obsolete-line-folding", "leading-whitespace",
    "data-after-block",
    # review priorities (never verdicts)
    "duplicate-header", "unsafe-duplicate", "obsolete-header",
    # build structure
    "field-name-invalid",
})


# --------------------------------------------------------------------------- notes

class _Notes:
    """Ordered, de-duplicated and bounded list of ``kind: message`` strings.

    A header VALUE is never passed in here — only structural facts, counts and
    (clipped) header names, so the notes stay safe to log.
    """

    _MAX = 128

    def __init__(self) -> None:
        self.items: list[str] = []
        self._seen: set[str] = set()

    def add(self, kind: str, message: str) -> None:
        text = f"{kind}: {message}"
        if text in self._seen or len(self.items) >= self._MAX:
            return
        self._seen.add(text)
        self.items.append(text)

    def result(self) -> tuple:
        return tuple(self.items)


# --------------------------------------------------------------------------- shared helpers

def _as_text(value: Any) -> str:
    """Lenient text view of any input; bytes are decoded UTF-8 with replacement."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _strip_ctl(text: str) -> tuple[str, bool]:
    """Remove CR, LF, NUL and other control characters; report whether any went."""
    cleaned = _CTL_RE.sub("", text)
    return cleaned, cleaned != text


def _cap(text: str, limit: int, kind: str, where: str, notes: _Notes) -> str:
    if len(text) > limit:
        notes.add(f"{kind}-truncated", f"{where}: the {kind} was clipped to {limit} characters")
        return text[:limit]
    return text


def _norm(name: Any) -> str:
    return str(name).strip(" \t").lower()


def is_sensitive_header(name: Any) -> bool:
    """True when a header of this name usually carries a credential value."""
    low = _norm(name)
    if not low:
        return False
    if low in SENSITIVE_HEADERS:
        return True
    if low.endswith("-auth") or low.startswith("x-auth"):
        return True
    return any(part in low for part in _SENSITIVE_NAME_PARTS)


def _mask(name: str, value: str, redact_values: bool) -> str:
    """Fully mask a credential-bearing header value for safe display."""
    if redact_values and value and is_sensitive_header(name):
        return redact(value, 0)
    return value


# --------------------------------------------------------------------------- data shapes

@dataclass(frozen=True)
class HeaderField:
    """One ``name: value`` field from a header block, kept verbatim."""

    name: str = ""
    value: str = ""

    def to_dict(self, redact: bool = True) -> dict:
        return {"name": self.name, "value": _mask(self.name, self.value, redact)}


@dataclass(frozen=True)
class HeaderChange:
    """One header whose combined value differs between two blocks.

    ``old`` and ``new`` are the ordered values of this header in block ``a`` and
    block ``b`` (a header may legitimately appear more than once).
    """

    name: str = ""
    old: tuple = ()
    new: tuple = ()

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "name": self.name,
            "old": [_mask(self.name, v, redact) for v in self.old],
            "new": [_mask(self.name, v, redact) for v in self.new],
        }


@dataclass(frozen=True)
class HeaderBlock:
    """Result of :func:`parse`: ordered fields plus neutral review notes."""

    fields: tuple = ()
    notes: tuple = ()

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        """First value of ``name`` (case-insensitive) or ``default``."""
        wanted = _norm(name)
        for f in self.fields:
            if _norm(f.name) == wanted:
                return f.value
        return default

    def get_all(self, name: str) -> list:
        """All values of ``name`` (case-insensitive), in block order."""
        wanted = _norm(name)
        return [f.value for f in self.fields if _norm(f.name) == wanted]

    def has(self, name: str) -> bool:
        wanted = _norm(name)
        return any(_norm(f.name) == wanted for f in self.fields)

    @property
    def names(self) -> tuple:
        """Header names in block order, written case kept."""
        return tuple(f.name for f in self.fields)

    def to_dict(self, redact: bool = True) -> dict:
        return {"fields": [f.to_dict(redact) for f in self.fields], "notes": list(self.notes)}


@dataclass(frozen=True)
class BuildResult:
    """Result of :func:`build`.

    ``block`` is the rebuilt header block the researcher pastes, kept verbatim
    (it is the deliverable, so it is not redacted). Field lines are joined with
    CRLF and no field carries a line break of its own.
    """

    block: str = ""
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {"block": self.block, "notes": list(self.notes)}


@dataclass(frozen=True)
class HeaderDiff:
    """Result of :func:`diff`: the headers added, removed and changed."""

    added: tuple = ()
    removed: tuple = ()
    changed: tuple = ()
    notes: tuple = ()

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "added": [f.to_dict(redact) for f in self.added],
            "removed": [f.to_dict(redact) for f in self.removed],
            "changed": [c.to_dict(redact) for c in self.changed],
            "notes": list(self.notes),
        }


# --------------------------------------------------------------------------- parse

def _block_lines(src: Any, notes: _Notes) -> list[str]:
    """Turn the input into a bounded list of individual header lines."""
    if src is None:
        return []
    if isinstance(src, Mapping):
        notes.add("input-ignored", "a mapping is not a header block")
        return []
    if isinstance(src, (str, bytes, bytearray, memoryview)):
        items: Iterable = [src]
    else:
        try:
            items = list(src)
        except TypeError:
            notes.add("input-ignored", "input is not a header block, bytes or a sequence of lines")
            return []

    text = "\n".join(_as_text(item) for item in items)
    if len(text) > MAX_INPUT:
        text = text[:MAX_INPUT]
        notes.add("input-truncated", f"the header block was clipped to {MAX_INPUT} characters")
    return [raw.rstrip("\r") for raw in text.split("\n")]


def _review_notes(fields: list[HeaderField], notes: _Notes) -> None:
    """Add neutral review priorities about the parsed fields (never verdicts)."""
    counts: dict[str, int] = {}
    order: list[str] = []
    for f in fields:
        low = _norm(f.name)
        if not low:
            continue
        if low not in counts:
            counts[low] = 0
            order.append(low)
        counts[low] += 1
    for low in order:
        shown = clip(low, 60)
        if counts[low] > 1:
            notes.add("duplicate-header",
                      f"{shown!r} appears {counts[low]} times in the block")
            if low in SINGLETON_HEADERS:
                notes.add("unsafe-duplicate",
                          f"{shown!r} is defined as a single-value header but appears more than once")
        if low in OBSOLETE_HEADERS:
            notes.add("obsolete-header", f"{shown!r} is an obsolete or deprecated header")


def parse(block: Any) -> HeaderBlock:
    """Parse a raw HTTP header block into ordered :class:`HeaderField` pairs.

    ``block`` may be a single header block (``str`` or ``bytes``) or a sequence
    of lines. Each ``Name: value`` line becomes a field with the name case and
    the value kept exactly as captured. Obsolete line folding (a line that starts
    with whitespace) is joined to the preceding field value with a single space.
    An empty line ends the block; anything after it is noted and ignored.
    Duplicate, unsafe-to-duplicate and obsolete headers, and malformed lines, are
    recorded as neutral ``kind: message`` review notes. Never raises: unusable
    input yields an empty or partial result with a note saying why.
    """
    notes = _Notes()
    lines = _block_lines(block, notes)

    fields: list[HeaderField] = []
    control = False
    started = False
    terminated = False
    data_after = False
    for raw in lines:
        if not raw.strip(" \t"):
            if started:
                terminated = True
            continue
        if terminated:
            data_after = True
            continue
        if raw[:1] in (" ", "\t"):
            if not fields:
                notes.add("leading-whitespace", "a whitespace-led line before any header was ignored")
                continue
            notes.add("obsolete-line-folding",
                      "a continuation line was joined to the preceding header value with a single space")
            prev = fields[-1]
            merged = _cap(f"{prev.value} {raw.strip()}".strip(), MAX_VALUE_CHARS, "value",
                          f"header {len(fields)}", notes)
            fields[-1] = HeaderField(name=prev.name, value=merged)
            continue
        started = True
        if len(fields) >= MAX_HEADERS:
            notes.add("headers-truncated",
                      f"more than {MAX_HEADERS} header fields; the rest were ignored")
            break
        where = f"header {len(fields) + 1}"
        if raw[:1] == ":":
            # A leading colon is kept as part of an HTTP/2-style pseudo-header
            # name (":authority: v"); a lone leading colon is an empty name.
            second = raw.find(":", 1)
            colon = second if second >= 0 else 0
        else:
            colon = raw.find(":")
        if colon < 0:
            notes.add("line-without-colon", f"{where}: a line without a colon was dropped")
            continue
        written = raw[:colon]
        name = written.rstrip(" \t")
        if name != written:
            notes.add("whitespace-before-colon", f"{where}: whitespace before the colon was removed")
        value = raw[colon + 1:].strip(" \t")
        if not name:
            notes.add("empty-name", f"{where}: the header name is empty; the line was dropped")
            continue
        if _CTL_RE.search(value):
            control = True
        if not _TOKEN_RE.fullmatch(name):
            notes.add("invalid-header-name", f"{where}: the header name is not an RFC 9110 token")
        name = _cap(name, MAX_NAME_CHARS, "name", where, notes)
        value = _cap(value, MAX_VALUE_CHARS, "value", where, notes)
        fields.append(HeaderField(name=name, value=value))

    if not fields and not notes.items:
        notes.add("empty-input", "no header block was given")
    if control:
        notes.add("control-characters", "control characters are present in a header value")
    if data_after:
        notes.add("data-after-block", "content follows the blank line that ends the header block; it was ignored")
    _review_notes(fields, notes)
    return HeaderBlock(fields=tuple(fields), notes=notes.result())


# --------------------------------------------------------------------------- build

def _coerce_fields(src: Any, notes: _Notes) -> list[tuple[Any, Any]]:
    """Normalise the input into a list of ``(name, value)`` rows."""
    if src is None:
        return []
    if isinstance(src, Mapping):
        rows: list = list(src.items())
    elif isinstance(src, HeaderBlock):
        rows = [(f.name, f.value) for f in src.fields]
    elif isinstance(src, (str, bytes, bytearray, memoryview)):
        notes.add("input-ignored", "a string is not a sequence of header fields")
        return []
    else:
        try:
            items = list(src)
        except TypeError:
            notes.add("input-ignored", "input is not a sequence of header fields")
            return []
        rows = []
        for item in items:
            if isinstance(item, HeaderField):
                rows.append((item.name, item.value))
            elif isinstance(item, Mapping):
                rows.append((item.get("name", ""), item.get("value", "")))
            elif isinstance(item, (list, tuple)) and 1 <= len(item) <= 2:
                rows.append((item[0], item[1] if len(item) > 1 else ""))
            else:
                notes.add("input-ignored", "a field entry was not a (name, value) row")
    if len(rows) > MAX_HEADERS:
        notes.add("input-truncated", f"more than {MAX_HEADERS} header fields; the rest were dropped")
        rows = rows[:MAX_HEADERS]
    return rows


def _clean(raw: Any, limit: int, kind: str, where: str, notes: _Notes) -> str:
    cleaned, ctl = _strip_ctl(_as_text(raw))
    if ctl:
        notes.add("control-characters", f"{where}: control characters were removed from the {kind}")
    return _cap(cleaned, limit, kind, where, notes)


def build(pairs: Any) -> BuildResult:
    """Rebuild a header block from ordered ``name/value`` pairs.

    ``pairs`` is a sequence of :class:`HeaderField` objects, mappings with
    ``name`` / ``value`` keys, ``(name, value)`` rows, a ``name -> value``
    mapping, or a :class:`HeaderBlock`. CR, LF and NUL are stripped from every
    field (and noted) so no rebuilt field can carry a line break. Field lines are
    joined with CRLF. A field with an empty name is skipped. Never raises;
    unusable rows are skipped and recorded in ``notes``.
    """
    notes = _Notes()
    rows = _coerce_fields(pairs, notes)
    out: list[str] = []
    for position, (raw_name, raw_value) in enumerate(rows, start=1):
        where = f"field {position}"
        name = _clean(raw_name, MAX_NAME_CHARS, "name", where, notes)
        value = _clean(raw_value, MAX_VALUE_CHARS, "value", where, notes)
        if not name:
            notes.add("empty-name", f"{where}: a field with an empty name was skipped")
            continue
        if not _TOKEN_RE.fullmatch(name):
            notes.add("field-name-invalid", f"{where}: the header name is not a valid token")
        out.append(f"{name}: {value}" if value else f"{name}:")
    return BuildResult(block="\r\n".join(out), notes=notes.result())


# --------------------------------------------------------------------------- diff

def _diff_fields(src: Any, notes: _Notes) -> list[tuple[str, str]]:
    """Resolve one diff argument (block text or field rows) to (name, value) rows."""
    if isinstance(src, HeaderBlock):
        return [(f.name, f.value) for f in src.fields]
    if src is None or isinstance(src, (str, bytes, bytearray, memoryview)):
        return [(f.name, f.value) for f in parse(src).fields]
    return [(str(n), "" if v is None else str(v)) for n, v in _coerce_fields(src, notes)]


def diff(a: Any, b: Any) -> HeaderDiff:
    """Compare two header blocks and report added, removed and changed headers.

    Each argument may be a header block (``str`` / ``bytes``), a
    :class:`HeaderBlock`, or a sequence of fields. Headers are matched by name
    case-insensitively; a header present under one name in both but with
    different combined values is reported as changed, carrying its ordered values
    in each block. The VALUES of credential-bearing headers are masked by
    ``to_dict`` for safe display. Never raises.
    """
    notes = _Notes()
    rows_a = _diff_fields(a, notes)
    rows_b = _diff_fields(b, notes)

    def group(rows: list[tuple[str, str]]) -> tuple[dict, list]:
        mapping: dict[str, list[tuple[str, str]]] = {}
        order: list[str] = []
        for name, value in rows:
            low = _norm(name)
            if low not in mapping:
                mapping[low] = []
                order.append(low)
            mapping[low].append((name, value))
        return mapping, order

    amap, aorder = group(rows_a)
    bmap, border = group(rows_b)

    removed: list[HeaderField] = []
    for low in aorder:
        if low not in bmap:
            removed.extend(HeaderField(name=n, value=v) for n, v in amap[low])

    added: list[HeaderField] = []
    for low in border:
        if low not in amap:
            added.extend(HeaderField(name=n, value=v) for n, v in bmap[low])

    changed: list[HeaderChange] = []
    for low in aorder:
        if low not in bmap:
            continue
        old_values = tuple(v for _, v in amap[low])
        new_values = tuple(v for _, v in bmap[low])
        if old_values != new_values:
            changed.append(HeaderChange(name=amap[low][0][0], old=old_values, new=new_values))

    return HeaderDiff(added=tuple(added), removed=tuple(removed),
                      changed=tuple(changed), notes=notes.result())
