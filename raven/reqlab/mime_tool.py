"""Offline media-type / Content-Type inspector for the Repeater/Decoder panels.

Signals are review priorities, never verdicts: this module emits no signals at
all. Like :mod:`raven.reqlab.encoders` and :mod:`raven.reqlab.query_builder` it
is a pure text/data transform — a bench where a researcher takes apart a
``Content-Type`` (or any media-type) header value they ALREADY captured against
an authorized, in-scope target. Nothing is fetched, sniffed, resolved, read from
disk or written, and no attack string is ever invented: the only value handled is
the researcher's own captured header.

What it does

* :func:`parse` splits a media-type value into its parts: the full type
  (``application/vnd.api+json``), the top-level type (``application``), the
  subtype (``vnd.api+json``), any structured-syntax suffix (``+json`` / ``+xml``,
  per RFC 6838), and the parameters as an ordered mapping (``charset``,
  ``boundary`` and friends), with written order and quoting handled. It returns a
  frozen :class:`MediaType` with a ``.to_dict()``.
* The result carries a handful of NEUTRAL review notes for a human: whether a
  charset is declared (noted when absent on a ``text/*`` type), whether a
  boundary is present for a ``multipart/*`` type, and whether the subtype carries
  a ``+json`` / ``+xml`` suffix (relevant to content-type handling review). The
  notes are prompts for a reviewer, never a statement that anything is right or
  wrong.
* Small boolean helpers (:attr:`MediaType.is_multipart`, :attr:`MediaType.is_text`,
  :attr:`MediaType.has_suffix`) and convenience lookups (:attr:`MediaType.charset`,
  :attr:`MediaType.boundary`, :meth:`MediaType.get`) read common fields back out.

This is a header parser/formatter only. It never inspects response bytes, never
sniffs a real media type, and never makes a security verdict.

Limits, by design

* Pure standard library (``re``, ``dataclasses``, ``typing``; ``json`` is
  available for callers but not needed here) plus the ``raven`` package. No
  sockets, no filesystem, no subprocess, no ``eval`` / ``exec``, no ``pickle``,
  no XML, no network. (A manual split is used for parameters; the stdlib
  ``email`` module would also work and opens nothing, but is not needed.)
* **Defensive: nothing here raises on bad input.** Malformed, wrongly typed,
  empty or oversized input yields ``valid=False`` (or a partial result) plus a
  neutral note saying why — never an exception.
* Everything is bounded: :data:`MAX_INPUT` characters of header text,
  :data:`MAX_PARAMS` parameters, and :data:`MAX_PARAM_CHARS` per name/value.
  Anything past a cap is dropped or clipped and recorded with a note.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Optional, Union

from raven.analyzers.base import clip

__all__ = [
    "DISCLAIMER",
    "MAX_INPUT",
    "MAX_PARAMS",
    "MAX_PARAM_CHARS",
    "MAX_RAW_CHARS",
    "NOTE_KINDS",
    "MediaType",
    "parse",
]

Text = Union[str, bytes, bytearray, memoryview]

MAX_INPUT = 8192            # characters of header value accepted per call
MAX_PARAMS = 256            # distinct parameters parsed per value
MAX_PARAM_CHARS = 4096      # characters kept in one parameter name or value
MAX_RAW_CHARS = 512         # characters of the original value kept for display

DISCLAIMER = (
    "Structural breakdown of one captured media-type header, for a human "
    "reviewer; it describes the header only and judges neither the response "
    "nor the request."
)

# Every machine id that can start a note ("kind: message"). A note carries only
# structural facts and type names, never a parameter value or captured bytes.
NOTE_KINDS = frozenset({
    "empty-input",
    "input-ignored",
    "input-truncated",
    "params-truncated",
    "value-truncated",
    "malformed",
    "charset-absent",
    "boundary-present",
    "boundary-absent",
    "suffix-present",
})

# RFC 7231 token: 1*tchar. Used for both the top-level type and the subtype.
_TOKEN = r"[0-9A-Za-z!#$%&'*+.^_`|~-]+"
_FULLTYPE_RE = re.compile(r"(%s)/(%s)" % (_TOKEN, _TOKEN))
# One "; name=value" parameter; value is either a quoted-string or a bare run.
_PARAM_RE = re.compile(r';\s*([^\s;=]+)\s*=\s*("(?:\\.|[^"\\])*"|[^;]*)')
# Backslash escape inside a quoted-string.
_QUOTED_ESC_RE = re.compile(r"\\(.)")


# --------------------------------------------------------------------------- notes

class _Notes:
    """Ordered, de-duplicated, bounded list of ``kind: message`` strings."""

    _MAX = 64

    def __init__(self) -> None:
        self.items: list = []
        self._seen: set = set()

    def add(self, kind: str, message: str) -> None:
        text = f"{kind}: {message}"
        if text in self._seen or len(self.items) >= self._MAX:
            return
        self._seen.add(text)
        self.items.append(text)

    def result(self) -> tuple:
        return tuple(self.items)


# --------------------------------------------------------------------------- data shape

@dataclass(frozen=True)
class MediaType:
    """One parsed media-type / Content-Type header value.

    ``full_type`` is the lower-cased ``type/subtype`` (empty when the value could
    not be parsed). ``top_type`` and ``subtype`` are its two halves; ``suffix`` is
    the structured-syntax suffix (``+json`` / ``+xml`` …) or empty. ``params``
    holds the parameters as ordered ``(name, value)`` pairs with written order and
    first-seen names preserved; names are lower-cased, quoted values unquoted.
    ``valid`` is true only when a ``type/subtype`` was recognised.
    """

    raw: str = ""
    valid: bool = False
    full_type: str = ""
    top_type: str = ""
    subtype: str = ""
    suffix: str = ""
    params: tuple = ()        # ordered (name, value) pairs, names lower-cased
    notes: tuple = ()

    @property
    def parameters(self) -> dict:
        """The parameters as an ordered mapping (``name -> value``)."""
        return dict(self.params)

    @property
    def is_multipart(self) -> bool:
        return self.top_type == "multipart"

    @property
    def is_text(self) -> bool:
        return self.top_type == "text"

    @property
    def has_suffix(self) -> bool:
        return bool(self.suffix)

    def get(self, name: Any, default: Optional[str] = None) -> Optional[str]:
        """Value of parameter ``name`` (case-insensitive), or ``default``."""
        key = str(name).lower()
        for param_name, value in self.params:
            if param_name == key:
                return value
        return default

    @property
    def charset(self) -> Optional[str]:
        return self.get("charset")

    @property
    def boundary(self) -> Optional[str]:
        return self.get("boundary")

    def to_dict(self) -> dict:
        return {
            "raw": self.raw,
            "valid": self.valid,
            "full_type": self.full_type,
            "top_type": self.top_type,
            "subtype": self.subtype,
            "suffix": self.suffix,
            "parameters": dict(self.params),
            "is_multipart": self.is_multipart,
            "is_text": self.is_text,
            "has_suffix": self.has_suffix,
            "notes": list(self.notes),
            "disclaimer": DISCLAIMER,
        }


# --------------------------------------------------------------------------- helpers

def _as_text(value: Any) -> str:
    """Lenient text view; bytes are decoded UTF-8 with replacement."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _unquote(body: str) -> str:
    """Remove backslash escapes inside a quoted-string body."""
    return _QUOTED_ESC_RE.sub(r"\1", body)


def _parse_params(text: str, notes: _Notes) -> tuple:
    """Parse the ``; name=value; …`` tail into ordered, deduplicated pairs."""
    out: list = []
    seen: set = set()
    for match in _PARAM_RE.finditer(text):
        name = match.group(1).strip().lower()
        if not name:
            continue
        raw_value = match.group(2)
        if len(raw_value) >= 2 and raw_value[0] == '"' and raw_value[-1] == '"':
            value = _unquote(raw_value[1:-1])
        else:
            value = raw_value.strip()
        if len(name) > MAX_PARAM_CHARS:
            name = name[:MAX_PARAM_CHARS]
            notes.add("value-truncated", f"a parameter name was clipped to {MAX_PARAM_CHARS} characters")
        if len(value) > MAX_PARAM_CHARS:
            value = value[:MAX_PARAM_CHARS]
            notes.add("value-truncated", f"a parameter value was clipped to {MAX_PARAM_CHARS} characters")
        if name in seen:
            continue        # keep the first occurrence; preserve written order
        if len(out) >= MAX_PARAMS:
            notes.add("params-truncated", f"only the first {MAX_PARAMS} parameters were parsed")
            break
        seen.add(name)
        out.append((name, value))
    return tuple(out)


# --------------------------------------------------------------------------- parse

def parse(value: Any) -> MediaType:
    """Parse one media-type / Content-Type header value into a :class:`MediaType`.

    ``value`` may be a ``str`` (``"text/html; charset=utf-8"``), ``bytes`` of the
    same, or any other object (coerced to text). Never raises: empty, malformed,
    wrongly typed or oversized input yields ``valid=False`` with a neutral note
    explaining why, so a caller can always read the result back.
    """
    notes = _Notes()

    if value is None:
        notes.add("empty-input", "no media-type value was given")
        return MediaType(notes=notes.result())
    if not isinstance(value, (str, bytes, bytearray, memoryview)):
        notes.add("input-ignored", "input is not a media-type header value")
        return MediaType(notes=notes.result())

    text = _as_text(value)
    if len(text) > MAX_INPUT:
        text = text[:MAX_INPUT]
        notes.add("input-truncated", f"the value was clipped to {MAX_INPUT} characters before parsing")

    raw = clip(text, MAX_RAW_CHARS)
    stripped = text.strip()
    if not stripped:
        notes.add("empty-input", "the value is empty")
        return MediaType(raw=raw, notes=notes.result())

    type_part, had_params, param_part = stripped.partition(";")
    full = type_part.strip().lower()
    match = _FULLTYPE_RE.fullmatch(full)
    if match is None:
        notes.add("malformed", "the type/subtype could not be parsed as a media type")
        return MediaType(raw=raw, valid=False, notes=notes.result())

    top, subtype = match.group(1), match.group(2)
    suffix = ""
    if "+" in subtype:
        base, _, suf = subtype.rpartition("+")
        if base and suf:
            suffix = "+" + suf

    # Restore the leading ';' that partition() consumed so the first parameter
    # matches the "; name=value" pattern like the rest.
    params = _parse_params(";" + param_part, notes) if had_params else ()
    param_names = {name for name, _ in params}

    # NEUTRAL review notes — prompts for a human, never a verdict.
    if top == "text" and "charset" not in param_names:
        notes.add(
            "charset-absent",
            "no charset parameter is declared on this text/* media type; the "
            "effective character set is to be confirmed from the captured response",
        )
    if top == "multipart":
        if "boundary" in param_names:
            notes.add("boundary-present", "a boundary parameter is present for this multipart/* media type")
        else:
            notes.add(
                "boundary-absent",
                "no boundary parameter is declared on this multipart/* media type; "
                "the part delimiter is to be confirmed from the captured body",
            )
    if suffix:
        notes.add(
            "suffix-present",
            f"the subtype carries a structured-syntax suffix '{suffix}'; "
            "content-type handling that keys only on this suffix is worth reviewing",
        )

    return MediaType(
        raw=raw,
        valid=True,
        full_type=full,
        top_type=top,
        subtype=subtype,
        suffix=suffix,
        params=params,
        notes=notes.result(),
    )
