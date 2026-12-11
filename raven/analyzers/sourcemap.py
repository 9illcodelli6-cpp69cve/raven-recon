"""Offline JavaScript source map (revision 3) toolkit.

Purpose
-------
A published ``*.js.map`` often hands a reviewer the original, unminified
sources of a front end. This module works on data RAVEN has *already captured*
(a script body, its response headers, the text of a map) and answers four
questions without touching the network or the filesystem:

* does this script reference a source map, and where (:func:`find_sourcemap_reference`);
* what does the map contain (:func:`parse_sourcemap`, :func:`decode_mappings`,
  :func:`original_position`);
* what would the recovered source tree look like (:func:`safe_source_tree`);
* which parts deserve a human look first (:func:`analyze_sourcemap`).

Limits
------
* **Never fetches.** A relative reference is resolved against the script URL for
  display only; retrieving the map is the job of the scoped egress path.
  ``sections[].url`` entries of indexed maps are noted and skipped.
* **Never writes.** :func:`safe_source_tree` returns a ``dict``. The paths in it
  are sanitised so that a later writer cannot be steered outside its root, but
  the writer must still join them under a directory of its own choosing.
* **Bounded.** Map size, number of sources, total embedded content, mappings
  length and number of decoded segments are capped (see the ``MAX_*``
  constants). Over-limit maps are truncated and flagged, or rejected with
  :class:`SourceMapError` when truncation would make the result meaningless.
* **Positions are zero-based** for both lines and columns, exactly as the
  format encodes them. A browser stack frame ``app.js:1:1500`` is line ``0``,
  column ``1499`` here.
* Signals are review priorities, not verdicts. Path classification is a
  heuristic on file names; nothing inspects the embedded source text itself.
* Account names in absolute build paths are redacted in signal output. Only
  the account directory component is masked; a project directory that happens
  to repeat the account name is not.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
import unicodedata
from bisect import bisect_right
from dataclasses import dataclass, field
from itertools import chain
from typing import Any, Mapping, NamedTuple
from urllib.parse import unquote, urljoin, urlsplit, urlunsplit

from .base import Signal, clip, redact, sort_signals

__all__ = [
    "MAX_CONTENT_CHARS",
    "MAX_INLINE_BYTES",
    "MAX_MAP_CHARS",
    "MAX_MAPPINGS_CHARS",
    "MAX_SEGMENTS",
    "MAX_SOURCES",
    "OriginalPosition",
    "Section",
    "Segment",
    "SourceMap",
    "SourceMapError",
    "SourceMapRef",
    "analyze_sourcemap",
    "decode_mappings",
    "find_sourcemap_reference",
    "original_position",
    "parse_sourcemap",
    "safe_source_tree",
    "sanitize_source_path",
]

ANALYZER = "sourcemap"

# Maps and bundles are routinely larger than the generic analyzer ceiling, so
# this module carries its own, still finite, limits.
MAX_MAP_CHARS = 64_000_000        # JSON text of one map
MAX_JS_CHARS = 64_000_000         # script text scanned for a reference (tail is kept)
MAX_INLINE_BYTES = 32_000_000     # decoded size of an inline data: map
MAX_REF_CHARS = 8_192             # length of a non-inline reference
MAX_SOURCES = 50_000
MAX_NAMES = 1_000_000
MAX_CONTENT_CHARS = 64_000_000    # total embedded sourcesContent kept
MAX_MAPPINGS_CHARS = 32_000_000
MAX_SEGMENTS = 500_000            # decoded segments kept by default
MAX_SECTIONS = 10_000
MAX_PATH_CHARS = 2_048            # one source path, before any pattern runs

_MAX_COMPONENT_CHARS = 100
_MAX_DEPTH = 24
_MAX_TREE_PATH_CHARS = 240
_MAX_EXAMPLES = 20
_MAX_NOTES = 50

_REFERENCES = (
    "https://tc39.es/ecma426/",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/SourceMap",
)


class SourceMapError(ValueError):
    """Malformed, unsupported or over-limit source map input."""


# --------------------------------------------------------------------------- #
# Result types
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class SourceMapRef:
    """Where a script says its source map lives.

    ``url`` is the reference as written. For an inline ``data:`` map it is a
    short placeholder and the decoded JSON is in ``inline_json``.
    ``resolved_url`` is for display and scoping decisions only; nothing in this
    module retrieves it. It is empty unless the result is an http(s) URL.
    """

    url: str
    origin: str = "comment"            # "comment" | "header"
    inline: bool = False
    resolved_url: str = ""
    legacy: bool = False               # "//@" comment or X-SourceMap header
    style: str = ""                    # "line" | "block" for comments
    header: str = ""                   # canonical header name when origin == "header"
    offset: int = -1                   # character offset of the comment in the script
    trailing: bool = False             # only whitespace follows the comment
    inline_json: str | None = field(default=None, repr=False)
    error: str = ""                    # why an inline map could not be decoded

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "origin": self.origin,
            "inline": self.inline,
            "resolved_url": self.resolved_url,
            "legacy": self.legacy,
            "style": self.style,
            "header": self.header,
            "offset": self.offset,
            "trailing": self.trailing,
            "inline_chars": len(self.inline_json) if self.inline_json is not None else 0,
            "error": self.error,
        }


class Segment(NamedTuple):
    """One decoded mapping. All positions are zero-based.

    ``source``, ``orig_line`` and ``orig_column`` are ``None`` for a segment
    that only marks generated code as unmapped. ``source`` and ``name`` are
    indexes into ``SourceMap.sources`` and ``SourceMap.names``.
    """

    gen_line: int
    gen_column: int
    source: int | None = None
    orig_line: int | None = None
    orig_column: int | None = None
    name: int | None = None

    def to_dict(self) -> dict:
        return self._asdict()


@dataclass(frozen=True)
class OriginalPosition:
    """Result of :func:`original_position`. Zero-based line and column."""

    source: str
    source_index: int
    line: int
    column: int
    name: str | None = None
    generated_line: int = 0
    generated_column: int = 0

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "source_index": self.source_index,
            "line": self.line,
            "column": self.column,
            "name": self.name,
            "generated_line": self.generated_line,
            "generated_column": self.generated_column,
        }


@dataclass(frozen=True)
class Section:
    """One section of an indexed map, with its offsets into the flattened map."""

    line: int
    column: int
    source_base: int
    name_base: int
    map: SourceMap = field(repr=False)

    def to_dict(self) -> dict:
        return {
            "line": self.line,
            "column": self.column,
            "source_base": self.source_base,
            "name_base": self.name_base,
            "sources": len(self.map.sources),
        }


@dataclass(frozen=True)
class SourceMap:
    """A parsed revision 3 source map.

    For an indexed map, ``sections`` is non-empty, ``mappings`` is empty and
    ``sources`` / ``sources_content`` / ``names`` are the concatenation of all
    sections (each source already joined with its section's ``sourceRoot``).
    ``sources_content`` always has the same length as ``sources``.
    """

    version: int = 3
    file: str = ""
    source_root: str = ""
    sources: tuple[str, ...] = ()
    sources_content: tuple[str | None, ...] = field(default=(), repr=False)
    names: tuple[str, ...] = field(default=(), repr=False)
    mappings: str = field(default="", repr=False)
    sections: tuple[Section, ...] = field(default=(), repr=False)
    truncated: bool = False
    notes: tuple[str, ...] = ()
    _cache: dict = field(default_factory=dict, repr=False, compare=False)

    @property
    def is_indexed(self) -> bool:
        return bool(self.sections)

    @property
    def source_paths(self) -> tuple[str, ...]:
        """``sources`` with ``sourceRoot`` applied to relative entries."""
        cached = self._cache.get("paths")
        if cached is None:
            cached = tuple(_join_root(self.source_root, s) for s in self.sources)
            self._cache["paths"] = cached
        return cached

    @property
    def content_count(self) -> int:
        return sum(1 for c in self.sources_content if c is not None)

    @property
    def content_chars(self) -> int:
        return sum(len(c) for c in self.sources_content if c is not None)

    def to_dict(self, include_content: bool = False) -> dict:
        data = {
            "version": self.version,
            "file": self.file,
            "source_root": self.source_root,
            "sources": list(self.sources),
            "names_count": len(self.names),
            "mappings_chars": len(self.mappings),
            "sections": [s.to_dict() for s in self.sections],
            "content_count": self.content_count,
            "content_chars": self.content_chars,
            "truncated": self.truncated,
            "notes": list(self.notes),
        }
        if include_content:
            data["sources_content"] = list(self.sources_content)
        return data


# --------------------------------------------------------------------------- #
# Reference discovery
# --------------------------------------------------------------------------- #

_MARKER = "sourceMappingURL="
_MAX_CANDIDATES = 64
_WS_RE = re.compile(r"\s")
_SCHEME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{1,31}:")
_HEADER_NAMES = (("sourcemap", "SourceMap", False), ("x-sourcemap", "X-SourceMap", True))


def _as_text(value: Any, limit: int, *, tail: bool = False) -> str:
    """Lenient, bounded ``str`` view of text or bytes. ``tail`` keeps the end."""
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value[-limit:] if tail else value[:limit])
        return raw.decode("utf-8", "replace")
    text = value if isinstance(value, str) else str(value)
    if len(text) <= limit:
        return text
    return text[-limit:] if tail else text[:limit]


def _header_reference(headers: Any) -> tuple[str, str, bool] | None:
    """First usable ``SourceMap`` / ``X-SourceMap`` value as (url, name, legacy)."""
    if not headers:
        return None
    try:
        pairs = list(headers.items()) if isinstance(headers, Mapping) else list(headers)
    except TypeError:
        return None
    found: dict[str, str] = {}
    for pair in pairs[:1000]:
        if not isinstance(pair, (tuple, list)) or len(pair) != 2:
            continue
        name, value = pair
        if isinstance(value, (list, tuple)):
            value = value[0] if value else ""
        key = _as_text(name, 64).strip().lower()
        if key in ("sourcemap", "x-sourcemap") and key not in found:
            text = _as_text(value, MAX_INLINE_BYTES * 2).strip()
            token = _WS_RE.split(text, 1)[0] if text else ""
            if token:
                found[key] = token
    for key, canonical, legacy in _HEADER_NAMES:
        if key in found:
            return found[key], canonical, legacy
    return None


def _comment_reference(text: str) -> tuple[str, int, str, bool, bool] | None:
    """Last plausible magic comment as (url, offset, style, legacy, trailing).

    Walks backwards through occurrences of the marker with ``str.rfind`` so the
    cost stays linear no matter how the script is shaped.
    """
    pos = len(text)
    for _ in range(_MAX_CANDIDATES):
        i = text.rfind(_MARKER, 0, pos)
        if i < 0:
            return None
        pos = i
        j = i - 1
        steps = 0
        while j >= 0 and text[j] in " \t" and steps < 8:
            j -= 1
            steps += 1
        if j < 2 or text[j] not in "#@":
            continue
        opener = text[j - 2:j]
        if opener not in ("//", "/*"):
            continue
        start = i + len(_MARKER)
        match = _WS_RE.search(text, start)
        end = match.start() if match else len(text)
        url = text[start:end]
        after = end
        if opener == "/*":
            cut = url.find("*/")
            if cut >= 0:
                url = url[:cut]
                after = start + cut + 2
            else:
                close = text.find("*/", end, end + 64)
                if close >= 0:
                    after = close + 2
        # A quote means the marker sits inside a string literal of the bundle's
        # own code (bundlers ship such strings), not in a real comment.
        if not url or any(q in url for q in "\"'`"):
            continue
        rest = text[after:after + 4097]
        trailing = len(rest) <= 4096 and not rest.strip()
        style = "line" if opener == "//" else "block"
        return url, j - 2, style, text[j] == "@", trailing
    return None


def _decode_data_url(url: str, max_bytes: int) -> tuple[str | None, str]:
    """Decode a ``data:`` map reference. Returns (json_text, error)."""
    comma = url.find(",", 5, 5 + 256)
    if comma < 0:
        return None, "malformed data URL"
    params = [p.strip() for p in url[5:comma].lower().split(";")]
    media = params[0]
    if media not in ("application/json", "text/json"):
        return None, f"unsupported inline media type {clip(media, 60)!r}"
    payload_chars = len(url) - comma - 1
    if "base64" in params[1:]:
        if payload_chars * 3 // 4 > max_bytes:
            return None, "inline map exceeds size cap"
        payload = url[comma + 1:].strip()
        payload += "=" * (-len(payload) % 4)
        try:
            raw = base64.b64decode(payload, validate=True)
        except (binascii.Error, ValueError):
            return None, "inline map is not valid base64"
    else:
        if payload_chars > max_bytes:
            return None, "inline map exceeds size cap"
        raw = unquote(url[comma + 1:]).encode("utf-8", "replace")
    if len(raw) > max_bytes:
        return None, "inline map exceeds size cap"
    try:
        return raw.decode("utf-8-sig"), ""
    except UnicodeDecodeError:
        return None, "inline map is not valid UTF-8"


def _display_resolve(script_url: str, url: str) -> str:
    """Resolve ``url`` against ``script_url`` for display. Never dereferenced."""
    try:
        joined = urljoin(script_url, url) if script_url else url
        parts = urlsplit(joined)
        if parts.scheme.lower() not in ("http", "https") or not parts.netloc:
            return ""
        # Credentials embedded in the script URL must not travel into reports.
        host = parts.netloc.rpartition("@")[2]
        resolved = urlunsplit((parts.scheme.lower(), host, parts.path, parts.query, ""))
    except ValueError:
        return ""
    return "".join(c for c in resolved if c.isprintable() and not c.isspace())[:MAX_REF_CHARS]


def find_sourcemap_reference(
    js_text: Any,
    *,
    script_url: str = "",
    headers: Any = None,
    max_inline_bytes: int = MAX_INLINE_BYTES,
) -> SourceMapRef | None:
    """Locate the source map reference of a script, or return ``None``.

    Recognised forms: ``//# sourceMappingURL=``, ``/*# sourceMappingURL= */``,
    the legacy ``//@`` spelling, and the ``SourceMap`` / ``X-SourceMap``
    response headers. A header wins over a comment (as the specification
    says) and ``SourceMap`` wins over ``X-SourceMap``. Among comments the last
    one wins. ``headers`` may be a mapping or an iterable of pairs.

    Inline ``data:application/json`` maps are decoded when they fit in
    ``max_inline_bytes``; otherwise ``inline_json`` is ``None`` and ``error``
    says why. Only the last ``MAX_JS_CHARS`` characters of a script are
    scanned, because the comment lives at the end.
    """
    header = _header_reference(headers)
    if header is not None:
        url, header_name, legacy = header
        origin, style, offset, trailing = "header", "", -1, False
    else:
        text = _as_text(js_text, MAX_JS_CHARS, tail=True)
        found = _comment_reference(text)
        if found is None:
            return None
        url, offset, style, legacy, trailing = found
        if isinstance(js_text, str):
            offset += len(js_text) - len(text)   # non-zero only when the head was dropped
        origin, header_name = "comment", ""

    if url[:5].lower() == "data:":
        inline_json, error = _decode_data_url(url, max(int(max_inline_bytes), 0))
        comma = url.find(",", 5, 5 + 256)
        head = url[:comma + 1] if comma >= 0 else url[:64]
        shown = f"{clip(head, 120)}…({len(url)} chars)"
        return SourceMapRef(
            url=shown, origin=origin, inline=True, legacy=legacy, style=style,
            header=header_name, offset=offset, trailing=trailing,
            inline_json=inline_json, error=error,
        )

    error = ""
    if len(url) > MAX_REF_CHARS:
        url = url[:MAX_REF_CHARS]
        error = "reference exceeds length cap and was cut"
    resolved = _display_resolve(_as_text(script_url, MAX_REF_CHARS).strip(), url)
    return SourceMapRef(
        url=url, origin=origin, inline=False, resolved_url=resolved, legacy=legacy,
        style=style, header=header_name, offset=offset, trailing=trailing, error=error,
    )


# --------------------------------------------------------------------------- #
# Parsing
# --------------------------------------------------------------------------- #

class _Budget:
    """Caps shared by every section of one map."""

    __slots__ = ("sources", "names", "content", "truncated", "notes")

    def __init__(self, sources: int, content: int):
        self.sources = max(int(sources), 0)
        self.names = MAX_NAMES
        self.content = max(int(content), 0)
        self.truncated = False
        self.notes: list[str] = []

    def note(self, message: str) -> None:
        if len(self.notes) < _MAX_NOTES:
            self.notes.append(message)


def _join_root(root: str, source: str) -> str:
    if not root or not source:
        return source
    if source[0] in "/\\" or _SCHEME_RE.match(source) or source[1:2] == ":":
        return source
    return (root if root.endswith("/") else root + "/") + source


def _load(data: Any) -> Mapping:
    if isinstance(data, Mapping):
        return data
    if isinstance(data, (bytes, bytearray, memoryview)):
        if len(data) > MAX_MAP_CHARS:
            raise SourceMapError("source map exceeds size cap")
        text = bytes(data).decode("utf-8", "replace")
    elif isinstance(data, str):
        text = data
    else:
        raise SourceMapError(f"source map must be JSON text or an object, not {type(data).__name__}")
    if len(text) > MAX_MAP_CHARS:
        raise SourceMapError("source map exceeds size cap")
    text = text.lstrip("\ufeff \t\r\n")
    if text.startswith(")]}"):
        # XSSI guard: drop the prefix, and the rest of its line when the JSON
        # does not start right behind it.
        text = text[4:] if text.startswith(")]}'") else text[3:]
        stripped = text.lstrip(" \t")
        if stripped.startswith("{"):
            text = stripped
        else:
            newline = text.find("\n")
            text = text[newline + 1:] if newline >= 0 else ""
    try:
        obj = json.loads(text)
    except RecursionError:
        raise SourceMapError("source map JSON is nested too deeply") from None
    except ValueError as exc:
        raise SourceMapError(f"source map is not valid JSON: {clip(exc, 120)}") from None
    if not isinstance(obj, dict):
        raise SourceMapError("source map JSON must be an object")
    return obj


def _check_version(obj: Mapping, where: str) -> None:
    if "version" not in obj:
        raise SourceMapError(f"{where}version is missing")
    version = obj["version"]
    if isinstance(version, bool) or version not in (3, "3"):
        raise SourceMapError(f"{where}unsupported source map version {clip(version, 40)!r}")


def _opt_str(obj: Mapping, key: str, where: str) -> str:
    value = obj.get(key)
    if value is None:
        return ""
    if not isinstance(value, str):
        raise SourceMapError(f"{where}{key} must be a string")
    return value


def _list(obj: Mapping, key: str, where: str, *, required: bool = False) -> list:
    value = obj.get(key)
    if value is None:
        if required:
            raise SourceMapError(f"{where}{key} is missing")
        return []
    if not isinstance(value, (list, tuple)):
        raise SourceMapError(f"{where}{key} must be an array")
    return list(value)


def _parse_plain(obj: Mapping, budget: _Budget, where: str = "") -> SourceMap:
    _check_version(obj, where)
    file = _opt_str(obj, "file", where)
    source_root = _opt_str(obj, "sourceRoot", where)

    mappings = obj.get("mappings")
    if not isinstance(mappings, str):
        raise SourceMapError(f"{where}mappings must be a string")
    if len(mappings) > MAX_MAPPINGS_CHARS:
        raise SourceMapError(f"{where}mappings exceed size cap")

    raw_sources = _list(obj, "sources", where, required=True)
    declared = len(raw_sources)
    if declared > budget.sources:
        raw_sources = raw_sources[:budget.sources]
        budget.truncated = True
        budget.note(f"{where}sources cut from {declared} to {len(raw_sources)} entries")
    budget.sources -= len(raw_sources)
    sources: list[str] = []
    for index, entry in enumerate(raw_sources):
        if entry is None:
            sources.append("")
        elif isinstance(entry, str):
            sources.append(entry)
        else:
            raise SourceMapError(f"{where}sources[{index}] must be a string or null")

    raw_content = _list(obj, "sourcesContent", where)
    if raw_content and len(raw_content) != declared:
        budget.note(f"{where}sourcesContent has {len(raw_content)} entries for {declared} sources")
    content: list[str | None] = []
    cap_noted = False
    for index in range(len(sources)):
        entry = raw_content[index] if index < len(raw_content) else None
        if entry is None:
            content.append(None)
        elif not isinstance(entry, str):
            raise SourceMapError(f"{where}sourcesContent[{index}] must be a string or null")
        elif len(entry) > budget.content:
            content.append(None)
            if not cap_noted:
                budget.note(f"{where}embedded content cap reached at sourcesContent[{index}]")
                cap_noted = True
            budget.truncated = True
        else:
            budget.content -= len(entry)
            content.append(entry)

    raw_names = _list(obj, "names", where)
    if len(raw_names) > budget.names:
        budget.note(f"{where}names cut from {len(raw_names)} to {budget.names} entries")
        raw_names = raw_names[:budget.names]
        budget.truncated = True
    budget.names -= len(raw_names)
    for index, entry in enumerate(raw_names):
        if not isinstance(entry, str):
            raise SourceMapError(f"{where}names[{index}] must be a string")

    return SourceMap(
        version=3, file=file, source_root=source_root, sources=tuple(sources),
        sources_content=tuple(content), names=tuple(raw_names), mappings=mappings,
    )


def _offset_value(offset: Mapping, key: str, where: str) -> int:
    value = offset.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0x7FFFFFFF:
        raise SourceMapError(f"{where}offset.{key} must be a non-negative integer")
    return value


def _parse_index(obj: Mapping, budget: _Budget) -> SourceMap:
    _check_version(obj, "")
    file = _opt_str(obj, "file", "")
    raw_sections = obj.get("sections")
    if not isinstance(raw_sections, (list, tuple)):
        raise SourceMapError("sections must be an array")
    if len(raw_sections) > MAX_SECTIONS:
        raise SourceMapError("too many sections")
    if obj.get("mappings"):
        budget.note("indexed map also carries top-level mappings; they are ignored")

    parsed: list[tuple[int, int, int, SourceMap]] = []
    for index, raw in enumerate(raw_sections):
        where = f"sections[{index}]."
        if not isinstance(raw, Mapping):
            raise SourceMapError(f"sections[{index}] must be an object")
        offset = raw.get("offset")
        if not isinstance(offset, Mapping):
            raise SourceMapError(f"{where}offset must be an object")
        line = _offset_value(offset, "line", where)
        column = _offset_value(offset, "column", where)
        child = raw.get("map")
        if child is None:
            if isinstance(raw.get("url"), str):
                budget.note(f"sections[{index}] references an external map by url (not fetched)")
                continue
            raise SourceMapError(f"{where}map is missing")
        if not isinstance(child, Mapping):
            raise SourceMapError(f"{where}map must be an object")
        if child.get("sections") is not None:
            raise SourceMapError(f"{where}map must not be an indexed map")
        parsed.append((line, column, index, _parse_plain(child, budget, where + "map.")))

    ordered = sorted(parsed, key=lambda item: item[:3])
    if ordered != parsed:
        budget.note("sections were not ordered by offset and have been sorted")

    sections: list[Section] = []
    sources: list[str] = []
    content: list[str | None] = []
    names: list[str] = []
    for line, column, _index, child in ordered:
        sections.append(Section(line, column, len(sources), len(names), child))
        sources.extend(child.source_paths)
        content.extend(child.sources_content)
        names.extend(child.names)
    return SourceMap(
        version=3, file=file, sources=tuple(sources), sources_content=tuple(content),
        names=tuple(names), sections=tuple(sections),
    )


def parse_sourcemap(
    data: Any,
    *,
    max_sources: int = MAX_SOURCES,
    max_content_chars: int = MAX_CONTENT_CHARS,
) -> SourceMap:
    """Parse a revision 3 source map from JSON text, bytes or a decoded object.

    Handles the ``)]}'`` XSSI prefix, a byte-order mark, ``null`` entries in
    ``sources`` / ``sourcesContent`` and indexed maps (``sections``), which
    are flattened. Raises :class:`SourceMapError` for anything that is not a
    well-formed version 3 map or that exceeds ``MAX_MAP_CHARS``.

    Sources beyond ``max_sources`` are dropped and embedded content beyond
    ``max_content_chars`` (in total) is replaced by ``None``; in both cases
    ``truncated`` is set and ``notes`` explains what happened.
    """
    obj = _load(data)
    budget = _Budget(max_sources, max_content_chars)
    if obj.get("sections") is not None:
        parsed = _parse_index(obj, budget)
    else:
        parsed = _parse_plain(obj, budget)
    if not budget.truncated and not budget.notes:
        return parsed
    return SourceMap(
        version=parsed.version, file=parsed.file, source_root=parsed.source_root,
        sources=parsed.sources, sources_content=parsed.sources_content,
        names=parsed.names, mappings=parsed.mappings, sections=parsed.sections,
        truncated=budget.truncated, notes=tuple(budget.notes),
    )


def _coerce(sm: Any) -> SourceMap:
    return sm if isinstance(sm, SourceMap) else parse_sourcemap(sm)


# --------------------------------------------------------------------------- #
# Base64 VLQ mappings
# --------------------------------------------------------------------------- #

_B64_VALUES = {
    char: value
    for value, char in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")
}


def decode_mappings(mappings: str, *, limit: int = MAX_SEGMENTS) -> list[Segment]:
    """Decode a Base64-VLQ ``mappings`` string into absolute segments.

    Generated columns restart on every line; source index, original line,
    original column and name index are running totals over the whole string,
    as the format defines. A segment has one, four or five fields.

    At most ``limit`` segments are returned; decoding stops there, so a result
    of exactly ``limit`` items may be incomplete. Raises
    :class:`SourceMapError` for characters outside the alphabet, an unfinished
    or oversized VLQ value, a wrong field count, or a position that goes
    negative.
    """
    if not isinstance(mappings, str):
        raise SourceMapError("mappings must be a string")
    if len(mappings) > MAX_MAPPINGS_CHARS:
        raise SourceMapError("mappings exceed size cap")
    limit = max(int(limit), 0)
    out: list[Segment] = []
    if limit == 0:
        return out

    lookup = _B64_VALUES.get
    line = 0
    gen_column = source = orig_line = orig_column = name = 0
    fields: list[int] = []
    value = shift = 0
    # A virtual trailing comma flushes the last segment without a second copy
    # of the emit logic (and without copying the string).
    for pos, char in enumerate(chain(mappings, ",")):
        digit = lookup(char)
        if digit is not None:
            if shift > 30:
                raise SourceMapError(f"VLQ value too large at offset {pos}")
            value |= (digit & 31) << shift
            if digit & 32:
                shift += 5
                continue
            magnitude = value >> 1
            if magnitude > 0x7FFFFFFF:
                raise SourceMapError(f"VLQ value too large at offset {pos}")
            if len(fields) == 5:
                raise SourceMapError(f"segment with more than 5 fields at offset {pos}")
            fields.append(-magnitude if value & 1 else magnitude)
            value = shift = 0
        elif char == "," or char == ";":
            if shift:
                raise SourceMapError(f"unfinished VLQ value at offset {pos}")
            if fields:
                count = len(fields)
                gen_column += fields[0]
                if gen_column < 0:
                    raise SourceMapError(f"negative generated column at offset {pos}")
                if count == 1:
                    out.append(Segment(line, gen_column))
                elif count >= 4:
                    source += fields[1]
                    orig_line += fields[2]
                    orig_column += fields[3]
                    if source < 0 or orig_line < 0 or orig_column < 0:
                        raise SourceMapError(f"negative original position at offset {pos}")
                    if count == 5:
                        name += fields[4]
                        if name < 0:
                            raise SourceMapError(f"negative name index at offset {pos}")
                        out.append(Segment(line, gen_column, source, orig_line, orig_column, name))
                    else:
                        out.append(Segment(line, gen_column, source, orig_line, orig_column))
                else:
                    raise SourceMapError(f"segment with {count} fields at offset {pos}")
                fields.clear()
                if len(out) >= limit:
                    return out
            if char == ";":
                line += 1
                gen_column = 0
        else:
            raise SourceMapError(f"invalid mappings character at offset {pos}")
    return out


def _all_segments(sm: SourceMap, limit: int) -> list[Segment]:
    """Segments of a plain or indexed map, in flattened index space."""
    if not sm.sections:
        return decode_mappings(sm.mappings, limit=limit)
    out: list[Segment] = []
    for section in sm.sections:
        remaining = limit - len(out)
        if remaining <= 0:
            break
        child = section.map
        n_sources, n_names = len(child.sources), len(child.names)
        for seg in decode_mappings(child.mappings, limit=remaining):
            gen_line = seg.gen_line + section.line
            gen_column = seg.gen_column + (section.column if seg.gen_line == 0 else 0)
            # An index past the section's own tables must not alias into the
            # next section's sources, so such segments become unmapped.
            if seg.source is None or seg.source >= n_sources:
                out.append(Segment(gen_line, gen_column))
                continue
            name = seg.name
            if name is not None:
                name = name + section.name_base if name < n_names else None
            out.append(Segment(gen_line, gen_column, seg.source + section.source_base,
                               seg.orig_line, seg.orig_column, name))
    return out


def _line_index(sm: SourceMap) -> dict:
    index = sm._cache.get("lines")
    if index is None:
        by_line: dict[int, list[Segment]] = {}
        for seg in _all_segments(sm, MAX_SEGMENTS):
            by_line.setdefault(seg.gen_line, []).append(seg)
        index = {}
        for line, segs in by_line.items():
            segs.sort(key=lambda s: s.gen_column)
            index[line] = ([s.gen_column for s in segs], segs)
        sm._cache["lines"] = index
    return index


def original_position(sm: Any, line: int, column: int) -> OriginalPosition | None:
    """Map a generated position (zero-based line and column) to its origin.

    Picks the segment on ``line`` with the greatest generated column not after
    ``column``. Returns ``None`` when the line has no such segment, when that
    segment is unmapped, or when it points at a source index the map does not
    have. Only the first ``MAX_SEGMENTS`` segments of a map are indexed.
    Raises :class:`SourceMapError` if the mappings cannot be decoded.
    """
    sm = _coerce(sm)
    if isinstance(line, bool) or isinstance(column, bool) \
            or not isinstance(line, int) or not isinstance(column, int):
        raise TypeError("line and column must be integers")
    if line < 0 or column < 0:
        return None
    entry = _line_index(sm).get(line)
    if entry is None:
        return None
    columns, segments = entry
    at = bisect_right(columns, column) - 1
    if at < 0:
        return None
    seg = segments[at]
    if seg.source is None or seg.source >= len(sm.sources):
        return None
    name = sm.names[seg.name] if seg.name is not None and seg.name < len(sm.names) else None
    return OriginalPosition(
        source=sm.source_paths[seg.source], source_index=seg.source,
        line=seg.orig_line or 0, column=seg.orig_column or 0, name=name,
        generated_line=seg.gen_line, generated_column=seg.gen_column,
    )


# --------------------------------------------------------------------------- #
# Safe source tree
# --------------------------------------------------------------------------- #

# Control, format (bidi overrides, zero-width), surrogate, private-use and
# unassigned code points, plus line/paragraph separators.
_DROP_CATEGORIES = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
_UNSAFE_TRANSLATION = str.maketrans({c: "_" for c in '<>:"|?*%'})
_ASCII_CONTROL_DELETE = {code: None for code in list(range(32)) + [127]}
_WINDOWS_RESERVED = frozenset(
    ["con", "prn", "aux", "nul", "conin$", "conout$"]
    + [f"com{i}" for i in range(10)]
    + [f"lpt{i}" for i in range(10)]
)


def sanitize_source_path(path: Any) -> str:
    """Turn a source name from a map into a safe, relative, POSIX-style path.

    The result never starts with a separator, never contains ``.`` or ``..``
    components, backslashes, colons, drive letters, NUL or control characters,
    and is safe to join under a root on POSIX and Windows. URL schemes
    (``webpack://``, ``ng://``, ``file://`` and so on) are stripped, percent
    escapes are decoded once and any remaining ``%`` is neutralised,
    compatibility characters (full-width dots and slashes) are normalised
    before the checks, Windows device names are prefixed, and length and depth
    are capped. An empty result becomes ``"unnamed"``.
    """
    text = _as_text(path, MAX_PATH_CHARS)
    if "%" in text:
        text = unquote(text)
    if text.isascii():
        text = text.translate(_ASCII_CONTROL_DELETE)
    else:
        text = unicodedata.normalize("NFKC", text)[:MAX_PATH_CHARS]
        text = "".join(c for c in text if unicodedata.category(c) not in _DROP_CATEGORIES)
    text = text.replace("\\", "/")
    for _ in range(3):
        match = _SCHEME_RE.match(text)
        if match is None:
            break
        text = text[match.end():]

    raw_parts = [c for c in text.split("/") if c]
    if raw_parts:
        first = raw_parts[0].strip()
        if len(first) >= 2 and first[1] == ":" and first[0].isascii() and first[0].isalpha():
            raw_parts[0] = first[2:]   # drive letter, also the drive-relative "C:name" form

    # Walk from the file name upwards so a hostile path with thousands of
    # components costs no more than the few that are kept.
    kept: list[str] = []
    for raw in reversed(raw_parts):
        comp = raw.translate(_UNSAFE_TRANSLATION).strip().rstrip(". ")
        comp = comp[:_MAX_COMPONENT_CHARS].rstrip(". ")
        if not comp:
            continue                   # ".", "..", "..." and blank components
        if comp.split(".", 1)[0].strip().casefold() in _WINDOWS_RESERVED:
            comp = "_" + comp
        kept.append(comp)
        if len(kept) == _MAX_DEPTH:
            break
    parts = kept[::-1]
    while len(parts) > 1 and sum(len(p) + 1 for p in parts) - 1 > _MAX_TREE_PATH_CHARS:
        parts.pop(0)
    if parts and parts[0].startswith("~"):
        parts[0] = "_" + parts[0]      # no home-directory expansion by a later consumer
    return "/".join(parts) or "unnamed"


def _with_suffix(path: str, number: int) -> str:
    head, sep, leaf = path.rpartition("/")
    stem, dot, ext = leaf.rpartition(".")
    if not dot or not stem:
        return f"{head}{sep}{leaf}~{number}"
    return f"{head}{sep}{stem}~{number}.{ext}"


def safe_source_tree(sm: Any) -> dict[str, str]:
    """Map sanitised relative paths to embedded source content.

    Only sources that carry ``sourcesContent`` appear. Paths come from
    :func:`sanitize_source_path`; names that collide (also when they differ
    only by case, or when one is a directory prefix of another) get a ``~N``
    suffix so every entry can be written on a case-insensitive filesystem.
    Order follows the map. Nothing is written by this function.
    """
    sm = _coerce(sm)
    tree: dict[str, str] = {}
    files: set[str] = set()
    dirs: set[str] = set()
    counters: dict[str, int] = {}

    def taken(candidate: str) -> bool:
        key = candidate.casefold()
        return key in files or key in dirs

    def under_file(candidate: str) -> bool:
        segs = candidate.casefold().split("/")
        return any("/".join(segs[:n]) in files for n in range(1, len(segs)))

    paths = sm.source_paths
    for index, content in enumerate(sm.sources_content[:len(paths)]):
        if content is None:
            continue
        base = sanitize_source_path(paths[index])
        if under_file(base):
            base = base.replace("/", "_")
        candidate = base
        key = base.casefold()
        while taken(candidate):
            number = counters.get(key, 1) + 1
            counters[key] = number
            candidate = _with_suffix(base, number)
        folded = candidate.casefold().split("/")
        files.add("/".join(folded))
        for n in range(1, len(folded)):
            dirs.add("/".join(folded[:n]))
        tree[candidate] = content
    return tree


# --------------------------------------------------------------------------- #
# Review signals
# --------------------------------------------------------------------------- #

_SCHEME_PREFIX_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]{1,31}:/{0,3}")
_PACKAGE_RE = re.compile(r"node_modules/((?:@[a-z0-9._~\-]{1,64}/)?[a-z0-9._~\-]{1,80})(?:/|$)")
_INTERNAL_PACKAGE_RE = re.compile(
    r"(?:^|[@/._\-])(?:internal|private|corp|intranet|proprietary|confidential)(?:$|[/._\-])"
)

# Account directory of an absolute build path. Every alternative is anchored
# (start of path, or a drive letter) so that a project folder such as
# "src/home/components/" is not mistaken for a home directory.
_USER_RE = re.compile(
    r"(?:"
    r"^(?:file:/{0,3})?/(?:mnt/[a-z]/)?"
    r"|^[a-z][a-z0-9+.\-]{1,31}://[^/]{0,80}//"
    r"|^(?:[a-z][a-z0-9+.\-]{1,31}:/{0,3})?(?:\./)?(?:\.\./){1,16}"
    r"|(?:^|/)[a-z]:/"
    r")"
    r"(?:users|home)/([^/]{1,128})(?=/)",
    re.IGNORECASE,
)
_ABSOLUTE_ROOT_RE = re.compile(
    r"(?:file:/{0,3})?/(?:home|users|root|var|opt|usr|tmp|builds?|workspace|srv|mnt|runner|github"
    r"|__w|codebuild|bitbucket|vercel|buildkite|jenkins|drone|private|volumes|app|data)/"
    r"|[a-z][a-z0-9+.\-]{1,31}://[^/]{0,80}//",
    re.IGNORECASE,
)
_DRIVE_RE = re.compile(r"(?:^|/)[a-z]:/", re.IGNORECASE)
_USERINFO_RE = re.compile(r"://[^/@\s]{1,128}@")
_CI_ACCOUNTS = frozenset({
    "runner", "runneradmin", "vsts", "circleci", "jenkins", "travis", "gitlab-runner", "buildkite",
    "buildkite-agent", "node", "app", "build", "builder", "ubuntu", "ec2-user", "teamcity",
    "bamboo", "appveyor", "codebuild", "containeradministrator", "vercel", "public", "shared",
})

_ENV_RE = re.compile(r"\.env(?:\.[a-z0-9_\-]{1,32}){0,3}")
_CREDENTIAL_NAMES = frozenset({
    ".npmrc", ".netrc", ".htpasswd", ".pgpass", ".git-credentials", "id_rsa", "id_dsa",
    "id_ecdsa", "id_ed25519", "credentials", "credentials.json", "credentials.yml",
    "secrets.json", "secrets.yml", "secrets.yaml", "secret.json", "secrets.js", "secrets.ts",
    "service-account.json", "serviceaccount.json", "serviceaccountkey.json",
})
_CREDENTIAL_EXTS = frozenset({"pem", "p12", "pfx", "jks", "keystore", "key"})
_CONFIG_NAMES = frozenset({
    "package.json", "dockerfile", "docker-compose.yml", "docker-compose.yaml", "serverless.yml",
    "serverless.yaml", "firebase.json", ".firebaserc", "jenkinsfile", ".gitlab-ci.yml",
    ".travis.yml", "ormconfig.json", "nginx.conf", "web.config", "vercel.json", "now.json",
    "netlify.toml", "makefile", ".babelrc",
})
_CONFIG_EXTS = frozenset({"ini", "toml", "conf", "cfg", "properties", "yml", "yaml"})
_CONFIG_FILE_RE = re.compile(
    r"(?:config|configuration|settings|environments?|env)(?:[._\-][a-z0-9._\-]{1,40})?"
    r"\.(?:[cm]?[jt]sx?|json)"
    r"|[a-z0-9_\-]{1,40}\.config\.[cm]?[jt]s"
    r"|appsettings(?:\.[a-z0-9]{1,20})?\.json"
    r"|tsconfig(?:\.[a-z0-9]{1,20})?\.json"
)
_CONFIG_DIRS = frozenset({"config", "configs", "configuration", "settings", "environments"})
_SERVER_EXTS = frozenset({
    "py", "php", "rb", "go", "java", "cs", "sql", "sh", "bash", "ps1", "pl", "rs", "kt", "ex",
    "exs", "scala", "erb", "jsp", "aspx", "cshtml", "prisma", "tf",
})
_SERVER_DIRS = frozenset({
    "server", "backend", "controller", "controllers", "migration", "migrations", "prisma",
    "lambda", "lambdas", "cloud-functions", "cloudfunctions", "serverless", "resolvers", "cron",
    "cronjobs",
})
_SERVER_DIR_PAIRS = ("/pages/api/", "/app/api/")
_SERVER_FILE_RE = re.compile(r"server\.[cm]?[jt]s|schema\.(?:graphql|gql|prisma)|knexfile\.[cm]?[jt]s")
_TEST_DIRS = frozenset({
    "__tests__", "__mocks__", "__fixtures__", "__snapshots__", "fixture", "fixtures", "mock",
    "mocks", "test", "tests", "spec", "specs", "e2e", "cypress", "playwright", "stub", "stubs",
    "testdata", "test-data", "test-utils", ".storybook", "stories",
})
_TEST_MARKERS = (".test.", ".spec.", ".stories.", ".mock.", ".e2e.", ".fixture.")
_INTERNAL_DIRS = frozenset({
    "admin", "superadmin", "internal", "backoffice", "back-office", "debug", "staff", "private",
    "devtools", "dev-tools",
})

# category -> (severity, confidence, title template)
_CATEGORIES = {
    "env-file": ("medium", 0.7, "{n} environment file path(s) listed in source map"),
    "credential-file": ("medium", 0.6, "{n} key or credential file path(s) listed in source map"),
    "config": ("low", 0.5, "{n} configuration file path(s) listed in source map"),
    "server-side": ("low", 0.5, "{n} server-side looking path(s) listed in source map"),
    "internal-area": ("info", 0.4, "{n} admin or internal area path(s) listed in source map"),
    "test-fixture": ("info", 0.6, "{n} test or fixture path(s) listed in source map"),
}


def _slashed(path: str) -> str:
    return path[:MAX_PATH_CHARS].replace("\\", "/")


def _mask_account(match: re.Match) -> str:
    whole, name = match.group(0), match.group(1)
    return whole[:len(whole) - len(name)] + redact(name)


def _find_account(slashed: str) -> str | None:
    """Account directory name of an absolute build path, if there is one."""
    lowered = slashed.lower()
    if "users/" not in lowered and "home/" not in lowered:
        return None                    # cheap guard before the pattern runs
    match = _USER_RE.search(slashed)
    return match.group(1) if match else None


def _is_absolute(slashed: str) -> bool:
    if _ABSOLUTE_ROOT_RE.match(slashed):
        return True
    return ":/" in slashed and _DRIVE_RE.search(slashed) is not None


def _display_path(path: str) -> str:
    """Bounded path for evidence, with account names and URL credentials masked."""
    shown = _slashed(path)
    if _find_account(shown) is not None:
        shown = _USER_RE.sub(_mask_account, shown, count=4)
    if "@" in shown:
        shown = _USERINFO_RE.sub("://[redacted]@", shown)
    return clip(shown, 160)


def _display_root(path: str) -> str:
    """Like :func:`_display_path` for ``file`` / ``sourceRoot``, where the
    account directory may be the last component (".../home/name")."""
    if not path:
        return ""
    return _display_path(_slashed(path).rstrip("/") + "/").rstrip("/")


def _classify_path(path: str) -> str:
    """Lower-case path without scheme, loader prefix, query or fragment."""
    p = _slashed(path)
    bang = p.rfind("!")
    if bang >= 0:
        p = p[bang + 1:]
    match = _SCHEME_PREFIX_RE.match(p)
    if match:
        p = p[match.end():]
    for sep in "?#":
        cut = p.find(sep)
        if cut >= 0:
            p = p[:cut]
    return p.lower()


def _categories(p: str) -> list[str]:
    """Review categories for a normalised path.

    Directory names are compared as a set and file-name patterns only ever see
    the last component, so the cost is linear in the path length.
    """
    slash = p.rfind("/")
    base = p[slash + 1:][:255]
    dirs = "/" + p[:slash + 1]
    names = set(dirs.split("/"))
    stem, dot, ext = base.rpartition(".")
    if not dot or not stem:
        ext = ""
    found = []
    if _ENV_RE.fullmatch(base):
        found.append("env-file")
    if base in _CREDENTIAL_NAMES or ext in _CREDENTIAL_EXTS:
        found.append("credential-file")
    if base in _CONFIG_NAMES or ext in _CONFIG_EXTS or not names.isdisjoint(_CONFIG_DIRS) \
            or _CONFIG_FILE_RE.fullmatch(base):
        found.append("config")
    if ext in _SERVER_EXTS or ".server." in base or not names.isdisjoint(_SERVER_DIRS) \
            or any(pair in dirs for pair in _SERVER_DIR_PAIRS) or _SERVER_FILE_RE.fullmatch(base):
        found.append("server-side")
    if not names.isdisjoint(_INTERNAL_DIRS):
        found.append("internal-area")
    if not names.isdisjoint(_TEST_DIRS) or any(marker in base for marker in _TEST_MARKERS):
        found.append("test-fixture")
    return found


def _examples(paths: list[str]) -> list[str]:
    return [_display_path(p) for p in paths[:_MAX_EXAMPLES]]


def _evidence(paths: list[str]) -> str:
    return "; ".join(_display_path(p) for p in paths[:5])


def analyze_sourcemap(sm: Any, *, source: str = "") -> list[Signal]:
    """Review signals for a parsed map. ``source`` labels where the map came from.

    Signals (all prefixed ``sourcemap.``): ``sources-exposed``,
    ``interesting.<category>`` (env-file, credential-file, config,
    server-side, internal-area, test-fixture), ``node-modules-ratio``,
    ``scoped-packages``, ``internal-package-names``, ``build-path-accounts``,
    ``absolute-build-paths``, ``recovered-size`` and ``truncated``.

    Classification looks at path names only. Account names found in absolute
    build paths are redacted everywhere a path is quoted.
    """
    sm = _coerce(sm)
    location = clip(_USERINFO_RE.sub("://[redacted]@", _as_text(source, MAX_REF_CHARS)), 200)
    paths = list(sm.source_paths[:MAX_SOURCES])
    content = sm.sources_content
    total = len(paths)
    signals: list[Signal] = []

    def emit(kind: str, title: str, severity: str, confidence: float, evidence: str, detail: dict) -> None:
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"sourcemap.{kind}", title=title, severity=severity,
            confidence=confidence, evidence=evidence, location=location, detail=detail,
            references=_REFERENCES,
        ))

    if sm.truncated:
        emit("truncated", "Source map exceeded parsing caps; analysis is partial", "info", 0.9,
             "; ".join(sm.notes[:3]), {"notes": [clip(n, 200) for n in sm.notes[:_MAX_EXAMPLES]]})
    if total == 0:
        return sort_signals(signals)

    third_party = 0
    first_party: list[str] = []
    first_party_with_content = 0
    with_content = 0
    content_chars = 0
    first_party_chars = 0
    largest = (-1, "")
    by_category: dict[str, list[str]] = {name: [] for name in _CATEGORIES}
    category_content: dict[str, int] = {name: 0 for name in _CATEGORIES}
    packages: set[str] = set()
    account_paths: list[str] = []
    accounts: set[str] = set()
    absolute_paths: list[str] = []

    for index, path in enumerate(paths):
        body = content[index] if index < len(content) else None
        has_content = body is not None
        if has_content:
            with_content += 1
            content_chars += len(body)
            if len(body) > largest[0]:
                largest = (len(body), path)

        normalised = _classify_path(path)
        cut = normalised.rfind("node_modules/")
        if cut >= 0:
            third_party += 1
            match = _PACKAGE_RE.match(normalised, cut)
            if match and len(packages) < 5000:
                packages.add(match.group(1))
        else:
            first_party.append(path)
            if has_content:
                first_party_with_content += 1
                first_party_chars += len(body)
            for category in _categories(normalised):
                by_category[category].append(path)
                if has_content:
                    category_content[category] += 1

        slashed = _slashed(path)
        account = _find_account(slashed)
        if account is not None:
            account_paths.append(path)
            accounts.add(account.lower())
        if account is not None or _is_absolute(slashed):
            absolute_paths.append(path)

    for extra in (sm.file, sm.source_root):
        if extra:
            # Trailing slash so a root given as ".../home/name" is seen, and masked, too.
            slashed = _slashed(extra).rstrip("/") + "/"
            account = _find_account(slashed)
            if account is not None:
                account_paths.append(slashed)
                accounts.add(account.lower())

    emit(
        "sources-exposed",
        f"Source map lists {total} original source(s), {with_content} with embedded content",
        "low" if first_party_with_content else "info", 0.9,
        _evidence(first_party or paths),
        {
            "sources": total,
            "with_content": with_content,
            "first_party": len(first_party),
            "first_party_with_content": first_party_with_content,
            "indexed": sm.is_indexed,
            "sections": len(sm.sections),
            "file": _display_root(sm.file),
        },
    )

    for category, (severity, confidence, template) in _CATEGORIES.items():
        hits = by_category[category]
        if hits:
            emit(f"interesting.{category}", template.format(n=len(hits)), severity, confidence,
                 _evidence(hits),
                 {"count": len(hits), "with_content": category_content[category],
                  "examples": _examples(hits)})

    ratio = third_party / total
    emit(
        "node-modules-ratio",
        f"{third_party} of {total} source(s) ({ratio:.0%}) are under node_modules",
        "info", 0.9, "",
        {"third_party": third_party, "first_party": len(first_party), "ratio": round(ratio, 4),
         "packages": len(packages)},
    )

    scoped = sorted(p for p in packages if p.startswith("@"))
    if scoped:
        emit("scoped-packages",
             f"{len(scoped)} scoped npm package name(s) observed in source paths", "info", 0.6,
             ", ".join(scoped[:8]),
             {"count": len(scoped), "packages": [clip(p, 150) for p in scoped[:50]]})
    internal = sorted(p for p in packages if _INTERNAL_PACKAGE_RE.search(p))
    if internal:
        emit("internal-package-names",
             f"{len(internal)} package name(s) carry internal-looking markers", "low", 0.4,
             ", ".join(internal[:8]),
             {"count": len(internal), "packages": [clip(p, 150) for p in internal[:50]]})

    if account_paths:
        personal = len(accounts - _CI_ACCOUNTS)
        emit(
            "build-path-accounts",
            f"Absolute build paths expose {len(accounts)} account name(s) "
            f"in {len(account_paths)} path(s)",
            "low" if personal else "info", 0.7,
            _evidence(account_paths),
            {"paths": len(account_paths), "accounts": len(accounts),
             "ci_like_accounts": len(accounts) - personal, "examples": _examples(account_paths)},
        )
    if absolute_paths:
        emit("absolute-build-paths",
             f"{len(absolute_paths)} absolute build-machine path(s) listed in source map",
             "info", 0.6, _evidence(absolute_paths),
             {"count": len(absolute_paths), "examples": _examples(absolute_paths)})

    if with_content:
        emit(
            "recovered-size",
            f"Embedded source content totals {content_chars} character(s) in {with_content} file(s)",
            "info", 0.9, "",
            {"chars": content_chars, "files": with_content, "first_party_chars": first_party_chars,
             "largest": {"path": _display_path(largest[1]), "chars": largest[0]}},
        )

    return sort_signals(signals)
