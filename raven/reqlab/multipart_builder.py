"""Offline ``multipart/form-data`` workbench for the Repeater/Decoder panels.

Signals are review priorities, never verdicts: this module emits no signals at
all. It is a pure text/data transform, like :mod:`raven.reqlab.encoders` and
:mod:`raven.reqlab.http_raw` — a bench where a researcher assembles a
``multipart/form-data`` body from parts they supply and takes a captured body
back apart. Nothing is ever sent, resolved, read from disk or written.

What it does

* :func:`build` turns a list of parts the researcher supplies — each a field
  name, a text value, an optional filename and an optional content type — into a
  well-formed ``multipart/form-data`` body (as text, CRLF line endings) together
  with the matching ``Content-Type`` header value carrying the boundary. A
  "file" part's content is simply the text the researcher passes in: no real
  file is opened. The boundary is random (``secrets``) by default and can be
  fixed with the ``boundary`` argument so a test is deterministic.
* :func:`parse` takes a captured body plus its boundary — given directly, read
  from a full ``Content-Type`` header, or, failing both, sniffed from the body's
  leading delimiter — and splits it back into parts (name, filename, content
  type, value).

Limits, by design

* Pure standard library (``hashlib``, ``re``, ``secrets``, ``string``) plus the
  ``raven`` package. No sockets, no filesystem, no subprocess, no ``eval`` or
  ``exec``, no ``pickle``.
* **Defensive: neither function raises on bad input.** Malformed or oversized
  input is coerced to what can be handled and the reason is recorded as a
  ``kind: message`` note (kinds come from :data:`NOTE_KINDS`); a result object is
  always returned.
* Everything is bounded: :data:`MAX_PARTS` parts, :data:`MAX_FIELD_CHARS` /
  :data:`MAX_FILENAME_CHARS` / :data:`MAX_CONTENT_TYPE_CHARS` per field,
  :data:`MAX_VALUE_CHARS` per value and :data:`MAX_BODY_CHARS` of body text.
  Anything past a cap is dropped or clipped and a note records it.
* This bench formats the researcher's OWN captured values; it redacts nothing by
  itself. It never writes a value, filename or secret into a note, so the notes
  stay safe to log even though the body does not.
* A double quote in a name or filename is written ``%22`` on build (browser
  behaviour) and left as written on parse; control characters are removed and
  noted. A round trip is therefore exact for names and filenames that hold no
  double quote and no control character.
"""
from __future__ import annotations

import re
import secrets
import string
from dataclasses import dataclass
from typing import Any, Mapping, Optional, Sequence, Union

from raven.analyzers.base import MAX_INPUT_CHARS, bound

__all__ = [
    "MAX_PARTS",
    "MAX_FIELD_CHARS",
    "MAX_FILENAME_CHARS",
    "MAX_CONTENT_TYPE_CHARS",
    "MAX_VALUE_CHARS",
    "MAX_BODY_CHARS",
    "BOUNDARY_PREFIX",
    "NOTE_KINDS",
    "MultipartPart",
    "BuildResult",
    "ParseResult",
    "build",
    "parse",
]

Text = Union[str, bytes, bytearray]

MAX_PARTS = 1000                     # parts accepted per build / returned per parse
MAX_FIELD_CHARS = 4096               # characters kept in a field name
MAX_FILENAME_CHARS = 4096            # characters kept in a filename
MAX_CONTENT_TYPE_CHARS = 1024        # characters kept in a part content type
MAX_VALUE_CHARS = 1_048_576          # characters kept in one part value
MAX_BODY_CHARS = MAX_INPUT_CHARS     # characters of body text accepted / produced

BOUNDARY_PREFIX = "----RavenMultipartBoundary"
_BOUNDARY_RANDOM_CHARS = 24
_MAX_BOUNDARY_ATTEMPTS = 64
_MAX_PART_HEADERS = 32
_MAX_PART_HEADER_LINE = 8192
_MAX_PARAM_CHARS = 4096
_MAX_PARAMS = 32
_MAX_NOTES = 64

# Every machine id that can start a note ("kind: message").
NOTE_KINDS = frozenset({
    # build
    "input-ignored", "input-truncated", "part-ignored",
    "name-sanitised", "filename-sanitised", "content-type-sanitised",
    "value-decoded", "field-truncated", "value-truncated",
    "boundary-generated", "boundary-invalid", "boundary-collision",
    # parse
    "no-boundary", "boundary-not-found", "body-truncated",
    "preamble-ignored", "closing-delimiter-missing", "trailing-data",
    "part-without-name", "part-without-disposition", "part-header-oversize",
    "bare-lf",
})

# RFC 2046 boundary: 1-70 characters from a restricted set, no trailing space.
_BOUNDARY_RE = re.compile(r"[0-9A-Za-z'()+_,\-./:=? ]{0,69}[0-9A-Za-z'()+_,\-./:=?]")
# A boundary that is a bare token needs no quoting in the Content-Type header.
_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_CTL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")      # control chars incl. CR/LF, excl. TAB
_BOUNDARY_CHARS = string.ascii_letters + string.digits


# --------------------------------------------------------------------------- notes

class _Notes:
    """Ordered, de-duplicated and bounded list of ``kind: message`` strings.

    A value, filename or secret is never passed in here — only structural facts.
    """

    def __init__(self) -> None:
        self.items: list[str] = []
        self._seen: set[str] = set()

    def add(self, kind: str, message: str) -> None:
        text = f"{kind}: {message}"
        if text in self._seen or len(self.items) >= _MAX_NOTES:
            return
        self._seen.add(text)
        self.items.append(text)

    def result(self) -> tuple[str, ...]:
        return tuple(self.items)


# --------------------------------------------------------------------------- data shapes

@dataclass(frozen=True)
class MultipartPart:
    """One part of a ``multipart/form-data`` body, used for both build and parse.

    ``value`` is text (a "file" part carries the text the researcher supplied,
    never bytes read from disk). ``filename`` is ``None`` when the part has none.
    """

    name: str = ""
    value: str = ""
    filename: Optional[str] = None
    content_type: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "value": self.value,
            "filename": self.filename,
            "content_type": self.content_type,
        }


@dataclass(frozen=True)
class BuildResult:
    """Result of :func:`build`: the assembled body and its Content-Type value."""

    body: str
    content_type: str
    boundary: str
    parts: tuple = ()               # tuple[MultipartPart] actually written
    notes: tuple = ()               # tuple[str]: "kind: message"

    def to_dict(self) -> dict:
        return {
            "body": self.body,
            "content_type": self.content_type,
            "boundary": self.boundary,
            "parts": [p.to_dict() for p in self.parts],
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class ParseResult:
    """Result of :func:`parse`: the parts recovered from a captured body."""

    boundary: str
    parts: tuple = ()               # tuple[MultipartPart]
    closed: bool = False            # the closing ``--boundary--`` delimiter was present
    notes: tuple = ()               # tuple[str]: "kind: message"

    def to_dict(self) -> dict:
        return {
            "boundary": self.boundary,
            "parts": [p.to_dict() for p in self.parts],
            "closed": self.closed,
            "notes": list(self.notes),
        }


# --------------------------------------------------------------------------- shared helpers

def _as_text(value: Any) -> str:
    """Lenient text view of any input; bytes are decoded UTF-8 with replacement."""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode("utf-8", "replace")
    return str(value)


def _as_bytes(value: Any) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    return str(value).encode("utf-8", "surrogatepass")


def _utf8_or_latin1(text: str) -> str:
    """A header value decoded as ISO-8859-1; show it as UTF-8 when that is valid."""
    if text.isascii():
        return text
    try:
        return text.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return text


def _strip_ctl(text: str) -> tuple[str, bool]:
    """Remove CR, LF, NUL and other control characters; report whether any went."""
    cleaned = _CTL_RE.sub("", text)
    return cleaned, cleaned != text


# --------------------------------------------------------------------------- build

def _coerce_part(item: Any) -> Optional[tuple[Any, Any, Any, Any]]:
    """Pull (name, value, filename, content_type) out of any supported shape.

    Returns ``None`` when the item is not a recognisable part.
    """
    if isinstance(item, MultipartPart):
        return item.name, item.value, item.filename, item.content_type
    if isinstance(item, Mapping):
        name = item.get("name")
        value = item.get("value")
        filename = item.get("filename")
        content_type = item.get("content_type", item.get("content-type", ""))
        return name, value, filename, content_type
    if isinstance(item, (str, bytes, bytearray)):
        return None
    if isinstance(item, Sequence):
        row = list(item)
        if not 1 <= len(row) <= 4:
            return None
        name = row[0]
        value = row[1] if len(row) > 1 else ""
        filename = row[2] if len(row) > 2 else None
        content_type = row[3] if len(row) > 3 else ""
        return name, value, filename, content_type
    return None


def _clean_field(raw: Any, limit: int, kind: str, index: int, notes: _Notes) -> str:
    text = _as_text(raw)
    cleaned, stripped = _strip_ctl(text)
    if stripped:
        notes.add(f"{kind}-sanitised", f"part {index}: control characters removed from the {kind.split('-')[0]}")
    if len(cleaned) > limit:
        cleaned = cleaned[:limit]
        notes.add("field-truncated", f"part {index}: a field was clipped to {limit} characters")
    return cleaned


def _normalise_parts(parts: Any, notes: _Notes) -> list[MultipartPart]:
    if isinstance(parts, (str, bytes, bytearray, Mapping)):
        notes.add("input-ignored", "parts must be a sequence of parts; nothing was built")
        return []
    try:
        items = list(parts)
    except TypeError:
        notes.add("input-ignored", "parts must be a sequence of parts; nothing was built")
        return []
    if len(items) > MAX_PARTS:
        notes.add("input-truncated", f"{len(items)} parts supplied; only the first {MAX_PARTS} were kept")
        items = items[:MAX_PARTS]

    out: list[MultipartPart] = []
    for position, item in enumerate(items, start=1):
        fields = _coerce_part(item)
        if fields is None:
            notes.add("part-ignored", f"part {position}: not a MultipartPart, mapping or (name, value, ...) row")
            continue
        raw_name, raw_value, raw_filename, raw_content_type = fields
        name = _clean_field(raw_name, MAX_FIELD_CHARS, "name", position, notes)

        if raw_filename is None:
            filename: Optional[str] = None
        else:
            filename = _clean_field(raw_filename, MAX_FILENAME_CHARS, "filename", position, notes)

        content_type = _clean_field(raw_content_type or "", MAX_CONTENT_TYPE_CHARS, "content-type", position, notes)

        if isinstance(raw_value, (bytes, bytearray, memoryview)):
            notes.add("value-decoded", f"part {position}: a bytes value was decoded as UTF-8 for text output")
        value = _as_text(raw_value if raw_value is not None else "")
        if len(value) > MAX_VALUE_CHARS:
            value = value[:MAX_VALUE_CHARS]
            notes.add("value-truncated", f"part {position}: value clipped to {MAX_VALUE_CHARS} characters")
        out.append(MultipartPart(name=name, value=value, filename=filename, content_type=content_type))
    return out


def _part_head(part: MultipartPart) -> str:
    head = f'Content-Disposition: form-data; name="{part.name.replace(chr(34), "%22")}"'
    if part.filename is not None:
        head += f'; filename="{part.filename.replace(chr(34), "%22")}"'
    if part.content_type:
        head += f"\r\nContent-Type: {part.content_type}"
    return head


def _collides(boundary: str, blob: str) -> bool:
    return ("--" + boundary) in blob


def _make_boundary(blob: str, notes: _Notes) -> str:
    for _ in range(_MAX_BOUNDARY_ATTEMPTS):
        candidate = BOUNDARY_PREFIX + "".join(secrets.choice(_BOUNDARY_CHARS) for _ in range(_BOUNDARY_RANDOM_CHARS))
        if not _collides(candidate, blob):
            return candidate
    # Pathological: the content imitates every attempt. Use a longer one and note the risk.
    candidate = BOUNDARY_PREFIX + "".join(secrets.choice(_BOUNDARY_CHARS) for _ in range(_BOUNDARY_RANDOM_CHARS * 2))
    if _collides(candidate, blob):
        notes.add("boundary-collision", "a free boundary could not be derived; the body may be ambiguous")
    return candidate


def build(parts: Any, *, boundary: Optional[str] = None) -> BuildResult:
    """Assemble a ``multipart/form-data`` body from ``parts``.

    ``parts`` is a sequence whose items are :class:`MultipartPart` objects,
    mappings with ``name`` / ``value`` / ``filename`` / ``content_type`` keys, or
    ``(name, value[, filename[, content_type]])`` rows. A missing ``boundary`` is
    generated with ``secrets`` and guaranteed (where possible) not to occur in
    the body; pass one to make the output deterministic. The result's ``body`` is
    text with CRLF line endings and ``content_type`` is the matching header value
    (``multipart/form-data; boundary=...``). Never raises: unusable input is
    skipped or clipped and recorded in ``notes``.
    """
    notes = _Notes()
    clean_parts = _normalise_parts(parts, notes)

    heads = [_part_head(p) for p in clean_parts]
    blob = "\x00".join(heads) + "\x00" + "\x00".join(p.value for p in clean_parts)

    if boundary is None:
        chosen = _make_boundary(blob, notes)
    elif not isinstance(boundary, str) or not _BOUNDARY_RE.fullmatch(boundary):
        notes.add("boundary-invalid", "the supplied boundary is not a valid RFC 2046 boundary; a generated one was used")
        chosen = _make_boundary(blob, notes)
    else:
        chosen = boundary
        if _collides(chosen, blob):
            notes.add("boundary-collision", "the supplied boundary occurs inside a part; the body may be ambiguous")

    pieces: list[str] = []
    for head, part in zip(heads, clean_parts):
        pieces.append(f"--{chosen}\r\n{head}\r\n\r\n{part.value}\r\n")
    pieces.append(f"--{chosen}--\r\n")
    body = "".join(pieces)

    if _TOKEN_RE.fullmatch(chosen):
        content_type = f"multipart/form-data; boundary={chosen}"
    else:
        content_type = f'multipart/form-data; boundary="{chosen}"'

    return BuildResult(
        body=body,
        content_type=content_type,
        boundary=chosen,
        parts=tuple(clean_parts),
        notes=notes.result(),
    )


# --------------------------------------------------------------------------- parse

def _boundary_from_content_type(value: str) -> str:
    """Read the ``boundary`` parameter out of a Content-Type header value."""
    text = bound(value or "", _MAX_PARAM_CHARS)
    rest = text
    count = 0
    while ";" in rest and count < _MAX_PARAMS:
        count += 1
        _, _, rest = rest.partition(";")
        key, sep, raw = rest.partition("=")
        if not sep:
            continue
        if key.strip(" \t").lower() != "boundary":
            # Skip over this parameter's value, honouring a quoted string.
            continue
        candidate = raw.strip(" \t")
        if candidate.startswith('"'):
            candidate = candidate[1:]
            end = candidate.find('"')
            if end >= 0:
                candidate = candidate[:end]
        else:
            candidate = candidate.split(";")[0].strip(" \t")
        return candidate
    return ""


def _sniff_boundary(data: bytes) -> str:
    """Best-effort: read the boundary from the body's first ``--...`` line."""
    newline = data.find(b"\n", 0, 4096)
    first = data[:newline if newline >= 0 else 4096]
    if first.endswith(b"\r"):
        first = first[:-1]
    if first.startswith(b"--") and not first.endswith(b"--"):
        candidate = first[2:].decode("latin-1").rstrip(" \t")
        if candidate and _BOUNDARY_RE.fullmatch(candidate):
            return candidate
    return ""


def _parse_params(text: str) -> tuple[str, dict]:
    """Split ``value; a=b; c="d"`` into the leading value and lower-cased parameters."""
    first, _, rest = text.partition(";")
    params: dict = {}
    pos = 0
    size = len(rest)
    count = 0
    while pos < size and count < _MAX_PARAMS:
        while pos < size and rest[pos] in " \t;":
            pos += 1
        if pos >= size:
            break
        count += 1
        equals = rest.find("=", pos)
        semicolon = rest.find(";", pos)
        if equals < 0 or (0 <= semicolon < equals):
            end = semicolon if semicolon >= 0 else size
            key = rest[pos:end].strip(" \t").lower()
            if key:
                params.setdefault(key, "")
            pos = end
            continue
        key = rest[pos:equals].strip(" \t").lower()
        pos = equals + 1
        while pos < size and rest[pos] in " \t":
            pos += 1
        if pos < size and rest[pos] == '"':
            pos += 1
            buffer = []
            while pos < size:
                char = rest[pos]
                if char == "\\" and pos + 1 < size and rest[pos + 1] in '"\\':
                    buffer.append(rest[pos + 1])
                    pos += 2
                    continue
                if char == '"':
                    pos += 1
                    break
                buffer.append(char)
                pos += 1
            value = "".join(buffer)
            semicolon = rest.find(";", pos)
            pos = semicolon if semicolon >= 0 else size
        else:
            semicolon = rest.find(";", pos)
            end = semicolon if semicolon >= 0 else size
            value = rest[pos:end].strip(" \t")
            pos = end
        if key:
            params.setdefault(key, value)
    return first.strip(" \t"), params


def _part_headers(region: bytes, notes: _Notes, index: int) -> tuple[list, bytes]:
    """Split a part region into header pairs and the body bytes."""
    rows: list[bytes] = []
    pos = 0
    size = len(region)
    body = b""
    while True:
        if pos >= size:
            body = b""
            break
        newline = region.find(b"\n", pos, pos + _MAX_PART_HEADER_LINE + 2)
        if newline < 0:
            if size - pos > _MAX_PART_HEADER_LINE:
                notes.add("part-header-oversize", f"part {index}: an over-long header line was ignored")
                body = b""
                break
            rows.append(region[pos:])
            body = b""
            break
        line = region[pos:newline]
        pos = newline + 1
        if line.endswith(b"\r"):
            line = line[:-1]
        if not line:
            body = region[pos:]
            break
        if len(rows) >= _MAX_PART_HEADERS:
            notes.add("part-header-oversize", f"part {index}: more than {_MAX_PART_HEADERS} header lines; the rest were ignored")
            # Treat the remainder as body so nothing is lost silently.
            body = region[pos:]
            break
        rows.append(line)

    headers: list[tuple[str, str]] = []
    for row in rows:
        if row[:1] in (b" ", b"\t") and headers:
            name, value = headers[-1]
            extra = row.strip(b" \t").decode("latin-1")
            headers[-1] = (name, f"{value} {extra}".strip())
            continue
        name_bytes, colon, value_bytes = row.partition(b":")
        if not colon:
            continue
        headers.append((name_bytes.strip(b" \t").decode("latin-1"), value_bytes.strip(b" \t").decode("latin-1")))
    return headers, body


def _header(headers: Sequence[tuple[str, str]], name: str) -> str:
    wanted = name.lower()
    for key, value in headers:
        if key.strip(" \t").lower() == wanted:
            return value
    return ""


def parse(body: Text, *, boundary: Optional[str] = None, content_type: Optional[str] = None) -> ParseResult:
    """Split a captured ``multipart/form-data`` body back into parts.

    The boundary comes from ``boundary``, or from the ``boundary`` parameter of a
    full ``content_type`` header value, or, when neither is given, is sniffed
    from the body's leading ``--...`` delimiter. Each part is returned with its
    name, filename, content type and text value. Never raises: a missing boundary
    or malformed framing yields an empty or partial result with a note saying
    why.
    """
    notes = _Notes()
    raw = _as_bytes(body)
    if len(raw) > MAX_BODY_CHARS:
        raw = raw[:MAX_BODY_CHARS]
        notes.add("body-truncated", f"the body was clipped to {MAX_BODY_CHARS} bytes before parsing")

    chosen = ""
    if isinstance(boundary, str) and boundary:
        chosen = boundary
    elif content_type:
        chosen = _boundary_from_content_type(_as_text(content_type))
    if not chosen:
        chosen = _sniff_boundary(raw)
        if chosen:
            notes.add("no-boundary", "no boundary was given; it was read from the body's first delimiter")
    if not chosen:
        notes.add("no-boundary", "no boundary could be determined; nothing was parsed")
        return ParseResult(boundary="", parts=(), closed=False, notes=notes.result())

    delim = b"--" + chosen.encode("latin-1", "replace")
    occurrences: list[tuple[int, int, int, bool, bool]] = []  # (content_end, after_line, _, is_close, bare_lf)
    for match in re.finditer(re.escape(delim), raw):
        start = match.start()
        if start == 0:
            content_end, bare = 0, True
        elif raw[start - 1:start] == b"\n":
            if start >= 2 and raw[start - 2:start - 1] == b"\r":
                content_end, bare = start - 2, False
            else:
                content_end, bare = start - 1, True
        else:
            continue  # not at a line start: ignore (e.g. boundary bytes inside a value)
        after = match.end()
        is_close = raw[after:after + 2] == b"--"
        # Skip transport padding then one line ending after the delimiter token.
        tail = after + (2 if is_close else 0)
        while tail < len(raw) and raw[tail:tail + 1] in (b" ", b"\t"):
            tail += 1
        if raw[tail:tail + 2] == b"\r\n":
            after_line = tail + 2
        elif raw[tail:tail + 1] == b"\n":
            after_line, bare = tail + 1, True
        else:
            after_line = tail
        occurrences.append((content_end, after_line, after, is_close, bare))

    if not occurrences:
        notes.add("boundary-not-found", "the boundary was not found at any line start in the body")
        return ParseResult(boundary=chosen, parts=(), closed=False, notes=notes.result())

    if occurrences[0][0] > 0:
        notes.add("preamble-ignored", f"{occurrences[0][0]} byte(s) of preamble before the first delimiter were ignored")

    parts: list[MultipartPart] = []
    closed = False
    bare_lf = False
    for i, (content_end, after_line, _after, is_close, bare) in enumerate(occurrences):
        bare_lf = bare_lf or (bare and i > 0)
        if is_close:
            closed = True
            tail = raw[occurrences[i][2] + 2:]
            if tail.strip(b" \t\r\n"):
                notes.add("trailing-data", f"{len(tail)} byte(s) follow the closing delimiter")
            break
        if len(parts) >= MAX_PARTS:
            notes.add("input-truncated", f"more than {MAX_PARTS} parts were present; the rest were ignored")
            break
        if i + 1 < len(occurrences):
            region = raw[after_line:occurrences[i + 1][0]]
        else:
            region = raw[after_line:]
            notes.add("closing-delimiter-missing", "no closing delimiter; the last part runs to the end of the body")
        index = len(parts) + 1
        headers, part_body = _part_headers(region, notes, index)
        disposition, dparams = _parse_params(bound(_header(headers, "content-disposition"), _MAX_PARAM_CHARS))
        if not disposition:
            notes.add("part-without-disposition", f"part {index}: no Content-Disposition header")
        elif disposition.lower() != "form-data":
            notes.add("part-without-disposition", f"part {index}: Content-Disposition is not form-data")
        name = dparams.get("name")
        if name is None:
            notes.add("part-without-name", f"part {index}: no name parameter in Content-Disposition")
            name = ""
        filename = dparams.get("filename")
        parts.append(MultipartPart(
            name=_utf8_or_latin1(name),
            value=part_body.decode("utf-8", "replace"),
            filename=None if filename is None else _utf8_or_latin1(filename),
            content_type=_header(headers, "content-type"),
        ))
        if i + 1 >= len(occurrences):
            break

    if bare_lf:
        notes.add("bare-lf", "a bare LF precedes a delimiter where CRLF is expected")
    if not closed and parts:
        # closing-delimiter-missing may already be noted for the run-to-end case.
        pass
    return ParseResult(boundary=chosen, parts=tuple(parts), closed=closed, notes=notes.result())
