"""Raw HTTP/1.x message parsing and serialisation for the Repeater.

The Repeater lets a researcher paste a raw request, edit it and see the
structured form. This module is the text/bytes layer behind that view.

What it does:

* ``parse_request`` / ``parse_response`` turn ``str`` or ``bytes`` into
  :class:`RawRequest` / :class:`RawResponse`: start line, an ordered header list
  that keeps the written case and duplicates, and the body bytes as received.
* ``serialize_request`` / ``serialize_response`` write a message back with CRLF
  line endings and refuse values that would inject a line break.
* ``decode_body`` undoes ``Transfer-Encoding: chunked`` and gzip / deflate
  content codings under an output cap and a ratio cap.
* ``parse_multipart`` / ``build_multipart`` and ``parse_urlencoded`` /
  ``build_urlencoded`` handle the two form encodings.
* ``diff_requests`` and the case-insensitive header helpers support editing.

Limits, by design:

* Nothing is sent, resolved, read from disk or written. Input is treated as
  target-controlled: sizes are capped before work starts and a malformed
  message raises :class:`HttpRawError` (a ``ValueError``), nothing else.
* ``anomalies`` are neutral observations for the researcher's attention (framing
  ambiguities, tolerated deviations). They are not findings and the module
  contains no logic that acts on them.
* Parsing normalises what it tolerates: bare LF line endings, obsolete line
  folding, whitespace before a header colon and bare CR are recorded as
  anomalies and are not reproduced by the serialiser. Header lines without a
  colon are dropped (and recorded).
* One message per call. Pipelined messages, ``1xx`` interim responses and
  HTTP/2 or HTTP/3 framing are not modelled; an ``HTTP/2`` start line pasted as
  text is accepted and noted.
* ``br`` and ``zstd`` bodies are reported as not decoded because Python 3.11 has
  no standard-library decoder for them.
* ``to_dict`` masks credential-bearing header values, sensitive query
  parameters and urlencoded form fields. Other body formats (JSON, XML, ...)
  are not inspected, so ``include_body=True`` can expose secrets they contain.
"""
from __future__ import annotations

import codecs
import hashlib
import re
import zlib
from dataclasses import dataclass, field
from encodings import aliases as _codec_aliases
from encodings import normalize_encoding as _normalize_encoding
from typing import Any, Mapping, Optional, Sequence
from urllib.parse import quote_plus, unquote_to_bytes, urlsplit

from ..analyzers.base import bound, clip
from ..analyzers.base import redact as _mask
from ..importers.base import SENSITIVE_HEADERS

__all__ = [
    "MAX_HEADERS",
    "MAX_HEADER_LINE",
    "MAX_HEAD_BYTES",
    "MAX_BODY_BYTES",
    "MAX_DECODED_BYTES",
    "MAX_DECOMPRESSION_RATIO",
    "MAX_MULTIPART_PARTS",
    "MAX_PART_BODY_BYTES",
    "MAX_FORM_PAIRS",
    "ANOMALY_KINDS",
    "HttpRawError",
    "RawRequest",
    "RawResponse",
    "ChunkedBody",
    "MultipartPart",
    "MultipartForm",
    "parse_request",
    "parse_response",
    "serialize_request",
    "serialize_response",
    "get_header",
    "get_headers",
    "replace_header",
    "remove_header",
    "is_sensitive_header",
    "decode_body",
    "decode_chunked",
    "encode_chunked",
    "parse_content_type",
    "detect_charset",
    "body_text",
    "parse_multipart",
    "build_multipart",
    "parse_urlencoded",
    "build_urlencoded",
    "diff_requests",
]

MAX_HEADERS = 256                    # header fields per message
MAX_HEADER_LINE = 64 * 1024          # bytes in the start line or one header line
MAX_HEAD_BYTES = 1024 * 1024         # start line + header section, folds included
MAX_BODY_BYTES = 16 * 1024 * 1024    # body as received
MAX_DECODED_BYTES = 32 * 1024 * 1024  # body after transfer/content decoding
MAX_DECOMPRESSION_RATIO = 200        # output:input, applied above _RATIO_FLOOR_BYTES
MAX_MULTIPART_PARTS = 1000
MAX_PART_BODY_BYTES = 1024 * 1024    # bytes of one part kept in MultipartPart.body
MAX_FORM_PAIRS = 10_000

_RATIO_FLOOR_BYTES = 1024 * 1024     # small outputs are harmless whatever the ratio
_INFLATE_STEP = 256 * 1024
_MAX_GZIP_MEMBERS = 64
_MAX_CODINGS = 8
_MAX_CHUNKS = 1_000_000
_MAX_CHUNK_LINE = 4096
_MAX_TRAILERS = 64
_MAX_ANOMALIES = 64
_MAX_LEADING_BLANK_LINES = 64
_MAX_PART_HEADERS = 32
_MAX_PART_HEADER_LINE = 8192
_MAX_PARAM_HEADER_CHARS = 4096
_MAX_PARAMS = 32
_MAX_DICT_BODY_CHARS = 65_536
_NAMES_IN_ANOMALY = 5

_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_VERSION_RE = re.compile(r"HTTP/[0-9]{1,2}(?:\.[0-9]{1,2})?", re.IGNORECASE)
_HOST_RE = re.compile(r"(?:[A-Za-z0-9._~\-]{1,255}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?")
_DIGITS_RE = re.compile(r"[0-9]{1,19}")
_HEX_SIZE_RE = re.compile(rb"[0-9A-Fa-f]{1,16}")
_CTL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_BOUNDARY_RE = re.compile(r"[0-9A-Za-z'()+_,\-./:=? ]{0,69}[0-9A-Za-z'()+_,\-./:=?]")
_SPLIT_WS_RE = re.compile(r"[ \t]+")

_STANDARD_TRANSFER_CODINGS = frozenset({"chunked", "gzip", "x-gzip", "deflate", "compress", "x-compress"})
_SENSITIVE_NAME_PARTS = (
    "token", "secret", "passw", "api-key", "apikey", "api_key",
    "session", "credential", "signature", "authorization",
)
_SENSITIVE_PARAM_NAMES = frozenset({"key", "sig", "code", "jwt", "sid", "pwd", "pass", "auth"})
_SENSITIVE_PARAM_PARTS = (
    "token", "secret", "passw", "apikey", "api_key", "api-key",
    "session", "credential", "signature", "auth",
)
# Codecs that exist in the alias table but are not character encodings of a body.
_BLOCKED_CODECS = frozenset({
    "base64_codec", "bz2_codec", "hex_codec", "quopri_codec", "rot_13", "uu_codec",
    "zlib_codec", "mbcs", "oem", "punycode", "idna", "undefined",
    "unicode_escape", "raw_unicode_escape",
})
_KNOWN_CODECS = frozenset(_codec_aliases.aliases.values()) - _BLOCKED_CODECS
_BODYLESS_STATUS = frozenset({204, 304})

# Every machine id that can start an ``anomalies`` entry ("kind: message").
ANOMALY_KINDS = frozenset({
    # tolerated syntax
    "leading-empty-lines", "line-endings-normalised", "mixed-line-endings", "bare-cr",
    "headers-not-terminated", "non-latin1-header-text", "request-line-whitespace",
    "status-line-whitespace", "missing-http-version", "http-version-not-1x", "http-version-case",
    "whitespace-in-target", "whitespace-before-first-header", "obsolete-line-folding",
    "whitespace-before-colon", "invalid-header-name", "header-line-without-colon",
    "control-characters-in-header-value",
    # request target and Host
    "multiple-host-headers", "invalid-host-header", "missing-host", "host-mismatch",
    "target-not-url-safe", "invalid-absolute-target", "unusual-target-form",
    # body framing
    "content-length-and-transfer-encoding", "invalid-content-length", "conflicting-content-length",
    "duplicate-content-length", "content-length-mismatch", "body-without-framing",
    "non-standard-transfer-encoding", "chunked-body-malformed", "data-after-chunked-body",
    "chunked-framing",
})


class HttpRawError(ValueError):
    """The message cannot be parsed, decoded or serialised as requested."""


# --------------------------------------------------------------------------- helpers

def _as_bytes(value: Any, what: str = "body") -> bytes:
    if value is None:
        return b""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8", "surrogatepass")
    raise HttpRawError(f"{what} must be str or bytes, not {type(value).__name__}")


def _norm(name: Any) -> str:
    return str(name).strip(" \t").lower()


def _pairs(headers: Any) -> list[tuple[str, str]]:
    """Header pairs from a message, a mapping or a sequence of 2-item rows."""
    if headers is None:
        return []
    inner = getattr(headers, "headers", None)
    if inner is not None and not isinstance(headers, Mapping):
        headers = inner
    rows = headers.items() if isinstance(headers, Mapping) else headers
    out: list[tuple[str, str]] = []
    try:
        for row in rows:
            name, value = row
            if isinstance(name, (bytes, bytearray)):
                name = bytes(name).decode("latin-1")
            if isinstance(value, (bytes, bytearray)):
                value = bytes(value).decode("latin-1")
            out.append((str(name), "" if value is None else str(value)))
    except (TypeError, ValueError):
        raise HttpRawError("headers must be a mapping or a sequence of (name, value) pairs") from None
    return out


def is_sensitive_header(name: str) -> bool:
    """True when a header of this name usually carries a credential."""
    low = _norm(name)
    if low in SENSITIVE_HEADERS:
        return True
    if low.endswith("-auth") or low.startswith("x-auth"):
        return True
    return any(part in low for part in _SENSITIVE_NAME_PARTS)


def _mask_header_value(name: str, value: str) -> str:
    if not value:
        return value
    low = _norm(name)
    if low in ("authorization", "proxy-authorization"):
        # The scheme is not secret and tells the reader what kind of credential it was.
        scheme, sep, rest = value.partition(" ")
        if sep and rest and len(scheme) <= 24 and _TOKEN_RE.fullmatch(scheme):
            return f"{scheme} {_mask(rest, 0)}"
    return _mask(value, 0)


def _dict_headers(headers: Sequence[tuple[str, str]], redact: bool) -> list[dict]:
    return [
        {"name": name, "value": _mask_header_value(name, value) if redact and is_sensitive_header(name) else value}
        for name, value in headers
    ]


def _sensitive_param(raw_key: str) -> bool:
    try:
        key = unquote_to_bytes(raw_key.replace("+", " ")).decode("utf-8", "replace").strip().lower()
    except ValueError:  # pragma: no cover - unquote_to_bytes is lenient
        key = raw_key.lower()
    return key in _SENSITIVE_PARAM_NAMES or any(part in key for part in _SENSITIVE_PARAM_PARTS)


def _redact_pairs_text(text: str) -> str:
    """Mask sensitive values in ``a=1&b=2`` text, leaving everything else verbatim."""
    out = []
    for item in text.split("&"):
        key, sep, value = item.partition("=")
        out.append(f"{key}=[redacted]" if sep and value and _sensitive_param(key) else item)
    return "&".join(out)


def _redact_url_text(text: str) -> str:
    """Mask userinfo and sensitive query values in a request target or URL."""
    scheme_end = text.find("://")
    if 0 < scheme_end <= 8 and text[:scheme_end].isalpha():
        start = scheme_end + 3
        end = len(text)
        for stop in "/?#":
            idx = text.find(stop, start)
            if idx >= 0:
                end = min(end, idx)
        at = text.rfind("@", start, end)
        if at >= 0:
            text = f"{text[:start]}[redacted]{text[at:]}"
    head, mark, rest = text.partition("?")
    if not mark:
        return text
    query, hash_mark, fragment = rest.partition("#")
    return f"{head}?{_redact_pairs_text(query)}{hash_mark}{fragment}"


class _Notes:
    """Ordered, de-duplicated and bounded list of ``kind: message`` strings."""

    def __init__(self) -> None:
        self.items: list[str] = []
        self._seen: set[str] = set()

    def add(self, kind: str, message: str) -> None:
        text = f"{kind}: {message}"
        if text in self._seen or len(self.items) >= _MAX_ANOMALIES:
            return
        self._seen.add(text)
        self.items.append(text)


def _name_list(names: Sequence[str]) -> str:
    shown = ", ".join(repr(clip(n, 60)) for n in names[:_NAMES_IN_ANOMALY])
    extra = len(names) - _NAMES_IN_ANOMALY
    return f"{shown} and {extra} more" if extra > 0 else shown


def _line_list(numbers: Sequence[int]) -> str:
    shown = ", ".join(str(n) for n in numbers[:_NAMES_IN_ANOMALY])
    extra = len(numbers) - _NAMES_IN_ANOMALY
    return f"{shown} and {extra} more" if extra > 0 else shown


# --------------------------------------------------------------------------- header helpers

def get_headers(headers: Any, name: str) -> list[str]:
    """All values of ``name`` (case-insensitive), in message order."""
    wanted = _norm(name)
    return [value for key, value in _pairs(headers) if _norm(key) == wanted]


def get_header(headers: Any, name: str, default: Optional[str] = None) -> Optional[str]:
    """First value of ``name`` (case-insensitive) or ``default``."""
    wanted = _norm(name)
    for key, value in _pairs(headers):
        if _norm(key) == wanted:
            return value
    return default


def _check_header(name: Any, value: Any) -> tuple[str, str]:
    if isinstance(name, (bytes, bytearray)):
        name = bytes(name).decode("latin-1")
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value).decode("latin-1")
    if not isinstance(name, str) or not isinstance(value, str):
        raise HttpRawError("header names and values must be text")
    if len(name) + len(value) + 2 > MAX_HEADER_LINE:
        raise HttpRawError(f"header line is longer than {MAX_HEADER_LINE} bytes")
    if not _TOKEN_RE.fullmatch(name):
        raise HttpRawError(f"header name {clip(name, 60)!r} is not a valid token")
    if "\r" in value or "\n" in value or "\x00" in value:
        raise HttpRawError(f"value of header {name!r} contains CR, LF or NUL")
    return name, value


def replace_header(headers: Any, name: str, value: str) -> list[tuple[str, str]]:
    """New header list with ``name`` set to ``value``.

    The first existing occurrence keeps its position and written case, later
    duplicates are dropped, and the header is appended when it was absent.
    """
    name, value = _check_header(name, value)
    wanted = _norm(name)
    out: list[tuple[str, str]] = []
    done = False
    for key, old in _pairs(headers):
        if _norm(key) == wanted:
            if not done:
                out.append((key, value))
                done = True
            continue
        out.append((key, old))
    if not done:
        out.append((name, value))
    return out


def remove_header(headers: Any, name: str) -> list[tuple[str, str]]:
    """New header list without any occurrence of ``name`` (case-insensitive)."""
    wanted = _norm(name)
    return [(key, value) for key, value in _pairs(headers) if _norm(key) != wanted]


# --------------------------------------------------------------------------- messages

class _MessageMixin:
    """Behaviour shared by requests and responses."""

    headers: list
    body: bytes
    anomalies: list

    def header(self, name: str, default: Optional[str] = None) -> Optional[str]:
        return get_header(self.headers, name, default)

    def header_values(self, name: str) -> list[str]:
        return get_headers(self.headers, name)

    def replace_header(self, name: str, value: str) -> None:
        self.headers = replace_header(self.headers, name, value)

    def remove_header(self, name: str) -> None:
        self.headers = remove_header(self.headers, name)

    @property
    def anomaly_kinds(self) -> tuple:
        """Sorted, unique machine ids of the recorded anomalies."""
        return tuple(sorted({item.split(":", 1)[0] for item in self.anomalies}))

    def has_anomaly(self, kind: str) -> bool:
        return kind in self.anomaly_kinds

    def decoded_body(self) -> tuple[bytes, list[str]]:
        """Body with transfer and content codings undone, plus decoding notes."""
        return decode_body(self.headers, self.body)

    def text(self, *, decode: bool = True) -> str:
        """Body as text; never raises for undecodable bytes."""
        return body_text(self.headers, self.body, decode=decode)

    def _body_dict(self, redact: bool, include_body: bool) -> dict:
        body = _as_bytes(self.body)
        out: dict = {"body_size": len(body), "body_sha256": hashlib.sha256(body).hexdigest()}
        if include_body:
            try:
                text = body_text(self.headers, body)
            except HttpRawError:
                text = body.decode("latin-1")
            mime = parse_content_type(get_header(self.headers, "content-type") or "")[0]
            if redact and mime == "application/x-www-form-urlencoded":
                text = _redact_pairs_text(text)
            out["body_text"] = text[:_MAX_DICT_BODY_CHARS]
            out["body_truncated"] = len(text) > _MAX_DICT_BODY_CHARS
        return out


@dataclass
class RawRequest(_MessageMixin):
    """One parsed HTTP/1.x request."""

    method: str
    target: str                               # request target exactly as written
    http_version: str = "HTTP/1.1"
    headers: list = field(default_factory=list)  # list[(name, value)], order and case kept
    body: bytes = b""
    url: str = ""                             # absolute URL, "" when it cannot be derived
    anomalies: list = field(default_factory=list)  # list["kind: message"]
    line_endings_normalised: bool = False

    def to_dict(self, redact: bool = True, include_body: bool = False) -> dict:
        """JSON-ready form. ``include_body`` adds the decoded body text, capped.

        With ``redact`` the values of sensitive headers, sensitive query
        parameters, URL userinfo and urlencoded form fields are masked. Bodies
        in other formats are not inspected.
        """
        out = {
            "method": self.method,
            "target": _redact_url_text(self.target) if redact else self.target,
            "http_version": self.http_version,
            "url": _redact_url_text(self.url) if redact else self.url,
            "headers": _dict_headers(_pairs(self.headers), redact),
            "anomalies": list(self.anomalies),
            "line_endings_normalised": bool(self.line_endings_normalised),
        }
        out.update(self._body_dict(redact, include_body))
        return out


@dataclass
class RawResponse(_MessageMixin):
    """One parsed HTTP/1.x response."""

    http_version: str
    status: int
    reason: str = ""
    headers: list = field(default_factory=list)
    body: bytes = b""
    anomalies: list = field(default_factory=list)
    line_endings_normalised: bool = False

    def to_dict(self, redact: bool = True, include_body: bool = False) -> dict:
        """JSON-ready form; see :meth:`RawRequest.to_dict` for the options."""
        out = {
            "http_version": self.http_version,
            "status": self.status,
            "reason": self.reason,
            "headers": _dict_headers(_pairs(self.headers), redact),
            "anomalies": list(self.anomalies),
            "line_endings_normalised": bool(self.line_endings_normalised),
        }
        out.update(self._body_dict(redact, include_body))
        return out


# --------------------------------------------------------------------------- parsing

@dataclass
class _Head:
    start_line: str
    lines: list          # list[(line number, raw header line bytes)]
    body: bytes
    crlf: int = 0
    bare_lf: int = 0
    bare_cr: int = 0
    leading_blank: int = 0
    terminated: bool = False
    head_reencoded: bool = False


def _read_head(raw: Any, max_header_line: int, max_body: int) -> _Head:
    """Split a message into start line, raw header lines and body."""
    if isinstance(raw, str):
        if len(raw) > MAX_HEAD_BYTES + max_body:
            raise HttpRawError("message is larger than the configured size caps")
        data = raw.encode("utf-8", "surrogatepass")
        was_text = True
    elif isinstance(raw, (bytes, bytearray, memoryview)):
        data = bytes(raw)
        was_text = False
    else:
        raise HttpRawError(f"message must be str or bytes, not {type(raw).__name__}")
    if len(data) > MAX_HEAD_BYTES + max_body:
        raise HttpRawError("message is larger than the configured size caps")

    head = _Head(start_line="", lines=[], body=b"")
    rows: list[bytes] = []
    pos = 0
    size = len(data)
    while pos < size:
        if pos > MAX_HEAD_BYTES:
            raise HttpRawError(f"header section is larger than {MAX_HEAD_BYTES} bytes")
        newline = data.find(b"\n", pos, pos + max_header_line + 2)
        if newline < 0:
            if size - pos > max_header_line:
                raise HttpRawError(f"a header line is longer than {max_header_line} bytes")
            line = data[pos:]
            pos = size
            ended = False
        else:
            line = data[pos:newline]
            pos = newline + 1
            ended = True
        if line.endswith(b"\r") and ended:
            line = line[:-1]
            crlf = True
        else:
            crlf = False
        if len(line) > max_header_line:
            raise HttpRawError(f"a header line is longer than {max_header_line} bytes")
        if not line:
            if not rows:
                head.leading_blank += 1
                if head.leading_blank > _MAX_LEADING_BLANK_LINES:
                    raise HttpRawError("no start line found")
                continue
            head.terminated = True
            if crlf:
                head.crlf += 1
            else:
                head.bare_lf += 1
            break
        if ended:
            if crlf:
                head.crlf += 1
            else:
                head.bare_lf += 1
        if b"\r" in line:
            # RFC 9112 section 2.2: a bare CR is invalid or replaced with SP.
            line = line.replace(b"\r", b" ")
            head.bare_cr += 1
        rows.append(line)
    if not rows:
        raise HttpRawError("message is empty")
    head.body = data[pos:] if head.terminated else b""
    if len(head.body) > max_body:
        raise HttpRawError(f"body is larger than {max_body} bytes")

    if was_text:
        # Header bytes are ISO-8859-1 on the wire; only the body of pasted text is UTF-8.
        recoded = []
        for row in rows:
            if row.isascii():
                recoded.append(row)
                continue
            try:
                recoded.append(row.decode("utf-8", "surrogatepass").encode("latin-1"))
            except UnicodeError:
                recoded.append(row)
                head.head_reencoded = True
        rows = recoded
    head.start_line = rows[0].decode("latin-1")
    head.lines = [(number, row) for number, row in enumerate(rows[1:], start=2)]
    return head


def _parse_fields(lines: Sequence[tuple[int, bytes]], notes: _Notes, max_headers: int) -> list[tuple[str, str]]:
    fields: list[tuple[str, list[bytes]]] = []
    folds = 0
    leading_ws: list[int] = []
    no_colon: list[int] = []
    ws_names: list[str] = []
    bad_names: list[str] = []
    previous_dropped = False
    for number, raw in lines:
        if raw[:1] in (b" ", b"\t"):
            if not fields and not previous_dropped:
                leading_ws.append(number)
            elif previous_dropped:
                no_colon.append(number)
            else:
                folds += 1
                fields[-1][1].append(raw.strip(b" \t"))
            continue
        colon = raw.find(b":", 1 if raw[:1] == b":" else 0)
        if colon < 0:
            no_colon.append(number)
            previous_dropped = True
            continue
        previous_dropped = False
        written = raw[:colon]
        name_bytes = written.rstrip(b" \t")
        name = name_bytes.decode("latin-1")
        if len(fields) >= max_headers:
            raise HttpRawError(f"message has more than {max_headers} header fields")
        if name_bytes != written:
            ws_names.append(name)
        if not _TOKEN_RE.fullmatch(name):
            bad_names.append(name)
        fields.append((name, [raw[colon + 1:].strip(b" \t")]))

    headers: list[tuple[str, str]] = []
    control: list[str] = []
    for name, parts in fields:
        value = parts[0] if len(parts) == 1 else b" ".join(p for p in parts if p)
        text = value.decode("latin-1")
        if _CTL_RE.search(text):
            control.append(name)
        headers.append((name, text))

    if leading_ws:
        notes.add("whitespace-before-first-header",
                  f"{len(leading_ws)} whitespace-led line(s) after the start line were ignored "
                  f"(line {_line_list(leading_ws)})")
    if folds:
        notes.add("obsolete-line-folding",
                  f"{folds} continuation line(s) were joined to the preceding header value with a single space")
    if ws_names:
        notes.add("whitespace-before-colon",
                  f"whitespace between the header name and the colon was removed for {_name_list(ws_names)}")
    if bad_names:
        notes.add("invalid-header-name",
                  f"header name is not an RFC 9110 token: {_name_list(bad_names)}")
    if no_colon:
        notes.add("header-line-without-colon",
                  f"{len(no_colon)} header line(s) without a colon were dropped (line {_line_list(no_colon)})")
    if control:
        notes.add("control-characters-in-header-value",
                  f"control characters are present in the value of {_name_list(control)}")
    return headers


def _head_notes(head: _Head, notes: _Notes) -> None:
    if head.leading_blank:
        notes.add("leading-empty-lines", f"{head.leading_blank} empty line(s) before the start line were skipped")
    if head.bare_lf:
        notes.add("line-endings-normalised",
                  f"{head.bare_lf} line(s) of the header section ended with a bare LF; "
                  "the serialised form uses CRLF")
        if head.crlf:
            notes.add("mixed-line-endings",
                      f"the header section mixes CRLF ({head.crlf}) and bare LF ({head.bare_lf}) line endings")
    if head.bare_cr:
        notes.add("bare-cr", f"{head.bare_cr} line(s) contained a CR not followed by LF; each was replaced with a space")
    if not head.terminated:
        notes.add("headers-not-terminated", "no empty line ends the header section; the body is taken as empty")
    if head.head_reencoded:
        notes.add("non-latin1-header-text",
                  "the header section holds characters outside ISO-8859-1; they are kept as UTF-8 bytes")


def _coding_tokens(values: Sequence[str]) -> list[str]:
    tokens: list[str] = []
    for value in values:
        for item in bound(value, MAX_HEADER_LINE).split(","):
            item = item.strip(" \t").lower()
            if item:
                tokens.append(item)
    return tokens


def _framing_notes(headers: Sequence[tuple[str, str]], body: bytes, notes: _Notes, *,
                   is_request: bool, status: Optional[int] = None) -> None:
    """Record framing observations that matter when reviewing how peers delimit the body."""
    lengths = get_headers(headers, "content-length")
    codings = get_headers(headers, "transfer-encoding")

    if lengths and codings:
        notes.add("content-length-and-transfer-encoding",
                  "both Content-Length and Transfer-Encoding are present")

    declared: list[int] = []
    invalid: list[str] = []
    items = 0
    for value in lengths:
        for item in value.split(","):
            items += 1
            stripped = item.strip(" \t")
            if _DIGITS_RE.fullmatch(stripped):
                declared.append(int(stripped))
            else:
                invalid.append(item)
    distinct = sorted(set(declared))
    if invalid:
        notes.add("invalid-content-length",
                  f"Content-Length value is not a plain decimal number: {_name_list(invalid)}")
    if len(distinct) > 1 or (invalid and declared):
        shown = ", ".join(str(n) for n in distinct[:_NAMES_IN_ANOMALY])
        notes.add("conflicting-content-length",
                  f"{items} Content-Length values are present and they differ ({shown})")
    elif items > 1 and not invalid:
        notes.add("duplicate-content-length",
                  f"Content-Length is given {items} times with the same value ({distinct[0]})")

    tokens = _coding_tokens(codings)
    chunked_last = bool(tokens) and tokens[-1] == "chunked"
    if codings:
        reasons = []
        if len(codings) > 1:
            reasons.append(f"{len(codings)} Transfer-Encoding headers")
        unknown = [t for t in tokens if t not in _STANDARD_TRANSFER_CODINGS]
        if unknown:
            reasons.append(f"unregistered coding {_name_list(unknown)}")
        if not tokens:
            reasons.append("empty value")
        elif tokens.count("chunked") > 1:
            reasons.append("chunked is listed more than once")
        elif "chunked" in tokens and not chunked_last:
            reasons.append("chunked is not the final coding")
        elif not chunked_last and is_request:
            reasons.append("the final coding of a request is not chunked")
        if any(_CTL_RE.search(v) or v != v.strip() for v in codings):
            reasons.append("control or non-ASCII whitespace characters in the value")
        if reasons:
            notes.add("non-standard-transfer-encoding", "; ".join(reasons))

    if chunked_last:
        try:
            decoded = decode_chunked(body)
        except HttpRawError as exc:
            notes.add("chunked-body-malformed", f"the body does not parse as chunked ({exc})")
        else:
            if decoded.remainder:
                notes.add("data-after-chunked-body",
                          f"{len(decoded.remainder)} byte(s) follow the terminating chunk")
            for note in decoded.notes:
                notes.add("chunked-framing", note)
    elif not codings:
        if len(distinct) == 1 and not invalid:
            if distinct[0] != len(body) and status not in _BODYLESS_STATUS:
                notes.add("content-length-mismatch",
                          f"Content-Length is {distinct[0]} but the body is {len(body)} byte(s)")
        elif not lengths and body and is_request:
            notes.add("body-without-framing",
                      f"a {len(body)}-byte body is present but neither Content-Length nor "
                      "Transfer-Encoding declares it")


def _derive_url(method: str, target: str, headers: Sequence[tuple[str, str]],
                scheme: str, notes: _Notes) -> str:
    hosts = get_headers(headers, "host")
    if len(hosts) > 1:
        notes.add("multiple-host-headers", f"{len(hosts)} Host headers are present; the first is used for the URL")
    host = hosts[0] if hosts else ""
    if host and not _HOST_RE.fullmatch(bound(host, 400)):
        notes.add("invalid-host-header", "the Host header is not a host[:port] value; no URL was derived from it")
        host = ""
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in target):
        notes.add("target-not-url-safe", "the request target holds whitespace or control characters; no URL was derived")
        return ""

    low = target[:8].lower()
    if low.startswith("http://") or low.startswith("https://"):
        try:
            parts = urlsplit(target)
            authority = parts.netloc
            _ = parts.port  # raises ValueError for a port that is not a number in range
        except ValueError:
            notes.add("invalid-absolute-target", "the absolute-form target is not a valid URL")
            return ""
        if not parts.hostname:
            notes.add("invalid-absolute-target", "the absolute-form target has no host")
            return ""
        if hosts and authority.rpartition("@")[2].lower() != hosts[0].strip().lower():
            notes.add("host-mismatch", "the Host header differs from the authority of the absolute-form target")
        return target
    if target.startswith("/") or target == "*":
        if not hosts:
            notes.add("missing-host", "no Host header is present; no absolute URL could be derived")
            return ""
        if not host:
            return ""
        return f"{scheme}://{host}" + ("" if target == "*" else target)
    if method.upper() == "CONNECT":
        return ""
    notes.add("unusual-target-form", "the request target is neither origin-form, absolute-form nor '*'")
    return ""


def parse_request(raw: Any, *, default_scheme: str = "https", max_headers: int = MAX_HEADERS,
                  max_header_line: int = MAX_HEADER_LINE, max_body: int = MAX_BODY_BYTES) -> RawRequest:
    """Parse one raw HTTP/1.x request given as ``str`` or ``bytes``.

    ``str`` input is treated as pasted text: the header section is encoded as
    ISO-8859-1 and the body as UTF-8. Tolerated deviations and framing
    observations are listed in ``anomalies`` as ``kind: message`` strings whose
    kinds come from :data:`ANOMALY_KINDS`. Raises :class:`HttpRawError` when
    there is no usable request line or a size cap is exceeded.
    """
    scheme = str(default_scheme).lower()
    if scheme not in ("http", "https"):
        raise HttpRawError("default_scheme must be 'http' or 'https'")
    head = _read_head(raw, int(max_header_line), int(max_body))
    notes = _Notes()
    _head_notes(head, notes)

    line = head.start_line.strip(" \t")
    words = _SPLIT_WS_RE.split(line) if line else []
    if len(words) < 2 or (len(words) == 2 and _VERSION_RE.fullmatch(words[1])):
        raise HttpRawError("request line needs a method and a target")
    method = words[0]
    if not _TOKEN_RE.fullmatch(method):
        raise HttpRawError("request method is not a valid token")
    if len(words) >= 3 and _VERSION_RE.fullmatch(words[-1]):
        version = words[-1]
        target = line[len(method):len(line) - len(version)].strip(" \t")
        if f"{method} {target} {version}" != head.start_line:
            notes.add("request-line-whitespace",
                      "the request line is not 'method SP target SP version'; extra whitespace was normalised")
    else:
        version = "HTTP/1.1"
        target = line[len(method):].strip(" \t")
        notes.add("missing-http-version", "the request line has no HTTP version; HTTP/1.1 is assumed")
    if len(words) > 3 or (len(words) == 3 and target != words[1]):
        notes.add("whitespace-in-target", "the request target contains whitespace")
    if version.upper() not in ("HTTP/1.0", "HTTP/1.1"):
        notes.add("http-version-not-1x",
                  f"the start line declares {clip(version, 20)}; only HTTP/1.x text framing is modelled")
    elif version != version.upper():
        notes.add("http-version-case", "the HTTP version is not written in upper case")

    headers = _parse_fields(head.lines, notes, int(max_headers))
    url = _derive_url(method, target, headers, scheme, notes)
    _framing_notes(headers, head.body, notes, is_request=True)
    return RawRequest(
        method=method, target=target, http_version=version, headers=headers, body=head.body,
        url=url, anomalies=notes.items, line_endings_normalised=head.bare_lf > 0,
    )


def parse_response(raw: Any, *, max_headers: int = MAX_HEADERS, max_header_line: int = MAX_HEADER_LINE,
                   max_body: int = MAX_BODY_BYTES) -> RawResponse:
    """Parse one raw HTTP/1.x response given as ``str`` or ``bytes``.

    The body is kept exactly as received; use :func:`decode_body` to undo
    chunking and compression. Raises :class:`HttpRawError` when the status line
    is unusable or a size cap is exceeded.
    """
    head = _read_head(raw, int(max_header_line), int(max_body))
    notes = _Notes()
    _head_notes(head, notes)

    line = head.start_line.strip(" \t")
    words = _SPLIT_WS_RE.split(line, 2) if line else []
    if len(words) < 2 or not _VERSION_RE.fullmatch(words[0]):
        raise HttpRawError("status line needs an HTTP version and a status code")
    version, code = words[0], words[1]
    if len(code) != 3 or not code.isascii() or not code.isdigit():
        raise HttpRawError("status code is not three digits")
    reason = words[2] if len(words) > 2 else ""
    canonical = f"{version} {code} {reason}" if reason else f"{version} {code}"
    if head.start_line not in (canonical, canonical + " "):
        notes.add("status-line-whitespace",
                  "the status line is not 'version SP status SP reason'; extra whitespace was normalised")
    if version.upper() not in ("HTTP/1.0", "HTTP/1.1"):
        notes.add("http-version-not-1x",
                  f"the start line declares {clip(version, 20)}; only HTTP/1.x text framing is modelled")
    elif version != version.upper():
        notes.add("http-version-case", "the HTTP version is not written in upper case")

    headers = _parse_fields(head.lines, notes, int(max_headers))
    status = int(code)
    _framing_notes(headers, head.body, notes, is_request=False, status=status)
    return RawResponse(
        http_version=version, status=status, reason=reason, headers=headers, body=head.body,
        anomalies=notes.items, line_endings_normalised=head.bare_lf > 0,
    )


# --------------------------------------------------------------------------- serialising

def _encode_head_text(text: str) -> bytes:
    try:
        return text.encode("latin-1")
    except UnicodeEncodeError:
        try:
            return text.encode("utf-8")
        except UnicodeEncodeError:
            raise HttpRawError("header text cannot be encoded") from None


def _header_block(headers: Any) -> list[bytes]:
    rows = _pairs(headers)
    if len(rows) > MAX_HEADERS:
        raise HttpRawError(f"message has more than {MAX_HEADERS} header fields")
    out = []
    for name, value in rows:
        name, value = _check_header(name, value)
        out.append(_encode_head_text(f"{name}: {value}" if value else f"{name}:"))
    return out


def _body_for_wire(body: Any) -> bytes:
    data = _as_bytes(body)
    if len(data) > MAX_BODY_BYTES:
        raise HttpRawError(f"body is larger than {MAX_BODY_BYTES} bytes")
    return data


def _check_version(version: Any) -> str:
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
        raise HttpRawError("HTTP version must look like HTTP/1.1")
    return version


def serialize_request(req: RawRequest, *, update_content_length: bool = True) -> bytes:
    """Write ``req`` as wire bytes with CRLF line endings.

    With ``update_content_length`` the Content-Length header is set to the real
    body length (added when a body exists, duplicates collapsed) unless a
    Transfer-Encoding header is present, in which case nothing is touched.
    ``req`` itself is not modified. Raises :class:`HttpRawError` for a method or
    header name that is not a token, and for CR, LF or NUL in the target or in
    a header value.
    """
    method = req.method
    target = req.target
    if not isinstance(method, str) or not _TOKEN_RE.fullmatch(method):
        raise HttpRawError("request method is not a valid token")
    if not isinstance(target, str) or not target:
        raise HttpRawError("request target is empty")
    if "\r" in target or "\n" in target or "\x00" in target:
        raise HttpRawError("request target contains CR, LF or NUL")
    version = _check_version(req.http_version)
    start = _encode_head_text(f"{method} {target} {version}")
    if len(start) > MAX_HEADER_LINE:
        raise HttpRawError(f"request line is longer than {MAX_HEADER_LINE} bytes")
    body = _body_for_wire(req.body)
    headers = _pairs(req.headers)
    if update_content_length and not get_headers(headers, "transfer-encoding"):
        if get_headers(headers, "content-length"):
            headers = replace_header(headers, "Content-Length", str(len(body)))
        elif body:
            headers.append(("Content-Length", str(len(body))))
    return b"\r\n".join([start, *_header_block(headers), b"", b""]) + body


def serialize_response(resp: RawResponse) -> bytes:
    """Write ``resp`` as wire bytes with CRLF line endings; headers are not adjusted."""
    version = _check_version(resp.http_version)
    status = resp.status
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 999:
        raise HttpRawError("status code must be an integer between 100 and 999")
    reason = resp.reason or ""
    if not isinstance(reason, str) or "\r" in reason or "\n" in reason or "\x00" in reason:
        raise HttpRawError("reason phrase contains CR, LF or NUL")
    start = _encode_head_text(f"{version} {status} {reason}")
    if len(start) > MAX_HEADER_LINE:
        raise HttpRawError(f"status line is longer than {MAX_HEADER_LINE} bytes")
    body = _body_for_wire(resp.body)
    return b"\r\n".join([start, *_header_block(resp.headers), b"", b""]) + body


# --------------------------------------------------------------------------- chunked coding

@dataclass
class ChunkedBody:
    """Result of undoing ``Transfer-Encoding: chunked``."""

    data: bytes
    chunk_count: int = 0                           # data chunks, the terminating one excluded
    extensions: list = field(default_factory=list)  # distinct chunk-extension names, capped
    trailers: list = field(default_factory=list)   # list[(name, value)]
    remainder: bytes = b""                         # bytes after the terminating chunk section
    notes: list = field(default_factory=list)

    def to_dict(self, redact: bool = True) -> dict:
        return {
            "size": len(self.data),
            "chunk_count": self.chunk_count,
            "extensions": list(self.extensions),
            "trailers": _dict_headers(self.trailers, redact),
            "remainder_size": len(self.remainder),
            "notes": list(self.notes),
        }


def _chunk_line(data: bytes, pos: int) -> tuple[bytes, int, bool]:
    newline = data.find(b"\n", pos, pos + _MAX_CHUNK_LINE + 2)
    if newline < 0:
        if len(data) - pos > _MAX_CHUNK_LINE:
            raise HttpRawError(f"a chunk header line is longer than {_MAX_CHUNK_LINE} bytes")
        raise HttpRawError("chunked body is truncated")
    line = data[pos:newline]
    if line.endswith(b"\r"):
        return line[:-1], newline + 1, False
    return line, newline + 1, True


def decode_chunked(body: Any, *, max_output: int = MAX_DECODED_BYTES) -> ChunkedBody:
    """Undo chunked transfer coding (RFC 9112 section 7.1).

    Chunk sizes must be 1-16 hexadecimal digits with no prefix, sign or padding.
    Chunk extensions and trailer fields are accepted and reported. A bare LF
    where CRLF is required is tolerated and noted. Raises :class:`HttpRawError`
    for malformed or truncated framing and when the output cap is exceeded.
    """
    data = _as_bytes(body)
    size = len(data)
    pos = 0
    out: list[bytes] = []
    total = 0
    chunks = 0
    extensions: list[str] = []
    bare_lf = False
    padded = False
    while True:
        line, pos, bare = _chunk_line(data, pos)
        bare_lf = bare_lf or bare
        size_field, semicolon, extension = line.partition(b";")
        digits = size_field.rstrip(b" \t")
        if digits != size_field:
            if not semicolon:
                raise HttpRawError("whitespace follows a chunk size")
            padded = True
        if not _HEX_SIZE_RE.fullmatch(digits):
            raise HttpRawError("a chunk size is not 1-16 hexadecimal digits")
        if semicolon:
            name = clip(extension.split(b"=", 1)[0].strip(b" \t").decode("latin-1"), 40)
            if name not in extensions and len(extensions) < 16:
                extensions.append(name)
        length = int(digits, 16)
        if length == 0:
            break
        chunks += 1
        if chunks > _MAX_CHUNKS:
            raise HttpRawError(f"chunked body has more than {_MAX_CHUNKS} chunks")
        if total + length > max_output:
            raise HttpRawError(f"decoded chunked body is larger than {max_output} bytes")
        if pos + length > size:
            raise HttpRawError("chunked body is truncated")
        out.append(data[pos:pos + length])
        pos += length
        total += length
        if data[pos:pos + 2] == b"\r\n":
            pos += 2
        elif data[pos:pos + 1] == b"\n":
            pos += 1
            bare_lf = True
        elif pos >= size:
            raise HttpRawError("chunked body is truncated")
        else:
            raise HttpRawError("chunk data is not followed by CRLF")

    trailers: list[tuple[str, str]] = []
    while True:
        line, pos, bare = _chunk_line(data, pos)
        bare_lf = bare_lf or bare
        if not line:
            break
        if len(trailers) >= _MAX_TRAILERS:
            raise HttpRawError(f"chunked body has more than {_MAX_TRAILERS} trailer fields")
        name, colon, value = line.partition(b":")
        if not colon:
            raise HttpRawError("a trailer line has no colon")
        trailers.append((name.strip(b" \t").decode("latin-1"), value.strip(b" \t").decode("latin-1")))

    notes = []
    if bare_lf:
        notes.append("a bare LF is used where chunked framing requires CRLF")
    if padded:
        notes.append("whitespace separates a chunk size from its extension")
    return ChunkedBody(data=b"".join(out), chunk_count=chunks, extensions=extensions,
                       trailers=trailers, remainder=data[pos:], notes=notes)


def encode_chunked(body: Any, chunk_size: int = 4096) -> bytes:
    """Encode ``body`` with chunked transfer coding using chunks of ``chunk_size`` bytes."""
    data = _as_bytes(body)
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
        raise HttpRawError("chunk_size must be a positive integer")
    if len(data) > MAX_BODY_BYTES:
        raise HttpRawError(f"body is larger than {MAX_BODY_BYTES} bytes")
    if len(data) > chunk_size * _MAX_CHUNKS:
        raise HttpRawError(f"chunk_size would produce more than {_MAX_CHUNKS} chunks")
    out: list[bytes] = []
    for start in range(0, len(data), chunk_size):
        piece = data[start:start + chunk_size]
        out.append(b"%x\r\n" % len(piece))
        out.append(piece)
        out.append(b"\r\n")
    out.append(b"0\r\n\r\n")
    return b"".join(out)


# --------------------------------------------------------------------------- content codings

def _inflate(data: bytes, wbits: int, max_output: int, max_ratio: int) -> tuple[bytes, str, int]:
    """Bounded zlib inflate. Returns (output, state, unused input bytes).

    ``state`` is ``ok``, ``truncated``, ``error``, ``output-cap`` or ``ratio-cap``.
    """
    ratio_budget = max(_RATIO_FLOOR_BYTES, max_ratio * len(data))
    budget = max(0, min(max_output, ratio_budget))
    out: list[bytes] = []
    total = 0
    unused = 0
    members = 1
    state = "ok"
    decoder = zlib.decompressobj(wbits)
    buffer = data
    try:
        while True:
            piece = decoder.decompress(buffer, min(_INFLATE_STEP, budget - total + 1))
            total += len(piece)
            out.append(piece)
            if total > budget:
                state = "output-cap" if budget == max_output else "ratio-cap"
                break
            if decoder.eof:
                rest = decoder.unused_data
                if wbits > 16 and rest[:2] == b"\x1f\x8b" and members < _MAX_GZIP_MEMBERS:
                    members += 1
                    decoder = zlib.decompressobj(wbits)
                    buffer = rest
                    continue
                unused = len(rest)
                break
            buffer = decoder.unconsumed_tail
            if not buffer and not piece:
                state = "truncated"
                break
    except zlib.error:
        state = "error"
    return b"".join(out)[:budget], state, unused


def decode_body(headers: Any, body: Any, *, max_output: int = MAX_DECODED_BYTES,
                max_ratio: int = MAX_DECOMPRESSION_RATIO) -> tuple[bytes, list[str]]:
    """Undo the transfer and content codings declared in ``headers``.

    Returns ``(data, notes)``. Codings are removed outermost first:
    Transfer-Encoding, then Content-Encoding in reverse order. A body that does
    not parse as chunked is used as received. Decoding stops at the first
    content coding that cannot be removed and the data reached so far is
    returned with a note saying why; for a truncated or over-cap compressed
    stream that is the partial output. Decompression stops once the output
    exceeds ``max_output`` bytes, or ``max_ratio`` times the compressed size
    when the output is larger than 1 MiB. ``br`` and ``zstd`` are reported as
    not decoded. Raises :class:`HttpRawError` only for unusable arguments.
    """
    data = _as_bytes(body)
    if len(data) > MAX_BODY_BYTES:
        raise HttpRawError(f"body is larger than {MAX_BODY_BYTES} bytes")
    if int(max_output) < 1 or int(max_ratio) < 1:
        raise HttpRawError("max_output and max_ratio must be positive")
    max_output = int(max_output)
    max_ratio = int(max_ratio)
    rows = _pairs(headers)
    layers = [("content-encoding", c) for c in _coding_tokens(get_headers(rows, "content-encoding"))]
    layers += [("transfer-encoding", c) for c in _coding_tokens(get_headers(rows, "transfer-encoding"))]
    notes: list[str] = []
    if len(layers) > _MAX_CODINGS:
        notes.append(f"body: not decoded ({len(layers)} codings are declared, at most {_MAX_CODINGS} are handled)")
        return data, notes

    for origin, coding in reversed(layers):
        label = f"{origin} {clip(coding, 40)}"
        if coding == "identity":
            continue
        if coding == "chunked" and origin == "transfer-encoding":
            try:
                decoded = decode_chunked(data, max_output=max_output)
            except HttpRawError as exc:
                # Capture tools often store the body already de-chunked while
                # keeping the header, so the remaining codings are still tried.
                notes.append(f"{label}: not decoded ({exc}); the body is used as received")
                continue
            notes.append(f"{label}: decoded {decoded.chunk_count} chunk(s), {len(decoded.data)} byte(s)")
            if decoded.extensions:
                notes.append(f"{label}: chunk extensions present ({_name_list(decoded.extensions)})")
            if decoded.trailers:
                notes.append(f"{label}: trailer fields present ({_name_list([n for n, _ in decoded.trailers])})")
            if decoded.remainder:
                notes.append(f"{label}: {len(decoded.remainder)} byte(s) follow the terminating chunk")
            notes.extend(f"{label}: {note}" for note in decoded.notes)
            data = decoded.data
            continue
        if coding in ("gzip", "x-gzip", "deflate"):
            if coding == "deflate":
                output, state, unused = _inflate(data, zlib.MAX_WBITS, max_output, max_ratio)
                if state == "error" and not output:
                    # Some servers send a raw DEFLATE stream without the zlib wrapper.
                    output, state, unused = _inflate(data, -zlib.MAX_WBITS, max_output, max_ratio)
                    if state == "error":
                        output = b""
            else:
                output, state, unused = _inflate(data, 16 + zlib.MAX_WBITS, max_output, max_ratio)
            if state in ("error", "truncated") and not output:
                reason = "invalid stream" if state == "error" else "stream is empty or truncated"
                notes.append(f"{label}: not decoded ({reason})")
                break
            if state == "ok":
                notes.append(f"{label}: decoded {len(data)} -> {len(output)} byte(s)")
                if unused:
                    notes.append(f"{label}: {unused} trailing byte(s) after the compressed stream were ignored")
                data = output
                continue
            if state == "output-cap":
                notes.append(f"{label}: decompression stopped at the output cap of {max_output} bytes; "
                             "partial output returned")
            elif state == "ratio-cap":
                notes.append(f"{label}: decompression stopped at the ratio cap of {max_ratio}:1; "
                             "partial output returned")
            elif state == "truncated":
                notes.append(f"{label}: compressed stream is truncated; partial output of "
                             f"{len(output)} byte(s) returned")
            else:
                notes.append(f"{label}: compressed stream is corrupt; partial output of "
                             f"{len(output)} byte(s) returned")
            data = output
            break
        if coding in ("br", "zstd"):
            notes.append(f"{label}: not decoded (no standard-library decoder)")
        elif coding in ("compress", "x-compress"):
            notes.append(f"{label}: not decoded (the LZW 'compress' coding is not supported)")
        else:
            notes.append(f"{label}: not decoded (unknown coding)")
        break
    return data, notes


# --------------------------------------------------------------------------- charset and text

def _parse_params(text: str) -> tuple[str, dict[str, str]]:
    """Split ``value; a=b; c="d"`` into the leading value and lower-cased parameters."""
    first, _, rest = text.partition(";")
    params: dict[str, str] = {}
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
        if equals < 0 or 0 <= semicolon < equals:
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
                # Only \" and \\ are escapes, so Windows paths in old filename values survive.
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


def parse_content_type(value: Any) -> tuple[str, dict[str, str]]:
    """``(media type in lower case, parameters)`` of a Content-Type value."""
    mime, params = _parse_params(bound(value or "", _MAX_PARAM_HEADER_CHARS))
    return mime.lower(), params


def _codec_name(label: str) -> str:
    """Python codec name for a charset label, or "" when it is unknown or unsuitable."""
    label = label.strip(" \t\"'")
    if not label or len(label) > 40 or not label.isascii():
        return ""
    key = _normalize_encoding(label).lower()
    name = _codec_aliases.aliases.get(key, key)
    # Only names from the fixed alias table are looked up, so a label taken from
    # the message can never make the codec machinery import an arbitrary module.
    if name not in _KNOWN_CODECS:
        return ""
    try:
        codecs.lookup(name)
        b"".decode(name)
    except (LookupError, UnicodeError, ValueError):
        return ""
    return name


def _bom_codec(data: bytes) -> str:
    if data.startswith(codecs.BOM_UTF8):
        return "utf_8_sig"
    if data.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return "utf_32"
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return "utf_16"
    return ""


def detect_charset(headers: Any, body: Any = b"") -> str:
    """Python codec name to use for the body: BOM, then Content-Type charset, then ``utf_8``."""
    from_bom = _bom_codec(_as_bytes(body)[:4])
    if from_bom:
        return from_bom
    params = parse_content_type(get_header(headers, "content-type") or "")[1]
    return _codec_name(params.get("charset", "")) or "utf_8"


def body_text(headers: Any, body: Any, *, decode: bool = True) -> str:
    """Body as text.

    With ``decode`` the transfer and content codings are undone first. A valid
    declared charset (or a byte-order mark) is used with replacement of
    undecodable bytes. Without one, UTF-8 is tried strictly and ISO-8859-1 is
    the fallback, so this never raises for body content.
    """
    data = _as_bytes(body)
    rows = _pairs(headers)
    if decode:
        data = decode_body(rows, data)[0]
    codec = _bom_codec(data[:4])
    if not codec:
        codec = _codec_name(parse_content_type(get_header(rows, "content-type") or "")[1].get("charset", ""))
    if codec:
        try:
            return data.decode(codec, "replace")
        except (LookupError, UnicodeError, ValueError):
            pass
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


# --------------------------------------------------------------------------- multipart/form-data

@dataclass
class MultipartPart:
    """One part of a ``multipart/form-data`` body."""

    name: Optional[str] = None
    filename: Optional[str] = None      # as sent by the peer; never used as a path
    content_type: str = ""
    body: bytes = b""                   # at most ``max_part_body`` bytes when parsed
    size: int = -1                      # full size of the part body; -1 means len(body)
    truncated: bool = False
    headers: list = field(default_factory=list)

    def __post_init__(self) -> None:
        self.body = _as_bytes(self.body, "part body")
        if self.size < 0:
            self.size = len(self.body)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "filename": self.filename,
            "content_type": self.content_type,
            "size": self.size,
            "truncated": self.truncated,
        }


@dataclass
class MultipartForm:
    """Parsed ``multipart/form-data`` body."""

    boundary: str
    parts: list = field(default_factory=list)   # list[MultipartPart]
    notes: list = field(default_factory=list)
    closed: bool = True                         # the closing delimiter was present

    def to_dict(self) -> dict:
        return {
            "boundary": self.boundary,
            "parts": [part.to_dict() for part in self.parts],
            "notes": list(self.notes),
            "closed": self.closed,
        }


def _utf8_or_latin1(text: str) -> str:
    """Header text was decoded as ISO-8859-1; show it as UTF-8 when it is valid UTF-8."""
    if text.isascii():
        return text
    try:
        return text.encode("latin-1").decode("utf-8")
    except UnicodeError:
        return text


def _extended_value(value: str) -> Optional[str]:
    """Decode an RFC 8187 ``charset'lang'percent-encoded`` parameter value."""
    charset, quote1, rest = value.partition("'")
    _, quote2, encoded = rest.partition("'")
    if not quote1 or not quote2:
        return None
    codec = _codec_name(charset)
    if not codec:
        return None
    try:
        return unquote_to_bytes(encoded).decode(codec, "replace")
    except (LookupError, UnicodeError, ValueError):
        return None


def _delimiter_tail(body: bytes, after: int) -> tuple[str, int]:
    """Classify what follows a ``--boundary`` match: ("close" | "part" | "eof" | "no", next offset)."""
    if body[after:after + 2] == b"--":
        return "close", after + 2
    window = body[after:after + 258]
    padding = len(window) - len(window.lstrip(b" \t"))
    rest = window[padding:]
    if rest.startswith(b"\r\n"):
        return "part", after + padding + 2
    if rest.startswith(b"\n"):
        return "part", after + padding + 1
    if not rest and after + padding >= len(body):
        return "eof", len(body)
    return "no", after


def _next_delimiter(body: bytes, delimiter: bytes, start: int) -> tuple[int, int, str, bool]:
    """Find the next delimiter line at or after ``start``.

    Returns ``(end of preceding content, offset after the delimiter line, kind,
    bare_lf)`` with ``kind`` "close", "part", "eof" or "none".
    """
    needle = b"\n" + delimiter
    search = start
    while True:
        index = body.find(needle, search)
        if index < 0:
            return len(body), len(body), "none", False
        kind, following = _delimiter_tail(body, index + len(needle))
        if kind == "no":
            search = index + 1
            continue
        if index > start and body[index - 1:index] == b"\r":
            return index - 1, following, kind, False
        return index, following, kind, True


def _split_part(region: bytes) -> tuple[list[tuple[str, str]], bytes, bool]:
    """Split one part into header pairs and body. The flag is False when no blank line was found."""
    rows: list[bytes] = []
    pos = 0
    size = len(region)
    while True:
        if pos >= size:
            return _part_headers(rows), b"", False
        newline = region.find(b"\n", pos, pos + _MAX_PART_HEADER_LINE + 2)
        if newline < 0:
            if size - pos > _MAX_PART_HEADER_LINE:
                raise HttpRawError(f"a part header line is longer than {_MAX_PART_HEADER_LINE} bytes")
            rows.append(region[pos:])
            return _part_headers(rows), b"", False
        line = region[pos:newline]
        pos = newline + 1
        if line.endswith(b"\r"):
            line = line[:-1]
        if not line:
            return _part_headers(rows), region[pos:], True
        if len(rows) >= _MAX_PART_HEADERS:
            raise HttpRawError(f"a part has more than {_MAX_PART_HEADERS} header lines")
        rows.append(line)


def _part_headers(rows: Sequence[bytes]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for row in rows:
        if row[:1] in (b" ", b"\t") and out:
            name, value = out[-1]
            extra = row.strip(b" \t").decode("latin-1")
            out[-1] = (name, f"{value} {extra}".strip())
            continue
        name, colon, value = row.partition(b":")
        if not colon:
            continue
        out.append((name.strip(b" \t").decode("latin-1"), value.strip(b" \t").decode("latin-1")))
    return out


def parse_multipart(body: Any, content_type: Any, *, max_parts: int = MAX_MULTIPART_PARTS,
                    max_part_body: int = MAX_PART_BODY_BYTES) -> MultipartForm:
    """Parse a ``multipart/form-data`` body into :class:`MultipartPart` objects.

    ``content_type`` is the Content-Type header value carrying the boundary.
    Each part keeps at most ``max_part_body`` bytes of its body (``size`` is the
    full size, ``truncated`` says whether bytes were cut). Raises
    :class:`HttpRawError` when the content type is not multipart, the boundary
    is missing or absent from the body, or a cap is exceeded.
    """
    data = _as_bytes(body)
    if len(data) > MAX_BODY_BYTES:
        raise HttpRawError(f"body is larger than {MAX_BODY_BYTES} bytes")
    mime, params = parse_content_type(content_type)
    if not mime.startswith("multipart/"):
        raise HttpRawError("content type is not multipart")
    boundary = params.get("boundary", "")
    if not boundary:
        raise HttpRawError("content type has no boundary parameter")
    if len(boundary) > 200 or _CTL_RE.search(boundary):
        raise HttpRawError("boundary parameter is not usable")
    form = MultipartForm(boundary=boundary)
    if mime != "multipart/form-data":
        form.notes.append(f"media type is {clip(mime, 60)}, not multipart/form-data")
    if not _BOUNDARY_RE.fullmatch(boundary):
        form.notes.append("boundary is not a valid RFC 2046 boundary (1-70 characters, restricted set)")
    delimiter = b"--" + _encode_head_text(boundary)

    kind = "no"
    pos = 0
    if data.startswith(delimiter):
        kind, pos = _delimiter_tail(data, len(delimiter))
    if kind == "no":
        end, pos, kind, _ = _next_delimiter(data, delimiter, 0)
        if kind == "none":
            raise HttpRawError("boundary was not found in the body")
        if end > 0:
            form.notes.append(f"{end} byte(s) of preamble before the first delimiter were ignored")

    bare_lf = False
    while kind == "part":
        if len(form.parts) >= max_parts:
            raise HttpRawError(f"body has more than {max_parts} parts")
        # The search starts one byte early so an empty part directly followed
        # by the next delimiter line is still found.
        end, following, kind, bare = _next_delimiter(data, delimiter, max(pos - 1, 0))
        if end < pos:
            end, bare = pos, False
        bare_lf = bare_lf or (bare and kind != "none")
        region = data[pos:end]
        headers, content, separated = _split_part(region)
        if not separated and region:
            form.notes.append(f"part {len(form.parts) + 1} has no empty line between its headers and body")
        disposition, dparams = _parse_params(bound(get_header(headers, "content-disposition") or "",
                                                   _MAX_PARAM_HEADER_CHARS))
        name = dparams.get("name")
        filename = dparams.get("filename")
        if "filename*" in dparams:
            filename = _extended_value(dparams["filename*"]) or filename
        if disposition.lower() != "form-data":
            form.notes.append(f"part {len(form.parts) + 1} has no form-data Content-Disposition")
        form.parts.append(MultipartPart(
            name=None if name is None else _utf8_or_latin1(name),
            filename=None if filename is None else _utf8_or_latin1(filename),
            content_type=get_header(headers, "content-type") or "",
            body=content[:max_part_body],
            size=len(content),
            truncated=len(content) > max_part_body,
            headers=headers,
        ))
        if kind == "none":
            form.closed = False
            form.notes.append("the closing delimiter is missing; the last part runs to the end of the body")
            break
        pos = following
    if kind == "eof":
        form.closed = False
        form.notes.append("the body ends at a delimiter that is not the closing delimiter")
    elif kind == "close" and data[pos:].strip(b" \t\r\n"):
        form.notes.append(f"{len(data) - pos} byte(s) follow the closing delimiter")
    if bare_lf:
        form.notes.append("a bare LF precedes a delimiter where CRLF is expected")
    return form


def _quoted_param(text: Any, what: str) -> bytes:
    if not isinstance(text, str):
        raise HttpRawError(f"multipart {what} must be text")
    if "\r" in text or "\n" in text or "\x00" in text:
        raise HttpRawError(f"multipart {what} contains CR, LF or NUL")
    try:
        # Browsers percent-encode the double quote inside the quoted parameter.
        return text.replace('"', "%22").encode("utf-8")
    except UnicodeEncodeError:
        raise HttpRawError(f"multipart {what} cannot be encoded") from None


def build_multipart(parts: Sequence[Any], *, boundary: Optional[str] = None) -> tuple[bytes, str]:
    """Build a ``multipart/form-data`` body. Returns ``(body, Content-Type value)``.

    ``parts`` holds :class:`MultipartPart` objects or ``(name, value)``,
    ``(name, value, filename)`` or ``(name, value, filename, content_type)``
    tuples. Without ``boundary`` a deterministic one is derived from the
    content. Raises :class:`HttpRawError` for CR/LF in a name, filename or
    content type, for a truncated part, and for a boundary that is invalid or
    occurs inside a part.
    """
    built: list[tuple[bytes, bytes]] = []
    total = 0
    if isinstance(parts, (str, bytes, bytearray, Mapping)):
        raise HttpRawError("parts must be a sequence of parts")
    try:
        parts = list(parts)
    except TypeError:
        raise HttpRawError("parts must be a sequence of parts") from None
    if len(parts) > MAX_MULTIPART_PARTS:
        raise HttpRawError(f"at most {MAX_MULTIPART_PARTS} parts can be built")
    for item in parts:
        if isinstance(item, MultipartPart):
            if item.truncated or item.size != len(item.body):
                raise HttpRawError("a truncated part cannot be rebuilt")
            name, value, filename, content_type = item.name, item.body, item.filename, item.content_type
        elif isinstance(item, (tuple, list)) and 2 <= len(item) <= 4:
            name, value = item[0], item[1]
            filename = item[2] if len(item) > 2 else None
            content_type = item[3] if len(item) > 3 else ""
        else:
            raise HttpRawError("each part must be a MultipartPart or a (name, value[, filename[, content_type]]) tuple")
        head = b'Content-Disposition: form-data; name="' + _quoted_param(name or "", "name") + b'"'
        if filename is not None:
            head += b'; filename="' + _quoted_param(filename, "filename") + b'"'
        if content_type:
            if not isinstance(content_type, str) or _CTL_RE.search(content_type):
                raise HttpRawError("multipart content type contains control characters")
            head += b"\r\nContent-Type: " + _encode_head_text(content_type)
        data = _as_bytes(value, "part value")
        total += len(data) + len(head)
        if total > MAX_BODY_BYTES:
            raise HttpRawError(f"body is larger than {MAX_BODY_BYTES} bytes")
        built.append((head, data))

    if boundary is None:
        digest = hashlib.sha256()
        for head, data in built:
            digest.update(head)
            digest.update(b"\x00")
            digest.update(data)
            digest.update(b"\x00")
        seed = digest.hexdigest()
        for attempt in range(32):
            candidate = f"----RavenFormBoundary{seed[attempt:attempt + 24]}"
            marker = b"--" + candidate.encode("ascii")
            if not any(marker in data or marker in head for head, data in built):
                boundary = candidate
                break
        else:  # pragma: no cover - needs 32 crafted collisions
            raise HttpRawError("no free boundary could be derived")
    else:
        if not isinstance(boundary, str) or not _BOUNDARY_RE.fullmatch(boundary):
            raise HttpRawError("boundary is not a valid RFC 2046 boundary")
        marker = b"--" + boundary.encode("ascii")
        if any(marker in data or marker in head for head, data in built):
            raise HttpRawError("boundary occurs inside a part")

    delimiter = b"--" + boundary.encode("ascii")
    out: list[bytes] = []
    for head, data in built:
        out += [delimiter, b"\r\n", head, b"\r\n\r\n", data, b"\r\n"]
    out += [delimiter, b"--\r\n"]
    plain = _TOKEN_RE.fullmatch(boundary) is not None
    content_type = f"multipart/form-data; boundary={boundary}" if plain else f'multipart/form-data; boundary="{boundary}"'
    return b"".join(out), content_type


# --------------------------------------------------------------------------- urlencoded forms

def parse_urlencoded(body: Any, *, charset: str = "utf-8", max_pairs: int = MAX_FORM_PAIRS) -> list[tuple[str, str]]:
    """Decode ``a=1&b=2`` into ordered ``(name, value)`` pairs, duplicates kept.

    ``+`` means space, invalid percent escapes are kept literally, undecodable
    bytes become U+FFFD and a name without ``=`` gets an empty value. Raises
    :class:`HttpRawError` when a size cap is exceeded or the charset is unknown.
    """
    data = _as_bytes(body)
    if len(data) > MAX_BODY_BYTES:
        raise HttpRawError(f"body is larger than {MAX_BODY_BYTES} bytes")
    codec = _codec_name(charset)
    if not codec:
        raise HttpRawError("charset is not a known text encoding")
    if data.count(b"&") >= max_pairs:
        raise HttpRawError(f"form has more than {max_pairs} fields")
    pairs: list[tuple[str, str]] = []
    for item in data.split(b"&"):
        if not item:
            continue
        name, _, value = item.partition(b"=")
        pairs.append((
            unquote_to_bytes(name.replace(b"+", b" ")).decode(codec, "replace"),
            unquote_to_bytes(value.replace(b"+", b" ")).decode(codec, "replace"),
        ))
    return pairs


def build_urlencoded(pairs: Any, *, charset: str = "utf-8") -> bytes:
    """Encode ordered ``(name, value)`` pairs (or a mapping) as an urlencoded body."""
    codec = _codec_name(charset)
    if not codec:
        raise HttpRawError("charset is not a known text encoding")
    rows = pairs.items() if isinstance(pairs, Mapping) else pairs
    out: list[str] = []
    try:
        for row in rows:
            name, value = row
            if len(out) >= MAX_FORM_PAIRS:
                raise HttpRawError(f"form has more than {MAX_FORM_PAIRS} fields")
            encoded = []
            for item in (name, value):
                if item is None:
                    item = ""
                if not isinstance(item, (str, bytes, bytearray)):
                    item = str(item)
                raw = bytes(item) if isinstance(item, (bytes, bytearray)) else item.encode(codec, "replace")
                encoded.append(quote_plus(raw, safe=""))
            out.append(f"{encoded[0]}={encoded[1]}")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, HttpRawError):
            raise
        raise HttpRawError("pairs must be a mapping or a sequence of (name, value) pairs") from None
    return "&".join(out).encode("ascii")


# --------------------------------------------------------------------------- diff

def _first_difference(a: bytes, b: bytes) -> Optional[int]:
    if a == b:
        return None
    limit = min(len(a), len(b))
    step = 4096
    start = 0
    while start < limit and a[start:start + step] == b[start:start + step]:
        start += step
    for index in range(start, min(start + step, limit)):
        if a[index] != b[index]:
            return index
    return limit


def _grouped(headers: Sequence[tuple[str, str]]) -> dict[str, tuple[str, list[str]]]:
    groups: dict[str, tuple[str, list[str]]] = {}
    for name, value in headers:
        key = _norm(name)
        if key not in groups:
            groups[key] = (name, [])
        groups[key][1].append(value)
    return groups


def _shown(name: str, values: Sequence[str], redact: bool) -> list[str]:
    if redact and is_sensitive_header(name):
        return [_mask_header_value(name, value) for value in values]
    return list(values)


def diff_requests(a: RawRequest, b: RawRequest, *, redact: bool = True) -> dict:
    """Describe how request ``b`` differs from request ``a``.

    Header names are compared case-insensitively and all values of a repeated
    header are compared in order. Bodies are compared as bytes and described by
    size, hash and the offset of the first differing byte; body content is not
    included. With ``redact`` the values of sensitive headers and sensitive
    query parameters are masked (a masked ``changed`` entry can therefore show
    the same text on both sides).
    """
    def side(value_a: str, value_b: str, url_like: bool = False) -> Optional[dict]:
        if value_a == value_b:
            return None
        if url_like and redact:
            return {"a": _redact_url_text(value_a), "b": _redact_url_text(value_b)}
        return {"a": value_a, "b": value_b}

    headers_a = _pairs(a.headers)
    headers_b = _pairs(b.headers)
    groups_a = _grouped(headers_a)
    groups_b = _grouped(headers_b)
    added = [
        {"name": name, "values": _shown(name, values, redact)}
        for key, (name, values) in groups_b.items() if key not in groups_a
    ]
    removed = [
        {"name": name, "values": _shown(name, values, redact)}
        for key, (name, values) in groups_a.items() if key not in groups_b
    ]
    changed = [
        {"name": name, "a": _shown(name, values, redact), "b": _shown(name, groups_b[key][1], redact)}
        for key, (name, values) in groups_a.items()
        if key in groups_b and values != groups_b[key][1]
    ]
    order_a = [_norm(name) for name, _ in headers_a]
    order_b = [_norm(name) for name, _ in headers_b]
    reordered = order_a != order_b and sorted(order_a) == sorted(order_b)

    body_a = _as_bytes(a.body)
    body_b = _as_bytes(b.body)
    body = {
        "equal": body_a == body_b,
        "a_size": len(body_a),
        "b_size": len(body_b),
        "a_sha256": hashlib.sha256(body_a).hexdigest(),
        "b_sha256": hashlib.sha256(body_b).hexdigest(),
        "first_difference": _first_difference(body_a, body_b),
    }
    result = {
        "method": side(a.method, b.method),
        "target": side(a.target, b.target, url_like=True),
        "http_version": side(a.http_version, b.http_version),
        "headers": {"added": added, "removed": removed, "changed": changed, "reordered": reordered},
        "body": body,
    }
    result["identical"] = (
        result["method"] is None and result["target"] is None and result["http_version"] is None
        and not added and not removed and not changed and not reordered and body["equal"]
    )
    return result
