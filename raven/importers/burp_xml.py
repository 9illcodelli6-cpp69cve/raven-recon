"""Offline importer for Burp Suite XML exports.

Reads two documents a researcher exports from their own Burp project:

* the "Save items" export of proxy history or site map (root ``<items>``), turned
  into :class:`ImportedRequest` objects by :func:`import_burp_items`;
* the issues export (root ``<issues>``), turned into candidate-finding dicts by
  :func:`import_burp_issues`. Burp's severity is a review priority here, never a
  verdict: every candidate carries ``status: "candidate-imported"`` and still
  needs a human to reproduce it.

XML safety:

* The parser never receives a DTD. Any document containing a DOCTYPE or ENTITY
  declaration (case-insensitive, anywhere in the text) is refused before parsing,
  so entities are never expanded and nothing external is ever referenced.
* Genuine Burp exports start with a small internal DTD that only declares
  elements and attribute lists. Such files are refused by default as well. With
  ``allow_burp_dtd=True`` that one shape (``<!DOCTYPE items|issues [`` followed by
  ``<!ELEMENT>`` / ``<!ATTLIST>`` declarations only) is cut out of the text before
  the scan and the parse; every other DOCTYPE is still refused.
* Bytes are decoded here (UTF-8, UTF-16/32 with a BOM, Latin-1, Windows-1252) and
  the parser is pinned to UTF-8, so a declared encoding cannot make the parser
  read different characters than the ones that were scanned.
* Size, item count, nesting depth and per-record element count are capped, and
  parsing is incremental with elements released as they are consumed.

Limits, by design:

* Nothing is fetched, written or executed; raw requests are parsed, never sent.
* The DOCTYPE/ENTITY scan covers the whole text, so a document that merely quotes
  ``<!DOCTYPE`` in an unencoded (``base64="false"``) request or response, or in an
  issue description, is refused too. Re-export with Base64 encoding enabled.
* Malformed XML fails the whole import with :class:`ImportError_`; there is no
  partial result.
* Compressed (``Content-Encoding``) and binary bodies are described by size and
  digest instead of being embedded; text bodies are cut at ``max_body_chars``.
* Repeated request headers are joined with ``", "`` (``Cookie`` with ``"; "``);
  repeated ``Set-Cookie`` response headers are joined with a line break.
* Headers and bodies of imported requests are kept verbatim because they are
  meant to be replayed by the researcher; use ``ImportedRequest.to_dict()`` for
  display. Skip labels, summaries and issue candidates are redacted here, on a
  best-effort basis for free text.
* Issue text is converted to plain text. It may still contain markup characters
  as literal text (quoted payloads); a renderer must escape it.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import hashlib
import html
import ipaddress
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Any, Iterator, Optional
from urllib.parse import quote, urlsplit

from ..analyzers.base import bound, clip, redact
from ..scope import canonical_url, hostname
from .base import (
    ImportError_,
    ImportResult,
    ImportedRequest,
    MAX_IMPORT_BYTES,
    MAX_ITEMS,
    SENSITIVE_HEADERS,
    in_scope,
)

__all__ = [
    "SOURCE",
    "STATUS_CANDIDATE",
    "MAX_BURP_CHARS",
    "MAX_BURP_ITEMS",
    "MAX_BURP_ISSUES",
    "DEFAULT_MAX_BODY_CHARS",
    "BurpIssue",
    "detect_burp_format",
    "import_burp_items",
    "import_burp_issues",
    "burp_summary",
]

SOURCE = "burp"
STATUS_CANDIDATE = "candidate-imported"

MAX_BURP_CHARS = MAX_IMPORT_BYTES
MAX_BURP_ITEMS = MAX_ITEMS
MAX_BURP_ISSUES = 10_000
MAX_XML_DEPTH = 32
MAX_RECORD_ELEMENTS = 5_000        # elements inside one <item> / <issue>
PREFIX_SCAN_CHARS = 65_536
MAX_DTD_CHARS = 16_384
MAX_HEAD_BYTES = 65_536            # request line / status line plus headers
MAX_HEADERS = 200
MAX_HEADER_VALUE_CHARS = 8_192
DEFAULT_MAX_BODY_CHARS = 262_144
MAX_BODY_CHARS_LIMIT = 4 * 1024 * 1024
MAX_HTML_INPUT_CHARS = 200_000
MAX_ISSUE_TEXT_CHARS = 20_000
MAX_TAG_CHARS = 1_000
MAX_PATH_CHARS = 2_048
MAX_REFERENCES = 20
MAX_HOSTS = 1_000
MAX_WARNINGS = 200
SUMMARY_TOP = 50

_FORBIDDEN_DECL = re.compile(r"<!\s{0,16}(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_XML_DECL = re.compile(r"\ufeff?<\?xml\s[^<>]{0,1000}\?>")
_XML_ENCODING_BYTES = re.compile(
    rb"\s{0,8}<\?xml[^>]{0,200}?encoding\s{0,4}=\s{0,4}[\"']([A-Za-z0-9._-]{1,40})[\"']"
)
_BURP_PROLOG = re.compile(r"\ufeff?(?:<\?xml\s[^<>]{0,200}\?>)?\s{0,1024}")
_BURP_DOCTYPE_HEAD = re.compile(r"<!DOCTYPE\s{1,16}(?:items|issues)\s{0,16}\[")
_BURP_DTD_DECL = re.compile(r"\s{0,64}<!(?:ELEMENT|ATTLIST)\s[^<>%&\[\]]{1,400}>")
_BURP_DTD_END = re.compile(r"\]\s{0,16}>")
_ROOT_TAG = re.compile(r"<([A-Za-z_][A-Za-z0-9_.:-]{0,63})(?=[\s/>])")

_DOCUMENT_CODECS = {
    "utf-8": "utf-8", "utf8": "utf-8", "us-ascii": "utf-8", "ascii": "utf-8",
    "iso-8859-1": "latin-1", "iso8859-1": "latin-1", "latin-1": "latin-1",
    "latin1": "latin-1", "windows-1252": "cp1252", "cp1252": "cp1252",
}
_BODY_CODECS = dict(_DOCUMENT_CODECS)

_BLANK_LINE = re.compile(rb"\r?\n\r?\n")
_HEADER_NAME = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,128}")
_METHOD = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
_CHARSET = re.compile(r"charset\s{0,4}=\s{0,4}[\"']?([A-Za-z0-9._-]{1,40})", re.IGNORECASE)
_CONTROL_TABLE = {c: None for c in (*range(0, 9), *range(10, 32), 127)}
_TEXT_CONTROL_TABLE = {c: None for c in (*range(0, 9), 11, 12, *range(14, 32), 127)}
_BINARY_HINT_TABLE = {c: None for c in (*range(0, 9), 11, *range(14, 32), *range(127, 160))}
_BINARY_MEDIA = (
    "image/", "audio/", "video/", "font/", "application/octet-stream",
    "application/zip", "application/gzip", "application/pdf", "application/wasm",
    "application/x-protobuf", "application/grpc",
)
# Characters a request target may keep; everything else is percent-encoded so a
# payload path survives URL canonicalisation instead of being rejected.
_TARGET_SAFE = "/%:@!$&'()*+,;=-._~?[]"

_SENSITIVE_WORDS = (
    "password", "passwd", "pwd", "passphrase", "secret", "token", "api_key",
    "api-key", "apikey", "access_key", "accesskey", "private_key", "session",
    "signature", "credential", "auth", "cookie", "jwt",
)
_SENSITIVE_NAME = re.compile("|".join(re.escape(w) for w in _SENSITIVE_WORDS), re.IGNORECASE)
_NOT_TOKEN_CHAR = r"(?<![A-Za-z0-9_\-])"
# Vendor token prefixes are assembled from pieces so no literal resembles a key.
_TOKEN_PREFIXES = (
    "sk_" "live_", "sk_" "test_", "rk_" "live_", "AK" "IA", "AS" "IA", "gh" "p_",
    "gh" "o_", "gh" "s_", "gh" "u_", "github_" "pat_", "gl" "pat-", "xox" "b-",
    "xox" "p-", "xox" "a-", "AI" "za",
)


def _first_letters(words: Any) -> str:
    return "(?=[" + "".join(sorted({word[0] for word in words})) + "])"


# One pattern, one pass: masked text is never rescanned, and every alternative
# starts with a cheap test (first letter or lookbehind) and has bounded repeats.
#   header  - a credential-bearing header name and the rest of its line
#   scheme  - "Bearer <token>" / "Basic <token>"
#   token   - JSON Web Tokens and vendor-prefixed keys
#   key     - a sensitive name followed by ":" or "=" and a quoted or bare value
_MASK = re.compile(
    r"(?P<header>(?i:" + _first_letters(SENSITIVE_HEADERS) + r"\b(?P<header_name>"
    + "|".join(re.escape(name) for name in sorted(SENSITIVE_HEADERS))
    + r"))[ \t]{0,4}:[ \t]{0,4})(?P<header_value>[^\r\n]{1,8192})"
    r"|(?P<scheme>(?i:\b(?:bearer|basic))\s{1,3})(?P<credential>[A-Za-z0-9._~+/=\-]{16,2048})"
    r"|(?P<token>" + _NOT_TOKEN_CHAR + r"(?:"
    r"eyJ[A-Za-z0-9_\-]{8,2048}\.[A-Za-z0-9_\-]{4,2048}\.[A-Za-z0-9_\-]{0,2048}"
    r"|(?:" + "|".join(re.escape(prefix) for prefix in _TOKEN_PREFIXES) + r")"
    r"[A-Za-z0-9_\-]{12,512}))"
    r"|(?P<key>(?i:" + _first_letters(_SENSITIVE_WORDS) + r"(?:"
    + "|".join(re.escape(word) for word in _SENSITIVE_WORDS)
    + r"))[A-Za-z0-9_.\-]{0,40}[\"']?\s{0,3}[:=]\s{0,3})(?:"
    r"(?P<quote>[\"'])(?P<quoted>(?:[^\"'\\\r\n]|\\[^\r\n]){1,2048})(?P=quote)"
    r"|(?P<open>[\"']?)(?P<bare>[^\s\"'&<>]{1,2048}))"
)

_HTML_TAG_NAME = re.compile(r"/?([A-Za-z][A-Za-z0-9]{0,15})")
_HTML_BLOCK = frozenset({
    "p", "br", "div", "ul", "ol", "tr", "table", "pre", "blockquote", "hr",
    "h1", "h2", "h3", "h4", "h5", "h6",
})
_HTML_DROP_CONTENT = {
    "script": re.compile(r"</script[^<>]{0,64}>", re.IGNORECASE),
    "style": re.compile(r"</style[^<>]{0,64}>", re.IGNORECASE),
}
_LONG_CHARREF = re.compile(r"&(#(?:[0-9]{8}|[xX][0-9a-fA-F]{7}))")
_URL_IN_TEXT = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{1,500}")
_CWE = re.compile(r"CWE-([0-9]{1,6})")

_SEVERITY_MAP = {
    "critical": "high", "high": "high", "medium": "medium", "low": "low",
    "information": "info", "informational": "info", "info": "info",
    "false positive": "info",
}
_CONFIDENCE_SCORES = {"certain": 0.9, "firm": 0.7, "tentative": 0.4}
_SEVERITY_ORDER = ("high", "medium", "low", "info")

_ITEM_FIELDS = frozenset({
    "time", "url", "host", "port", "protocol", "method", "path", "extension",
    "request", "status", "responselength", "mimetype", "response", "comment",
})
_ISSUE_FIELDS = frozenset({
    "serialNumber", "type", "name", "host", "path", "location", "severity",
    "confidence", "issueBackground", "remediationBackground", "issueDetail",
    "remediationDetail", "references", "vulnerabilityClassifications",
})


# --------------------------------------------------------------------------- #
# Document loading and XML safety
# --------------------------------------------------------------------------- #

def _decode_document(raw: bytes) -> str:
    """Decode an export to text here, so the scan and the parser see the same characters."""
    if raw.startswith(codecs.BOM_UTF8):
        return raw[len(codecs.BOM_UTF8):].decode("utf-8", "replace")
    if raw.startswith((codecs.BOM_UTF32_LE, codecs.BOM_UTF32_BE)):
        return raw.decode("utf-32", "replace")
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16", "replace")
    codec = "utf-8"
    declared = _XML_ENCODING_BYTES.match(raw[:256])
    if declared:
        name = declared.group(1).decode("ascii", "replace").lower()
        codec = _DOCUMENT_CODECS.get(name, "")
        if not codec:
            raise ImportError_(f"unsupported XML encoding: {clip(name, 40)}")
    return raw.decode(codec, "replace")


def _strip_burp_dtd(text: str) -> str:
    """Cut out Burp's own element-declaration-only DTD; leave anything else in place."""
    start = text.find("<!DOCTYPE", 0, PREFIX_SCAN_CHARS)
    if start < 0 or not _BURP_PROLOG.fullmatch(text, 0, start):
        return text
    head = _BURP_DOCTYPE_HEAD.match(text, start)
    if head is None:
        return text
    bracket = text.find("]", head.end(), head.end() + MAX_DTD_CHARS)
    if bracket < 0:
        return text
    close = _BURP_DTD_END.match(text, bracket)
    if close is None:
        return text
    pos = head.end()
    while True:
        decl = _BURP_DTD_DECL.match(text, pos, bracket)
        if decl is None:
            break
        pos = decl.end()
    if text[pos:bracket].strip():
        return text
    # Line breaks are kept so parse-error positions still match the file.
    return text[:start] + "\n" * text.count("\n", start, close.end()) + text[close.end():]


def _load_document(data: Any, allow_burp_dtd: bool) -> str:
    """Return the export as bounded text that contains no DTD, or raise ``ImportError_``."""
    if isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_BURP_CHARS:
            raise ImportError_(f"document is larger than {MAX_BURP_CHARS} bytes")
        text = _decode_document(bytes(data))
    elif isinstance(data, str):
        text = data
    else:
        raise ImportError_("expected the export as str or bytes")
    if len(text) > MAX_BURP_CHARS:
        raise ImportError_(f"document is larger than {MAX_BURP_CHARS} characters")
    if not text.strip():
        raise ImportError_("document is empty")
    if allow_burp_dtd:
        text = _strip_burp_dtd(text)
    found = _FORBIDDEN_DECL.search(text, 0, PREFIX_SCAN_CHARS) or _FORBIDDEN_DECL.search(text)
    if found:
        kind = "ENTITY" if found.group(0).upper().endswith("ENTITY") else "DOCTYPE"
        hint = "" if allow_burp_dtd else (
            "; pass allow_burp_dtd=True to accept the element-only DTD Burp writes"
        )
        raise ImportError_(
            f"document contains a {kind} declaration; DTDs and entities are refused{hint}"
        )
    declaration = _XML_DECL.match(text)
    if declaration:
        # The parser is pinned to UTF-8, so the declared encoding must not apply.
        text = text[declaration.end():]
    elif text.startswith("\ufeff"):
        text = text[1:]
    return text


class _Utf8Reader:
    """File-like view over text that hands the parser UTF-8 chunks without a full copy."""

    def __init__(self, text: str):
        self._text = text
        self._pos = 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = len(self._text)
        chunk = self._text[self._pos:self._pos + size]
        self._pos += len(chunk)
        return chunk.encode("utf-8", "replace")


def _records(text: str, root_tag: str, record_tag: str, root_attrs: dict) -> Iterator[Any]:
    """Yield each ``record_tag`` child of the root, releasing it once the caller is done."""
    depth = 0
    inner = 0
    root = None
    try:
        # An explicit parser encoding overrides whatever the document declares.
        events = ET.iterparse(
            _Utf8Reader(text), events=("start", "end"), parser=ET.XMLParser(encoding="utf-8"))
        for event, elem in events:
            if event == "start":
                depth += 1
                if depth > MAX_XML_DEPTH:
                    raise ImportError_(f"XML is nested deeper than {MAX_XML_DEPTH} levels")
                if depth == 1:
                    if elem.tag != root_tag:
                        raise ImportError_(
                            f"not a Burp {root_tag} export (root element is {clip(elem.tag, 60)!r})"
                        )
                    root = elem
                    root_attrs.update(elem.attrib)
                elif depth > 2:
                    inner += 1
                    if inner > MAX_RECORD_ELEMENTS:
                        raise ImportError_(
                            f"a record holds more than {MAX_RECORD_ELEMENTS} elements"
                        )
                continue
            if depth == 2:
                if elem.tag == record_tag:
                    yield elem
                inner = 0
                if root is not None:
                    root.clear()
            depth -= 1
    except ImportError_:
        raise
    except ET.ParseError as exc:
        raise ImportError_(f"malformed XML: {clip(exc, 200)}") from None
    except (ValueError, UnicodeError, OverflowError) as exc:
        raise ImportError_(f"XML could not be parsed: {type(exc).__name__}") from None


def _children(elem: Any, wanted: frozenset) -> dict:
    """First child element per wanted tag."""
    found: dict = {}
    for child in elem:
        tag = child.tag
        if isinstance(tag, str) and tag in wanted and tag not in found:
            found[tag] = child
    return found


def _text_of(elem: Any) -> str:
    return (elem.text or "") if elem is not None else ""


def _payload(elem: Any) -> tuple[Optional[bytes], str]:
    """Raw bytes of a ``<request>`` / ``<response>`` element and a problem label."""
    data = _text_of(elem)
    if not data.strip():
        return None, "missing"
    if (elem.get("base64") or "").strip().lower() == "true":
        try:
            return base64.b64decode("".join(data.split()), validate=True), ""
        except (binascii.Error, ValueError):
            return None, "invalid-base64"
    return data.encode("utf-8", "replace"), ""


# --------------------------------------------------------------------------- #
# Raw HTTP messages
# --------------------------------------------------------------------------- #

@dataclass
class _HttpMessage:
    """A raw HTTP/1.x style message split into start line, headers and body."""

    start: tuple = ()
    headers: dict = field(default_factory=dict)
    pairs: list = field(default_factory=list)       # the same, repeated names kept apart
    body: bytes = b""
    malformed_lines: int = 0


def _parse_http(raw: bytes) -> _HttpMessage:
    """Split a raw message on the first blank line; CRLF and bare LF are both accepted."""
    raw = raw.lstrip(b"\r\n")
    blank = _BLANK_LINE.search(raw, 0, MAX_HEAD_BYTES)
    if blank:
        head, body = raw[:blank.start()], raw[blank.end():]
    else:
        head, body = raw[:MAX_HEAD_BYTES], b""
    lines = head.decode("utf-8", "replace").split("\n", MAX_HEADERS * 4)
    message = _HttpMessage(start=tuple(lines[0].split(None, 2)), body=body)
    seen: dict = {}
    last = None
    for line in lines[1:MAX_HEADERS * 4]:
        line = line.rstrip("\r")
        if not line.strip():
            continue
        if line[0] in " \t":
            # Obsolete line folding continues the previous header value.
            if last is not None:
                more = " " + line.translate(_CONTROL_TABLE).strip()
                message.headers[last] = (message.headers[last] + more)[:MAX_HEADER_VALUE_CHARS]
                message.pairs[-1] = (message.pairs[-1][0], (message.pairs[-1][1] + more)[:MAX_HEADER_VALUE_CHARS])
            else:
                message.malformed_lines += 1
            continue
        name, colon, value = line.partition(":")
        if not colon or not _HEADER_NAME.fullmatch(name):
            message.malformed_lines += 1
            last = None
            continue
        value = value.translate(_CONTROL_TABLE).strip()[:MAX_HEADER_VALUE_CHARS]
        lower = name.lower()
        key = seen.get(lower)
        if key is None:
            if len(message.headers) >= MAX_HEADERS:
                message.malformed_lines += 1
                last = None
                continue
            seen[lower] = name
            message.headers[name] = value
            last = name
        else:
            glue = "\n" if lower == "set-cookie" else ("; " if lower == "cookie" else ", ")
            message.headers[key] = (message.headers[key] + glue + value)[:MAX_HEADER_VALUE_CHARS]
            last = key
        message.pairs.append((name, value))
    return message


def _header(headers: dict, name: str) -> str:
    for key, value in headers.items():
        if key.lower() == name:
            return str(value)
    return ""


def _describe_binary(body: bytes, media: str, encoding: str) -> str:
    parts = [f"{len(body)} bytes", f"content-type {clip(media, 80) or 'unknown'}"]
    if encoding:
        parts.append(f"content-encoding {clip(encoding, 40)}")
    parts.append(f"sha256 {hashlib.sha256(body).hexdigest()}")
    return "[binary body omitted: " + ", ".join(parts) + "]"


def _body_text(body: bytes, headers: dict, limit: int) -> tuple[Optional[str], list]:
    """Body as text cut to ``limit`` characters, or a description when it is not text."""
    if not body:
        return None, []
    content_type = _header(headers, "content-type")[:300].lower()
    media = content_type.split(";", 1)[0].strip()
    encoding = _header(headers, "content-encoding")[:80].strip().lower()
    if encoding == "identity":
        encoding = ""
    if encoding or media.startswith(_BINARY_MEDIA):
        return _describe_binary(body, media, encoding), ["binary"]
    codec = "utf-8"
    charset = _CHARSET.search(content_type)
    if charset:
        codec = _BODY_CODECS.get(charset.group(1).lower(), "utf-8")
    window = body[:limit * 4 + 4]
    whole = len(window) == len(body)
    try:
        text = codecs.getincrementaldecoder(codec)("strict").decode(window, final=whole)
    except UnicodeDecodeError:
        text = window.decode("latin-1")
    sample = text[:4096]
    controls = len(sample) - len(sample.translate(_BINARY_HINT_TABLE))
    if "\x00" in sample or controls * 20 > len(sample):
        return _describe_binary(body, media, encoding), ["binary"]
    if len(text) > limit or not whole:
        return text[:limit], ["truncated"]
    return text, []


# --------------------------------------------------------------------------- #
# URLs, redaction and text
# --------------------------------------------------------------------------- #

def _target_path(path: str, target: str) -> str:
    """Path and query for the URL: the ``<path>`` element, else the request target."""
    candidate = path.strip() or target.strip()
    if candidate.lower().startswith(("http://", "https://")):
        try:
            parts = urlsplit(candidate)
            candidate = (parts.path or "/") + ("?" + parts.query if parts.query else "")
        except ValueError:
            candidate = "/"
    if not candidate.startswith("/"):
        candidate = target.strip() if target.strip().startswith("/") else "/"
    return quote(candidate[:8192], safe=_TARGET_SAFE)


def _build_url(protocol: str, host: str, port: str, path: str) -> str:
    """Absolute canonical URL from the item fields, or ``""`` when they do not form one."""
    scheme = protocol.strip().lower()
    if scheme not in ("http", "https"):
        return ""
    try:
        name = hostname(host[:300])
    except (ValueError, UnicodeError):
        return ""
    default = 443 if scheme == "https" else 80
    port = port.strip()
    if port:
        if not (port.isascii() and port.isdigit() and len(port) <= 5 and 1 <= int(port) <= 65535):
            return ""
        number = int(port)
    else:
        number = default
    authority = f"[{name}]" if ":" in name else name
    if number != default:
        authority += f":{number}"
    try:
        return canonical_url(f"{scheme}://{authority}{path}")
    except (ValueError, UnicodeError):
        return ""


def _canonical_or_empty(value: str) -> str:
    try:
        return canonical_url(value[:8192])
    except (ValueError, UnicodeError):
        return ""


def _without_query(url: str) -> str:
    return url.split("?", 1)[0]


def _is_sensitive_header(name: str) -> bool:
    lower = name.lower()
    return lower in SENSITIVE_HEADERS or _SENSITIVE_NAME.search(lower) is not None


def _redact_header_value(name: str, value: str) -> str:
    if name.lower() in ("authorization", "proxy-authorization"):
        scheme, space, credential = value.partition(" ")
        if space and credential.strip():
            return f"{clip(scheme, 20)} {redact(credential.strip())}"
    return redact(value)


def _redacted_headers(headers: dict) -> dict:
    return {
        name: (_redact_header_value(name, value) if _is_sensitive_header(name) else value)
        for name, value in headers.items()
    }


def _mask_match(match: Any) -> str:
    if match.group("header") is not None:
        return match.group("header") + _redact_header_value(
            match.group("header_name"), match.group("header_value"))
    if match.group("scheme") is not None:
        return match.group("scheme") + redact(match.group("credential"))
    if match.group("token") is not None:
        return redact(match.group("token"))
    # Named values may be passwords, so not even a prefix is kept.
    if match.group("quoted") is not None:
        quote_char = match.group("quote")
        return match.group("key") + quote_char + redact(match.group("quoted"), keep=0) + quote_char
    return match.group("key") + match.group("open") + redact(match.group("bare"), keep=0)


def _mask_text(text: str) -> str:
    """Mask credential-shaped fragments in free text (best effort, bounded patterns)."""
    return _MASK.sub(_mask_match, text) if text else ""


def _unescape(text: str) -> str:
    # Oversized numeric references make html.unescape raise; keep them literal.
    text = _LONG_CHARREF.sub(lambda m: "&amp;" + m.group(1), text)
    try:
        return html.unescape(text)
    except (ValueError, OverflowError):
        return text


def _html_to_text(value: Any, limit: int = MAX_ISSUE_TEXT_CHARS) -> str:
    """Plain text from Burp's small HTML subset: tags dropped, entities decoded, secrets masked.

    Single forward pass; markup is never interpreted beyond tag names.
    """
    text = bound(value or "", MAX_HTML_INPUT_CHARS)
    out: list = []
    size = len(text)
    pos = 0
    next_gt = -1
    while pos < size:
        lt = text.find("<", pos)
        if lt < 0:
            out.append(text[pos:])
            break
        out.append(text[pos:lt])
        if text.startswith("<!--", lt):
            end = text.find("-->", lt + 4)
            pos = size if end < 0 else end + 3
            continue
        if next_gt < lt:
            next_gt = text.find(">", lt)
            if next_gt < 0:
                next_gt = size
        tag = _HTML_TAG_NAME.match(text, lt + 1)
        if tag is None or next_gt >= size or next_gt - lt > MAX_TAG_CHARS:
            out.append("<")
            pos = lt + 1
            continue
        name = tag.group(1).lower()
        closing = text[lt + 1] == "/"
        pos = next_gt + 1
        if name in _HTML_DROP_CONTENT and not closing:
            end_tag = _HTML_DROP_CONTENT[name].search(text, pos)
            if end_tag is None:
                break
            pos = end_tag.end()
        elif name == "li":
            if not closing:
                out.append("\n- ")
        elif name in _HTML_BLOCK:
            out.append("\n")
        elif name in ("td", "th"):
            out.append(" ")
    plain = _unescape("".join(out)).replace("\r", "\n").translate(_TEXT_CONTROL_TABLE)
    lines: list = []
    for line in plain.split("\n"):
        line = " ".join(line.split())
        if line or (lines and lines[-1]):
            lines.append(line)
    result = _mask_text("\n".join(lines).strip())
    return result if len(result) <= limit else result[: max(limit - 1, 0)] + "…"


# --------------------------------------------------------------------------- #
# Items export
# --------------------------------------------------------------------------- #

def _body_limit(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("max_body_chars must be a non-negative integer")
    return min(value, MAX_BODY_CHARS_LIMIT)


def _warn(result: ImportResult, message: str) -> None:
    if len(result.warnings) < MAX_WARNINGS:
        result.warnings.append(message)


def _status_code(value: str) -> Optional[int]:
    value = value.strip()
    if len(value) == 3 and value.isascii() and value.isdigit() and value[0] != "0":
        return int(value)
    return None


def _item_to_request(number: int, elem: Any, limit: int, include_responses: bool,
                     hosts: dict) -> tuple[Optional[ImportedRequest], str, str]:
    """Convert one ``<item>``; returns ``(request, label, skip_reason)``."""
    fields = _children(elem, _ITEM_FIELDS)
    tags: list = []
    flags: list = []

    raw, problem = _payload(fields.get("request"))
    message = _parse_http(raw) if raw is not None else None
    if message is None:
        flags.append(f"raw-request:{problem}")

    method = ""
    target = ""
    if message is not None and len(message.start) >= 2 and _METHOD.fullmatch(message.start[0]):
        method = message.start[0].upper()
        target = message.start[1]
    if not method:
        declared = _text_of(fields.get("method")).strip()
        if _METHOD.fullmatch(declared):
            method = declared.upper()

    host_elem = fields.get("host")
    host_text = _text_of(host_elem).strip()
    url = _build_url(
        _text_of(fields.get("protocol")), host_text, _text_of(fields.get("port")),
        _target_path(_text_of(fields.get("path")), target),
    )
    if not url:
        url = _canonical_or_empty(_text_of(fields.get("url")).strip())
    label = f"item {number}"
    if not url:
        return None, label, "no usable URL"
    label = f"item {number}: {method or '?'} {clip(_without_query(url), 200)}"
    if not method:
        return None, label, "no usable HTTP method"

    if host_elem is not None and len(hosts) < MAX_HOSTS:
        try:
            address = ipaddress.ip_address((host_elem.get("ip") or "").strip()).compressed
            hosts.setdefault(urlsplit(url).hostname or "", address)
        except ValueError:
            pass

    mimetype = clip(_text_of(fields.get("mimetype")), 40)
    if mimetype:
        tags.append(f"mimetype:{mimetype}")
    comment = clip(_mask_text(bound(_text_of(fields.get("comment")), 2000)), 200)
    if comment:
        tags.append(f"comment:{comment}")

    headers: dict = {}
    body = None
    if message is not None:
        headers = message.headers
        body, body_flags = _body_text(message.body, headers, limit)
        flags.extend(f"request-body:{flag}" for flag in body_flags)
        if message.malformed_lines:
            flags.append("request-headers:malformed")

    status = _status_code(_text_of(fields.get("status")))
    response_headers: dict = {}
    response_pairs: list = []
    response_body = None
    if include_responses and fields.get("response") is not None:
        response_raw, response_problem = _payload(fields.get("response"))
        if response_raw is not None:
            response = _parse_http(response_raw)
            if len(response.start) >= 2 and response.start[0].upper().startswith("HTTP/"):
                status = _status_code(response.start[1]) or status
                response_headers, response_pairs = response.headers, response.pairs
                response_body, body_flags = _body_text(response.body, response_headers, limit)
                flags.extend(f"response-body:{flag}" for flag in body_flags)
            else:
                flags.append("raw-response:malformed")
        elif response_problem != "missing":
            flags.append(f"raw-response:{response_problem}")

    request = ImportedRequest(
        method=method,
        url=url,
        headers=headers,
        body=body,
        name=clip(f"{method} {_without_query(urlsplit(url).path or '/')}", 160),
        source=SOURCE,
        response_status=status,
        response_headers=response_headers,
        response_body=response_body,
        tags=tuple(tags + sorted(flags)),
        header_pairs=tuple(message.pairs) if message is not None else (),
        response_header_pairs=tuple(response_pairs),
    )
    return request, label, ""


def import_burp_items(text_or_bytes: Any, *, scope: Any = None, include_responses: bool = True,
                      max_body_chars: int = DEFAULT_MAX_BODY_CHARS,
                      allow_burp_dtd: bool = False) -> ImportResult:
    """Import a Burp "Save items" export (proxy history or site map).

    Each ``<item>`` becomes an :class:`ImportedRequest` in document order. The
    method, headers and body come from the raw request; the URL is rebuilt from
    the protocol, host, port and path elements with default ports omitted. Items
    without a usable URL or method, and items outside ``scope``, are listed in
    ``skipped`` with a reason. ``include_responses=False`` keeps only the status
    code from the ``<status>`` element. Text bodies are cut at ``max_body_chars``
    (tag ``…-body:truncated``); binary bodies are replaced by a description (tag
    ``…-body:binary``).

    Raises :class:`ImportError_` for oversized, empty, malformed or DTD-bearing
    documents and for a root element other than ``<items>``; ``ValueError`` when
    ``max_body_chars`` is not a non-negative integer.
    """
    limit = _body_limit(max_body_chars)
    text = _load_document(text_or_bytes, bool(allow_burp_dtd))
    result = ImportResult(source=SOURCE)
    root_attrs: dict = {}
    hosts: dict = {}
    seen = 0
    truncated = False
    for elem in _records(text, "items", "item", root_attrs):
        if seen >= MAX_BURP_ITEMS:
            truncated = True
            break
        seen += 1
        request, label, reason = _item_to_request(seen, elem, limit, bool(include_responses), hosts)
        if request is None:
            result.skip(label, reason)
        elif not in_scope(request.url, scope):
            result.skip(label, "out of scope")
        else:
            result.requests.append(request)
    if truncated:
        _warn(result, f"item limit of {MAX_BURP_ITEMS} reached; remaining items were not read")
    result.meta = {
        "format": "items",
        "burp_version": clip(root_attrs.get("burpVersion", ""), 40),
        "export_time": clip(root_attrs.get("exportTime", ""), 80),
        "items": seen,
        "truncated": truncated,
        "hosts": dict(sorted(hosts.items())),
    }
    return result


# --------------------------------------------------------------------------- #
# Issues export
# --------------------------------------------------------------------------- #

@dataclass
class BurpIssue:
    """One scanner issue as an unverified candidate finding."""

    title: str
    name: str = ""
    host: str = ""
    origin: str = ""
    ip: str = ""
    path: str = ""
    location: str = ""
    url: str = ""
    severity: str = "info"            # RAVEN review priority: info | low | medium | high
    burp_severity: str = ""
    confidence: str = "unknown"       # certain | firm | tentative | unknown
    confidence_score: float = 0.3
    issue_type: str = ""
    serial_number: str = ""
    background: str = ""
    remediation_background: str = ""
    detail: str = ""
    remediation_detail: str = ""
    references: tuple = ()
    cwe: tuple = ()
    evidence: dict = field(default_factory=dict)
    evidence_count: int = 0
    status: str = STATUS_CANDIDATE
    source: str = SOURCE

    def to_dict(self) -> dict:
        return {
            "title": self.title,
            "name": self.name,
            "host": self.host,
            "origin": self.origin,
            "ip": self.ip,
            "path": self.path,
            "location": self.location,
            "url": self.url,
            "severity": self.severity,
            "burp_severity": self.burp_severity,
            "confidence": self.confidence,
            "confidence_score": self.confidence_score,
            "issue_type": self.issue_type,
            "serial_number": self.serial_number,
            "background": self.background,
            "remediation_background": self.remediation_background,
            "detail": self.detail,
            "remediation_detail": self.remediation_detail,
            "references": list(self.references),
            "cwe": list(self.cwe),
            "evidence": {key: dict(value) for key, value in self.evidence.items()},
            "evidence_count": self.evidence_count,
            "status": self.status,
            "source": self.source,
        }


def _issue_origin(text: str) -> tuple[str, str]:
    """``(hostname, origin)`` from an issue ``<host>``: an origin URL or a bare host name."""
    text = text.strip()[:2048]
    if "://" in text:
        origin = _canonical_or_empty(text)
        if origin:
            parts = urlsplit(origin)
            return parts.hostname or "", f"{parts.scheme}://{parts.netloc}"
        return "", ""
    try:
        return hostname(text), ""
    except (ValueError, UnicodeError):
        return "", ""


def _evidence_summary(pair: Any) -> dict:
    """Redacted outline of one ``<requestresponse>``: no bodies, no credential values."""
    summary: dict = {}
    request = pair.find("request")
    if request is not None:
        raw, _problem = _payload(request)
        if raw is not None:
            message = _parse_http(raw)
            method = message.start[0] if message.start else ""
            if not _METHOD.fullmatch(method):
                method = (request.get("method") or "").strip()
            summary["request"] = {
                "method": method.upper() if _METHOD.fullmatch(method) else "",
                "target": _mask_text(clip(message.start[1], MAX_PATH_CHARS))
                if len(message.start) > 1 else "",
                "http_version": clip(message.start[2], 20) if len(message.start) > 2 else "",
                "headers": _redacted_headers(message.headers),
                "body_bytes": len(message.body),
            }
    response = pair.find("response")
    if response is not None:
        raw, _problem = _payload(response)
        if raw is not None:
            message = _parse_http(raw)
            status = _status_code(message.start[1]) if len(message.start) > 1 else None
            summary["response"] = {
                "status": status,
                "headers": _redacted_headers(message.headers),
                "body_bytes": len(message.body),
            }
    return summary


def _issue_from_element(elem: Any) -> tuple[BurpIssue, str]:
    """Convert one ``<issue>``; also returns the URL used for the scope decision."""
    fields = _children(elem, _ISSUE_FIELDS)
    host_elem = fields.get("host")
    host, origin = _issue_origin(_text_of(host_elem))
    ip = ""
    if host_elem is not None:
        try:
            ip = ipaddress.ip_address((host_elem.get("ip") or "").strip()).compressed
        except ValueError:
            ip = ""

    raw_path = _text_of(fields.get("path")).strip()[:8192]
    quoted_path = _target_path(raw_path, "")
    scope_url = (_canonical_or_empty(origin + quoted_path) or origin) if origin else ""
    path = _mask_text(clip(raw_path, MAX_PATH_CHARS))

    burp_severity = clip(_text_of(fields.get("severity")), 40)
    confidence = clip(_text_of(fields.get("confidence")), 40).lower()
    if confidence not in _CONFIDENCE_SCORES:
        confidence = "unknown"
    name = clip(_mask_text(bound(_text_of(fields.get("name")), 1000)), 200)

    reference_html = bound(_text_of(fields.get("references")), MAX_ISSUE_TEXT_CHARS)
    references: list = []
    for found in _URL_IN_TEXT.finditer(reference_html):
        link = _mask_text(found.group(0))
        if link not in references:
            references.append(link)
        if len(references) >= MAX_REFERENCES:
            break
    classifications = bound(
        _text_of(fields.get("vulnerabilityClassifications")), MAX_ISSUE_TEXT_CHARS)
    cwe = sorted({int(number) for number in _CWE.findall(classifications)})[:MAX_REFERENCES]

    evidence: dict = {}
    pairs = 0
    for child in elem:
        if child.tag != "requestresponse":
            continue
        pairs += 1
        if not evidence:
            evidence = _evidence_summary(child)

    issue = BurpIssue(
        title=f"Burp reported: {name}" if name else "Burp reported an unnamed issue",
        name=name,
        host=host,
        origin=origin,
        ip=ip,
        path=path,
        location=_mask_text(clip(_text_of(fields.get("location")), MAX_PATH_CHARS)),
        url=_mask_text(scope_url)[:MAX_PATH_CHARS],
        severity=_SEVERITY_MAP.get(burp_severity.lower(), "info"),
        burp_severity=burp_severity,
        confidence=confidence,
        confidence_score=_CONFIDENCE_SCORES.get(confidence, 0.3),
        issue_type=clip(_text_of(fields.get("type")), 40),
        serial_number=clip(_text_of(fields.get("serialNumber")), 40),
        background=_html_to_text(_text_of(fields.get("issueBackground"))),
        remediation_background=_html_to_text(_text_of(fields.get("remediationBackground"))),
        detail=_html_to_text(_text_of(fields.get("issueDetail"))),
        remediation_detail=_html_to_text(_text_of(fields.get("remediationDetail"))),
        references=tuple(references),
        cwe=tuple(f"CWE-{number}" for number in cwe),
        evidence=evidence,
        evidence_count=pairs,
    )
    return issue, scope_url


def _issue_in_scope(issue: BurpIssue, scope_url: str, scope: Any) -> bool:
    if scope is None:
        return True
    if scope_url:
        return in_scope(scope_url, scope)
    if not issue.host:
        return False
    try:
        return bool(scope.allows_host(issue.host))
    except Exception:
        return False


def import_burp_issues(text_or_bytes: Any, *, scope: Any = None,
                       allow_burp_dtd: bool = False) -> list[dict]:
    """Import a Burp issues export as candidate-finding dicts, in document order.

    Each dict is :meth:`BurpIssue.to_dict`: a factual title, host and path, Burp's
    severity mapped to RAVEN's ``info``/``low``/``medium``/``high`` review
    priority, the confidence label with a numeric score, background and detail
    as plain text, references, CWE ids, a redacted outline of the first
    request/response pair and ``status: "candidate-imported"``. Issues outside
    ``scope`` (or whose host cannot be established while a scope is set) are
    left out. At most ``MAX_BURP_ISSUES`` issues are read.

    Raises :class:`ImportError_` for oversized, empty, malformed or DTD-bearing
    documents and for a root element other than ``<issues>``.
    """
    text = _load_document(text_or_bytes, bool(allow_burp_dtd))
    candidates: list = []
    seen = 0
    for elem in _records(text, "issues", "issue", {}):
        if seen >= MAX_BURP_ISSUES:
            break
        seen += 1
        issue, scope_url = _issue_from_element(elem)
        if _issue_in_scope(issue, scope_url, scope):
            candidates.append(issue.to_dict())
    return candidates


# --------------------------------------------------------------------------- #
# Detection and summary
# --------------------------------------------------------------------------- #

def detect_burp_format(text: Any) -> Optional[str]:
    """``"items"``, ``"issues"`` or ``None`` from the root element name.

    Looks only at a bounded prefix and never parses or raises. A positive answer
    does not mean the document will be accepted: a DTD is still refused on import.
    """
    if not isinstance(text, (str, bytes, bytearray)):
        return None
    head = bound(text, PREFIX_SCAN_CHARS).lstrip("\ufeff")
    pos = 0
    for _ in range(64):
        while pos < len(head) and head[pos].isspace():
            pos += 1
        if head.startswith("<?", pos):
            end = head.find("?>", pos)
            step = 2
        elif head.startswith("<!--", pos):
            end = head.find("-->", pos)
            step = 3
        elif head[pos:pos + 9].upper() == "<!DOCTYPE":
            bracket = head.find("[", pos)
            end = head.find(">", pos)
            if 0 <= bracket < end:
                end = head.find("]", bracket)
                end = head.find(">", end) if end >= 0 else -1
            step = 1
        else:
            root = _ROOT_TAG.match(head, pos)
            name = root.group(1) if root else ""
            return name if name in ("items", "issues") else None
        if end < 0:
            return None
        pos = end + step
    return None


def _top(counts: dict) -> dict:
    ordered = sorted(counts.items(), key=lambda pair: (-pair[1], pair[0]))
    return dict(ordered[:SUMMARY_TOP])


def _bump(counts: dict, key: str) -> None:
    counts[key] = counts.get(key, 0) + 1


def _issues_summary(issues: list) -> dict:
    severities = {name: 0 for name in _SEVERITY_ORDER}
    hosts: dict = {}
    names: dict = {}
    total = 0
    for issue in issues:
        if not isinstance(issue, dict):
            continue
        total += 1
        severity = str(issue.get("severity", "info"))
        severities[severity if severity in severities else "info"] += 1
        _bump(hosts, clip(issue.get("host", ""), 255))
        _bump(names, clip(issue.get("name", ""), 200))
    return {
        "source": SOURCE,
        "format": "issues",
        "issues": total,
        "by_severity": severities,
        "hosts": _top(hosts),
        "names": _top(names),
    }


def burp_summary(result: Any) -> dict:
    """Counts for display: hosts, methods, status classes, MIME types, skip reasons.

    Accepts the :class:`ImportResult` of :func:`import_burp_items`, or the list
    returned by :func:`import_burp_issues`. Only host names, methods and counts
    are reported, never header values, query strings or bodies.
    """
    if isinstance(result, (list, tuple)):
        return _issues_summary(list(result))
    requests = list(getattr(result, "requests", None) or [])
    skipped = list(getattr(result, "skipped", None) or [])
    warnings = list(getattr(result, "warnings", None) or [])
    meta = getattr(result, "meta", None)
    meta = meta if isinstance(meta, dict) else {}
    hosts: dict = {}
    methods: dict = {}
    statuses: dict = {}
    mimetypes: dict = {}
    reasons: dict = {}
    with_response = 0
    binary = 0
    for request in requests:
        try:
            host = urlsplit(str(getattr(request, "url", ""))).hostname or ""
        except ValueError:
            host = ""
        _bump(hosts, host)
        _bump(methods, clip(getattr(request, "method", ""), 32))
        status = getattr(request, "response_status", None)
        if isinstance(status, int) and not isinstance(status, bool) and 100 <= status <= 999:
            _bump(statuses, f"{status // 100}xx")
            with_response += 1
        else:
            _bump(statuses, "none")
        tags = tuple(getattr(request, "tags", ()) or ())
        for tag in tags:
            if isinstance(tag, str) and tag.startswith("mimetype:"):
                _bump(mimetypes, clip(tag[9:], 40))
        if any(isinstance(tag, str) and tag.endswith("-body:binary") for tag in tags):
            binary += 1
    for entry in skipped:
        if isinstance(entry, dict):
            _bump(reasons, clip(entry.get("reason", ""), 80))
    return {
        "source": SOURCE,
        "format": str(meta.get("format", "items")),
        "burp_version": clip(meta.get("burp_version", ""), 40),
        "imported": len(requests),
        "skipped": len(skipped),
        "warnings": len(warnings),
        "truncated": bool(meta.get("truncated", False)),
        "hosts": _top(hosts),
        "methods": dict(sorted(methods.items())),
        "status_classes": dict(sorted(statuses.items())),
        "mimetypes": _top(mimetypes),
        "with_response": with_response,
        "binary_bodies": binary,
        "skip_reasons": dict(sorted(reasons.items())),
    }
