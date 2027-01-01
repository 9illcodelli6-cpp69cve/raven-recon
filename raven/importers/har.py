"""Offline HAR 1.2 importer, exporter and sanitiser.

A HAR (HTTP Archive) file is a JSON capture of browser or proxy traffic. This
module turns one the researcher already has into :class:`ImportedRequest`
objects, writes requests back out as HAR, and redacts an existing HAR so it can
be attached to a report.

What it does:

* ``import_har`` reads ``log.entries``: method, URL, request headers (HTTP/2
  pseudo-headers dropped), the body from ``postData`` and, optionally, the
  response status, headers and body. Static assets can be skipped, identical
  method + URL + body tuples are merged with a count, and entries outside a
  :class:`raven.scope.Scope` are listed in ``skipped``.
* ``export_har`` writes HAR 1.2 from ``ImportedRequest`` objects.
* ``sanitize_har`` returns a redacted deep copy of a HAR document.
* ``har_summary`` gives hosts, methods, status and content-type distributions
  and an endpoint inventory with API-looking endpoints first.

Limits, by design:

* Nothing is fetched, resolved or written. ``_file`` references, page data and
  cache records are never followed or interpreted.
* The document is untrusted. Sizes, counts and nesting are capped; headers with
  invalid names or control characters are dropped or cleaned.
* Imported requests keep their real credentials (they are needed to replay a
  request). Use ``ImportedRequest.to_dict()``, ``export_har`` or
  ``sanitize_har`` for anything that is displayed or shared.
* Redaction is by name and by shape: sensitive headers, every cookie value,
  secret-looking query / form / JSON fields, URL userinfo and JWT-shaped
  strings. A secret stored under an innocent name, inside a URL path, in HTML,
  XML or script text, or inside a binary / undecodable body is NOT detected.
  Read a sanitised file before sharing it.
* Multipart request bodies are described (part names and sizes), not kept.
  Binary bodies are replaced by a short descriptor.
* When duplicates are merged only the first response is kept.
* Static-asset skipping applies to GET / HEAD only and trusts the declared
  MIME type and the URL extension.
* ``include_responses=False`` drops response headers and bodies; the status
  code is still recorded.
"""
from __future__ import annotations

import base64
import binascii
import functools
import itertools
import json
import math
import re
from http import HTTPStatus
from typing import Any, Iterable, Optional
from urllib.parse import parse_qsl, quote, unquote_plus, urlencode, urlsplit

from ..analyzers.base import clip, redact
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
    "REDACTED",
    "DEFAULT_MAX_BODY_CHARS",
    "MAX_HAR_CHARS",
    "MAX_ENTRIES",
    "import_har",
    "export_har",
    "sanitize_har",
    "har_summary",
]

SOURCE = "har"
REDACTED = "[redacted]"
DEFAULT_MAX_BODY_CHARS = 262_144

MAX_HAR_CHARS = MAX_IMPORT_BYTES
MAX_ENTRIES = MAX_ITEMS
MAX_URL_CHARS = 8_192
MAX_HEADERS = 500
MAX_HEADER_VALUE_CHARS = 16_384
MAX_MERGED_HEADER_CHARS = 65_536
MAX_COOKIES = 500
MAX_PARAMS = 2_000
MAX_NAME_CHARS = 200
MAX_WARNINGS = 200
MAX_DEPTH = 64                      # nesting accepted by the sanitiser
MAX_NODES = 50_000_000
MAX_INT_BITS = 4_096                # larger integers cannot be printed or serialised
MAX_JSON_SCRUB_CHARS = 4 * 1024 * 1024
MAX_MULTIPART_SCAN = 2_000_000
MAX_MULTIPART_PARTS = 20
MAX_ENDPOINTS = 500
MAX_ENDPOINT_PARAMS = 50

_REDACTED_Q = quote(REDACTED, safe="")
_EPOCH = "1970-01-01T00:00:00.000Z"

_TOKEN = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,256}")
_METHOD = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]{1,32}")
_SCHEME = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,31}):")
_MIME = re.compile(r"[a-z0-9!#$&^_.+-]{1,64}/[a-z0-9!#$&^_.+-]{1,64}")
_CHARSET = re.compile(r"charset\s{0,4}=\s{0,4}\"?([A-Za-z0-9._:-]{1,40})")
_CTRL = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_ISO = re.compile(
    r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:?\d{2})?")
_SIMPLE_TAG = re.compile(r"[A-Za-z0-9/._-]{1,24}")
_WORDS = re.compile(r"[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
# One greedy class: a run either matches whole or fails within 20 characters,
# so scanning stays linear on hostile text. JWT shape is checked in Python.
_TOKEN_RUN = re.compile(r"[A-Za-z0-9_.-]{20,}")
# Keys with escapes are left to the structural pass: allowing them here makes
# every quote in escape-heavy text an 80-step false start.
_JSON_PAIR = re.compile(
    r'"([^"\\\r\n]{1,80})"'
    r'([ \t\r\n]{0,8}:[ \t\r\n]{0,8})'
    r'("(?:[^"\\]|\\.){0,65536}"|-?[0-9][0-9eE.+-]{0,40})'
)
# The same pair one level of string-escaping down (JSON logged inside a string).
_ESCAPED_PAIR = re.compile(
    r'\\"([A-Za-z0-9_.-]{1,80})\\"([ ]{0,4}:[ ]{0,4})\\"([^"\\]{0,8192})\\"'
)
_MULTIPART_PART = re.compile(
    r'content-disposition:[ \t]{0,8}form-data;[ \t]{0,8}name="([^"\r\n]{0,200})"'
    r'(?:;[ \t]{0,8}filename="([^"\r\n]{0,200})")?',
    re.IGNORECASE,
)
_API_PATH = re.compile(
    r"(?:^|/)(?:api|apis|rest|graphql|gql|rpc|jsonrpc|v[0-9]{1,3}(?:\.[0-9]{1,3})?"
    r"|oauth2?|auth|ajax|services?|internal)(?:/|$)",
    re.IGNORECASE,
)

_TIMING_KEYS = ("blocked", "dns", "connect", "ssl", "send", "wait", "receive")
_WS_SCHEMES = {"ws": "http", "wss": "https"}
_STATIC_METHODS = frozenset({"GET", "HEAD"})
_STATIC_MAIN_TYPES = frozenset({"image", "font", "audio", "video"})
_STATIC_MIMES = frozenset({
    "text/css", "application/font-woff", "application/font-woff2",
    "application/x-font-woff", "application/x-font-woff2", "application/x-font-ttf",
    "application/x-font-truetype", "application/x-font-opentype",
    "application/font-sfnt", "application/vnd.ms-fontobject",
})
_STATIC_RESOURCE_TYPES = frozenset({"image", "font", "stylesheet", "media"})
_STATIC_EXT = frozenset({
    "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp", "tif", "tiff",
    "woff", "woff2", "ttf", "otf", "eot", "css",
    "mp4", "webm", "mp3", "ogg", "wav", "m4a", "m4v", "mov", "avi", "flac", "aac",
})
_BINARY_SUBTYPES = frozenset({
    "octet-stream", "zip", "gzip", "x-gzip", "x-tar", "x-7z-compressed", "x-bzip2",
    "pdf", "wasm", "x-protobuf", "protobuf", "grpc", "msgpack", "x-msgpack",
    "java-archive", "x-shockwave-flash", "vnd.ms-fontobject", "x-font-ttf",
    "x-font-woff", "font-woff", "font-woff2", "font-sfnt", "x-font-opentype",
})
_TEXT_HINTS = ("json", "xml", "javascript", "ecmascript", "html", "x-www-form-urlencoded",
               "graphql", "csv", "yaml")
_CHARSETS = frozenset({
    "utf-8", "utf8", "utf-16", "utf-16le", "utf-16be", "us-ascii", "ascii",
    "iso-8859-1", "iso-8859-2", "iso-8859-15", "latin-1", "latin1",
    "windows-1250", "windows-1251", "windows-1252", "windows-1255", "windows-1256",
    "cp1250", "cp1251", "cp1252", "cp1255", "cp1256",
    "shift_jis", "euc-jp", "euc-kr", "gbk", "gb2312", "gb18030", "big5",
})

# Field-name heuristics shared by headers, query strings, form and JSON bodies.
_SECRET_WORDS = frozenset({
    "key", "sig", "token", "auth", "authorization", "password", "passwd", "pwd",
    "pass", "passphrase", "secret", "signature", "jwt", "otp", "sid", "session",
    "credential", "credentials", "cookie", "bearer", "hmac", "csrf", "xsrf", "apikey",
})
_SECRET_EXACT = frozenset({
    "code", "pin", "pincode", "authcode", "sso", "samlrequest", "samlresponse",
    "assertion", "clientassertion",
})
_SECRET_PARTS = (
    "password", "passwd", "secret", "token", "apikey", "signature", "credential",
    "sessionid", "sessid", "authorization",
)
# Pagination cursors end in "token" but are not credentials.
_NOT_SECRET_SUFFIXES = ("pagetoken", "nexttoken", "continuationtoken", "synctoken")
_SECRET_HINT = re.compile("|".join(sorted(
    _SECRET_WORDS | _SECRET_EXACT | set(_SECRET_PARTS), key=lambda word: (len(word), word))))
_NON_ALNUM = re.compile(r"[\W_]+")
_URL_HEADERS = frozenset({"referer", "location", "content-location", ":path", "origin"})
_URL_KEYS = frozenset({"url", "redirecturl", "referrer", "documenturl"})
_PROTO_ALIASES = {
    "http/1.0": "http/1.0", "http/1.1": "http/1.1",
    "http/2": "h2", "http/2.0": "h2", "h2": "h2", "h2c": "h2",
    "http/3": "h3", "http/3.0": "h3", "h3": "h3",
}
_PROTO_EXPORT = {"http/1.0": "HTTP/1.0", "http/1.1": "HTTP/1.1", "h2": "HTTP/2", "h3": "HTTP/3"}
_FLAVOURS = (
    ("webinspector", "chrome"), ("chrome", "chrome"), ("firefox", "firefox"),
    ("burp", "burp"), ("charles", "charles"), ("fiddler", "fiddler"),
    ("mitmproxy", "mitmproxy"), ("webkit", "safari"), ("safari", "safari"),
    ("zap", "zap"), ("postman", "postman"), ("insomnia", "insomnia"),
    ("raven", "raven"),
)


# --------------------------------------------------------------------------- #
# Small tolerant accessors
# --------------------------------------------------------------------------- #

def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _num(value: Any) -> Optional[float]:
    """A finite number, or None (HAR writers use null, -1, strings and NaN)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _text(value: Any) -> str:
    """``str(value)`` that cannot raise (huge integers exceed the digit limit)."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int) and value.bit_length() > MAX_INT_BITS:
        return ""
    try:
        return str(value)
    except Exception:  # a hostile __str__ on a non-JSON object
        return ""


def _clean(text: str) -> str:
    """Drop lone surrogates (legal in JSON escapes) so the text can be encoded."""
    if text.isascii():
        return text
    try:
        text.encode("utf-8")
        return text
    except UnicodeEncodeError:
        return text.encode("utf-8", "replace").decode("utf-8")


def _mime(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    head = value[:200].split(";", 1)[0].strip().lower()
    return head if _MIME.fullmatch(head) else ""


def _charset(value: Any) -> str:
    if isinstance(value, str):
        match = _CHARSET.search(value[:200].lower())
        if match and match.group(1) in _CHARSETS:
            return match.group(1)
    return "utf-8"


def _textual_mime(mime: str) -> bool:
    return mime.startswith("text/") or any(hint in mime for hint in _TEXT_HINTS)


def _binary_mime(mime: str) -> bool:
    if not mime or _textual_mime(mime):
        return False
    main, _, sub = mime.partition("/")
    return main in _STATIC_MAIN_TYPES or sub in _BINARY_SUBTYPES


def _static_mime(mime: str) -> bool:
    return mime.partition("/")[0] in _STATIC_MAIN_TYPES or mime in _STATIC_MIMES


def _binary_text(sample: str) -> bool:
    if not sample:
        return False
    if "\x00" in sample:
        return True
    odd = sum(1 for c in sample if c == "\ufffd" or (c < " " and c not in "\t\n\r\x0c"))
    return odd * 10 > len(sample)


def _binary_bytes(sample: bytes) -> bool:
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    odd = sum(1 for b in sample if b < 32 and b not in (9, 10, 12, 13))
    return odd * 10 > len(sample)


def _b64(text: str, max_bytes: int) -> tuple[Optional[bytes], bool]:
    """Decode at most ``max_bytes`` of base64; returns (data or None, truncated)."""
    limit = 4 * ((max(max_bytes, 0) + 2) // 3)
    # Slack covers line breaks; anything else non-alphabet fails validation below.
    chunk = "".join(text[: limit + 4096].split())
    truncated = len(text) > limit + 4096 or len(chunk) > limit
    chunk = chunk[:limit].replace("-", "+").replace("_", "/").rstrip("=")
    if len(chunk) % 4 == 1:
        if not truncated:
            return None, False
        chunk = chunk[:-1]
    chunk += "=" * (-len(chunk) % 4)
    try:
        return base64.b64decode(chunk, validate=True), truncated
    except (binascii.Error, ValueError):
        return None, truncated


def _body_limit(max_body_chars: Any) -> int:
    if isinstance(max_body_chars, bool) or not isinstance(max_body_chars, int):
        raise ValueError("max_body_chars must be a non-negative integer")
    if max_body_chars < 0:
        raise ValueError("max_body_chars must be a non-negative integer")
    return min(max_body_chars, MAX_HAR_CHARS)


# --------------------------------------------------------------------------- #
# Redaction primitives
# --------------------------------------------------------------------------- #

def _sensitive_name(name: str) -> bool:
    """True when a header / parameter / JSON key name suggests a credential."""
    return _sensitive_cached(name[:MAX_NAME_CHARS])


@functools.lru_cache(maxsize=4096)
def _sensitive_cached(name: str) -> bool:
    low = name.lower()
    if low.startswith("access-control-"):
        return False
    if low in SENSITIVE_HEADERS:
        return True
    compact = _NON_ALNUM.sub("", low)
    # Every rule below needs one of these substrings, so most names stop here.
    if not _SECRET_HINT.search(compact) or compact.endswith(_NOT_SECRET_SUFFIXES):
        return False
    if compact in _SECRET_EXACT or any(part in compact for part in _SECRET_PARTS):
        return True
    return not _SECRET_WORDS.isdisjoint(w.lower() for w in _WORDS.findall(name))


def _scrub_tokens(text: str) -> str:
    """Mask JWT-shaped strings (three or five dot-separated base64url parts)."""
    if "eyJ" not in text:
        return text

    def replace(match: "re.Match[str]") -> str:
        run = match.group(0)
        if not run.startswith("eyJ"):
            return run
        parts = run.strip(".").split(".")
        if len(parts) in (3, 5) and len(parts[0]) >= 10 and len(parts[1]) >= 4:
            return REDACTED
        return run

    return _TOKEN_RUN.sub(replace, text)


def _redact_pairs(query: str, display: bool = False, nested: bool = True) -> str:
    """Mask secret-named values in ``a=1&b=2`` text, leaving the rest untouched."""
    if "=" not in query:
        return query
    out = []
    for part in query.split("&"):
        name, eq, value = part.partition("=")
        if not eq or not value:
            out.append(part)
            continue
        plain = name[:MAX_NAME_CHARS]
        if "%" in plain or "+" in plain:
            plain = unquote_plus(plain)
        if _sensitive_cached(plain):
            if display:
                value = redact(unquote_plus(value[:2048]))
            elif value != _REDACTED_Q and value != REDACTED:
                value = _REDACTED_Q
        elif nested and value[:4].lower() == "http" and len(value) <= MAX_URL_CHARS:
            # One level of URL-in-a-parameter (redirect_uri=https%3A%2F%2F...%3Ftoken%3D...).
            inner = unquote_plus(value)
            cleaned = _redact_url(inner, display, nested=False)
            if cleaned != inner:
                value = quote(cleaned, safe="")
        elif "eyJ" in value:
            value = _scrub_tokens(value)
        out.append(name + "=" + value)
    return "&".join(out)


def _redact_userinfo(base: str, display: bool) -> str:
    start = base.find("://")
    if start < 0 or start > 32:
        return base
    start += 3
    end = base.find("/", start)
    authority = base[start:] if end < 0 else base[start:end]
    userinfo, at, host = authority.rpartition("@")
    if not at or userinfo == _REDACTED_Q:
        return base
    mask = redact(userinfo[:512]) if display else _REDACTED_Q
    return base[:start] + mask + "@" + host + ("" if end < 0 else base[end:])


def _redact_url(url: str, display: bool = False, nested: bool = True) -> str:
    """Mask userinfo and secret-named query / fragment parameters of a URL."""
    if not url or url[:5].lower() == "data:":
        return url
    head, hash_, fragment = url.partition("#")
    base, mark, query = head.partition("?")
    base = _redact_userinfo(base, display)
    if "eyJ" in base:
        base = _scrub_tokens(base)
    if query:
        query = _redact_pairs(query, display, nested)
    if fragment and "=" in fragment:
        # Either "access_token=..." (OAuth implicit flow) or "/route?x=1" (SPA router).
        route, fmark, fquery = fragment.partition("?")
        if fmark:
            fragment = route + "?" + _redact_pairs(fquery, display, nested)
        else:
            fragment = _redact_pairs(fragment, display, nested)
    return base + mark + query + hash_ + fragment


def _display_url(url: Any) -> str:
    """Short, single-line URL for ``skipped`` items with secrets masked."""
    if not isinstance(url, str):
        return clip(type(url).__name__, 40)
    if url[:5].lower() == "data:":
        return f"data: URL ({len(url)} chars)"
    return clip(_redact_url(url[:2048], display=True), 200)


def _mask_value(value: Any) -> Any:
    if isinstance(value, bool) or value is None or value == "" or value == REDACTED:
        return value
    if isinstance(value, (str, int, float)):
        return REDACTED
    return value


class _TooDeep(Exception):
    """Parsed JSON is nested beyond MAX_DEPTH; the caller scrubs the text instead."""


def _scrub_json_value(value: Any, depth: int) -> tuple[bool, Any]:
    """Structurally mask secret-named members; returns (changed, value)."""
    if depth > MAX_DEPTH:
        raise _TooDeep()
    if isinstance(value, dict):
        changed = False
        out = {}
        for key, item in value.items():
            if _sensitive_name(key):
                if isinstance(item, (dict, list)):
                    masked: Any = REDACTED if item else item
                else:
                    masked = _mask_value(item)
                hit = masked is not item
            else:
                hit, masked = _scrub_json_value(item, depth + 1)
            changed = changed or hit
            out[key] = masked
        return changed, out
    if isinstance(value, list):
        changed = False
        items = []
        for item in value:
            hit, masked = _scrub_json_value(item, depth + 1)
            changed = changed or hit
            items.append(masked)
        return changed, items
    if isinstance(value, str) and value:
        if (value[:4].lower() == "http" and len(value) <= MAX_URL_CHARS
                and any(c in value for c in "?#@")):
            cleaned = _redact_url(value)
            return cleaned != value, cleaned
        if value[0] in "{[" and len(value) <= 65_536 and depth <= 4:
            # JSON carried inside a JSON string (GraphQL variables, logged bodies).
            cleaned = _scrub_json_text(value, depth + 1)
            return cleaned != value, cleaned
    return False, value


def _json_pair_sub(match: "re.Match[str]") -> str:
    if not _sensitive_name(match.group(1)):
        return match.group(0)
    if match.group(3) in ('""', '"' + REDACTED + '"'):
        return match.group(0)
    return '"' + match.group(1) + '"' + match.group(2) + '"' + REDACTED + '"'


def _escaped_pair_sub(match: "re.Match[str]") -> str:
    if not _sensitive_name(match.group(1)) or match.group(3) in ("", REDACTED):
        return match.group(0)
    return '\\"' + match.group(1) + '\\"' + match.group(2) + '\\"' + REDACTED + '\\"'


def _scrub_json_text(text: str, depth: int = 0) -> str:
    """Mask secret-named members of JSON (or JSON-looking) text.

    Parsed structurally when the text is valid JSON; otherwise (truncated or
    embedded JSON) scalar ``"name": value`` pairs are masked in place.
    """
    if len(text) <= MAX_JSON_SCRUB_CHARS and text[:64].lstrip()[:1] in ("{", "["):
        try:
            parsed = json.loads(text)
            changed, cleaned = _scrub_json_value(parsed, depth)
            if not changed:
                return text
            return json.dumps(cleaned, ensure_ascii=False, separators=(",", ":"))
        except (ValueError, RecursionError, _TooDeep):
            pass
    text = _JSON_PAIR.sub(_json_pair_sub, text)
    if '\\"' in text:
        text = _ESCAPED_PAIR.sub(_escaped_pair_sub, text)
    return text


def _scrub_multipart(text: str) -> str:
    """Mask the values of secret-named ``multipart/form-data`` fields."""
    out = []
    pos = 0
    for match in _MULTIPART_PART.finditer(text):
        # Matches inside a value already consumed are ignored, which also keeps
        # the forward searches below over disjoint regions (linear overall).
        if match.start() < pos or not _sensitive_name(match.group(1)):
            continue
        gap = text.find("\n\r\n", match.end(), match.end() + 2048)
        skip = 3
        if gap < 0:
            gap = text.find("\n\n", match.end(), match.end() + 2048)
            skip = 2
        if gap < 0:
            continue
        start = gap + skip
        end = text.find("\n--", start)
        if end < 0:
            end = len(text)
        elif end > start and text[end - 1] == "\r":
            end -= 1
        out.append(text[pos:start])
        value = text[start:end]
        out.append(value if value in ("", REDACTED) else REDACTED)
        pos = end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _looks_form(text: str) -> bool:
    """``a=1&b=2`` shaped text (no markup, JSON or prose in its first characters)."""
    head = text[:256]
    return "=" in head and not any(c in head for c in " \t\r\n{<[\"")


def _scrub_body(text: str, mime: str) -> str:
    """Best-effort redaction of one textual body."""
    if not text or text == REDACTED:
        return text
    # The declared type is only a hint: a mislabelled body is still scrubbed by shape.
    if mime.startswith("multipart/"):
        text = _scrub_multipart(text)
    elif _looks_form(text) or ("x-www-form-urlencoded" in mime
                               and text[:64].lstrip()[:1] not in ("{", "[")):
        text = _redact_pairs(text)
    else:
        text = _scrub_json_text(text)
    return _scrub_tokens(text)


def _scrub_encoded_body(text: str, mime: str, charset: str) -> str:
    """Redact a base64 body when it decodes to text; binary data is left as is."""
    if _binary_mime(mime):
        return text
    data, _ = _b64(text, len(text))
    if data is None:
        # Not base64 after all: treat it as the plain text it apparently is.
        return _clean(_scrub_body(text, mime))
    if _binary_bytes(data[:4096]):
        return text
    try:
        decoded = data.decode(charset)
    except (UnicodeDecodeError, LookupError):
        charset = "latin-1"
        decoded = data.decode(charset)
    cleaned = _scrub_body(decoded, mime)
    if cleaned == decoded:
        return text
    return base64.b64encode(cleaned.encode(charset, "replace")).decode("ascii")


class _Sanitizer:
    """Bounded deep copy of a HAR document with secrets masked."""

    def __init__(self) -> None:
        self.nodes = 0

    def walk(self, value: Any, key: str, depth: int) -> Any:
        if depth > MAX_DEPTH:
            raise ImportError_("HAR document is nested too deeply (or is cyclic)")
        self.nodes += 1
        if self.nodes > MAX_NODES:
            raise ImportError_("HAR document has too many values")
        if isinstance(value, dict):
            return self._mapping(value, key, depth)
        if isinstance(value, (list, tuple)):
            return [self.walk(item, key, depth + 1) for item in value]
        if isinstance(value, str):
            return self._string(value, key)
        if value is None or isinstance(value, bool):
            return value
        if isinstance(value, int):
            return value if value.bit_length() <= MAX_INT_BITS else None
        if isinstance(value, float):
            return value if math.isfinite(value) else None
        return None  # not a JSON type; nothing meaningful to keep

    def _string(self, value: str, key: str) -> str:
        if key.lower() in _URL_KEYS:
            return _clean(_redact_url(value))
        if key == "data":
            # WebSocket frames (Chrome "_webSocketMessages") often carry JSON.
            return _clean(_scrub_body(value, ""))
        return _clean(_scrub_tokens(value))

    def _mapping(self, value: dict, key: str, depth: int) -> dict:
        if key in ("postData", "content"):
            return self._body_holder(value, depth)
        name = value.get("name")
        if isinstance(name, str) and "value" in value:
            return self._pair(value, name, key, depth)
        out = {}
        for raw_key, item in value.items():
            k = raw_key if isinstance(raw_key, str) else _text(raw_key)[:MAX_NAME_CHARS]
            if _sensitive_name(k):
                out[k] = self._masked(item, k, depth)
            else:
                out[k] = self.walk(item, k, depth + 1)
        return out

    def _masked(self, item: Any, key: str, depth: int) -> Any:
        """The replacement for a value stored under a secret-looking name."""
        if isinstance(item, (dict, list, tuple)):
            return REDACTED if item else self.walk(item, key, depth + 1)
        if isinstance(item, (str, int, float)) or item is None:
            return _mask_value(item)
        return None

    def _pair(self, value: dict, name: str, context: str, depth: int) -> dict:
        out = {}
        for raw_key, item in value.items():
            k = raw_key if isinstance(raw_key, str) else _text(raw_key)[:MAX_NAME_CHARS]
            if k != "value":
                out[k] = self.walk(item, k, depth + 1)
                continue
            lname = name.strip().lower()
            if context == "cookies" or _sensitive_name(name):
                out[k] = self._masked(item, k, depth)
            elif isinstance(item, str):
                if (lname in _URL_HEADERS or item[:4].lower() == "http"
                        or ("?" in item and "=" in item)):
                    out[k] = _clean(_redact_url(item))
                else:
                    out[k] = _clean(_scrub_tokens(item))
            else:
                out[k] = self.walk(item, k, depth + 1)
        return out

    def _body_holder(self, value: dict, depth: int) -> dict:
        mime = _mime(value.get("mimeType"))
        encoding = value.get("encoding")
        encoded = isinstance(encoding, str) and encoding.strip().lower() == "base64"
        out = {}
        for raw_key, item in value.items():
            k = raw_key if isinstance(raw_key, str) else _text(raw_key)[:MAX_NAME_CHARS]
            if k == "text" and isinstance(item, str):
                if encoded:
                    out[k] = _scrub_encoded_body(item, mime, _charset(value.get("mimeType")))
                elif _binary_mime(mime):
                    out[k] = _clean(item)
                else:
                    out[k] = _clean(_scrub_body(item, mime))
            else:
                out[k] = self.walk(item, k, depth + 1)
        return out


def _sanitize_doc(doc: dict) -> dict:
    out = _Sanitizer().walk(doc, "", 0)
    log = out.get("log")
    if isinstance(log, dict):
        log["_redacted"] = True
    return out


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #

def _load(text_or_obj: Any) -> tuple[dict, dict, list]:
    """Return (document, log, entries) or raise :class:`ImportError_`."""
    if isinstance(text_or_obj, dict):
        doc: Any = text_or_obj
    else:
        if isinstance(text_or_obj, (bytes, bytearray)):
            if len(text_or_obj) > MAX_HAR_CHARS:
                raise ImportError_(f"HAR document exceeds {MAX_HAR_CHARS} bytes")
            raw = bytes(text_or_obj)
            codec = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
            try:
                text = raw.decode(codec)
            except UnicodeDecodeError:
                raise ImportError_("HAR document is not valid UTF-8 text") from None
        elif isinstance(text_or_obj, str):
            text = text_or_obj
        else:
            raise ImportError_("expected HAR text (str or bytes) or a parsed mapping")
        if len(text) > MAX_HAR_CHARS:
            raise ImportError_(f"HAR document exceeds {MAX_HAR_CHARS} characters")
        if text.startswith("\ufeff"):
            text = text[1:]
        if not text.strip():
            raise ImportError_("HAR document is empty")
        try:
            doc = json.loads(text)
        except RecursionError:
            raise ImportError_("HAR document is nested too deeply") from None
        except ValueError as exc:  # JSONDecodeError, or an oversized integer literal
            # The parser message can quote document text, so only its position is kept.
            where = ""
            if isinstance(exc, json.JSONDecodeError):
                where = f" (line {exc.lineno}, column {exc.colno})"
            raise ImportError_(f"HAR document is not valid JSON{where}") from None
    if not isinstance(doc, dict):
        raise ImportError_(f"HAR root must be an object, got {type(doc).__name__}")
    log = doc.get("log")
    if not isinstance(log, dict):
        raise ImportError_("HAR document has no 'log' object")
    entries = log.get("entries")
    if not isinstance(entries, list):
        raise ImportError_("HAR log has no 'entries' array")
    return doc, log, entries


# --------------------------------------------------------------------------- #
# Import
# --------------------------------------------------------------------------- #

class _Stats:
    def __init__(self) -> None:
        self.counts: dict[str, int] = {}

    def add(self, name: str, amount: int = 1) -> None:
        self.counts[name] = self.counts.get(name, 0) + amount

    def get(self, name: str) -> int:
        return self.counts.get(name, 0)


def _pairs(value: Any, limit: int) -> list[tuple[str, Any]]:
    """Name/value pairs from the list form HAR uses, or the looser forms tools emit."""
    out: list[tuple[str, Any]] = []
    if isinstance(value, dict):
        for name, item in itertools.islice(value.items(), limit):
            if isinstance(name, str):
                out.append((name, item))
    elif isinstance(value, list):
        for item in value[:limit]:
            if isinstance(item, dict):
                name = item.get("name")
                if isinstance(name, str):
                    out.append((name, item.get("value")))
            elif isinstance(item, (list, tuple)) and len(item) == 2 and isinstance(item[0], str):
                out.append((item[0], item[1]))
            elif isinstance(item, str):
                colon = item.find(":", 1)
                if colon > 0:
                    out.append((item[:colon], item[colon + 1:]))
    return out


def _header_value(value: Any) -> Optional[str]:
    if value is None or isinstance(value, (bool, int, float)):
        return _text(value)
    if isinstance(value, str):
        return _clean(_CTRL.sub(" ", value[:MAX_HEADER_VALUE_CHARS]).strip())
    return None


def _lookup(pairs: list, wanted: str) -> str:
    for name, value in pairs:
        if name.strip().lower() == wanted:
            text = _header_value(value)
            if text:
                return text
    return ""


def _header_dict(pairs: list, stats: _Stats) -> dict:
    """Ordered header mapping; repeated names are merged, pseudo-headers dropped."""
    out: dict[str, str] = {}
    keys: dict[str, str] = {}
    for raw_name, raw_value in pairs:
        name = raw_name.strip()
        if name.startswith(":"):
            stats.add("pseudo_headers")
            continue
        value = _header_value(raw_value)
        if value is None or not _TOKEN.fullmatch(name):
            stats.add("invalid_headers")
            continue
        low = name.lower()
        key = keys.get(low)
        if key is None:
            keys[low] = name
            out[name] = value
        elif not out[key]:
            out[key] = value
        elif value and len(out[key]) + len(value) < MAX_MERGED_HEADER_CHARS:
            joiner = "; " if low == "cookie" else "\n" if low == "set-cookie" else ", "
            out[key] = out[key] + joiner + value
    return out


def _repeats(pairs: list, headers: dict) -> tuple:
    """``headers`` as pairs, with the values of a repeated name kept apart."""
    values: dict[str, list] = {}
    for raw_name, raw_value in pairs:
        value = _header_value(raw_value)
        if value is not None:
            values.setdefault(raw_name.strip().lower(), []).append(value)
    return tuple((name, v) for name, merged in headers.items()
                 for v in ([x for x in values.get(name.lower(), ()) if x] if len(values.get(name.lower(), ())) > 1 else ()) or [merged])


def _cookie_header(cookies: Any) -> str:
    """A ``Cookie`` header rebuilt from a HAR cookie array (name=value pairs only)."""
    parts = []
    for name, value in _pairs(cookies, MAX_COOKIES):
        name = name.strip()
        text = _header_value(value)
        if not name or text is None or any(c in name for c in ";=, \t") or _CTRL.search(name):
            continue
        parts.append(name[:MAX_NAME_CHARS] + "=" + text.replace(";", "%3B"))
    return _clean("; ".join(parts)[:MAX_MERGED_HEADER_CHARS])


def _entry_url(raw: Any, pairs: list, stats: _Stats) -> tuple[str, str, Any]:
    """Validate an entry URL; returns (url, reason, split) with ``reason`` set on failure."""
    if not isinstance(raw, str) or not raw.strip():
        return "", "missing URL", None
    url = raw.strip()
    scheme_match = _SCHEME.match(url)
    scheme = scheme_match.group(1).lower() if scheme_match else ""
    if scheme and scheme not in ("http", "https", "ws", "wss"):
        return "", f"unsupported URL scheme ({scheme})", None
    if len(url) > MAX_URL_CHARS:
        return "", "URL too long", None
    if "\\" in url or any(c.isspace() or c < " " or c == "\x7f" for c in url):
        return "", "invalid URL", None
    if not scheme:
        if url.startswith("//"):
            url = "https:" + url
        elif url.startswith("/"):
            # Proxy exports sometimes record only the request target.
            host = _lookup(pairs, ":authority") or _lookup(pairs, "host")
            declared = _lookup(pairs, ":scheme").lower()
            if not host or any(c in host for c in "/\\@?# "):
                return "", "relative URL without a Host header", None
            url = (declared if declared in ("http", "https") else "https") + "://" + host + url
            if len(url) > MAX_URL_CHARS:
                return "", "URL too long", None
            stats.add("relative_urls")
        else:
            return "", "invalid URL", None
    try:
        split = urlsplit(url)
        _ = split.port  # property access validates the port (ValueError when malformed)
        host = split.hostname
    except ValueError:
        return "", "invalid URL", None
    if not host:
        return "", "invalid URL", None
    return _clean(url), "", split


def _scope_url(url: str, scheme: str) -> str:
    mapped = _WS_SCHEMES.get(scheme)
    return mapped + url[len(scheme):] if mapped else url


def _static_reason(path: str, mime: str, resource_type: str) -> str:
    if mime and _static_mime(mime):
        return mime
    if resource_type in _STATIC_RESOURCE_TYPES:
        return resource_type
    last = path.rsplit("/", 1)[-1]
    if "." in last:
        ext = last.rsplit(".", 1)[-1].lower()
        if ext in _STATIC_EXT:
            return "." + ext
    return ""


def _is_websocket(entry: dict, scheme: str, pairs: list, resource_type: str) -> bool:
    if scheme in _WS_SCHEMES or resource_type == "websocket":
        return True
    if isinstance(entry.get("_webSocketMessages"), list):
        return True
    return _lookup(pairs, "upgrade").lower() == "websocket"


def _describe_multipart(mime: str, text: Any, params: Any) -> str:
    parts: list[str] = []
    total = 0
    if isinstance(params, list) and params:
        for item in params[:MAX_PARAMS]:
            if not isinstance(item, dict) or not isinstance(item.get("name"), str):
                continue
            total += 1
            if len(parts) >= MAX_MULTIPART_PARTS:
                continue
            name = clip(item["name"], 60).replace('"', "'")
            filename = item.get("fileName")
            if isinstance(filename, str) and filename:
                kind = _mime(item.get("contentType")) or "unknown type"
                parts.append(f'file "{name}" ({clip(filename, 60)}, {kind})')
            else:
                value = item.get("value")
                size = len(value) if isinstance(value, str) else 0
                parts.append(f'field "{name}" ({size} chars)')
    elif isinstance(text, str):
        for match in _MULTIPART_PART.finditer(text[:MAX_MULTIPART_SCAN]):
            total += 1
            if len(parts) >= MAX_MULTIPART_PARTS:
                continue
            name = clip(match.group(1), 60).replace('"', "'")
            if match.group(2) is not None:
                parts.append(f'file "{name}" ({clip(match.group(2), 60)})')
            else:
                parts.append(f'field "{name}"')
    summary = f"{mime} body: {total} part(s)"
    if isinstance(text, str) and text:
        summary += f", {len(text)} chars"
    if total > len(parts):
        parts.append(f"{total - len(parts)} more")
    return "[" + "; ".join([summary] + parts) + "]"


def _request_body(post: Any, headers: dict, limit: int,
                  stats: _Stats) -> tuple[Optional[str], Any, list[str]]:
    """Returns (body, de-duplication key, tags) for a ``postData`` object."""
    if not isinstance(post, dict):
        return None, None, []
    # The header wins over postData.mimeType so that export -> import is stable.
    declared = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
    if not _mime(declared):
        declared = post.get("mimeType")
    mime = _mime(declared)
    text = post.get("text")
    params = post.get("params")
    if mime.startswith("multipart/"):
        if (isinstance(text, str) and text.startswith("[multipart/") and text.endswith("]")
                and len(text) <= 8192 and "\n" not in text):
            # Already a descriptor written by this importer (re-imported export).
            return _clean(text[:limit]), text, ["multipart"]
        described = _describe_multipart(mime, text, params)
        return described, text if isinstance(text, str) and text else described, ["multipart"]
    tags: list[str] = []
    if isinstance(text, str) and text:
        encoding = post.get("encoding")
        if isinstance(encoding, str) and encoding.strip().lower() == "base64":
            data, truncated = _b64(text, limit * 4)
            if data is None:
                stats.add("undecodable")
                body = f"[undecodable base64 request body: {len(text)} chars]"
                return body, text, ["binary-body"]
            if _binary_mime(mime) or _binary_bytes(data[:4096]):
                size = f"{len(data)} bytes" if not truncated else f"over {len(data)} bytes"
                body = f"[binary request body: {mime or 'unknown type'}, {size}]"
                return body, text, ["binary-body"]
            body = data.decode(_charset(declared), "replace")
            if truncated:
                tags.append("body-truncated")
        else:
            body = text
        key = text
    elif isinstance(params, list) and params:
        fields = [(name, _header_value(value) or "")
                  for name, value in _pairs(params, MAX_PARAMS)]
        body = urlencode(fields)
        key = body
        if fields and not any(k.lower() == "content-type" for k in headers):
            headers["Content-Type"] = "application/x-www-form-urlencoded"
    else:
        return None, None, []
    if not body:
        return None, None, []
    if len(body) > limit:
        body = body[:limit]
        if "body-truncated" not in tags:
            tags.append("body-truncated")
    if "body-truncated" in tags:
        stats.add("bodies_truncated")
    return _clean(body), key, tags


def _response_body(content: dict, mime: str, limit: int,
                   stats: _Stats) -> tuple[Optional[str], list[str]]:
    text = content.get("text")
    if not isinstance(text, str):
        return None, []
    if not text:
        return "", []
    declared_size = _num(content.get("size"))
    encoding = content.get("encoding")
    kind = mime or "unknown type"
    if isinstance(encoding, str) and encoding.strip().lower() == "base64":
        data, truncated = _b64(text, limit * 4)
        if data is None:
            stats.add("undecodable")
            return f"[undecodable base64 response body: {len(text)} chars]", ["binary-response"]
        if _binary_mime(mime) or _binary_bytes(data[:4096]):
            if not truncated:
                size = f"{len(data)} bytes"
            elif declared_size is not None and declared_size >= len(data):
                size = f"{int(declared_size)} bytes"
            else:
                size = f"over {len(data)} bytes"
            return f"[binary response body: {kind}, {size}]", ["binary-response"]
        body = data.decode(_charset(content.get("mimeType")), "replace")
    else:
        if _binary_mime(mime) or _binary_text(text[:4096]):
            return f"[binary response body: {kind}, {len(text)} chars]", ["binary-response"]
        body = text
        truncated = False
    tags = []
    if truncated or len(body) > limit:
        body = body[:limit]
        tags.append("response-truncated")
        stats.add("responses_truncated")
    return _clean(body), tags


def _status(value: Any) -> Optional[int]:
    if isinstance(value, str) and value.strip().isdigit() and len(value.strip()) <= 3:
        value = int(value.strip())
    number = _num(value)
    if number is None or number != int(number) or not 100 <= number <= 999:
        return None
    return int(number)


def _proto(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return _PROTO_ALIASES.get(value.strip().lower()[:16], "")


def _entry_info(index: int, entry: dict, response: dict, content: dict, mime: str) -> dict:
    """JSON-safe per-request metadata kept in ``ImportResult.meta['requests']``."""
    info: dict[str, Any] = {"index": index, "count": 1}
    started = entry.get("startedDateTime")
    if isinstance(started, str) and len(started) <= 40 and _ISO.fullmatch(started.strip()):
        info["started"] = started.strip()
    elapsed = _num(entry.get("time"))
    if elapsed is not None and 0 <= elapsed <= 1e9:
        info["time_ms"] = round(elapsed, 3)
    timings = {}
    for name in _TIMING_KEYS:
        value = _num(_dict(entry.get("timings")).get(name))
        if value is not None and 0 <= value <= 1e9:
            timings[name] = round(value, 3)
    if timings:
        info["timings"] = timings
    if mime:
        info["mime"] = mime
    size = _num(content.get("size"))
    if size is not None and size >= 0:
        info["response_size"] = int(size)
    server_ip = entry.get("serverIPAddress")
    if isinstance(server_ip, str) and server_ip.strip():
        info["server_ip"] = clip(server_ip, 64)
    error = response.get("_error")
    if isinstance(error, str) and error.strip():
        info["error"] = clip(error, 120)
    pageref = entry.get("pageref")
    if isinstance(pageref, str) and pageref.strip():
        info["page"] = clip(pageref, 80)
    return info


def _import_entry(index: int, entry: Any, scope: Any, limit: int, skip_static: bool,
                  stats: _Stats, result: ImportResult) -> Optional[dict]:
    """Parse the request half of one entry; None when the entry is skipped."""
    if not isinstance(entry, dict):
        stats.add("invalid")
        result.skip(f"#{index}", "entry is not an object")
        return None
    request = entry.get("request")
    if not isinstance(request, dict):
        stats.add("invalid")
        result.skip(f"#{index}", "missing request")
        return None
    raw_method = request.get("method")
    if raw_method is None or raw_method == "":
        method = "GET"
        stats.add("methods_defaulted")
    elif isinstance(raw_method, str) and _METHOD.fullmatch(raw_method.strip()):
        method = raw_method.strip().upper()
    else:
        stats.add("invalid")
        result.skip(f"#{index} {_display_url(request.get('url'))}", "invalid method")
        return None

    pairs = _pairs(request.get("headers"), MAX_HEADERS)
    url, reason, split = _entry_url(request.get("url"), pairs, stats)
    if reason:
        stats.add("invalid")
        result.skip(f"#{index} {method} {_display_url(request.get('url'))}", reason)
        return None
    label = f"#{index} {method} {_display_url(url)}"
    scheme = split.scheme.lower()

    resource_type = entry.get("_resourceType")
    resource_type = resource_type.strip().lower() if isinstance(resource_type, str) else ""
    if not _SIMPLE_TAG.fullmatch(resource_type):
        resource_type = ""
    websocket = _is_websocket(entry, scheme, pairs, resource_type)

    if not in_scope(_scope_url(url, scheme), scope):
        stats.add("out_of_scope")
        result.skip(label, "out of scope")
        return None

    response = _dict(entry.get("response"))
    content = _dict(response.get("content"))
    response_pairs = _pairs(response.get("headers"), MAX_HEADERS)
    mime = _mime(content.get("mimeType")) or _mime(_lookup(response_pairs, "content-type"))

    if skip_static and method in _STATIC_METHODS and not websocket:
        static = _static_reason(split.path, mime, resource_type)
        if static:
            stats.add("static")
            result.skip(label, f"static asset ({static})")
            return None

    headers = _header_dict(pairs, stats)
    if not any(name.lower() == "cookie" for name in headers):
        cookie = _cookie_header(request.get("cookies"))
        if cookie:
            headers["Cookie"] = cookie
    body, body_key, body_tags = _request_body(request.get("postData"), headers, limit, stats)

    comment = entry.get("comment")
    if isinstance(comment, str) and comment.strip():
        name = clip(comment, 120)
    else:
        name = clip(_scrub_tokens(f"{method} {split.path or '/'}"), 120)
    return {
        "index": index, "entry": entry, "method": method, "url": url, "headers": headers,
        "header_pairs": _repeats(pairs, headers),
        "body": body, "key": (method, url, body_key), "body_tags": body_tags,
        "name": name, "websocket": websocket, "resource_type": resource_type,
        "response": response, "content": content, "response_pairs": response_pairs,
        "mime": mime, "proto": _proto(request.get("httpVersion")),
    }


def _build_request(parsed: dict, include_responses: bool, limit: int,
                   stats: _Stats) -> tuple[ImportedRequest, dict, list[str]]:
    entry = parsed["entry"]
    response = parsed["response"]
    content = parsed["content"]
    info = _entry_info(parsed["index"], entry, response, content, parsed["mime"])

    tags: list[str] = []
    if "started" in info:
        tags.append("started:" + info["started"])
    if "time_ms" in info:
        tags.append(f"time_ms:{int(round(info['time_ms']))}")
    if parsed["proto"]:
        tags.append("proto:" + parsed["proto"])
        info["proto"] = parsed["proto"]
    if parsed["resource_type"]:
        tags.append("type:" + parsed["resource_type"])
    if parsed["websocket"]:
        tags.append("websocket")
        stats.add("websockets")
    tags.extend(parsed["body_tags"])

    status = _status(response.get("status"))
    response_headers: dict = {}
    response_body: Optional[str] = None
    if status is None:
        tags.append("no-response")
    if include_responses:
        response_headers = _header_dict(parsed["response_pairs"], stats)
        response_body, response_tags = _response_body(content, parsed["mime"], limit, stats)
        tags.extend(response_tags)

    request = ImportedRequest(
        method=parsed["method"], url=parsed["url"], headers=parsed["headers"],
        body=parsed["body"], name=parsed["name"], source=SOURCE,
        response_status=status, response_headers=response_headers,
        response_body=response_body, header_pairs=parsed["header_pairs"],
        response_header_pairs=_repeats(parsed["response_pairs"], response_headers),
    )
    return request, info, tags


def _warnings(stats: _Stats, limit: int, total: int, version: str) -> list[str]:
    out = []
    if version and version not in ("1.1", "1.2"):
        out.append(f"HAR version {clip(version, 20)} is not 1.1 or 1.2; parsed leniently")
    if total > MAX_ENTRIES:
        out.append(
            f"{total - MAX_ENTRIES} entries beyond the {MAX_ENTRIES} entry limit were ignored")
    notes = (
        ("duplicates", "duplicate entry merged", "duplicate entries merged",
         " (identical method, URL and body)"),
        ("bodies_truncated", "request body", "request bodies",
         f" truncated to {limit} characters"),
        ("responses_truncated", "response body", "response bodies",
         f" truncated to {limit} characters"),
        ("undecodable", "base64 body", "base64 bodies", " could not be decoded"),
        ("invalid_headers", "header", "headers", " with an invalid name or value dropped"),
        ("relative_urls", "relative URL", "relative URLs",
         " resolved from the Host header (https assumed unless declared)"),
        ("methods_defaulted", "entry", "entries", " without a method treated as GET"),
    )
    for key, one, many, tail in notes:
        count = stats.get(key)
        if count:
            out.append(f"{count} {one if count == 1 else many}{tail}")
    return out[:MAX_WARNINGS]


def _tool_info(value: Any) -> Optional[dict]:
    if not isinstance(value, dict):
        return None
    name = value.get("name")
    version = value.get("version")
    return {
        "name": clip(name, 80) if isinstance(name, str) else "",
        "version": clip(_text(version), 40) if isinstance(version, (str, int, float)) else "",
    }


def _flavour(creator: Optional[dict], browser: Optional[dict]) -> str:
    text = " ".join(part["name"].lower() for part in (creator, browser) if part)
    for needle, label in _FLAVOURS:
        if needle in text:
            return label
    return "unknown"


def import_har(text_or_obj: Any, *, scope: Any = None, include_responses: bool = True,
               max_body_chars: int = DEFAULT_MAX_BODY_CHARS,
               skip_static: bool = True) -> ImportResult:
    """Recover requests (and responses) from a HAR 1.2 document.

    ``text_or_obj`` is HAR text (``str`` / ``bytes``) or an already parsed
    mapping; it is never treated as a path. Entries are imported in file order.

    * ``scope``: a :class:`raven.scope.Scope`; entries it does not allow go to
      ``skipped`` with the reason ``"out of scope"``. ``ws`` / ``wss`` URLs are
      checked as ``http`` / ``https``.
    * ``include_responses``: when false, response headers and bodies are left
      out (the status code is still recorded).
    * ``max_body_chars``: cap for each request and response body.
    * ``skip_static``: move GET / HEAD entries for images, fonts, stylesheets
      and media to ``skipped``.

    Entries with the same method, URL and request body are merged: the first is
    kept and tagged ``count:N``. Tags also carry ``started:<ISO time>``,
    ``time_ms:<n>``, ``proto:<h2|...>``, ``type:<resource type>``,
    ``websocket``, ``multipart``, ``body-truncated``, ``binary-body``,
    ``no-response``, ``binary-response`` and ``response-truncated`` where they
    apply. ``meta['requests']`` holds one record per imported request (same
    order) with the entry index, count, start time and timings.

    Raises :class:`ImportError_` for a document that is not a HAR and
    ``ValueError`` for an invalid ``max_body_chars``.
    """
    limit = _body_limit(max_body_chars)
    _doc, log, entries = _load(text_or_obj)
    result = ImportResult(source=SOURCE)
    stats = _Stats()
    seen: dict[tuple, int] = {}
    infos: list[dict] = []
    tag_lists: list[list[str]] = []

    for index, entry in enumerate(itertools.islice(entries, MAX_ENTRIES)):
        parsed = _import_entry(index, entry, scope, limit, bool(skip_static), stats, result)
        if parsed is None:
            continue
        first = seen.get(parsed["key"])
        if first is not None:
            infos[first]["count"] += 1
            stats.add("duplicates")
            continue
        seen[parsed["key"]] = len(result.requests)
        request, info, tags = _build_request(parsed, bool(include_responses), limit, stats)
        result.requests.append(request)
        infos.append(info)
        tag_lists.append(tags)

    for request, info, tags in zip(result.requests, infos, tag_lists):
        if info["count"] > 1:
            tags.append(f"count:{info['count']}")
        request.tags = tuple(tags)

    version = log.get("version")
    version = clip(_text(version), 20) if isinstance(version, (str, int, float)) else ""
    creator = _tool_info(log.get("creator"))
    browser = _tool_info(log.get("browser"))
    pages = log.get("pages")
    result.warnings.extend(_warnings(stats, limit, len(entries), version))
    result.meta = {
        "format": "har",
        "version": version,
        "creator": creator,
        "browser": browser,
        "flavour": _flavour(creator, browser),
        "pages": len(pages) if isinstance(pages, list) else 0,
        "entries": len(entries),
        "imported": len(result.requests),
        "duplicates": stats.get("duplicates"),
        "static": stats.get("static"),
        "out_of_scope": stats.get("out_of_scope"),
        "invalid": stats.get("invalid"),
        "websockets": stats.get("websockets"),
        "pseudo_headers_dropped": stats.get("pseudo_headers"),
        "requests": infos,
    }
    return result


# --------------------------------------------------------------------------- #
# Export
# --------------------------------------------------------------------------- #

def _tag_value(tags: Any, prefix: str) -> str:
    if isinstance(tags, (tuple, list)):
        for tag in tags:
            if isinstance(tag, str) and tag.startswith(prefix):
                return tag[len(prefix):len(prefix) + 64]
    return ""


def _find_header(headers: dict, wanted: str) -> str:
    for name, value in headers.items():
        if isinstance(name, str) and name.lower() == wanted:
            return _text(value)
    return ""


def _header_list(headers: dict, split_cookies: bool = False) -> list[dict]:
    out = []
    for name, value in headers.items():
        label = _clean(_text(name))
        text = _clean(_text(value))
        if split_cookies and label.lower() == "set-cookie":
            out.extend({"name": label, "value": line} for line in text.split("\n"))
        else:
            out.append({"name": label, "value": text})
    return out


def _cookie_list(header: str, first_only: bool = False) -> list[dict]:
    out = []
    lines = header.split("\n") if first_only else [header]
    for line in lines[:MAX_COOKIES]:
        pieces = [line.split(";", 1)[0]] if first_only else line.split(";")
        for piece in pieces[:MAX_COOKIES]:
            name, eq, value = piece.strip().partition("=")
            if eq and name:
                out.append({"name": name, "value": value})
    return out


def _utf8_size(text: Optional[str]) -> int:
    return len(text.encode("utf-8", "replace")) if text else 0


def _export_entry(req: ImportedRequest) -> dict:
    method = _clean(_text(req.method) or "GET").upper()
    url = _clean(_text(req.url))
    headers = req.headers if isinstance(req.headers, dict) else {}
    response_headers = req.response_headers if isinstance(req.response_headers, dict) else {}
    body = _clean(req.body) if isinstance(req.body, str) else None
    response_body = _clean(req.response_body) if isinstance(req.response_body, str) else None

    started = _tag_value(req.tags, "started:")
    if not _ISO.fullmatch(started):
        started = _EPOCH
    elapsed_text = _tag_value(req.tags, "time_ms:")
    elapsed = int(elapsed_text) if elapsed_text.isdigit() and len(elapsed_text) <= 9 else 0
    proto = _PROTO_EXPORT.get(_tag_value(req.tags, "proto:"), "HTTP/1.1")
    resource_type = _tag_value(req.tags, "type:")

    try:
        query = urlsplit(url).query
    except ValueError:
        query = ""
    request: dict[str, Any] = {
        "method": method,
        "url": url,
        "httpVersion": proto,
        "cookies": _cookie_list(_find_header(headers, "cookie")),
        "headers": _header_list(headers),
        "queryString": [
            {"name": name, "value": value}
            for name, value in parse_qsl(query[:65_536], keep_blank_values=True)[:MAX_PARAMS]
        ],
        "headersSize": -1,
        "bodySize": _utf8_size(body),
    }
    if body is not None:
        request["postData"] = {"mimeType": _find_header(headers, "content-type"), "text": body}

    status = req.response_status
    if isinstance(status, bool) or not isinstance(status, int) or not 0 <= status <= 999:
        status = 0
    try:
        status_text = HTTPStatus(status).phrase
    except ValueError:
        status_text = ""
    content: dict[str, Any] = {
        "size": _utf8_size(response_body),
        "mimeType": _find_header(response_headers, "content-type"),
    }
    if response_body is not None:
        content["text"] = response_body
    response = {
        "status": status,
        "statusText": status_text,
        "httpVersion": proto,
        "cookies": _cookie_list(_find_header(response_headers, "set-cookie"), first_only=True),
        "headers": _header_list(response_headers, split_cookies=True),
        "content": content,
        "redirectURL": _find_header(response_headers, "location"),
        "headersSize": -1,
        "bodySize": _utf8_size(response_body) if response_body is not None else -1,
    }
    entry: dict[str, Any] = {
        "startedDateTime": started,
        "time": elapsed,
        "request": request,
        "response": response,
        "cache": {},
        "timings": {"blocked": -1, "dns": -1, "connect": -1, "send": 0,
                    "wait": elapsed, "receive": 0, "ssl": -1},
    }
    if req.name:
        entry["comment"] = clip(_text(req.name), 200)
    if _SIMPLE_TAG.fullmatch(resource_type):
        entry["_resourceType"] = resource_type
    return entry


def export_har(requests: Iterable[ImportedRequest], *, creator_name: str = "RAVEN Recon",
               creator_version: str = "", redact: bool = True) -> dict:
    """Write HAR 1.2 (a JSON-serialisable ``dict``) from ``ImportedRequest`` objects.

    ``requests`` is an iterable of :class:`ImportedRequest` or an
    :class:`ImportResult`. With ``redact`` (the default) the document is passed
    through the same redaction as :func:`sanitize_har`: sensitive headers,
    cookie arrays, secret-named query / form / JSON fields, URL userinfo and
    JWT-shaped strings are replaced by ``"[redacted]"``. With ``redact=False``
    the output contains live credentials and must not be shared.

    Start times and durations come from the ``started:`` / ``time_ms:`` tags
    that :func:`import_har` sets; requests without them get the Unix epoch and
    zero, so the output never depends on the current time.

    Raises ``TypeError`` when an item is not an ``ImportedRequest``.
    """
    items: Any = requests.requests if isinstance(requests, ImportResult) else requests
    if isinstance(items, (str, bytes, bytearray, dict)) or not hasattr(items, "__iter__"):
        raise TypeError("export_har expects an iterable of ImportedRequest objects")
    entries = []
    for position, item in enumerate(items):
        if not isinstance(item, ImportedRequest):
            raise TypeError(f"item {position} is not an ImportedRequest")
        entries.append(_export_entry(item))
    doc = {
        "log": {
            "version": "1.2",
            "creator": {
                "name": clip(_text(creator_name), 100) or "RAVEN Recon",
                "version": clip(_text(creator_version), 50),
            },
            "pages": [],
            "entries": entries,
        }
    }
    return _sanitize_doc(doc) if redact else doc


def sanitize_har(text_or_obj: Any) -> dict:
    """Return a redacted deep copy of a HAR document; the input is not modified.

    Redacts sensitive request and response headers, every cookie value, URL
    userinfo, secret-named query-string, form, multipart and JSON fields in
    URLs, ``Referer`` / ``Location`` headers and bodies (base64 text bodies
    included), WebSocket frame data and JWT-shaped strings anywhere. The result
    is marked with ``log._redacted`` and sanitising twice changes nothing more.
    See the module docstring for what this cannot detect.

    Raises :class:`ImportError_` for a document that is not a HAR, is nested
    deeper than ``MAX_DEPTH`` or is cyclic.
    """
    doc, _log, _entries = _load(text_or_obj)
    return _sanitize_doc(doc)


# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #

def _api_score(method: str, host: str, path: str, request_type: str,
               response_type: str, request: ImportedRequest) -> int:
    score = 0
    if _API_PATH.search(path[:2048]) or path.lower().endswith((".json", ".xml")):
        score += 2
    if host.startswith("api.") or ".api." in host or "-api." in host:
        score += 2
    if any(hint in response_type for hint in ("json", "xml", "graphql", "protobuf", "grpc",
                                             "event-stream")):
        score += 2
    if any(hint in request_type for hint in ("json", "xml", "graphql", "protobuf", "grpc")):
        score += 1
    if method not in ("GET", "HEAD", "OPTIONS"):
        score += 1
    if isinstance(request.headers, dict) and _find_header(request.headers, "x-requested-with"):
        score += 1
    if "websocket" in (request.tags or ()):
        score += 1
    return score


def _sorted_counts(counts: dict) -> dict:
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def har_summary(result: ImportResult) -> dict:
    """Overview of an import: hosts, methods, statuses, content types, endpoints.

    ``endpoints`` groups requests by method, host and path (query strings are
    reduced to parameter names) and lists API-looking endpoints first; ``api``
    is a heuristic review hint, not a classification. ``hits`` counts merged
    duplicates, ``requests`` counts distinct imported requests.

    Raises ``TypeError`` when ``result`` is not an :class:`ImportResult`.
    """
    if not isinstance(result, ImportResult):
        raise TypeError("har_summary expects an ImportResult")
    hosts: dict[str, list[int]] = {}
    methods: dict[str, int] = {}
    classes = {name: 0 for name in ("1xx", "2xx", "3xx", "4xx", "5xx", "other", "none")}
    codes: dict[str, int] = {}
    types: dict[str, int] = {}
    endpoints: dict[tuple, dict] = {}
    websockets = 0
    total_hits = 0

    for request in result.requests:
        if not isinstance(request, ImportedRequest):
            continue
        count_text = _tag_value(request.tags, "count:")
        hits = int(count_text) if count_text.isdigit() and len(count_text) <= 9 else 1
        total_hits += hits
        method = clip(_text(request.method), 32)
        try:
            split = urlsplit(_text(request.url))
            host = (split.hostname or "").lower()
            port = split.port
        except ValueError:
            split, host, port = None, "", None
        if host and port:
            host = f"{host}:{port}"
        host = clip(host, 255)
        path = clip(_scrub_tokens(split.path), 200) if split is not None and split.path else "/"

        entry = hosts.setdefault(host, [0, 0])
        entry[0] += 1
        entry[1] += hits
        methods[method] = methods.get(method, 0) + 1

        status = request.response_status
        if isinstance(status, bool) or not isinstance(status, int):
            status = None
            classes["none"] += 1
        elif 100 <= status <= 599:
            classes[f"{status // 100}xx"] += 1
            codes[str(status)] = codes.get(str(status), 0) + 1
        else:
            status = None
            classes["other"] += 1

        response_headers = _dict(request.response_headers)
        request_headers = _dict(request.headers)
        response_type = _mime(_find_header(response_headers, "content-type"))
        request_type = _mime(_find_header(request_headers, "content-type"))
        if response_type:
            types[response_type] = types.get(response_type, 0) + 1
        if "websocket" in (request.tags or ()):
            websockets += 1

        key = (method, host, path)
        endpoint = endpoints.get(key)
        if endpoint is None:
            endpoint = endpoints[key] = {
                "method": method, "host": host, "path": path, "api": False, "score": 0,
                "requests": 0, "hits": 0, "statuses": set(), "params": set(),
                "content_type": response_type,
            }
        endpoint["requests"] += 1
        endpoint["hits"] += hits
        endpoint["score"] = max(endpoint["score"], _api_score(
            method, host, path, request_type, response_type, request))
        if status is not None:
            endpoint["statuses"].add(status)
        if split is not None and split.query and len(endpoint["params"]) < MAX_ENDPOINT_PARAMS:
            for name, _value in parse_qsl(split.query[:8192], keep_blank_values=True)[:200]:
                if len(endpoint["params"]) < MAX_ENDPOINT_PARAMS:
                    endpoint["params"].add(clip(name, 60))

    ordered = sorted(
        endpoints.values(),
        key=lambda e: (-e["score"], -e["hits"], e["host"], e["path"], e["method"]),
    )
    listed = []
    for endpoint in ordered[:MAX_ENDPOINTS]:
        endpoint["api"] = endpoint["score"] >= 2
        endpoint["statuses"] = sorted(endpoint["statuses"])
        endpoint["params"] = sorted(endpoint["params"])
        listed.append(endpoint)

    reasons: dict[str, int] = {}
    for item in result.skipped:
        reason = _text(_dict(item).get("reason")).split(" (", 1)[0][:80]
        reasons[reason] = reasons.get(reason, 0) + 1

    return {
        "source": result.source,
        "requests": len(result.requests),
        "hits": total_hits,
        "skipped": len(result.skipped),
        "warnings": len(result.warnings),
        "hosts": [
            {"host": host, "requests": pair[0], "hits": pair[1]}
            for host, pair in sorted(hosts.items(), key=lambda item: (-item[1][1], item[0]))
        ],
        "methods": _sorted_counts(methods),
        "status": classes,
        "status_codes": _sorted_counts(codes),
        "content_types": [
            {"type": name, "count": count} for name, count in _sorted_counts(types).items()
        ],
        "endpoints": listed,
        "endpoints_total": len(endpoints),
        "api_endpoints": sum(1 for e in endpoints.values() if e["score"] >= 2),
        "websockets": websockets,
        "skipped_reasons": _sorted_counts(reasons),
    }
