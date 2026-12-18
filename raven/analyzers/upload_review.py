"""Offline review of file upload and file download handling.

A hunter doing an authorised manual review of an upload feature captures a few
exchanges with their own harmless test files: the upload request, the upload
response and, later, the request that fetches the stored file again.  This
module reads those captured exchanges and ranks what deserves a manual look.

* ``parse_multipart`` reads the part *headers* of a ``multipart/form-data``
  body text (name, filename, part content type, part size).  Part bodies are
  measured and then dropped; they are never kept or echoed.
* ``type_agreement`` compares a declared content type, a file extension and
  the first bytes (as hex) for a small built-in list of common types.
* ``analyze`` reviews up to ``MAX_EXCHANGES`` captured exchanges: the kind of
  upload (multipart, JSON with base64, raw body, pre-signed direct-to-storage),
  where the stored file lives, how its name was chosen, which headers the
  retrieval response carries, and a download-side review of the retrieval
  request (file-selecting parameters, redirects to signed storage URLs).
* ``to_signals`` and ``render_markdown`` turn the result into review signals
  and a compact report.

Limits: the module sends nothing, generates no files, holds no test strings
and suggests nothing to try.  Every observation describes the *captured*
exchange and is a review candidate for a person, never a verdict.  Header
values that carry credentials are not read, URL query values are dropped (only
parameter names are kept) and bodies are never copied into the result.  See
``LIMITS`` for what the measurement cannot show.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from itertools import islice
from typing import Any, Iterable, Mapping
from urllib.parse import unquote, unquote_plus, urlsplit

from raven.analyzers.base import SEVERITIES, Signal, bound, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "ExchangeReview",
    "LIMITS",
    "LONG_LIVED_SECONDS",
    "MAX_BODY_CHARS",
    "MAX_EXCHANGES",
    "MAX_PARTS",
    "MultipartResult",
    "Observation",
    "TYPE_TABLE",
    "TypeAgreement",
    "UploadPart",
    "UploadReview",
    "analyze",
    "parse_multipart",
    "render_markdown",
    "to_signals",
    "type_agreement",
]

ANALYZER = "upload_review"

MAX_EXCHANGES = 100
MAX_PARTS = 500
MAX_BODY_CHARS = 2_000_000
LONG_LIVED_SECONDS = 3_600           # a signed URL valid for longer is called long-lived

_MAX_RETRIEVALS = 8                  # retrieval exchanges read per captured exchange
_MAX_HEADERS = 200
_MAX_HEADER_VALUE = 8_192
_MAX_URL_CHARS = 8_192
_MAX_PART_HEADER_CHARS = 8_192       # header block read per multipart part
_MAX_FALSE_DELIMITERS = 10_000       # lines that start like a delimiter but are not one
_MAX_QUERY_PAIRS = 100
_MAX_PATH_SEGMENTS = 40
_MAX_JSON_NODES = 5_000
_MAX_JSON_DEPTH = 12
_MAX_TEXT_SCAN = 200_000             # characters of a response text read by the wording rules
_MAX_CANDIDATES = 20
_MAX_OBSERVATIONS = 2_000
_MAX_NAMES = 20                      # parameter, field or key names listed per item
_NAME_CHARS = 60
_FILENAME_CHARS = 200
_MIN_ENCODED_CHARS = 64              # shorter JSON strings are not read as encoded file content

LIMITS: tuple = (
    "Read offline from exchanges the operator captured; nothing was sent, fetched or stored.",
    "Observations describe the captured exchange only and are review candidates, not verdicts; "
    "a person checks the behaviour by hand before it becomes a finding.",
    "The type table covers a small built-in list (png, jpeg, gif, webp, pdf, zip and office "
    "zips, svg, xml, html, plain text, mp4, json); other types are reported as not compared.",
    "First bytes are compared only when the operator supplied them as hex (or for a base64 JSON "
    "field, where the first bytes are decoded for the comparison and not kept). The first bytes "
    "of a multipart part in a body text are not read.",
    "A part size from a body text is counted in characters of the text as supplied, which can "
    "differ from the byte count on the wire.",
    "Server-generated names, identifiers in paths, storage-like hosts and sibling hosts are "
    "recognised by simple shape rules and can be wrong in both directions.",
    "Whether a file is private, and whether a retrieval was sent without credentials, is taken "
    "from the operator's labels; the module cannot verify either.",
    "Query values are dropped and long or token-shaped path segments are masked; parameter, "
    "field and key names and filenames are shown as captured, so a secret in a short path "
    "segment or used as a name is not detected.",
    "A signed URL lifetime is read only from plainly numeric parameters; a signed policy is "
    "not decoded.",
)

# key, extensions, content types.  First bytes are recognised in ``_magic_type``.
TYPE_TABLE: tuple = (
    ("png", ("png",), ("image/png",)),
    ("jpeg", ("jpg", "jpeg", "jpe"), ("image/jpeg", "image/jpg", "image/pjpeg")),
    ("gif", ("gif",), ("image/gif",)),
    ("webp", ("webp",), ("image/webp",)),
    ("pdf", ("pdf",), ("application/pdf",)),
    ("zip", ("zip",), ("application/zip", "application/x-zip-compressed")),
    ("office", ("docx", "xlsx", "pptx"), (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    )),
    ("svg", ("svg",), ("image/svg+xml",)),
    ("xml", ("xml",), ("application/xml", "text/xml")),
    ("html", ("html", "htm", "xhtml"), ("text/html", "application/xhtml+xml")),
    ("text", ("txt", "text", "log"), ("text/plain",)),
    ("mp4", ("mp4", "m4v"), ("video/mp4",)),
    ("json", ("json",), ("application/json",)),
)

_BY_EXTENSION = {ext: key for key, exts, _ in TYPE_TABLE for ext in exts}
_BY_CONTENT_TYPE = {ctype: key for key, _, ctypes in TYPE_TABLE for ctype in ctypes}
_GENERIC_TYPES = frozenset({"application/octet-stream", "binary/octet-stream",
                            "application/x-www-form-urlencoded", "multipart/form-data"})
_TEXTUAL = frozenset({"text", "json", "html", "xml", "svg"})
_MARKUP = frozenset({"svg", "html", "xml"})
_ZIP_FAMILY = frozenset({"zip", "office"})
# What a type read from first bytes is compatible with, beside itself.
_MAGIC_COMPATIBLE = {
    "text": _TEXTUAL,
    "xml": frozenset({"xml", "svg", "html"}),
    "json": frozenset({"json", "text"}),
    "zip": _ZIP_FAMILY,
}

_CREDENTIAL_HEADERS = frozenset(SENSITIVE_HEADERS) | frozenset({
    "x-amz-security-token", "x-session-token", "x-access-token", "api-key", "apikey", "token"})
_SIGNATURE_PARAMS = frozenset({
    "x-amz-signature", "x-amz-credential", "x-amz-security-token", "awsaccesskeyid",
    "signature", "sig", "x-goog-signature", "x-goog-credential", "googleaccessid",
    "key-pair-id", "hmac"})
_DURATION_PARAMS = frozenset({"x-amz-expires", "x-goog-expires", "expires_in", "expiresin", "ttl"})
_ABSOLUTE_PARAMS = frozenset({"expires", "exp", "expiry"})
_FILE_PARAMS = frozenset({"path", "file", "filename", "file_name", "filepath", "file_path",
                          "name", "fname", "doc", "document", "attachment", "folder", "dir",
                          "key"})
_URL_KEYS = frozenset({"url", "fileurl", "location", "href", "src", "path", "downloadurl",
                       "link", "cdnurl", "publicurl", "uri", "file", "filepath", "imageurl",
                       "avatarurl", "mediaurl", "storageurl", "objecturl", "permalink"})
_FIELD_KEYS = frozenset({"fields", "formfields", "formdata", "formparams", "params"})
_UPLOAD_KEY_HINTS = ("upload", "presign", "signed", "puturl")
_FILENAME_KEYS = frozenset({"filename", "name", "originalname", "originalfilename"})
_CTYPE_KEYS = frozenset({"contenttype", "mimetype", "mime", "type", "mediatype"})
_SIZE_KEYS = frozenset({"size", "filesize", "bytes", "length", "contentlength"})
_OWNER_WORDS = frozenset({
    "user", "users", "u", "uid", "account", "accounts", "org", "orgs", "organization",
    "organizations", "tenant", "tenants", "customer", "customers", "member", "members",
    "profile", "profiles", "team", "teams", "company", "companies", "owner", "owners",
    "client", "clients"})
_STORAGE_SUFFIXES = (
    ".amazonaws.com", ".cloudfront.net", ".googleapis.com", ".googleusercontent.com",
    ".blob.core.windows.net", ".azureedge.net", ".digitaloceanspaces.com",
    ".r2.cloudflarestorage.com", ".r2.dev", ".backblazeb2.com", ".akamaized.net",
    ".fastly.net", ".cdn.cloudflare.net")
_STORAGE_LABELS = frozenset({"cdn", "static", "assets", "media", "files", "uploads", "storage",
                             "usercontent", "img", "images", "downloads", "blob", "s3"})
_IMAGE_KEYS = frozenset({"width", "height", "thumbnail", "thumbnails", "thumb", "thumbnailurl",
                         "dimensions", "exif", "resized", "variants", "renditions", "blurhash",
                         "orientation", "dpi", "dominantcolor"})
_DOCUMENT_KEYS = frozenset({"pages", "pagecount", "numpages", "converted", "conversion",
                            "convertedurl", "preview", "previewurl", "transcoded", "transcode",
                            "ocr", "extractedtext", "duration"})
_MAX_SIZE_KEYS = frozenset({"maxsize", "maxfilesize", "maxuploadsize", "sizelimit", "maxbytes",
                            "maxfilesizebytes", "filesizelimit"})
_ALLOWED_KEYS = frozenset({"allowedtypes", "allowedextensions", "allowedmimetypes", "accept",
                           "acceptedtypes", "allowedformats", "supportedformats",
                           "allowedcontenttypes", "acceptedfiletypes"})

_BOUNDARY_RE = re.compile(r'(?i);\s{0,8}boundary\s{0,4}=\s{0,4}(?:"([^"\r\n]{0,300})"|([^;\s"]{1,300}))')
_PARAM_RE = re.compile(
    r';\s{0,8}(name|filename\*?)\s{0,4}=\s{0,4}(?:"((?:[^"\\]|\\.){0,1024})"|([^;"\s][^;]{0,1023}))',
    re.I)
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}")
_HEX_RE = re.compile(r"[0-9a-fA-F]{16,128}")
_TOKEN_SHAPED_RE = re.compile(r"eyJ[\w\-]{5,2000}\.[\w\-]{5,4000}\.[\w\-]{0,2000}")
_OPAQUE_RE = re.compile(r"[A-Za-z0-9_\-]{12,128}")
_BASE64_HEAD_RE = re.compile(r"[A-Za-z0-9+/_\-]{64}")
_DATA_URI_RE = re.compile(r"data:([A-Za-z0-9.+/\-]{1,100})?(?:;[A-Za-z0-9=\-]{1,40}){0,3};base64,", re.I)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>\\]{4,2000}")
_SIZE_LIMIT_RE = re.compile(
    r"(?i)\b(?:max(?:imum)?|limit(?:ed)?|exceed(?:s|ed)?|larger than|up to|too large)\b"
    r"[^\n.]{0,60}?\b(\d{1,7}(?:\.\d{1,3})?)\s{0,2}(bytes?|kib|mib|gib|kb|mb|gb)\b")
_TYPE_LIMIT_RE = re.compile(r"(?i)\b(?:allowed|accepted|supported|permitted|only)\b[^\n]{0,160}")
_TYPE_WORD_RE = re.compile(r"(?i)\b(?:types?|formats?|extensions?|files?|images?|uploads?)\b")
_TYPE_TOKEN_RE = re.compile(
    r"(?i)\b(png|jpe?g|gif|webp|pdf|svg|zip|docx|xlsx|pptx|txt|html?|xml|mp4|json|csv|bmp|tiff?|heic)\b")
_TYPE_NAME_RE = re.compile(r"[A-Za-z0-9.+/*\-]{1,40}")
_DIGITS_RE = re.compile(r"\d{1,12}")
_HOST_RE = re.compile(r"[a-z0-9.\-:\[\]_]{1,255}")
_METHOD_RE = re.compile(r"[A-Z]{1,16}")

_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}


# --------------------------------------------------------------------------- small helpers

def _text(value: Any, limit: int) -> str:
    """``value`` as bounded text; anything that is not text or a number reads as empty."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("latin-1")
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return ""
    return str(value)[:limit]


def _norm_key(key: Any) -> str:
    return "".join(c for c in str(key)[:80].lower() if c.isalnum())


def _status(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, str) and re.fullmatch(r"\s{0,4}\d{3}\s{0,4}", value):
        value = int(value)
    if isinstance(value, int) and 100 <= value <= 599:
        return value
    return None


def _headers(value: Any) -> tuple[list[tuple[str, str]], bool]:
    """Header pairs (lower-case name, bounded value) from an object, pairs or raw text."""
    pairs: list[tuple[str, str]] = []
    truncated = False
    items: Iterable[Any]
    if value is None:
        return pairs, False
    if isinstance(value, Mapping):
        items = value.items()
    elif isinstance(value, (str, bytes, bytearray)):
        lines = _text(value, _MAX_HEADERS * _MAX_HEADER_VALUE).replace("\r\n", "\n").split("\n")
        items = [line.split(":", 1) for line in lines[:_MAX_HEADERS * 2] if ":" in line]
    elif isinstance(value, (list, tuple)):
        items = value
    else:
        raise ValueError("headers must be an object, a list of [name, value] pairs or header text")
    for item in items:
        if len(pairs) >= _MAX_HEADERS:
            truncated = True
            break
        if isinstance(item, Mapping):
            item = (item.get("name"), item.get("value"))
        if not (isinstance(item, (list, tuple)) and len(item) == 2):
            continue
        name = _text(item[0], 200).strip().lower()
        if not name:
            continue
        pairs.append((name, _text(item[1], _MAX_HEADER_VALUE).strip()))
    return pairs, truncated


def _header(pairs: list[tuple[str, str]], name: str) -> str:
    for key, value in pairs:
        if key == name:
            return value
    return ""


def _media_type(content_type: str) -> str:
    return content_type.split(";", 1)[0].strip().lower()[:120]


def _names(values: Iterable[str]) -> list[str]:
    """Short, printable, de-duplicated names in first-seen order."""
    out: list[str] = []
    seen: set = set()
    for value in values:
        name = clip(value, _NAME_CHARS)
        if not name or name in seen:
            continue
        seen.add(name)
        out.append(name)
        if len(out) >= _MAX_NAMES:
            break
    return out


# --------------------------------------------------------------------------- type table

def _extension(filename: str) -> str:
    base = filename.replace("\\", "/").rsplit("/", 1)[-1]
    if "." not in base.strip("."):
        return ""
    ext = base.rsplit(".", 1)[-1].lower()
    return ext if 0 < len(ext) <= 10 and ext.isalnum() else ""


def _declared_type(content_type: str) -> str:
    media = _media_type(content_type)
    if not media:
        return ""
    if media in _BY_CONTENT_TYPE:
        return _BY_CONTENT_TYPE[media]
    if media in _GENERIC_TYPES:
        return "generic"
    if media.endswith("+xml"):
        return "xml"
    if media.endswith("+json"):
        return "json"
    return "other"


def _clean_hex(value: Any) -> tuple[str, bool]:
    """Lower-case hex of at most 32 bytes, and whether the supplied text was valid hex."""
    text = _text(value, 400).strip().lower()
    if not text:
        return "", True
    if text.startswith("0x"):
        text = text[2:]
    text = "".join(c for c in text if c not in " :-\t\r\n")[:64]
    if len(text) % 2:
        text = text[:-1]
    if not text or any(c not in "0123456789abcdef" for c in text):
        return "", False
    return text, True


def _magic_type(hex_text: str) -> str:
    """Type key read from first bytes; ``""`` when none were given, ``"unknown"`` otherwise."""
    if not hex_text:
        return ""
    raw = bytes.fromhex(hex_text)
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if raw.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if raw.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if raw.startswith(b"RIFF") and raw[8:12] == b"WEBP":
        return "webp"
    if raw.startswith(b"%PDF"):
        return "pdf"
    if raw.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if raw[4:8] == b"ftyp":
        return "mp4"
    body = raw[3:] if raw.startswith(b"\xef\xbb\xbf") else raw
    head = body.lstrip(b" \t\r\n").lower()
    if head.startswith(b"<?xml"):
        return "xml"
    if head.startswith((b"<svg", b"<!doctype svg")):
        return "svg"
    if head.startswith((b"<!doctype html", b"<html")):
        return "html"
    if head.startswith((b"{", b"[")):
        return "json"
    if head and all(32 <= byte < 127 or byte in (9, 10, 13) for byte in body):
        return "text"
    return "unknown"


def _in_table(kind: str) -> bool:
    return bool(kind) and kind not in ("generic", "other", "unknown")


def _same_type(left: str, right: str, right_is_magic: bool = False) -> bool:
    if left == right or (left in _ZIP_FAMILY and right in _ZIP_FAMILY):
        return True
    return right_is_magic and left in _MAGIC_COMPATIBLE.get(right, ())


@dataclass(frozen=True)
class TypeAgreement:
    """Declared content type versus extension versus first bytes for one file."""

    content_type: str             # media type as declared, lower-case, without parameters
    declared_type: str            # table key, "generic", "other" or ""
    extension: str
    extension_type: str           # table key, "other" or ""
    magic_type: str               # table key, "unknown" or "" when no bytes were given
    agreement: str                # "agree" | "differs" | "not-compared"
    differs: tuple = ()           # pairs that differ, e.g. "declared-vs-extension"

    def to_dict(self) -> dict:
        return {
            "content_type": self.content_type,
            "declared_type": self.declared_type,
            "extension": self.extension,
            "extension_type": self.extension_type,
            "magic_type": self.magic_type,
            "agreement": self.agreement,
            "differs": list(self.differs),
        }


def _agreement(content_type: str, filename: str, magic: str) -> TypeAgreement:
    declared = _declared_type(content_type)
    ext = _extension(filename)
    ext_type = _BY_EXTENSION.get(ext, "other" if ext else "")
    differs: list[str] = []
    compared = 0
    if _in_table(declared) and _in_table(ext_type):
        compared += 1
        if not _same_type(declared, ext_type):
            differs.append("declared-vs-extension")
    if _in_table(declared) and _in_table(magic):
        compared += 1
        if not _same_type(declared, magic, True):
            differs.append("declared-vs-bytes")
    if _in_table(ext_type) and _in_table(magic):
        compared += 1
        if not _same_type(ext_type, magic, True):
            differs.append("extension-vs-bytes")
    state = "differs" if differs else ("agree" if compared else "not-compared")
    return TypeAgreement(_media_type(content_type), declared, ext, ext_type, magic, state,
                         tuple(differs))


def type_agreement(content_type: Any = None, filename: Any = None,
                   magic_hex: Any = None) -> TypeAgreement:
    """Compare a declared content type, a filename extension and first bytes given as hex.

    Raises ``ValueError`` when ``magic_hex`` is given and is not hexadecimal text.
    """
    hex_text, valid = _clean_hex(magic_hex)
    if not valid:
        raise ValueError("magic_hex must be hexadecimal text")
    return _agreement(_text(content_type, 300), _text(filename, 1_000), _magic_type(hex_text))


# --------------------------------------------------------------------------- parts and multipart

@dataclass(frozen=True)
class UploadPart:
    """Header facts of one uploaded part.  The part body is never kept."""

    name: str
    filename: str
    content_type: str
    size: int | None
    source: str                   # "multipart" | "supplied" | "json-base64" | "json-metadata" | "raw-body"
    types: TypeAgreement

    @property
    def is_file(self) -> bool:
        return bool(self.filename) or self.source in ("json-base64", "raw-body")

    def to_dict(self) -> dict:
        out = {"name": self.name, "filename": self.filename, "size": self.size,
               "source": self.source, "is_file": self.is_file}
        out.update(self.types.to_dict())
        return out


def _part(name: Any, filename: Any, content_type: Any, size: Any, source: str,
          magic: str = "") -> UploadPart:
    shown = clip(_text(filename, 1_000), _FILENAME_CHARS)
    if isinstance(size, bool) or not isinstance(size, (int, float)) or size < 0 or size != size:
        size = None
    elif size > 10 ** 15:
        size = None
    else:
        size = int(size)
    ctype = clip(_text(content_type, 300), 120)
    return UploadPart(clip(_text(name, 400), 100), shown, ctype, size, source,
                      _agreement(ctype, shown, magic))


@dataclass(frozen=True)
class MultipartResult:
    """Part headers read from a ``multipart/form-data`` body text."""

    parts: tuple = ()
    boundary_found: bool = False
    terminated: bool = False      # the closing delimiter was seen
    truncated: bool = False       # the part cap or the body cap was hit
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {
            "parts": [part.to_dict() for part in self.parts],
            "boundary_found": self.boundary_found,
            "terminated": self.terminated,
            "truncated": self.truncated,
            "notes": list(self.notes),
        }


def _boundary(content_type: str) -> tuple[str, str]:
    """The boundary of a multipart content type, or ``""`` with the reason."""
    if not _media_type(content_type).startswith("multipart/"):
        return "", "the content type is not multipart"
    match = _BOUNDARY_RE.search(content_type[:2_000])
    if not match:
        return "", "no boundary parameter in the content type"
    boundary = (match.group(1) if match.group(1) is not None else match.group(2)).rstrip(" ")
    if not boundary:
        return "", "the boundary parameter is empty"
    if len(boundary) > 200 or any(ord(c) < 32 or ord(c) > 126 for c in boundary):
        return "", "the boundary parameter is not usable (too long or not printable ASCII)"
    return boundary, ""


def _disposition(value: str) -> tuple[str, str, str]:
    """Disposition type, ``name`` and ``filename`` of a Content-Disposition value."""
    value = value[:2_048]
    kind = value.split(";", 1)[0].strip().lower()[:40]
    found: dict = {}
    for match in _PARAM_RE.finditer(value):
        key = match.group(1).lower()
        if key in found:
            continue
        raw = match.group(2)
        if raw is not None:
            raw = re.sub(r"\\(.)", r"\1", raw)
        else:
            raw = match.group(3).strip()
        if key == "filename*":
            # RFC 5987: charset'language'percent-encoded
            pieces = raw.split("'", 2)
            raw = unquote(pieces[2] if len(pieces) == 3 else raw, errors="replace")
        found[key] = raw
        if len(found) >= 3:
            break
    return kind, found.get("name", ""), found.get("filename") or found.get("filename*", "")


def _part_headers(block: str) -> tuple[str, str, str]:
    name = filename = ctype = ""
    for line in block.replace("\r\n", "\n").split("\n")[:20]:
        key, sep, value = line[:2_048].partition(":")
        if not sep:
            continue
        key = key.strip().lower()
        if key == "content-disposition" and not (name or filename):
            _, name, filename = _disposition(value)
        elif key == "content-type" and not ctype:
            ctype = value.strip()
    return name, filename, ctype


def _body_text(body: Any) -> tuple[str, bool]:
    """Body as text cut to ``MAX_BODY_CHARS`` and whether it was cut."""
    if isinstance(body, (bytes, bytearray)):
        text = bytes(body[:MAX_BODY_CHARS + 1]).decode("latin-1")
    elif isinstance(body, str):
        text = body[:MAX_BODY_CHARS + 1]
    else:
        return "", False
    return bound(text, MAX_BODY_CHARS), len(text) > MAX_BODY_CHARS


def parse_multipart(body: Any, content_type: Any, *, max_parts: int = MAX_PARTS) -> MultipartResult:
    """Read the part headers of a ``multipart/form-data`` body text.

    Only ``name``, ``filename``, the part content type and the part size are
    returned.  Part bodies are measured and dropped.  A missing boundary, a
    missing closing delimiter and a body cut by the cap are reported in
    ``notes``; they never raise.  ``body`` must be text or bytes.
    """
    if not isinstance(body, (str, bytes, bytearray)):
        raise ValueError("multipart body must be text")
    if isinstance(max_parts, bool) or not isinstance(max_parts, int) or not 1 <= max_parts <= MAX_PARTS:
        raise ValueError(f"max_parts must be between 1 and {MAX_PARTS}")
    boundary, reason = _boundary(_text(content_type, 4_000))
    if not boundary:
        return MultipartResult(notes=(reason,))
    text, cut = _body_text(body)
    notes: list[str] = []
    if cut:
        notes.append(f"the body was cut at {MAX_BODY_CHARS} characters; the last part size is a lower bound")
    delim = "--" + boundary
    marker = "\n" + delim
    lookalikes = 0
    gave_up = False

    def is_delimiter(start: int) -> bool:
        after = start + len(delim)
        if after >= len(text) or text.startswith("--", after):
            return True
        line_end = text.find("\n", after, after + 200)
        return line_end >= 0 and not text[after:line_end].strip()

    def next_delimiter(start: int) -> int:
        """Start of the next delimiter line at or after ``start``; lookalike lines are skipped."""
        nonlocal lookalikes, gave_up
        while True:
            found = text.find(marker, start)
            if found < 0:
                return -1
            if is_delimiter(found + 1):
                return found + 1
            lookalikes += 1
            if lookalikes > _MAX_FALSE_DELIMITERS:
                gave_up = True
                return -1
            start = found + 1 + len(delim)

    pos = 0 if text.startswith(delim) and is_delimiter(0) else next_delimiter(0)
    if pos < 0 and not gave_up:
        notes.append("the boundary does not occur in the body")
        return MultipartResult(boundary_found=False, truncated=cut, notes=tuple(notes))
    parts: list[UploadPart] = []
    terminated = False
    truncated = cut
    while pos >= 0:
        after = pos + len(delim)
        if text.startswith("--", after):
            terminated = True
            break
        if after >= len(text):
            break
        if len(parts) >= max_parts:
            truncated = True
            notes.append(f"more than {max_parts} parts; the rest were not read")
            break
        head_start = text.find("\n", after, after + 200) + 1
        window = text[head_start:head_start + _MAX_PART_HEADER_CHARS]
        body_start: int | None
        if window.startswith("\r\n") or window.startswith("\n"):
            block = ""
            body_start = head_start + (2 if window.startswith("\r\n") else 1)
        else:
            ends = [(index, size) for index, size in ((window.find("\r\n\r\n"), 4),
                                                      (window.find("\n\n"), 2)) if index >= 0]
            if ends:
                index, size = min(ends)
                block = window[:index]
                body_start = head_start + index + size
            else:
                block = window
                body_start = None
                notes.append("a part header block has no end; its size is unknown")
        name, filename, ctype = _part_headers(block)
        # The delimiter owns the line break before it, so the search starts one character early.
        found = next_delimiter((body_start if body_start is not None else head_start) - 1)
        size: int | None = None
        if body_start is not None:
            end = found - 1 if found >= 0 else len(text)
            if found >= 0 and end > body_start and text[end - 1] == "\r":
                end -= 1
            size = max(0, end - body_start)
        parts.append(_part(name, filename, ctype, size, "multipart"))
        pos = found
    if gave_up:
        truncated = True
        notes.append("too many lines resemble the delimiter; reading stopped")
    if not terminated and not truncated:
        notes.append("the closing delimiter is missing")
    return MultipartResult(tuple(parts), True, terminated, truncated, tuple(notes))


# --------------------------------------------------------------------------- URLs

@dataclass(frozen=True)
class _Url:
    """A captured URL without query values, userinfo or fragment."""

    ok: bool = False
    scheme: str = ""
    host: str = ""
    port: int | None = None
    segments: tuple = ()          # unquoted path segments, for analysis only
    display: str = ""             # masked form that is safe to show
    names: tuple = ()             # query parameter names
    lower_names: frozenset = frozenset()
    numbers: tuple = ()           # (lower name, shown name, int) for plainly numeric values
    signed: bool = False

    @property
    def origin(self) -> tuple:
        default = {"http": 80, "https": 443}.get(self.scheme)
        return (self.scheme, self.host, self.port or default)

    @property
    def last(self) -> str:
        return self.segments[-1] if self.segments else ""


def _mask_segment(segment: str) -> str:
    if len(segment) > 64 or _TOKEN_SHAPED_RE.fullmatch(segment):
        return redact(segment)
    return segment


def _query_pairs(query: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for chunk in query[:_MAX_URL_CHARS].split("&")[:_MAX_QUERY_PAIRS]:
        if not chunk:
            continue
        name, sep, value = chunk.partition("=")
        if not sep:
            # A bare token is a value without a name; it is not kept.
            continue
        pairs.append((unquote_plus(name, errors="replace")[:200], value[:2_048]))
    return pairs


def _url(value: Any, base: _Url | None = None) -> tuple[_Url, list[tuple[str, str]]]:
    """Parse a captured URL.  Returns the masked form and the raw query pairs (internal use)."""
    text = "".join(c for c in _text(value, _MAX_URL_CHARS).strip() if c.isprintable() and c != " ")
    if not text:
        return _Url(), []
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return _Url(), []
    scheme = parts.scheme.lower()
    if not scheme and not host and base is not None and base.ok and text.startswith("/"):
        scheme, host, port = base.scheme, base.host, base.port
    elif not scheme and host and base is not None and base.ok:
        scheme = base.scheme                 # //host/path
    if scheme not in ("http", "https") or not host or not _HOST_RE.fullmatch(host):
        return _Url(), []
    raw_segments = [seg for seg in parts.path.split("/") if seg][:_MAX_PATH_SEGMENTS]
    segments = tuple(unquote(seg, errors="replace")[:400] for seg in raw_segments)
    pairs = _query_pairs(parts.query)
    names = tuple(_names(name for name, _ in pairs))
    lower = frozenset(name.lower() for name, _ in pairs)
    numbers = tuple((name.lower(), clip(name, _NAME_CHARS), int(val)) for name, val in pairs
                    if (name.lower() in _DURATION_PARAMS or name.lower() in _ABSOLUTE_PARAMS)
                    and _DIGITS_RE.fullmatch(val))
    shown_host = f"[{host}]" if ":" in host else host
    display = f"{scheme}://{shown_host}"
    if port is not None:
        display += f":{port}"
    display += "/" + "/".join(clip(_mask_segment(seg), 80) for seg in raw_segments)
    if names:
        display += "?" + "&".join(f"{name}=…" for name in names[:12])
    return _Url(True, scheme, host, port, segments, clip(display, 600), names, lower, numbers,
                bool(lower & _SIGNATURE_PARAMS)), pairs


def _site(host: str) -> str:
    labels = host.split(".")
    if len(labels) < 2 or ":" in host or labels[-1].isdigit():
        return host
    return ".".join(labels[-2:])


def _relation(app: _Url, other: _Url) -> str:
    if not (app.ok and other.ok):
        return "unknown"
    if app.origin == other.origin:
        return "same-origin"
    if app.host == other.host:
        return "same-host-other-origin"
    if _site(app.host) == _site(other.host):
        return "sibling-host"
    return "separate-host"


def _storage_like(host: str) -> bool:
    return host.endswith(_STORAGE_SUFFIXES) or bool(set(host.split(".")[:-2]) & _STORAGE_LABELS)


def _expiry(url: _Url, now: float | None) -> dict | None:
    """Lifetime of a signed URL from plainly numeric parameters, when one is present."""
    for lower, shown, number in url.numbers:
        if lower in _DURATION_PARAMS or number < 100_000_000:
            return {"parameter": shown, "basis": "duration", "seconds": number}
    for lower, shown, number in url.numbers:
        seconds = None
        if now is not None:
            seconds = int(number - now)
        return {"parameter": shown, "basis": "absolute", "epoch": number, "seconds": seconds}
    return None


def _looks_generated(name: str) -> bool:
    """A simple random-looking check for a stored file name (without its extension)."""
    stem = name.rsplit(".", 1)[0] if "." in name.strip(".") else name
    if not stem:
        return False
    if _UUID_RE.fullmatch(stem) or _HEX_RE.fullmatch(stem):
        return True
    if stem.isdigit():
        return len(stem) >= 10
    if not _OPAQUE_RE.fullmatch(stem):
        return False
    digits = sum(c.isdigit() for c in stem)
    letters = sum(c.isalpha() for c in stem)
    switches = sum(1 for a, b in zip(stem, stem[1:]) if a.isdigit() != b.isdigit())
    return digits >= 2 and letters >= 2 and switches >= 3


def _path_identifiers(segments: tuple) -> list[dict]:
    found: list[dict] = []
    for index, segment in enumerate(segments[:-1] if len(segments) > 1 else ()):
        if segment.isdigit() and len(segment) <= 18:
            kind = "numeric"
        elif _UUID_RE.fullmatch(segment):
            kind = "uuid"
        elif _HEX_RE.fullmatch(segment) and len(segment) <= 64:
            kind = "hex"
        else:
            continue
        before = segments[index - 1].lower() if index else ""
        found.append({"position": index, "kind": kind,
                      "after": before if before in _OWNER_WORDS else "",
                      "owner_like": before in _OWNER_WORDS})
        if len(found) >= 10:
            break
    return found


# --------------------------------------------------------------------------- JSON reading

def _load_json(body: Any) -> tuple[Any, str, bool]:
    """Parsed document (or ``None``), the bounded text (or ``""``) and whether it was cut."""
    if isinstance(body, (dict, list)):
        return body, "", False
    text, cut = _body_text(body)
    stripped = text.lstrip()[:1]
    if stripped not in ("{", "["):
        return None, text, cut
    try:
        return json.loads(text), text, cut
    except (ValueError, RecursionError):
        return None, text, cut


def _walk(doc: Any) -> tuple[list[tuple[Any, str, Any]], bool]:
    """Flat ``(parent, key, value)`` entries of a JSON document, bounded in nodes and depth."""
    entries: list[tuple[Any, str, Any]] = []
    stack: list[tuple[Any, str, Any, int]] = [(None, "", doc, 0)]
    truncated = False
    while stack:
        parent, key, value, depth = stack.pop()
        if len(entries) >= _MAX_JSON_NODES:
            truncated = True
            break
        entries.append((parent, key, value))
        if depth >= _MAX_JSON_DEPTH:
            if isinstance(value, (dict, list)) and value:
                truncated = True
            continue
        if isinstance(value, dict):
            children = [(value, str(k)[:200], v, depth + 1) for k, v in islice(value.items(), 500)]
            truncated = truncated or len(value) > 500
        elif isinstance(value, list):
            children = [(parent, key, v, depth + 1) for v in value[:500]]
            truncated = truncated or len(value) > 500
        else:
            continue
        stack.extend(reversed(children))
    return entries, truncated


def _sibling(parent: Any, keys: frozenset) -> Any:
    if isinstance(parent, dict):
        for key, value in islice(parent.items(), 200):
            if _norm_key(key) in keys and isinstance(value, (str, int, float)) \
                    and not isinstance(value, bool):
                return value
    return None


def _encoded_parts(entries: list[tuple[Any, str, Any]], limit: int) -> list[UploadPart]:
    """JSON string fields that look like base64 file content, as parts (content not kept)."""
    parts: list[UploadPart] = []
    for parent, key, value in entries:
        if not isinstance(value, str) or len(value) < _MIN_ENCODED_CHARS:
            continue
        declared = ""
        payload_at = 0
        match = _DATA_URI_RE.match(value[:300])
        if match:
            declared = match.group(1) or ""
            payload_at = match.end()
        elif not _BASE64_HEAD_RE.match(value):
            continue
        head = value[payload_at:payload_at + 24].replace("-", "+").replace("_", "/")
        magic = ""
        try:
            raw = base64.b64decode(head[:len(head) - len(head) % 4], validate=True)
            magic = _magic_type(raw.hex())
        except (binascii.Error, ValueError):
            if not match:
                continue
        if not match and len(value) < 256 and magic in ("", "unknown"):
            # A short opaque string without a known file start is more likely an identifier.
            continue
        size = (len(value) - payload_at) * 3 // 4
        filename = _sibling(parent, _FILENAME_KEYS)
        if not declared:
            declared = _sibling(parent, _CTYPE_KEYS) or ""
        parts.append(_part(key, filename if isinstance(filename, str) else "", declared, size,
                           "json-base64", magic))
        if len(parts) >= limit:
            break
    return parts


def _metadata_parts(entries: list[tuple[Any, str, Any]]) -> list[UploadPart]:
    """A filename declared in a JSON request (for example before a pre-signed upload)."""
    for parent, key, value in entries:
        if isinstance(value, str) and _norm_key(key) in ("filename", "originalfilename") \
                and 0 < len(value) <= 1_000:
            size = _sibling(parent, _SIZE_KEYS)
            return [_part(key, value, _sibling(parent, _CTYPE_KEYS) or "",
                          size if isinstance(size, (int, float)) else None, "json-metadata")]
    return []


# --------------------------------------------------------------------------- result types

@dataclass(frozen=True)
class Observation:
    """One neutral observation about a captured exchange, with the reason it is listed."""

    kind: str
    title: str
    severity: str                 # review priority: info | low | medium | high
    confidence: float
    reason: str
    exchange: int
    label: str = ""
    evidence: str = ""
    detail: dict = field(default_factory=dict)

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self.severity]

    def to_dict(self) -> dict:
        return {"kind": self.kind, "title": self.title, "severity": self.severity,
                "confidence": round(self.confidence, 3), "reason": self.reason,
                "exchange": self.exchange, "label": self.label, "evidence": self.evidence,
                "detail": dict(self.detail)}


@dataclass(frozen=True)
class ExchangeReview:
    """What was read from one captured exchange."""

    index: int
    label: str = ""
    upload_kind: str = "unknown"  # multipart | json-base64 | raw-body | presigned | parts-supplied | unknown
    method: str = ""
    url: str = ""                 # masked: no query values, no userinfo
    status: int | None = None
    accepted: bool | None = None  # the upload response was 2xx
    credentialed: bool = False    # the upload request carried a credential header (presence only)
    parts: tuple = ()
    stored: dict = field(default_factory=dict)
    presigned: dict = field(default_factory=dict)
    limits_stated: dict = field(default_factory=dict)
    retrievals: tuple = ()
    observations: tuple = ()
    notes: tuple = ()
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "index": self.index, "label": self.label, "upload_kind": self.upload_kind,
            "method": self.method, "url": self.url, "status": self.status,
            "accepted": self.accepted, "credentialed": self.credentialed,
            "parts": [part.to_dict() for part in self.parts],
            "stored": dict(self.stored), "presigned": dict(self.presigned),
            "limits_stated": dict(self.limits_stated),
            "retrievals": [dict(item) for item in self.retrievals],
            "observations": [obs.to_dict() for obs in self.observations],
            "notes": list(self.notes), "truncated": self.truncated,
        }


@dataclass(frozen=True)
class UploadReview:
    """Result of ``analyze``: per-exchange facts and the ranked review candidates."""

    exchanges: tuple = ()
    observations: tuple = ()      # all observations, highest review priority first
    measured: dict = field(default_factory=dict)
    notes: tuple = ()
    limits: tuple = LIMITS
    truncated: bool = False

    def to_dict(self) -> dict:
        return {
            "analyzer": ANALYZER,
            "measured": dict(self.measured),
            "exchanges": [item.to_dict() for item in self.exchanges],
            "observations": [obs.to_dict() for obs in self.observations],
            "notes": list(self.notes),
            "limits": list(self.limits),
            "truncated": self.truncated,
        }


class _Sink:
    """Collects the observations and notes of one exchange."""

    def __init__(self, index: int, label: str) -> None:
        self.index = index
        self.label = label
        self.items: list[Observation] = []
        self.notes: list[str] = []
        self.truncated = False

    def add(self, kind: str, title: str, severity: str, confidence: float, reason: str,
            evidence: Any = "", **detail: Any) -> None:
        if len(self.items) >= 60:
            self.truncated = True
            return
        self.items.append(Observation(kind, title, severity, confidence, reason, self.index,
                                      self.label, clip(evidence), detail))

    def note(self, text: str) -> None:
        if text not in self.notes and len(self.notes) < 20:
            self.notes.append(text)


# --------------------------------------------------------------------------- the upload side

def _supplied_parts(value: Any, sink: _Sink) -> list[UploadPart]:
    if not isinstance(value, (list, tuple)):
        raise ValueError("request parts must be a list of objects")
    parts: list[UploadPart] = []
    for item in value:
        if len(parts) >= MAX_PARTS:
            sink.truncated = True
            sink.note(f"more than {MAX_PARTS} parts; the rest were not read")
            break
        if not isinstance(item, Mapping):
            sink.note("a supplied part that is not an object was skipped")
            continue
        hex_text, valid = _clean_hex(item.get("magic_hex"))
        if not valid:
            sink.note("a supplied magic_hex is not hexadecimal text and was ignored")
        parts.append(_part(item.get("name"), item.get("filename"), item.get("content_type"),
                           item.get("size"), "supplied", _magic_type(hex_text)))
    return parts


def _raw_part(method: str, url: _Url, pairs: list[tuple[str, str]], ctype: str, body: Any,
              magic_hex: Any, sink: _Sink) -> UploadPart:
    filename = ""
    disposition = _header(pairs, "content-disposition")
    if disposition:
        filename = _disposition(disposition)[2]
    filename = filename or _header(pairs, "x-file-name") or _header(pairs, "x-filename")
    if not filename and _extension(url.last):
        filename = url.last
    length = _header(pairs, "content-length")
    size: int | None = int(length) if _DIGITS_RE.fullmatch(length) else None
    if size is None and isinstance(body, (str, bytes, bytearray)):
        size = len(body)
    hex_text, valid = _clean_hex(magic_hex)
    if not valid:
        sink.note("a supplied magic_hex is not hexadecimal text and was ignored")
    return _part("(request body)", filename, ctype, size, "raw-body", _magic_type(hex_text))


def _read_request(request: Mapping[str, Any], sink: _Sink) -> dict:
    """Method, masked URL, upload kind and parts of the captured upload request."""
    method = _text(request.get("method"), 16).strip().upper()
    method = method if _METHOD_RE.fullmatch(method) else ""
    url, _ = _url(request.get("url"))
    if request.get("url") and not url.ok:
        sink.note("the upload request URL could not be read as an http(s) URL")
    pairs, cut = _headers(request.get("headers"))
    sink.truncated = sink.truncated or cut
    ctype = _header(pairs, "content-type")
    media = _media_type(ctype)
    body = request.get("body")
    parts: list[UploadPart] = []
    kind = "unknown"
    if request.get("parts") is not None:
        parts = _supplied_parts(request.get("parts"), sink)
        kind = "multipart" if media.startswith("multipart/") else "parts-supplied"
    elif media.startswith("multipart/"):
        kind = "multipart"
        if isinstance(body, (str, bytes, bytearray)):
            parsed = parse_multipart(body, ctype)
            parts = list(parsed.parts)
            sink.truncated = sink.truncated or parsed.truncated
            for note in parsed.notes:
                sink.note("multipart: " + note)
        else:
            sink.note("the request is multipart but no body text or parts were supplied")
    else:
        doc = None
        if media == "application/json" or media.endswith("+json") or isinstance(body, (dict, list)):
            doc, _, cut = _load_json(body)
            sink.truncated = sink.truncated or cut
        if doc is not None:
            entries, cut = _walk(doc)
            sink.truncated = sink.truncated or cut
            parts = _encoded_parts(entries, MAX_PARTS)
            if parts:
                kind = "json-base64"
            else:
                parts = _metadata_parts(entries)
        if kind == "unknown" and not parts and doc is None and method in ("PUT", "POST", "PATCH") and (
                method == "PUT" or _declared_type(ctype) not in ("", "json", "text", "html", "xml")
                ) and media != "application/x-www-form-urlencoded" \
                and (body is not None or _header(pairs, "content-length")):
            kind = "raw-body"
            parts = [_raw_part(method, url, pairs, ctype, body, request.get("magic_hex"), sink)]
    return {"method": method, "url": url, "kind": kind, "parts": parts,
            "credentialed": any(name in _CREDENTIAL_HEADERS for name, _ in pairs)}


def _presigned(entries: list[tuple[Any, str, Any]], app: _Url, now: float | None) -> dict:
    """A pre-signed direct-to-storage upload described by a response: names only."""
    for parent, key, value in entries:
        if not isinstance(value, str) or not isinstance(parent, dict):
            continue
        if not value.startswith(("http://", "https://")):
            continue
        fields = None
        for name, item in islice(parent.items(), 200):
            if _norm_key(name) in _FIELD_KEYS and isinstance(item, dict):
                fields = item
                break
        target, _ = _url(value)
        if not target.ok:
            continue
        hinted = any(hint in _norm_key(key) for hint in _UPLOAD_KEY_HINTS)
        if fields is None and not (hinted and target.signed):
            continue
        field_names = _names(str(name) for name in islice(fields or {}, 200))
        lowered = {name.lower() for name in field_names} | set(target.lower_names)
        return {
            "url": target.display,
            "host": target.host,
            "relation": _relation(app, target),
            "storage_like": _storage_like(target.host),
            "style": "form-fields" if fields is not None else "signed-url",
            "field_names": field_names,
            "query_names": list(target.names),
            "content_type_named": bool(lowered & {"content-type", "x-amz-meta-content-type"}),
            "expiry": _expiry(target, now),
        }
    return {}


def _stored_candidates(entries: list[tuple[Any, str, Any]], text: str, location: str,
                       presigned_url: str, app: _Url) -> list[tuple[str, _Url]]:
    found: list[tuple[str, _Url]] = []
    seen: set = set()

    def consider(key: str, value: str, keyed: bool) -> None:
        if len(found) >= _MAX_CANDIDATES or len(value) > _MAX_URL_CHARS:
            return
        absolute = value.startswith(("http://", "https://"))
        if not absolute and not (keyed and value.startswith("/") and not value.startswith("//")):
            return
        url, _ = _url(value, app)
        if not url.ok or url.display in seen or url.display == presigned_url:
            return
        seen.add(url.display)
        found.append((key, url))

    if location:
        consider("location", location, True)
    for _, key, value in entries:
        if isinstance(value, str) and value:
            consider(key, value, _norm_key(key) in _URL_KEYS)
    if not entries and text:
        for index, match in enumerate(_URL_IN_TEXT_RE.finditer(text[:_MAX_TEXT_SCAN])):
            if index >= _MAX_CANDIDATES:
                break
            consider("", match.group(0).rstrip(".,;)"), False)
    return found


def _pick_stored(candidates: list[tuple[str, _Url]],
                 filenames: list[str]) -> tuple[str, _Url] | None:
    best = None
    best_score = -1
    stems = [name.rsplit(".", 1)[0].lower() for name in filenames if len(name) >= 3]
    for key, url in candidates:
        path = "/".join(url.segments).lower()
        score = (1 if _norm_key(key) in _URL_KEYS else 0) + (1 if _extension(url.last) else 0)
        if any(stem and stem in path for stem in stems):
            score += 2
        if score > best_score:
            best, best_score = (key, url), score
    return best


def _name_origin(stored_name: str, filenames: list[str]) -> str:
    lowered = stored_name.lower()
    for name in filenames:
        base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
        stem = base.rsplit(".", 1)[0] if "." in base.strip(".") else base
        if base and (base == lowered or (len(stem) >= 3 and stem in lowered)):
            return "client-filename-kept"
    if _looks_generated(stored_name):
        return "server-generated-looking"
    return "other"


def _stated_limits(entries: list[tuple[Any, str, Any]], text: str, status: int | None) -> dict:
    out: dict = {}
    sizes: list[str] = []
    types: list[str] = []
    for _, key, value in entries:
        norm = _norm_key(key)
        if norm in _MAX_SIZE_KEYS and isinstance(value, (int, float)) and not isinstance(value, bool):
            sizes.append(f"{clip(key, 40)}={clip(value, 20)}")
        elif norm in _ALLOWED_KEYS and isinstance(value, str):
            types.extend(token.strip() for token in value[:400].replace(";", ",").split(","))
    scan = text[:_MAX_TEXT_SCAN]
    for index, match in enumerate(_SIZE_LIMIT_RE.finditer(scan)):
        if index >= 5:
            break
        sizes.append(f"{match.group(1)} {match.group(2)}")
    for index, match in enumerate(_TYPE_LIMIT_RE.finditer(scan)):
        if index >= 5:
            break
        window = match.group(0)
        if _TYPE_WORD_RE.search(window):
            types.extend(token.lower() for token in _TYPE_TOKEN_RE.findall(window))
    sizes = _names(sizes)
    types = sorted(set(_names(token for token in types if _TYPE_NAME_RE.fullmatch(token))))
    if sizes:
        out["size"] = sizes[:8]
    if types:
        out["types"] = types
    if status == 413:
        out["status_hint"] = "413 answered (a size limit was applied to this request)"
    elif status == 415:
        out["status_hint"] = "415 answered (a type limit was applied to this request)"
    return out


def _processing(entries: list[tuple[Any, str, Any]]) -> dict:
    image: list[str] = []
    document: list[str] = []
    for _, key, _value in entries:
        norm = _norm_key(key)
        if norm in _IMAGE_KEYS:
            image.append(key)
        elif norm in _DOCUMENT_KEYS:
            document.append(key)
    out: dict = {}
    if image:
        out["image"] = sorted(set(_names(image)))
    if document:
        out["document"] = sorted(set(_names(document)))
    return out


def _type_observations(parts: list[UploadPart], accepted: bool | None, sink: _Sink) -> None:
    listed = 0
    for part in parts:
        types = part.types
        if types.agreement != "differs":
            continue
        listed += 1
        if listed > 10:
            sink.note("more than 10 parts with differing type facts; only the first 10 are listed")
            break
        severity = "low" if accepted else "info"
        answered = {True: "The upload response was 2xx.", False: "The upload response was not 2xx.",
                    None: "No upload response status was supplied."}[accepted]
        sink.add(
            "upload.type-mismatch",
            "Declared content type, extension and first bytes differ for an uploaded part",
            severity, 0.8 if types.magic_type else 0.6,
            "The three type facts of this captured part do not agree ("
            + ", ".join(types.differs) + "). " + answered
            + " Which of them the application relies on is for the reviewer to read by hand.",
            f"{part.filename or part.name}: declared {types.content_type or '-'}, "
            f"extension {types.extension or '-'}, bytes {types.magic_type or 'not given'}",
            part=part.name, filename=part.filename, differs=list(types.differs),
            declared_type=types.declared_type, extension_type=types.extension_type,
            magic_type=types.magic_type, accepted=accepted)


def _read_response(response: Mapping[str, Any], info: dict, sink: _Sink,
                   now: float | None) -> dict:
    """Stored URL, pre-signed target, stated limits and processing hints of an upload response."""
    status = _status(response.get("status"))
    pairs, cut = _headers(response.get("headers"))
    sink.truncated = sink.truncated or cut
    doc, text, cut = _load_json(response.get("body"))
    sink.truncated = sink.truncated or cut
    if cut:
        sink.note(f"the upload response body was cut at {MAX_BODY_CHARS} characters")
    entries: list[tuple[Any, str, Any]] = []
    if doc is not None:
        entries, cut = _walk(doc)
        sink.truncated = sink.truncated or cut
    app: _Url = info["url"]
    parts: list[UploadPart] = info["parts"]
    filenames = [part.filename for part in parts if part.filename]
    out: dict = {"status": status, "stored": {}, "presigned": {}, "limits": {}}

    presigned = _presigned(entries, app, now)
    if presigned:
        out["presigned"] = presigned
        expiry = presigned.get("expiry") or {}
        sink.add(
            "upload.presigned-direct", "Pre-signed direct-to-storage upload observed", "info", 0.8,
            "The response hands the client an upload URL"
            + (" and form fields" if presigned["style"] == "form-fields" else "")
            + ", so the file goes to that host directly. Type and size limits are then set by "
            "the signed request, which this module does not decode; only names are listed.",
            f"{presigned['url']} fields: {', '.join(presigned['field_names']) or '-'}",
            host=presigned["host"], relation=presigned["relation"], style=presigned["style"],
            field_names=presigned["field_names"], query_names=presigned["query_names"],
            content_type_named=presigned["content_type_named"],
            expiry_seconds=expiry.get("seconds"))

    picked = _pick_stored(
        _stored_candidates(entries, text, _header(pairs, "location"),
                           presigned.get("url", ""), app), filenames)
    if picked is not None:
        key, url = picked
        out["stored"] = _describe_stored(url, app, filenames, "response field "
                                         + (clip(key, 40) or "(text)"), now)

    limits = _stated_limits(entries, text, status)
    if limits:
        out["limits"] = limits
        sink.add(
            "upload.limits-stated", "Size or type limits stated in the upload response", "info", 0.6,
            "The response or its error text names a limit. It is listed so the reviewer can "
            "compare the stated limit with what the captured exchanges show.",
            "; ".join(f"{name}: {', '.join(value) if isinstance(value, list) else value}"
                      for name, value in sorted(limits.items())),
            **limits)

    processing = _processing(entries)
    if processing:
        sink.add(
            "upload.processing-observed", "Server-side processing of uploads observed", "info", 0.5,
            "Response fields mention image processing or document conversion, so the uploaded "
            "file appears to be read by a server-side component. Field names only.",
            ", ".join(processing.get("image", []) + processing.get("document", [])),
            **processing)

    echoed = []
    haystack = text[:MAX_BODY_CHARS]
    for name in filenames[:20]:
        if len(name) < 4:
            continue
        if entries:
            # A filename inside a returned URL is the stored location, not an echo in text.
            hit = any(isinstance(value, str) and name in value
                      and not value.startswith(("http://", "https://", "/"))
                      for _, _, value in entries[:2_000])
        else:
            hit = bool(haystack) and name in haystack
        if hit:
            echoed.append(name)
    if echoed:
        served = _declared_type(_header(pairs, "content-type"))
        sink.add(
            "upload.filename-echoed", "Upload response text echoes the client filename",
            "low" if served == "html" else "info", 0.7,
            "The filename the client sent comes back in the response text. How it is encoded "
            "in that output is a question for the reflection review.",
            ", ".join(echoed[:3]), filenames=echoed[:5], response_type=served,
            see="reflection_map")
    return out


def _describe_stored(url: _Url, app: _Url, filenames: list[str], source: str,
                     now: float | None) -> dict:
    relation = _relation(app, url)
    return {
        "url": url.display,
        "source": source,
        "host": url.host,
        "relation": relation,
        "storage_like": _storage_like(url.host) and relation != "same-origin",
        "stored_name": clip(_mask_segment(url.last), 120),
        "name_origin": _name_origin(url.last, filenames) if url.last else "other",
        "path_identifiers": _path_identifiers(url.segments),
        "query_names": list(url.names),
        "signed": url.signed,
        "expiry": _expiry(url, now) if url.signed else None,
    }


def _stored_observations(stored: dict, sink: _Sink) -> None:
    if not stored:
        return
    relation = stored["relation"]
    where = stored["url"]
    if relation == "same-origin":
        sink.add(
            "upload.stored-same-origin", "Stored file URL is on the application origin", "low", 0.8,
            "The stored file is addressed on the same origin as the application, so how it is "
            "served (type, disposition, nosniff) matters for that origin.",
            where, host=stored["host"], relation=relation)
    elif relation in ("separate-host", "sibling-host", "same-host-other-origin"):
        label = "a storage or CDN-like host" if stored["storage_like"] else "a separate host"
        sink.add(
            "upload.stored-separate-host", "Stored file URL is on a separate host", "info", 0.8,
            f"The stored file is addressed on {label} ({relation}), not on the application "
            "origin.", where, host=stored["host"], relation=relation,
            storage_like=stored["storage_like"])
    origin = stored["name_origin"]
    if origin == "client-filename-kept":
        sink.add(
            "upload.name-kept", "Stored name keeps the client filename", "low", 0.7,
            "The stored path contains the filename the client sent. How that name is "
            "normalised, and what happens when two uploads share a name, is worth reading by "
            "hand.", stored["stored_name"], stored_name=stored["stored_name"])
    elif origin == "server-generated-looking":
        sink.add(
            "upload.name-generated", "Stored name looks server-generated", "info", 0.5,
            "The stored name has a random-looking shape and does not contain the client "
            "filename (a simple shape check).", stored["stored_name"],
            stored_name=stored["stored_name"])
    identifiers = stored["path_identifiers"]
    if identifiers:
        owner = any(item["owner_like"] for item in identifiers)
        sink.add(
            "upload.path-identifiers", "Identifier visible in the storage path",
            "low" if owner else "info", 0.6 if owner else 0.4,
            "The storage path carries " + ("a user-like identifier" if owner else "an object "
            "identifier") + ". Compare by hand what a second test identity receives for its "
            "own path and for this one.", where, identifiers=identifiers)
    _signed_observation(stored.get("expiry"), stored["signed"], where, "stored file URL", sink)


def _signed_observation(expiry: dict | None, signed: bool, where: str, what: str,
                        sink: _Sink, redirect: bool = False) -> None:
    if not signed:
        return
    seconds = (expiry or {}).get("seconds")
    parameter = (expiry or {}).get("parameter", "")
    if isinstance(seconds, int) and seconds > LONG_LIVED_SECONDS:
        sink.add(
            "download.signed-url-long-lived",
            ("Redirect to storage carries a long-lived signed URL" if redirect
             else "Signed URL with a long lifetime observed"), "low", 0.7,
            f"The {what} is signed and its parameter {parameter} reads as {seconds} seconds "
            f"(more than {LONG_LIVED_SECONDS}). Anyone holding the URL can use it for that "
            "time; whether that fits the file's sensitivity is for the reviewer.",
            where, parameter=parameter, seconds=seconds, basis=expiry["basis"])
    elif redirect:
        sink.add(
            "download.signed-redirect", "Redirect to a signed storage URL observed", "info", 0.6,
            f"The {what} is signed. "
            + (f"Its parameter {parameter} reads as {seconds} seconds." if isinstance(seconds, int)
               else "No lifetime could be read from plainly numeric parameters."),
            where, parameter=parameter, seconds=seconds)


# --------------------------------------------------------------------------- the retrieval side

def _cache_state(cache_control: str) -> tuple[str, int | None]:
    tokens = [token.strip().lower() for token in cache_control[:1_000].split(",") if token.strip()]
    names = {token.split("=", 1)[0].strip() for token in tokens}
    max_age = None
    for token in tokens:
        name, _, value = token.partition("=")
        if name.strip() in ("max-age", "s-maxage") and _DIGITS_RE.fullmatch(value.strip().strip('"')):
            max_age = max(max_age or 0, int(value.strip().strip('"')))
    if not tokens:
        return "absent", None
    if names & {"no-store", "private"}:
        return "restricted", max_age
    if "public" in names or "s-maxage" in names or (max_age or 0) > 0:
        return "shared-cacheable", max_age
    return "other", max_age


def _read_retrieval(item: Mapping[str, Any], position: int, ctx: dict, sink: _Sink,
                    now: float | None) -> dict:
    app: _Url = ctx["app"]
    part: UploadPart | None = ctx["part"]
    url, raw_pairs = _url(item.get("url"), app)
    if item.get("url") and not url.ok:
        sink.note("a retrieval URL could not be read as an http(s) URL")
    status = _status(item.get("status"))
    pairs, cut = _headers(item.get("headers"))
    sink.truncated = sink.truncated or cut
    authenticated = item.get("authenticated")
    if authenticated is not None and not isinstance(authenticated, bool):
        sink.note("an 'authenticated' label that is not true or false was ignored")
        authenticated = None
    private = item.get("private") if isinstance(item.get("private"), bool) else ctx["private"]
    private_basis = "labelled" if isinstance(private, bool) else ""
    if private is None and ctx["credentialed"] and authenticated is True:
        private, private_basis = True, "inferred from credentials on upload and retrieval"
    hex_text, valid = _clean_hex(item.get("magic_hex"))
    if not valid:
        sink.note("a supplied magic_hex is not hexadecimal text and was ignored")
    magic = _magic_type(hex_text)
    served_ctype = _header(pairs, "content-type")
    served = _declared_type(served_ctype)
    disposition_value = _header(pairs, "content-disposition")
    disposition, _, disposition_name = _disposition(disposition_value) if disposition_value \
        else ("", "", "")
    nosniff = _header(pairs, "x-content-type-options").strip().lower() == "nosniff"
    csp = bool(_header(pairs, "content-security-policy"))
    cache_control = _header(pairs, "cache-control")
    cache, max_age = _cache_state(cache_control)
    acao = _header(pairs, "access-control-allow-origin")
    relation = _relation(app, url)
    where = url.display or f"retrieval {position}"
    ok = status is not None and 200 <= status < 300
    redirect = status in (301, 302, 303, 307, 308)
    out: dict = {
        "position": position, "url": url.display, "status": status,
        "authenticated": authenticated, "private": private, "relation": relation,
        "served_content_type": _media_type(served_ctype), "served_type": served,
        "magic_type": magic, "nosniff": nosniff, "disposition": disposition or "absent",
        "csp_present": csp, "cache": cache,
        "access_control_allow_origin": "*" if acao.strip() == "*" else ("origin" if acao else "absent"),
        "query_names": list(url.names), "signed": url.signed,
        "file_parameters": [], "redirect": {},
    }

    # ---- download-side review of the request itself
    file_params = _names(name for name, _ in raw_pairs if name.lower() in _FILE_PARAMS)
    extra = item.get("params")
    if isinstance(extra, Mapping):
        file_params = _names(file_params + [str(name)[:200] for name
                                            in islice(extra, _MAX_QUERY_PAIRS)
                                            if str(name).lower() in _FILE_PARAMS])
    out["file_parameters"] = file_params
    if file_params:
        sink.add(
            "download.file-parameter", "File-selecting request parameter on a download endpoint",
            "low", 0.6,
            "The retrieval request names the file through a path, file or name-like parameter "
            "(names only; values dropped). How the server maps that value to a stored object "
            "is worth reading by hand.", f"{where} parameters: {', '.join(file_params)}",
            parameters=file_params, position=position)
    if disposition_name and len(disposition_name) >= 3:
        wanted = disposition_name.replace("\\", "/").rsplit("/", 1)[-1]
        values = [(name, unquote_plus(value, errors="replace")) for name, value in raw_pairs]
        if isinstance(extra, Mapping):
            values += [(str(name)[:200], _text(value, 2_048)) for name, value
                       in islice(extra.items(), _MAX_QUERY_PAIRS)]
        matched = _names(name for name, value in values
                         if value and value.replace("\\", "/").rsplit("/", 1)[-1] == wanted)
        if matched:
            out["disposition_from_parameter"] = matched
            sink.add(
                "download.disposition-from-parameter",
                "Content-Disposition filename matches a request parameter", "low", 0.7,
                "The filename in the response's Content-Disposition equals the value of a "
                "request parameter, so the download name appears to be taken from the request "
                "(parameter names only).", f"{where} parameters: {', '.join(matched)}",
                parameters=matched, position=position)

    # ---- redirects to storage
    if redirect:
        target, _ = _url(_header(pairs, "location"), url if url.ok else app)
        if target.ok:
            # Without an upload request the redirecting endpoint stands in for the application.
            origin = app if app.ok else url
            expiry = _expiry(target, now) if target.signed else None
            out["redirect"] = {"url": target.display, "host": target.host,
                               "relation": _relation(origin, target),
                               "storage_like": _storage_like(target.host),
                               "signed": target.signed, "expiry": expiry,
                               "query_names": list(target.names)}
            if target.signed:
                _signed_observation(expiry, True, target.display, "redirect target", sink, True)
            elif _relation(origin, target) != "same-origin":
                sink.add(
                    "download.redirect-to-storage", "Download answers with a redirect to another host",
                    "info", 0.6,
                    "The retrieval request is answered with a redirect to a host other than "
                    "the application origin, and the target carries no signature parameter.",
                    target.display, host=target.host, position=position)
        return out
    if url.signed:
        _signed_observation(_expiry(url, now), True, where, "retrieval URL", sink)
    if not ok:
        return out

    # ---- headers of a 2xx retrieval
    if authenticated is False:
        signed_note = (" The URL carries signature parameters, which may be the intended access "
                       "control." if url.signed else "")
        sink.add(
            "retrieval.unauthenticated-2xx", "Retrieval without credentials answered 2xx",
            "low" if url.signed else "medium", 0.9 if private else 0.7,
            "The operator labelled this retrieval as sent without credentials and it was "
            f"answered {status}. Whether the file is meant to be public is for the reviewer "
            "to decide." + signed_note, where, status=status, private=private,
            signed=url.signed, position=position)
    uploaded = part.types if part is not None else None
    if not served_ctype:
        sink.add(
            "retrieval.type-missing", "No Content-Type on the retrieval response", "low", 0.7,
            "The stored file is served without a Content-Type, so the client decides how to "
            "treat it.", where, nosniff=nosniff, position=position)
    elif uploaded is not None and _in_table(uploaded.declared_type) and _in_table(served) \
            and not _same_type(uploaded.declared_type, served):
        sink.add(
            "retrieval.type-differs", "Content-Type as served differs from the uploaded declaration",
            "info", 0.7,
            "The type declared at upload and the type served later are different, so the "
            "server chose the served type from something else (extension, content or a "
            "default).", f"uploaded {uploaded.content_type}, served {_media_type(served_ctype)}",
            uploaded_type=uploaded.declared_type, served_type=served, position=position)
    if _in_table(served) and _in_table(magic) and not _same_type(served, magic, True):
        sink.add(
            "retrieval.served-type-vs-bytes", "Content-Type as served differs from the first bytes served",
            "low", 0.8,
            "The first bytes supplied for the retrieval do not match the served Content-Type.",
            f"served {_media_type(served_ctype)}, bytes {magic}", served_type=served,
            magic_type=magic, nosniff=nosniff, position=position)
    inline = disposition != "attachment"
    if not nosniff:
        sink.add(
            "retrieval.nosniff-missing", "X-Content-Type-Options: nosniff is missing on the stored file",
            "low" if relation == "same-origin" and inline else "info", 0.8,
            "Without nosniff a browser may interpret the content differently from the served "
            "type in some cases.", where, relation=relation, disposition=out["disposition"],
            position=position)
    markup = sorted({kind for kind in (served, magic, uploaded.extension_type if uploaded else "",
                                       _BY_EXTENSION.get(_extension(url.last), ""))
                     if kind in _MARKUP})
    if markup and inline and relation == "same-origin":
        sink.add(
            "retrieval.markup-inline-same-origin",
            "Markup-capable type served inline from the application origin",
            "low" if csp else "medium", 0.8 if served in _MARKUP else 0.6,
            "A markup-capable type (" + ", ".join(markup) + ") is served from the application "
            "origin without Content-Disposition: attachment, so a browser renders it in that "
            "origin. " + ("A Content-Security-Policy is present on the response; read it by "
                          "hand." if csp else "No Content-Security-Policy is present on the "
                          "response."),
            f"{where} served {_media_type(served_ctype) or '-'}, disposition {out['disposition']}",
            types=markup, csp_present=csp, nosniff=nosniff, disposition=out["disposition"],
            position=position)
    elif inline:
        sink.add(
            "retrieval.inline", "Stored file is served inline", "info", 0.7,
            "The retrieval response has no Content-Disposition: attachment, so a browser "
            "displays the file when it can.", f"{where} disposition {out['disposition']}",
            relation=relation, position=position)
    if not csp and relation == "same-origin" and not (markup and inline):
        sink.add(
            "retrieval.csp-missing", "No Content-Security-Policy on the stored file response",
            "info", 0.6,
            "The stored file is served from the application origin without a "
            "Content-Security-Policy header.", where, position=position)
    if private:
        if cache == "shared-cacheable":
            sink.add(
                "retrieval.cacheable-private",
                "Cache headers allow shared caching of a file treated as private", "low",
                0.7 if private_basis == "labelled" else 0.5,
                "The file is treated as private (" + private_basis + ") and its Cache-Control "
                "allows shared caches to keep it.", f"Cache-Control: {clip(cache_control, 120)}",
                max_age=max_age, private_basis=private_basis, position=position)
        elif cache == "absent":
            sink.add(
                "retrieval.cache-control-absent", "No Cache-Control on a file treated as private",
                "info", 0.5,
                "The file is treated as private (" + private_basis + ") and the response has "
                "no Cache-Control, so caching is left to defaults.", where,
                private_basis=private_basis, position=position)
    if acao:
        wildcard = acao.strip() == "*"
        credentials = _header(pairs, "access-control-allow-credentials").strip().lower() == "true"
        sink.add(
            "retrieval.cors", "Access-Control-Allow-Origin is set on the stored file",
            "low" if (private and (wildcard or credentials)) else "info", 0.7,
            "The stored file can be read cross-origin by "
            + ("any origin" if wildcard else "the named origin")
            + ("; credentials are allowed" if credentials else "") + ".",
            "Access-Control-Allow-Origin: " + ("*" if wildcard else clip(_url(acao)[0].display
                                                                        or "(value not shown)", 120)),
            wildcard=wildcard, allow_credentials=credentials, private=private, position=position)
    return out


# --------------------------------------------------------------------------- analyze

def _file_part(parts: list[UploadPart], stored_name: str) -> UploadPart | None:
    files = [part for part in parts if part.is_file]
    lowered = stored_name.lower()
    for part in files:
        stem = part.filename.rsplit(".", 1)[0].lower()
        if len(stem) >= 3 and stem in lowered:
            return part
    return files[0] if files else None


def _review_exchange(index: int, exchange: Mapping[str, Any], now: float | None) -> ExchangeReview:
    label = clip(_text(exchange.get("label"), 400), 80)
    sink = _Sink(index, label)
    request = exchange.get("request", exchange.get("upload"))
    response = exchange.get("response")
    retrieval = exchange.get("retrieval", exchange.get("download"))
    for name, value in (("request", request), ("response", response)):
        if value is not None and not isinstance(value, Mapping):
            raise ValueError(f"exchange {index}: {name} must be an object")
    if retrieval is not None and not isinstance(retrieval, (Mapping, list, tuple)):
        raise ValueError(f"exchange {index}: retrieval must be an object or a list of objects")
    if request is None and response is None and retrieval is None:
        sink.note("the exchange carries no request, response or retrieval")
    info = _read_request(request or {}, sink)
    parts: list[UploadPart] = info["parts"]
    if not info["url"].ok and exchange.get("app_url"):
        info["url"] = _url(exchange.get("app_url"))[0]
    app: _Url = info["url"]
    kind = info["kind"]
    read: dict = {"status": None, "stored": {}, "presigned": {}, "limits": {}}
    if response is not None:
        read = _read_response(response, info, sink, now)
    status = read["status"]
    accepted = None if status is None else 200 <= status < 300
    if read["presigned"] and kind in ("unknown", "parts-supplied") and not any(
            part.source == "supplied" for part in parts):
        kind = "presigned"
    if kind == "json-base64":
        sink.add("upload.encoded-body", "File content sent inside a JSON body (base64)", "info", 0.6,
                 "The request carries file content as an encoded JSON string, so type and size "
                 "checks apply to the decoded value rather than to a multipart part. Field "
                 "names only; the content is not kept.",
                 ", ".join(part.name for part in parts[:5]), fields=[part.name for part in parts[:10]])
    elif kind == "raw-body":
        sink.add("upload.raw-body", "Raw-body upload observed", "info", 0.6,
                 "The file is the whole request body, so the declared type comes from the "
                 "request Content-Type header and the name from the URL or a header.",
                 f"{info['method']} {app.display}", method=info["method"])
    _type_observations(parts, accepted, sink)

    retrievals: list[dict] = []
    items = [retrieval] if isinstance(retrieval, Mapping) else list(retrieval or [])
    if len(items) > _MAX_RETRIEVALS:
        sink.truncated = True
        sink.note(f"more than {_MAX_RETRIEVALS} retrieval exchanges; the rest were not read")
        items = items[:_MAX_RETRIEVALS]
    stored = read["stored"]
    filenames = [part.filename for part in parts if part.filename]
    first_ok = None
    for item in items:
        if not isinstance(item, Mapping):
            raise ValueError(f"exchange {index}: each retrieval must be an object")
        status_r = _status(item.get("status"))
        if first_ok is None and status_r is not None and 200 <= status_r < 300:
            first_ok = item
    if not stored and items:
        source = first_ok if first_ok is not None else items[0]
        url, _ = _url(source.get("url"), app)
        if url.ok:
            stored = _describe_stored(url, app, filenames, "retrieval URL", now)
    _stored_observations(stored, sink)
    private = exchange.get("private") if isinstance(exchange.get("private"), bool) else None
    ctx = {"app": app, "part": _file_part(parts, stored.get("stored_name", "")),
           "private": private, "credentialed": info["credentialed"]}
    for position, item in enumerate(items):
        retrievals.append(_read_retrieval(item, position, ctx, sink, now))
    if sink.truncated:
        sink.note("a cap was reached while reading this exchange; see the truncated flag")
    return ExchangeReview(
        index=index, label=label, upload_kind=kind, method=info["method"], url=app.display,
        status=status, accepted=accepted, credentialed=info["credentialed"], parts=tuple(parts),
        stored=stored, presigned=read["presigned"], limits_stated=read["limits"],
        retrievals=tuple(retrievals), observations=tuple(_ranked(sink.items)),
        notes=tuple(sink.notes), truncated=sink.truncated)


def _ranked(observations: Iterable[Observation]) -> list[Observation]:
    return sorted(observations, key=lambda o: (-o.rank, -o.confidence, o.kind, o.exchange,
                                               o.evidence))


def _exchange_list(exchanges: Any) -> list:
    if isinstance(exchanges, Mapping):
        inner = exchanges.get("exchanges")
        if inner is not None:
            if not isinstance(inner, (list, tuple)):
                raise ValueError("'exchanges' must be a list of objects")
            return list(inner)
        return [exchanges]
    if isinstance(exchanges, (list, tuple)):
        return list(exchanges)
    raise ValueError("exchanges must be an object or a list of objects")


def analyze(exchanges: Any, *, now: float | None = None) -> UploadReview:
    """Review captured upload and retrieval exchanges and rank what to read first.

    ``exchanges`` is one exchange object, a list of them, or ``{"exchanges": [...]}``.
    An exchange holds ``request`` (``method``, ``url``, ``headers`` and either a
    ``body`` text or ``parts``), ``response`` (``status``, ``headers``, ``body``)
    and optionally ``retrieval`` (one object or a list: ``url``, ``status``,
    ``headers``, ``magic_hex``, ``authenticated``, ``private``, ``params``).
    ``label``, ``private`` and ``app_url`` (the application URL, used when no
    upload request is supplied) may be set on the exchange.  ``now`` (epoch
    seconds) is used only to turn an absolute signed-URL expiry into a lifetime.

    Raises ``ValueError`` for input of the wrong shape.
    """
    if now is not None and (isinstance(now, bool) or not isinstance(now, (int, float))
                            or now != now or abs(now) > 10 ** 12):
        raise ValueError("now must be a number of epoch seconds")
    items = _exchange_list(exchanges)
    notes: list[str] = []
    truncated = False
    if len(items) > MAX_EXCHANGES:
        truncated = True
        notes.append(f"more than {MAX_EXCHANGES} exchanges; only the first {MAX_EXCHANGES} were read")
        items = items[:MAX_EXCHANGES]
    if not items:
        notes.append("no exchange was supplied")
    reviews: list[ExchangeReview] = []
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValueError(f"exchange {index} must be an object")
        reviews.append(_review_exchange(index, item, now))
    observations = _ranked(obs for review in reviews for obs in review.observations)
    if len(observations) > _MAX_OBSERVATIONS:
        truncated = True
        notes.append(f"more than {_MAX_OBSERVATIONS} observations; the lowest ranked were dropped")
        observations = observations[:_MAX_OBSERVATIONS]
    if any(review.truncated for review in reviews):
        truncated = True
        notes.append("at least one exchange hit a cap; see its notes")
    by_severity = {name: 0 for name in reversed(SEVERITIES)}
    for obs in observations:
        by_severity[obs.severity] += 1
    kinds: dict = {}
    for review in reviews:
        kinds[review.upload_kind] = kinds.get(review.upload_kind, 0) + 1
    measured = {
        "exchanges": len(reviews),
        "parts": sum(len(review.parts) for review in reviews),
        "retrievals": sum(len(review.retrievals) for review in reviews),
        "observations": len(observations),
        "by_severity": by_severity,
        "upload_kinds": dict(sorted(kinds.items())),
        "what": "part headers, type facts, stored-file location and naming, retrieval "
                "response headers and download request parameters of the captured exchanges",
    }
    return UploadReview(tuple(reviews), tuple(observations), measured, tuple(notes), LIMITS,
                        truncated)


def _as_review(review: Any, now: float | None = None) -> UploadReview:
    return review if isinstance(review, UploadReview) else analyze(review, now=now)


def to_signals(review: Any, *, limit: int = 200, now: float | None = None) -> list[Signal]:
    """The observations as a bounded, sorted list of review signals.

    ``review`` is an ``UploadReview`` or the same input ``analyze`` takes.
    """
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 1_000:
        raise ValueError("limit must be between 1 and 1000")
    result = _as_review(review, now)
    signals = []
    for obs in result.observations:
        location = f"exchange[{obs.exchange}]" + (f" {obs.label}" if obs.label else "")
        detail = dict(obs.detail)
        detail["reason"] = obs.reason
        detail["exchange"] = obs.exchange
        signals.append(Signal(analyzer=ANALYZER, kind=obs.kind, title=obs.title,
                              severity=obs.severity, confidence=obs.confidence,
                              evidence=obs.evidence, location=location, detail=detail))
    return sort_signals(signals)[:limit]


def _md(value: Any, limit: int = 120) -> str:
    text = clip(value, limit).replace("\\", "\\\\")
    for char in "|`*[]":
        text = text.replace(char, "\\" + char)
    return text.replace("<", "&lt;").replace(">", "&gt;")


def render_markdown(review: Any, *, max_rows: int = 50, now: float | None = None) -> str:
    """A compact Markdown report: ranked review candidates, the type table, notes and limits."""
    if isinstance(max_rows, bool) or not isinstance(max_rows, int) or not 1 <= max_rows <= 500:
        raise ValueError("max_rows must be between 1 and 500")
    result = _as_review(review, now)
    measured = result.measured
    lines = [
        "# Upload and download review (offline)",
        "",
        f"Measured: {measured.get('exchanges', 0)} exchange(s), {measured.get('parts', 0)} part(s), "
        f"{measured.get('retrievals', 0)} retrieval(s), {measured.get('observations', 0)} "
        "observation(s). Review candidates, not verdicts.",
        "",
        "## Review candidates",
        "",
    ]
    if result.observations:
        lines += ["| # | Priority | Exchange | Observation | Evidence |", "|---|---|---|---|---|"]
        for number, obs in enumerate(result.observations[:max_rows], 1):
            where = str(obs.exchange) + (f" {_md(obs.label, 40)}" if obs.label else "")
            lines.append(f"| {number} | {obs.severity} | {where} | {_md(obs.title)} | "
                         f"{_md(obs.evidence, 160)} |")
        if len(result.observations) > max_rows:
            lines.append(f"\n{len(result.observations) - max_rows} more observation(s) not shown.")
    else:
        lines.append("No observation was recorded for the supplied exchanges.")
    rows = [(review_.index, part) for review_ in result.exchanges for part in review_.parts
            if part.is_file]
    if rows:
        lines += ["", "## Type agreement", "",
                  "| Exchange | Part | Filename | Declared | Extension | First bytes | Agreement |",
                  "|---|---|---|---|---|---|---|"]
        for index, part in rows[:max_rows]:
            types = part.types
            lines.append(f"| {index} | {_md(part.name, 40)} | {_md(part.filename, 60)} | "
                         f"{_md(types.content_type or '-', 60)} | {_md(types.extension or '-', 12)} | "
                         f"{types.magic_type or 'not given'} | {types.agreement} |")
        if len(rows) > max_rows:
            lines.append(f"\n{len(rows) - max_rows} more part(s) not shown.")
    notes = list(result.notes) + [f"exchange {review_.index}: {note}" for review_ in result.exchanges
                                  for note in review_.notes]
    if notes:
        lines += ["", "## Notes", ""] + [f"- {_md(note, 240)}" for note in notes[:max_rows]]
    lines += ["", "## Limits", ""] + [f"- {limit}" for limit in result.limits]
    return "\n".join(lines) + "\n"
