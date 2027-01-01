"""Evidence pack: one finding's evidence as a tidy, redacted, verifiable bundle.

Purpose
    Collect the evidence for one finding (request/response pairs, notes, logs,
    diffs, screenshots, files) into an :class:`EvidencePack`, redact the text
    items, and produce a manifest (:func:`build_manifest`) and a deterministic
    zip archive (:func:`build_zip`) the researcher can attach to a report they
    write and send by hand. :func:`verify_zip` re-reads such an archive and
    checks every hash, :func:`preflight` lists what should be looked at before
    the pack leaves the machine and :func:`render_index_markdown` renders an
    evidence index table for the report body.

    Everything happens in memory. Input is the ``str``/``bytes`` the caller
    passes, output is ``bytes`` and plain ``dict``/``str`` values. The module
    reads and writes no file, opens no socket and submits nothing.

Redaction
    Text items go through the shared redactors first and through this module's
    own passes afterwards:

    * :func:`raven.reportkit.templates.redact_evidence` in line-aligned chunks
      (credential headers, cookies with their attributes kept, secret-named
      fields and parameters, JWT-shaped strings, well-known key shapes);
    * :func:`raven.reportkit.export.redact_text` over the whole text, so a value
      that a chunk boundary split is still seen as one value;
    * ``Bearer``/``Basic`` credentials, replaced by
      :class:`raven.reporting.Redactor`;
    * private-key blocks, JWT-shaped strings, API-key shapes, session cookies
      outside header lines, name/value header objects, password or secret
      fields in form, JSON, multipart and XML bodies, ``name%3Dvalue`` pairs
      inside a percent-encoded URL, and ``the password is ...`` in prose.

    Every replacement is counted by type (``REDACTION_TYPES``). Masking of other
    people's personal data is optional (``mask_personal_data``) and relies on
    :mod:`raven.analyzers.pii_scan`, which is imported defensively; without it
    the item is stored with credential redaction only and says so.

Limits (read before attaching a pack)
    * Redaction is pattern based. A secret with no recognisable name or shape
      is not found, and a harmless value under a secret-looking name is hidden.
      A form value that contains an unencoded ``&`` is hidden only up to it.
      :func:`preflight` scans the stored text again, but reading the files
      before they are sent stays necessary. On unusual text that second scan
      can report redactor output as a remaining credential; it asks for a look
      at the file and is not a verdict.
    * Item names, titles, descriptions and sources are redacted as well. A name
      that held a credential-shaped value is stored under its redacted form.
    * Binary items (screenshots, binary files) cannot be redacted here. They are
      stored unchanged and marked ``review manually before sending``.
    * Stored text is normalised: LF line ends, control, zero-width and
      bidirectional-override characters removed. An item that must stay
      byte-exact (a proof-of-concept file) needs ``redact=False``; it is then
      stored as given and only reported on by :func:`preflight`.
    * At most ``MAX_TEXT_CHARS`` characters of a text item are redacted and
      stored; the rest is dropped and the item is marked ``truncated``.
    * A whole JWT is replaced, including its claims. Describe the claims that
      matter in a note.
    * Personal-data masking finds what ``pii_scan`` finds in text mode: names
      and free-text addresses are not detected. Public IP addresses and
      coordinate pairs are left alone by default because they are usually part
      of the finding.
    * The hashes detect accidental change and mismatched attachments. They are
      not a signature: whoever can rewrite a file can rewrite ``manifest.json``.
      Quote the pack hash in the report if the pack must be pinned.
    * The same pack yields the same archive bytes on the same Python and zlib
      build. Another zlib build may compress differently; ``compress=False``
      stores the entries and removes that dependency.
    * The collection statement is a line for the researcher to confirm or edit.
      This module cannot know how the evidence was collected and never marks
      the statement as confirmed on its own.
"""
from __future__ import annotations

import functools
import hashlib
import io
import json
import re
import struct
import unicodedata
import zipfile
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Iterable

from raven.analyzers.base import bound, clip, redact
from raven.reporting import Redactor
from raven.reportkit.export import redact_text
from raven.reportkit.templates import EvidenceItem as _ReportEvidence
from raven.reportkit.templates import ReportInput, redact_evidence

try:  # optional: packs are still built without the personal-data scanner
    from raven.analyzers import pii_scan as _pii
except Exception:  # pragma: no cover - depends on the installation
    _pii = None

try:
    from raven import __version__ as TOOL_VERSION
except Exception:  # pragma: no cover - depends on the installation
    TOOL_VERSION = "unknown"

__all__ = [
    "Check",
    "DEFAULT_ATTESTATION",
    "EvidenceItem",
    "EvidencePack",
    "EvidencePackError",
    "KINDS",
    "MANIFEST_FORMAT",
    "MANIFEST_NAME",
    "MANUAL_REVIEW_NOTE",
    "MAX_ENTRY_BYTES",
    "MAX_ITEMS",
    "MAX_TEXT_CHARS",
    "MAX_TOTAL_BYTES",
    "PII_MASK",
    "README_NAME",
    "REDACTED",
    "REDACTION_TYPES",
    "RedactionReport",
    "TOOL_NAME",
    "TOOL_VERSION",
    "VerifyReport",
    "add_exchange",
    "build_manifest",
    "build_zip",
    "from_finding",
    "from_report_input",
    "preflight",
    "redact_item",
    "render_index_markdown",
    "safe_entry_name",
    "verify_zip",
]

# --------------------------------------------------------------------------- constants

KINDS = (
    "http-exchange", "request", "response", "screenshot", "note", "log", "file", "diff",
    "timeline",
)
_EXCHANGE_KINDS = frozenset({"http-exchange", "request", "response"})

TOOL_NAME = "RAVEN Recon"
MANIFEST_FORMAT = "raven-evidence-pack/1"
MANUAL_REVIEW_NOTE = "review manually before sending"
DEFAULT_ATTESTATION = (
    "I collected this evidence from my own test accounts, within the rules and scope "
    "of the program."
)
_ATTESTATION_INSTRUCTION = (
    "Written for the researcher to confirm or edit before sending. The tool cannot "
    "verify it."
)

MAX_ITEMS = 200
MAX_TEXT_CHARS = 1_000_000              # characters of one text item that are redacted and stored
MAX_ENTRY_BYTES = 25 * 1024 * 1024      # one stored entry
MAX_TOTAL_BYTES = 100 * 1024 * 1024     # all stored entries together
LARGE_ITEM_BYTES = 5 * 1024 * 1024      # preflight warns above this
MAX_ZIP_BYTES = MAX_TOTAL_BYTES + 4 * 1024 * 1024
MAX_ENTRIES = MAX_ITEMS + 2             # items, manifest.json, README.md
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_NAME_BYTES = 120                    # UTF-8 bytes of one entry file name

_MAX_CENTRAL_DIRECTORY_BYTES = 1024 * 1024
_MAX_TITLE = 300
_MAX_LINE = 200
_MAX_SOURCE = 300
_MAX_DESCRIPTION = 2_000
_MAX_ATTESTATION = 1_000
_MAX_TIMESTAMP = 64
_TEMPLATE_CHUNK = 30_000                # below templates.MAX_EVIDENCE_SCAN_CHARS
_WHOLE_TEXT_CHUNK = 1_500_000           # below the cut in export.redact_text and pii_scan
_MAX_PROTECTED_LINES = 200
_READ_CHUNK = 65_536
_ZIP_EPOCH = (1980, 1, 1, 0, 0, 0)
_COMPRESS_LEVEL = 9

MANIFEST_NAME = "manifest.json"
README_NAME = "README.md"
_ITEM_DIR = "evidence/"

_BASE_REDACTOR = Redactor()
# The repository-wide placeholder, taken from the shared Redactor's behaviour.
REDACTED = str(_BASE_REDACTOR.redact_headers({"authorization": "x"})["authorization"])
_KEY_BLOCK_MARK = "[REDACTED PRIVATE KEY BLOCK]"
PII_MASK = "[***]"                      # no letters or digits, so no detector reads it as data

REDACTION_TYPES = (
    "authorization-header", "session-cookie", "bearer-token", "authorization-credential",
    "jwt", "api-key", "password-field", "credential-field", "credential-header",
    "private-key", "url-credentials", "other-credential",
)
_PII_PREFIX = "pii:"

_LEVELS = ("error", "warning", "info")
_LEVEL_RANK = {name: rank for rank, name in enumerate(_LEVELS)}


class EvidencePackError(ValueError):
    """Unusable pack or item: unknown kind, wrong content type, or a size limit exceeded."""


# --------------------------------------------------------------------------- text hygiene

_LINE_SEPS_RE = re.compile("[\u000b\u000c\u0085\u2028\u2029]")
# C0/C1 controls (tab and newline stay), soft hyphen, zero-width and bidirectional
# controls, noncharacters and lone surrogates. A superset of what the shared
# redactors remove, so their own cleaning never shifts the text under this module.
_UNSAFE_RE = re.compile(
    "[\u0000-\u0008\u000e-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u202a-\u202e"
    "\u2060-\u2069\ufeff\ufdd0-\ufdef\ufffe\uffff\ud800-\udfff]"
)


def _clean_text(text: str) -> str:
    if text.isascii() and text.isprintable():
        return text
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _LINE_SEPS_RE.sub("\n", text)
    return _UNSAFE_RE.sub("", text)


def _as_str(value: Any, limit: int) -> str:
    """Bounded ``str`` for any value; ``None`` and objects that cannot be printed are empty."""
    if value is None:
        return ""
    try:
        return bound(value, limit)
    except Exception:  # hostile __str__
        return ""


def _line(value: Any, limit: int) -> str:
    """One cleaned line, cut to ``limit`` characters."""
    return " ".join(_clean_text(_as_str(value, limit * 2)).split())[:limit]


def _redact_line(text: str) -> tuple[str, int]:
    """Credential passes for one metadata line; returns the line and the replacement count."""
    text, count = redact_text(text)
    counts: dict = {}
    text = _own_passes(text, counts)
    return text, count + sum(counts.values())


def _meta(value: Any, limit: int, tally: dict) -> str:
    """One cleaned and redacted metadata line (title, description, source ...)."""
    text, count = _redact_line(_line(value, limit))
    if count:
        tally["metadata"] = tally.get("metadata", 0) + count
    return " ".join(text.split())[:limit]


_TIMESTAMP_RE = re.compile(r"[0-9][0-9T:.+\-Z ]{6,39}")


def _parse_iso(text: str) -> datetime | None:
    """A caller-supplied ISO 8601 timestamp, or ``None`` when it does not parse."""
    if not _TIMESTAMP_RE.fullmatch(text):
        return None
    try:
        return datetime.fromisoformat(text)
    except (ValueError, OverflowError):
        return None


def _zip_date_time(created_at: str) -> tuple:
    """Entry timestamp from ``created_at`` (UTC when it carries an offset), else the zip epoch."""
    moment = _parse_iso(created_at)
    if moment is None:
        return _ZIP_EPOCH
    if moment.tzinfo is not None:
        try:
            moment = moment.astimezone(timezone.utc)
        except (OverflowError, ValueError):
            return _ZIP_EPOCH
    if not 1980 <= moment.year <= 2107:
        return _ZIP_EPOCH
    return (moment.year, moment.month, moment.day, moment.hour, moment.minute,
            moment.second - moment.second % 2)


# --------------------------------------------------------------------------- data model

@dataclass(frozen=True)
class RedactionReport:
    """What redaction did to one item. Never contains a redacted value."""

    status: str = "redacted"            # "redacted" | "binary" | "disabled"
    counts: dict = field(default_factory=dict)   # redaction type -> replacements
    manual_review: bool = False
    truncated: bool = False
    original_chars: int = 0
    stored_chars: int = 0
    personal_data: str = "off"          # "off" | "masked" | "unavailable"
    personal_data_remaining: dict = field(default_factory=dict)   # pii type -> count
    note: str = ""
    content_sha256: str = ""            # SHA-256 of the stored text this report describes

    @property
    def applied(self) -> bool:
        return self.status == "redacted"

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def to_dict(self) -> dict:
        return {
            "status": self.status,
            "applied": self.applied,
            "counts": dict(sorted(self.counts.items())),
            "total": self.total,
            "manual_review": self.manual_review,
            "truncated": self.truncated,
            "original_chars": self.original_chars,
            "stored_chars": self.stored_chars,
            "personal_data": self.personal_data,
            "personal_data_remaining": dict(sorted(self.personal_data_remaining.items())),
            "note": self.note,
            "content_sha256": self.content_sha256,
        }


@dataclass
class EvidenceItem:
    """One piece of evidence.

    ``captured_at`` is an ISO 8601 string supplied by the caller; this module
    never reads the clock. ``redact=False`` stores the content exactly as given.
    ``redaction`` is filled by :func:`redact_item` and is ``None`` before that;
    a report that does not describe the current content is ignored and the item
    is redacted again.

    Raises :class:`EvidencePackError` for an unknown ``kind`` or for content that
    is neither ``str`` nor ``bytes``.
    """

    kind: str
    name: str
    content: Any = ""
    media_type: str = ""
    captured_at: str = ""
    description: str = ""
    source: str = ""                    # for example "RAVEN traffic #1842"
    redact: bool = True
    redaction: RedactionReport | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, str) or self.kind not in KINDS:
            raise EvidencePackError(f"kind must be one of {', '.join(KINDS)}")
        if isinstance(self.content, (bytearray, memoryview)):
            self.content = bytes(self.content)
        if not isinstance(self.content, (str, bytes)):
            raise EvidencePackError("content must be str or bytes")
        if self.redaction is not None and not isinstance(self.redaction, RedactionReport):
            raise EvidencePackError("redaction must be a RedactionReport or None")
        self.redact = bool(self.redact)

    @property
    def is_binary(self) -> bool:
        """True when the content cannot be treated as text (see the module limits)."""
        return _is_binary(self)

    def to_dict(self) -> dict:
        """Metadata only, with credential-shaped parts redacted. The content is never included."""
        tally: dict = {}
        return {
            "kind": self.kind,
            "name": _redacted_name(self.name)[0][:_MAX_LINE],
            "media_type": _media_type(self.media_type),
            "captured_at": _meta(self.captured_at, _MAX_TIMESTAMP, tally),
            "description": _meta(self.description, _MAX_DESCRIPTION, tally),
            "source": _meta(self.source, _MAX_SOURCE, tally),
            "redact": self.redact,
            "binary": self.is_binary,
            "content_length": len(self.content),
            "redaction": self.redaction.to_dict() if self.redaction else None,
        }


@dataclass
class EvidencePack:
    """The evidence for one finding, in reproduction order.

    ``created_at`` is supplied by the caller and is used for the manifest and
    for the fixed entry timestamps of the archive. ``attestation`` is the
    collection statement; edit it as needed and set ``attestation_confirmed``
    only after reading the pack.
    """

    finding_title: str = ""
    researcher_handle: str = ""
    program_name: str = ""
    items: list = field(default_factory=list)
    created_at: str = ""
    attestation: str = DEFAULT_ATTESTATION
    attestation_confirmed: bool = False
    mask_personal_data: bool = False

    def add(self, item: EvidenceItem) -> EvidenceItem:
        """Append one item; raises :class:`EvidencePackError` when the pack is full."""
        if not isinstance(item, EvidenceItem):
            raise EvidencePackError("items must be EvidenceItem objects")
        if not isinstance(self.items, list):
            raise EvidencePackError("pack.items must be a list")
        if len(self.items) >= MAX_ITEMS:
            raise EvidencePackError(f"a pack holds at most {MAX_ITEMS} items")
        self.items.append(item)
        return item

    def to_dict(self) -> dict:
        """Metadata only, with credential-shaped parts redacted; item contents are not included."""
        items = self.items if isinstance(self.items, list) else []
        tally: dict = {}
        return {
            "finding_title": _meta(self.finding_title, _MAX_TITLE, tally),
            "researcher_handle": _meta(self.researcher_handle, _MAX_LINE, tally),
            "program_name": _meta(self.program_name, _MAX_LINE, tally),
            "created_at": _meta(self.created_at, _MAX_TIMESTAMP, tally),
            "attestation": _meta(self.attestation, _MAX_ATTESTATION, tally),
            "attestation_confirmed": self.attestation_confirmed is True,
            "mask_personal_data": bool(self.mask_personal_data),
            "items": [item.to_dict() for item in items[:MAX_ITEMS] if isinstance(item, EvidenceItem)],
        }


@dataclass(frozen=True)
class Check:
    """One preflight or verification observation. A review priority, not a verdict."""

    level: str          # "error" | "warning" | "info"
    code: str           # stable machine id, for example "item.no_description"
    message: str        # module-authored text; never contains a secret value
    item: str = ""      # bundle path of the item, empty for the pack itself

    def to_dict(self) -> dict:
        return {"level": self.level, "code": self.code, "message": self.message, "item": self.item}


@dataclass(frozen=True)
class VerifyReport:
    """Result of :func:`verify_zip`."""

    ok: bool = False
    format: str = ""
    title: str = ""
    tool_version: str = ""
    entries: int = 0                # entries in the archive
    items_listed: int = 0           # items in the manifest
    items_verified: int = 0         # items whose size and hash matched
    total_bytes: int = 0            # uncompressed bytes read
    pack_sha256: str = ""           # recomputed from the entries that were read
    problems: tuple = ()            # Check objects

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "format": self.format,
            "title": self.title,
            "tool_version": self.tool_version,
            "entries": self.entries,
            "items_listed": self.items_listed,
            "items_verified": self.items_verified,
            "total_bytes": self.total_bytes,
            "pack_sha256": self.pack_sha256,
            "problems": [problem.to_dict() for problem in self.problems],
        }


# --------------------------------------------------------------------------- media types and names

_MEDIA_TYPE_RE = re.compile(r"[a-z0-9][a-z0-9!#$&^_.+\-]{0,60}/[a-z0-9][a-z0-9!#$&^_.+\-]{0,60}")
_TEXT_MEDIA_TYPES = frozenset({
    "application/json", "application/xml", "application/javascript", "application/x-ndjson",
    "application/x-www-form-urlencoded", "application/x-yaml", "application/yaml",
    "application/sql", "application/graphql", "application/x-sh", "application/toml",
    "application/xhtml+xml", "image/svg+xml", "message/http",
})
_MEDIA_EXTENSIONS = {
    "image/png": ".png", "image/jpeg": ".jpg", "image/gif": ".gif", "image/webp": ".webp",
    "image/bmp": ".bmp", "image/svg+xml": ".svg", "application/pdf": ".pdf",
    "application/json": ".json", "text/html": ".html", "text/markdown": ".md",
    "text/csv": ".csv", "application/xml": ".xml", "video/mp4": ".mp4", "video/webm": ".webm",
}
_KIND_EXTENSIONS = {"diff": ".diff", "log": ".log", "note": ".md", "timeline": ".md"}
_WINDOWS_RESERVED = frozenset(
    {"con", "prn", "aux", "nul"}
    | {f"com{n}" for n in range(1, 10)} | {f"lpt{n}" for n in range(1, 10)}
)
_RESERVED_PREFIX = "file-"
_UNDERSCORES_RE = re.compile(r"_{2,}")
_DOTS_RE = re.compile(r"\.{2,}")
_EXTENSION_RE = re.compile(r"\.[A-Za-z0-9]{1,12}")


def _media_type(value: Any) -> str:
    """Lower-case ``type/subtype`` without parameters, or empty when it is not well formed."""
    text = _line(value, 200).split(";", 1)[0].strip().lower()
    return text if _MEDIA_TYPE_RE.fullmatch(text) else ""


def _is_textual_media(media: str) -> bool:
    return media.startswith("text/") or media in _TEXT_MEDIA_TYPES or media.endswith(("+json", "+xml"))


def _is_binary(item: EvidenceItem) -> bool:
    if item.kind == "screenshot":
        return True
    if isinstance(item.content, str) or item.kind != "file":
        return False
    media = _media_type(item.media_type)
    if media:
        return not _is_textual_media(media)
    head = item.content[:8192]
    if b"\x00" in head:
        return True
    try:
        item.content[:65536].decode("utf-8")
    except UnicodeDecodeError as error:
        # A multi-byte character cut by the sniff window is not a sign of binary data.
        return error.start < min(len(item.content), 65536) - 4
    return False


def _trim_bytes(text: str, limit: int) -> str:
    while text and len(text.encode("utf-8")) > limit:
        text = text[:-1]
    return text


def safe_entry_name(name: Any, *, fallback: str = "item") -> str:
    """File name that is safe as a zip entry on any platform.

    Only the last path component is kept, so absolute paths, ``..`` and drive
    letters cannot survive. Letters and digits (of any script), ``.``, ``_``
    and ``-`` stay; everything else, including control characters, becomes
    ``_``. Leading dots and dashes, trailing dots, repeated dots and Windows
    device names (also in front of further extensions, as in ``con.tar.gz``)
    are neutralised and the result is capped at ``MAX_NAME_BYTES`` UTF-8 bytes.
    The function is idempotent. It does not redact: a credential-shaped name is
    handled where items are stored.
    """
    text = unicodedata.normalize("NFKC", _as_str(name, 1024))[:1024]
    parts = [part for part in text.replace("\\", "/").split("/") if part.strip(". \t\r\n")]
    base = parts[-1] if parts else ""
    base = "".join(c if (c.isalnum() or c in "._-") else "_" for c in base)
    base = _DOTS_RE.sub(".", _UNDERSCORES_RE.sub("_", base)).lstrip("._-").rstrip("._")
    stem, extension = base, ""
    dot = base.rfind(".")
    if dot > 0 and _EXTENSION_RE.fullmatch(base, dot):
        stem, extension = base[:dot], base[dot:]
    stem = _trim_bytes(stem, MAX_NAME_BYTES - len(extension)).rstrip("._")
    if not stem:
        clean = "".join(c if c.isalnum() else "_" for c in _as_str(fallback, 64)).strip("_")
        stem = _trim_bytes(clean, MAX_NAME_BYTES - len(extension)) or "item"
    if stem.split(".", 1)[0].lower() in _WINDOWS_RESERVED:
        # A prefix the cleaning above keeps, so the result stays in its safe form.
        stem = _trim_bytes(_RESERVED_PREFIX + stem, MAX_NAME_BYTES - len(extension)).rstrip("._")
    return stem + extension


def _default_extension(item: EvidenceItem, binary: bool) -> str:
    media = _media_type(item.media_type)
    if media in _MEDIA_EXTENSIONS:
        return _MEDIA_EXTENSIONS[media]
    if binary:
        return ".bin"
    return _KIND_EXTENSIONS.get(item.kind, ".txt")


def _redacted_name(value: Any) -> tuple[str, int]:
    """Item name as one line with credential-shaped parts replaced, and the replacement count.

    The name becomes a path in the bundle and is repeated in the manifest and
    the index, so it gets the same treatment as the other metadata, and key
    shapes are also found when they are glued to other parts of the name.
    """
    text, count = _redact_line(_line(value, 1024))
    text, shapes = _NAME_SHAPE_RE.subn(_NAME_MARK, text)
    # One plain word instead of the shared placeholders, which do not survive as a file name.
    return _NAME_PLACEHOLDER_RE.sub(_NAME_MARK, text), count + shapes


def _entry_name(item: EvidenceItem, order: int, binary: bool) -> str:
    name = safe_entry_name(_redacted_name(item.name)[0], fallback=f"item-{order:03d}")
    if not _EXTENSION_RE.fullmatch(name, max(name.rfind("."), 0)):
        extension = _default_extension(item, binary)
        stem = _trim_bytes(name, MAX_NAME_BYTES - len(extension)).rstrip("._") or "item"
        name = stem + extension
    # Belt and braces: whatever was built above must already be in its safe form.
    return name if safe_entry_name(name) == name else f"item-{order:03d}{_default_extension(item, binary)}"


def _unique_name(name: str, seen: set) -> str:
    """``name`` or ``name-2``, ``name-3`` ...; compared case-insensitively."""
    if name.casefold() not in seen:
        seen.add(name.casefold())
        return name
    dot = name.rfind(".")
    stem, extension = (name[:dot], name[dot:]) if dot > 0 else (name, "")
    number = 2
    while True:
        suffix = f"-{number}"
        head = _trim_bytes(stem, MAX_NAME_BYTES - len(extension) - len(suffix)).rstrip("._") or "item"
        candidate = head + suffix + extension
        if candidate.casefold() not in seen:
            seen.add(candidate.casefold())
            return candidate
        number += 1


# --------------------------------------------------------------------------- redaction: shared passes

def _bump(counts: dict, kind: str, amount: int = 1) -> None:
    if amount > 0:
        counts[kind] = counts.get(kind, 0) + amount


_MASKED_RE = re.compile(
    r"(?:\*{1,8}\Z|\[REDACTED|\[\*\*\*\]|[^\s\"']{0,8}\u2026\[redacted)"
)


def _is_masked(value: str) -> bool:
    """True when ``value`` is already the output of one of the redactors."""
    return bool(_MASKED_RE.match(value.strip(" \t\"'\\")))


def _chunks(text: str, size: int) -> Iterable[str]:
    """Consecutive pieces of ``text`` of at most ``size`` characters.

    A piece ends after a newline when there is one, otherwise after a field
    delimiter near the end, and only as a last resort in the middle of a run.
    """
    position = 0
    total = len(text)
    while position < total:
        end = min(position + size, total)
        if end < total:
            cut = text.rfind("\n", position, end)
            if cut < 0:
                floor = max(position, end - 2000)
                cut = max(text.rfind(mark, floor, end) for mark in (",", "&", ";", " ", "\t"))
            if cut >= position:
                end = cut + 1
        yield text[position:end]
        position = end


_LABEL_COUNT_RE = re.compile(r"(.{1,200}) \(x([0-9]{1,9})\)")
_LABEL_NAME_RE = re.compile(r"(?:JSON field|HTML field|field|parameter) \"(.{0,80})\"")


def _label_type(label: str) -> str:
    """Redaction type for a label reported by ``templates.redact_evidence``."""
    low = label.lower()
    if low.endswith(" header"):
        name = low[:-7]
        if name in ("authorization", "proxy-authorization"):
            return "authorization-header"
        if name in ("cookie", "set-cookie"):
            return "session-cookie"
        if "key" in name:
            return "api-key"
        return "credential-header"
    match = _LABEL_NAME_RE.fullmatch(label)
    if match:
        return _name_class(match.group(1)) or "credential-field"
    if low == "jwt-shaped string":
        return "jwt"
    if low == "bearer credential":
        return "bearer-token"
    if low.endswith(" credential") or low == "curl user credentials":
        return "authorization-credential"
    if low == "private key block":
        return "private-key"
    if low == "url credentials":
        return "url-credentials"
    if "key" in low or "token" in low:
        return "api-key"
    return "other-credential"


def _templates_pass(text: str, counts: dict) -> str:
    out = []
    for chunk in _chunks(text, _TEMPLATE_CHUNK):
        redacted, labels = redact_evidence(chunk)
        out.append(redacted)
        for label in labels:
            match = _LABEL_COUNT_RE.fullmatch(label)
            if match:
                _bump(counts, _label_type(match.group(1)), int(match.group(2)))
            else:
                _bump(counts, _label_type(label))
    return "".join(out)


_COOKIE_LINE_RE = re.compile(r"[ \t]{0,8}(?:set-)?cookie[ \t]{0,2}:", re.IGNORECASE)


def _export_block(block: str) -> tuple[str, int]:
    """``export.redact_text`` on one block, keeping the edge whitespace it would strip."""
    out = []
    count = 0
    for piece in _chunks(block, _WHOLE_TEXT_CHUNK):
        lead = piece[: len(piece) - len(piece.lstrip("\n"))]
        rest = piece[len(lead):]
        body = rest.rstrip()
        redacted, hits = redact_text(body)
        count += hits
        out.append(lead + redacted + rest[len(body):])
    return "".join(out), count


def _export_pass(text: str, counts: dict) -> str:
    """Whole-text pass that leaves already redacted cookie header lines readable.

    The export redactor replaces a complete ``Cookie``/``Set-Cookie`` value,
    which would discard the cookie names and attributes the first pass kept.
    Those lines are therefore stepped over (up to a fixed number of them).
    """
    lines = text.split("\n")
    protected = [index for index, line in enumerate(lines)
                 if "ookie" in line[:64] or "OOKIE" in line[:64]]
    protected = [index for index in protected if _COOKIE_LINE_RE.match(lines[index])]
    if not protected or len(protected) > _MAX_PROTECTED_LINES:
        redacted, hits = _export_block(text)
        _bump(counts, "other-credential", hits)
        return redacted
    out = []
    start = 0
    for index in protected + [len(lines)]:
        if index > start:
            redacted, hits = _export_block("\n".join(lines[start:index]))
            _bump(counts, "other-credential", hits)
            out.append(redacted)
        if index < len(lines):
            out.append(lines[index])
        start = index + 1
    return "\n".join(out)


# --------------------------------------------------------------------------- redaction: own passes

_PEM_BEGIN_RE = re.compile("-----BEGIN" + r" [A-Z0-9 ]{0,40}" + "PRIVATE KEY-----")
_PEM_END_RE = re.compile("-----END" + r" [A-Z0-9 ]{0,40}" + "PRIVATE KEY-----")
_MAX_PEM_CHARS = 16_000


def _pem_pass(text: str, counts: dict) -> str:
    if "-----BEGIN" not in text:
        return text
    out = []
    position = 0
    while True:
        begin = _PEM_BEGIN_RE.search(text, position)
        if not begin:
            break
        limit = min(len(text), begin.end() + _MAX_PEM_CHARS)
        end = _PEM_END_RE.search(text, begin.end(), limit)
        # Without an end marker the key body is assumed to run to the limit.
        stop = end.end() if end else limit
        out.append(text[position:begin.start()])
        out.append(_KEY_BLOCK_MARK)
        _bump(counts, "private-key")
        position = stop
    out.append(text[position:])
    return "".join(out)


_NAME_TOKEN_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_BENIGN_NAMES = frozenset({
    "tokentype", "tokenendpoint", "tokenurl", "tokenexpiry", "tokenexpires", "tokenexpiresin",
    "sessiontimeout", "sessionexpiry", "authtype", "authmethod", "authurl", "authendpoint",
    "passwordpolicy", "passwordhint", "passwordstrength", "passwordrequired", "keyid",
    "authorizationendpoint", "authorizationurl",
})
_PASSWORD_PARTS = ("passw", "passphrase", "passcode", "pwd")
_PASSWORD_TOKENS = frozenset({"pass", "pin", "otp", "cvv", "cvc", "totp", "mfa"})
_KEY_PARTS = (
    "apikey", "accesskey", "secretkey", "privatekey", "signingkey", "subscriptionkey",
    "authkey", "appkey", "masterkey", "encryptionkey", "secret",
)
_SESSION_PARTS = ("session", "sessid")
_SESSION_TOKENS = frozenset({"sid", "sess", "ssid"})
_CREDENTIAL_TOKENS = frozenset({
    "token", "jwt", "auth", "authorization", "credential", "credentials", "signature", "sig",
    "csrf", "xsrf", "bearer", "cookie",
})
_TRIVIAL_VALUES = frozenset({
    "", "true", "false", "null", "none", "nil", "undefined", "yes", "no", "0", "1", "on", "off",
})


@functools.lru_cache(maxsize=4096)
def _name_class(name: str) -> str:
    """Redaction type suggested by a field name, or empty for an ordinary name."""
    tokens = tuple(token.lower() for token in _NAME_TOKEN_RE.findall(name[:128]))[:16]
    squashed = "".join(tokens)
    if not squashed or squashed in _BENIGN_NAMES:
        return ""
    token_set = frozenset(tokens)
    if any(part in squashed for part in _PASSWORD_PARTS) or token_set & _PASSWORD_TOKENS:
        return "password-field"
    if any(part in squashed for part in _KEY_PARTS):
        return "api-key"
    if any(part in squashed for part in _SESSION_PARTS) or token_set & _SESSION_TOKENS:
        return "session-cookie"
    if squashed.endswith("token") or token_set & _CREDENTIAL_TOKENS:
        return "credential-field"
    return ""


def _looks_opaque(value: str) -> bool:
    """Token-like text: long, or short with digits, inner capitals or base64 punctuation."""
    if len(value) < 8:
        return False
    if len(value) >= 24:
        return True
    return any(c.isdigit() or c in "+/=" for c in value) or any(c.isupper() for c in value[1:])


def _should_mask(kind: str, value: str) -> bool:
    core = value.strip(" \t\"'\\")
    if core.lower() in _TRIVIAL_VALUES or _is_masked(core):
        return False
    if kind == "password-field":
        return True
    if kind in ("api-key", "session-cookie"):
        return len(core) >= 6
    return _looks_opaque(core)


_SCHEME_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])(bearer|basic)([ \t]{1,4})([A-Za-z0-9._~+/=\-]{8,8192})", re.IGNORECASE
)
_JWT_BODY = (
    r"eyJ[A-Za-z0-9_\-]{8,4096}\.[A-Za-z0-9_\-]{4,8192}"
    r"(?:\.[A-Za-z0-9_\-]{0,4096}){0,3}"
)
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_\-])" + _JWT_BODY)
# Assembled from pieces: the source never holds a contiguous credential shape.
_KEY_SHAPE_BODY = (
    r"(?:"
    + "A" + r"(?:KIA|SIA|GPA|IDA|ROA|NPA)[0-9A-Z]{16}(?![0-9A-Z])"
    + "|" + "gh" + r"[pousr]_[0-9A-Za-z]{20,255}"
    + "|" + "github" + r"_pat_[0-9A-Za-z_]{20,255}"
    + "|" + "glpat" + r"-[0-9A-Za-z_\-]{20,64}"
    + "|" + "xox" + r"[abeprs]-[0-9A-Za-z\-]{10,255}"
    + "|" + "[srp]k" + r"_(?:live|test)_[0-9A-Za-z]{10,256}"
    + "|" + "sk" + r"-[A-Za-z0-9_\-]{20,256}"
    + "|" + "AI" + r"za[0-9A-Za-z_\-]{30,64}"
    + "|" + "SG" + r"\.[0-9A-Za-z_\-]{16,64}\.[0-9A-Za-z_\-]{16,128}"
    + "|" + "npm" + r"_[0-9A-Za-z]{36}"
    + "|" + "hf" + r"_[0-9A-Za-z]{30,64}"
    + "|" + "shp" + r"(?:at|ca|pa|ss)_[0-9a-fA-F]{32}"
    + "|" + "dop" + r"_v1_[0-9a-f]{64}"
    + "|" + "pypi" + r"-[0-9A-Za-z_\-]{40,512}"
    + r")"
)
_KEY_SHAPE_RE = re.compile(r"(?<![A-Za-z0-9_\-])" + _KEY_SHAPE_BODY)
# For item names only: a token glued to other words ("login-<token>.txt") is still
# found. Names are short, so the missing left anchor costs nothing.
_NAME_SHAPE_RE = re.compile(r"(?:" + _JWT_BODY + r"|" + _KEY_SHAPE_BODY + r")")
_NAME_MARK = "REDACTED"
_NAME_PLACEHOLDER_RE = re.compile(
    r"(?:[A-Za-z0-9_\-]{0,4}\u2026\[redacted [0-9]{1,9} chars\]|\[REDACTED\])"
)
_PAIR_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-\[\]%])([A-Za-z0-9_.\-\[\]%]{1,128})=([^&#\s\"'<>;,]{1,4096})"
)
_JSON_STRING_RE = re.compile(
    r"\"([^\"\\\n]{1,128})\"([ \t]{0,4}[:=][ \t]{0,4})\"((?:[^\"\\\n]|\\.){0,4096})(\"|$)",
    re.MULTILINE,
)
_SINGLE_STRING_RE = re.compile(
    r"'([^'\\\n]{1,128})'([ \t]{0,4}[:=][ \t]{0,4})'((?:[^'\\\n]|\\.){0,4096})('|$)",
    re.MULTILINE,
)
_JSON_SCALAR_RE = re.compile(
    r"\"([^\"\\\n]{1,128})\"([ \t]{0,4}:[ \t]{0,4})(-?[0-9][0-9.eE+\-]{0,40})"
)
_JSON_ESCAPED_RE = re.compile(
    r"\\\"([^\"\\\n]{1,128})\\\"([ \t]{0,4}:[ \t]{0,4})\\\"([^\"\\\n]{0,4096})"
)
# {"name": "X-Api-Key", "value": "..."} as written by HAR files and header dumps.
_NAME_VALUE_RE = re.compile(
    r"\"name\"[ \t]{0,4}:[ \t]{0,4}\"([^\"\\\n]{1,128})\"[ \t]{0,4},[ \t\n]{0,40}"
    r"\"value\"([ \t]{0,4}:[ \t]{0,4})\"((?:[^\"\\\n]|\\.){0,8192})\"",
    re.IGNORECASE,
)
_MULTIPART_RE = re.compile(
    r"(\bname=\"([^\"\n]{1,128})\"[^\n]{0,300}\n(?:[A-Za-z\-]{1,40}:[^\n]{0,300}\n){0,4}\n)"
    r"([^\n]{1,4096})"
)
_XML_FIELD_RE = re.compile(
    r"<([A-Za-z_][A-Za-z0-9_.:\-]{0,63})>([^<>\n]{1,4096})</([A-Za-z_][A-Za-z0-9_.:\-]{0,63})>"
)
# name%3Dvalue: a pair inside a percent-encoded URL that is itself a parameter value.
# The value ends at an encoded "&", ";" or "#"; the alternatives of its group start
# with different characters, so the bounded repeat cannot backtrack into itself.
_ENCODED_PAIR_RE = re.compile(
    r"(?<![A-Za-z0-9_.\-])([A-Za-z0-9_.\-]{1,64})(%3[Dd])"
    r"((?:[^&#\s\"'<>;,%]|%(?!26|3[Bb]|23)[0-9A-Fa-f]{2}){1,4096})"
)
# "the password is X" / "password was: X" in notes; "password: X" is a shared pass.
_PROSE_PASSWORD_RE = re.compile(
    r"(?<![A-Za-z0-9_\-])((?:password|passwd|passphrase|passcode|pwd)[ \t]{1,4}(?:is|was)"
    r"[ \t]{0,4}[:=]?[ \t]{0,4}[\"'`]?)([^\s\"'`<>]{8,256})",
    re.IGNORECASE,
)


def _own_passes(text: str, counts: dict) -> str:
    """Passes of this module, run after the shared redactors; every one skips masked values."""

    def scheme(match: re.Match) -> str:
        token = match.group(3)
        if _is_masked(token) or not _looks_opaque(token):
            return match.group(0)
        expected = f"{match.group(1)}{match.group(2)}{REDACTED}"
        # The shared Redactor writes the replacement; its token alphabet is narrower
        # than this pattern, so a partial replacement falls back to the full one.
        replaced = _BASE_REDACTOR.redact_text(match.group(0))
        _bump(counts, "bearer-token" if match.group(1).lower() == "bearer" else "authorization-credential")
        return replaced if replaced == expected else expected

    def jwt(match: re.Match) -> str:
        _bump(counts, "jwt")
        return redact(match.group(0))

    def key_shape(match: re.Match) -> str:
        _bump(counts, "api-key")
        return redact(match.group(0))

    def name_value(match: re.Match) -> str:
        name, sep, value = match.groups()
        kind = _header_class(name)
        if not kind or not value or _is_masked(value):
            return match.group(0)
        _bump(counts, kind)
        head = match.group(0)[: match.start(2) - match.start()]
        return f'{head}{sep}"{REDACTED}"'

    def pair(match: re.Match) -> str:
        name, value = match.groups()
        kind = _name_class(name)
        if not kind or not _should_mask(kind, value):
            return match.group(0)
        _bump(counts, kind)
        return f"{name}={REDACTED}"

    def quoted(quote: str):
        def replace_field(match: re.Match) -> str:
            name, sep, value, close = match.groups()
            kind = _name_class(name)
            if not kind or not _should_mask(kind, value):
                return match.group(0)
            _bump(counts, kind)
            return f"{quote}{name}{quote}{sep}{quote}{REDACTED}{close}"
        return replace_field

    def scalar(match: re.Match) -> str:
        name, sep, value = match.groups()
        if _name_class(name) != "password-field" or value in ("0", "1"):
            return match.group(0)
        _bump(counts, "password-field")
        return f'"{name}"{sep}"{REDACTED}"'

    def escaped(match: re.Match) -> str:
        name, sep, value = match.groups()
        kind = _name_class(name)
        if not kind or not _should_mask(kind, value):
            return match.group(0)
        _bump(counts, kind)
        return f'\\"{name}\\"{sep}\\"{REDACTED}'

    def multipart(match: re.Match) -> str:
        head, name, value = match.groups()
        kind = _name_class(name)
        if not kind or not _should_mask(kind, value):
            return match.group(0)
        _bump(counts, kind)
        return head + REDACTED

    def xml_field(match: re.Match) -> str:
        tag, value, closing = match.groups()
        kind = _name_class(tag.rsplit(":", 1)[-1])
        if tag != closing or not kind or not _should_mask(kind, value):
            return match.group(0)
        _bump(counts, kind)
        return f"<{tag}>{REDACTED}</{tag}>"

    def encoded_pair(match: re.Match) -> str:
        name, sep, value = match.groups()
        kind = _name_class(name)
        if not kind and len(name) > 2 and match.start() > 0 and match.string[match.start() - 1] == "%":
            kind = _name_class(name[2:])    # without the two hex digits of an escape in front
        if not kind or not _should_mask(kind, value):
            return match.group(0)
        _bump(counts, kind)
        return f"{name}{sep}{REDACTED}"

    def prose_password(match: re.Match) -> str:
        head, value = match.groups()
        if _is_masked(value) or not _looks_opaque(value):
            return match.group(0)
        _bump(counts, "password-field")
        return head + REDACTED

    if "eyJ" in text:
        text = _JWT_RE.sub(jwt, text)
    if any(mark in text for mark in ("earer", "EARER", "asic", "ASIC")):
        text = _SCHEME_RE.sub(scheme, text)
    text = _KEY_SHAPE_RE.sub(key_shape, text)
    if '"value"' in text or '"VALUE"' in text or '"Value"' in text:
        text = _NAME_VALUE_RE.sub(name_value, text)
    if '"' in text:
        text = _JSON_STRING_RE.sub(quoted('"'), text)
        text = _JSON_SCALAR_RE.sub(scalar, text)
        if '\\"' in text:
            text = _JSON_ESCAPED_RE.sub(escaped, text)
        if 'name="' in text:
            text = _MULTIPART_RE.sub(multipart, text)
    if "'" in text:
        text = _SINGLE_STRING_RE.sub(quoted("'"), text)
    if "=" in text:
        text = _PAIR_RE.sub(pair, text)
    if "%3D" in text or "%3d" in text:
        text = _ENCODED_PAIR_RE.sub(encoded_pair, text)
    if "</" in text:
        text = _XML_FIELD_RE.sub(xml_field, text)
    text = _PROSE_PASSWORD_RE.sub(prose_password, text)
    return text


_CREDENTIAL_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token", "x-access-token", "x-amz-security-token", "private-token",
    "api-key", "x-session-token", "ocp-apim-subscription-key", "x-functions-key",
})


def _header_class(name: str) -> str:
    """Redaction type for a header name carried as data, or empty for an ordinary header."""
    low = name.strip().lower()
    probe = _BASE_REDACTOR.redact_headers({low: "x"})
    if probe.get(low) == "x" and low not in _CREDENTIAL_HEADERS:
        return ""
    if low in ("authorization", "proxy-authorization"):
        return "authorization-header"
    if low in ("cookie", "set-cookie"):
        return "session-cookie"
    return "api-key" if "key" in low else "credential-header"


def _redact_body(text: str) -> tuple[str, dict]:
    """All credential passes over cleaned text; returns the text and ``type -> count``."""
    counts: dict = {}
    if not text:
        return text, counts
    text = _pem_pass(text, counts)
    text = _templates_pass(text, counts)
    text = _export_pass(text, counts)
    text = _own_passes(text, counts)
    return text, counts


# --------------------------------------------------------------------------- personal data

_PII_LOCATION_RE = re.compile(r"([0-9]{1,9}):([0-9]{1,9})")
_PII_SCAN_PREFIX = "RAVEN evidence text\n"    # not JSON, so the scanner reports line:col positions
_PII_SKIPPED_CATEGORIES = frozenset({"credentials", "location", "test_data"})
_PII_SHAPES = {
    "email": re.compile(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}"),
    "phone": re.compile(r"\+?[0-9(][0-9 ().\-/]{5,24}"),
    "payment_card": re.compile(r"[0-9](?:[ \-]?[0-9]){11,18}"),
    "iban": re.compile(r"[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){10,30}"),
}
_PII_ID_SHAPE_RE = re.compile(r"[A-Za-z0-9](?:[ .\-/]?[A-Za-z0-9]){3,24}")
_PII_ID_TYPES = frozenset({"us_ssn", "br_cpf", "es_dni", "es_nie", "it_codice_fiscale", "uk_nino"})
_PII_VALUE_RE = re.compile(r"[^\"',;&<>{}\[\]=:\r\n]{1,80}")
_PII_MAX_ROUNDS = 3
_PII_SALT = b"raven-evidence-pack"


def _pii_types() -> dict:
    """``type -> (category, label)`` from the scanner, or empty when it is unavailable."""
    try:
        return {str(name): (str(spec[0]), str(spec[1])) for name, spec in _pii.PII_TYPES.items()}
    except Exception:
        return {}


def _default_mask_types() -> frozenset:
    return frozenset(name for name, spec in _pii_types().items()
                     if spec[0] not in _PII_SKIPPED_CATEGORIES)


def _pii_scan(text: str) -> Any:
    """``scan_pii`` report for ``text`` or ``None`` when the scanner is missing or fails."""
    if _pii is None:
        return None
    try:
        # A fixed salt: only types, counts and positions are used here, and without
        # one the scanner draws a random salt for every call.
        return _pii.scan_pii(text, salt=_PII_SALT, max_matches_per_type=20_000)
    except Exception:
        return None


def _pii_extent(text: str, offset: int, pii_type: str) -> int:
    """End offset of the value that starts at ``offset``, or -1 when it cannot be delimited."""
    if offset > 0 and text[offset - 1] in "\"'":
        limit = min(len(text), offset + 400)
        close = text.find(text[offset - 1], offset, limit)
        newline = text.find("\n", offset, limit)
        if close > offset and (newline < 0 or close < newline):
            return close - 1 if text[close - 1] == "\\" else close
    if pii_type in _PII_SHAPES:
        match = _PII_SHAPES[pii_type].match(text, offset)
    elif pii_type in _PII_ID_TYPES:
        match = _PII_ID_SHAPE_RE.match(text, offset)
    else:
        match = _PII_VALUE_RE.match(text, offset)
    if not match:
        return -1
    end = match.end()
    while end > offset and text[end - 1] in " .-/(\t":
        end -= 1
    return end if end > offset else -1


def _mask_pii_chunk(chunk: str, types: frozenset, counts: dict) -> tuple[str, bool, bool]:
    """One masking round; returns ``(text, anything_masked, scanner_worked)``."""
    report = _pii_scan(_PII_SCAN_PREFIX + chunk)
    if report is None or getattr(report, "mode", "") not in ("text", "empty"):
        return chunk, False, False
    starts = [0] + [match.end() for match in re.finditer("\n", chunk)]
    spans = []
    for found in getattr(report, "matches", ()):
        pii_type = str(getattr(found, "pii_type", ""))
        where = _PII_LOCATION_RE.fullmatch(str(getattr(found, "location", "")))
        if pii_type not in types or not where:
            continue
        line, column = int(where.group(1)) - 1, int(where.group(2))
        if not 1 <= line <= len(starts):
            continue
        offset = starts[line - 1] + column - 1
        if not 0 <= offset < len(chunk):
            continue
        end = _pii_extent(chunk, offset, pii_type)
        if end > offset:
            spans.append((offset, end, pii_type))
    if not spans:
        return chunk, False, True
    spans.sort()
    out = []
    position = 0
    for start, end, pii_type in spans:
        if start < position:
            continue
        out.append(chunk[position:start])
        out.append(PII_MASK)
        _bump(counts, _PII_PREFIX + pii_type)
        position = end
    out.append(chunk[position:])
    return "".join(out), True, True


def _pii_counts(text: str, types: frozenset | None = None) -> dict | None:
    """``type -> count`` the scanner reports for ``text``; ``None`` when it is unavailable."""
    totals: dict = {}
    for chunk in _chunks(text, _WHOLE_TEXT_CHUNK):
        report = _pii_scan(chunk)
        if report is None:
            return None
        try:
            found = report.counts()
        except Exception:
            return None
        for name, count in found.items():
            if types is None or name in types:
                _bump(totals, str(name), int(count))
    return totals


def _mask_personal_data(text: str, types: frozenset, counts: dict) -> tuple[str, str, dict]:
    """Mask what the scanner finds; returns ``(text, status, remaining type -> count)``."""
    if _pii is None or not types:
        return text, "unavailable", {}
    out = []
    for chunk in _chunks(text, _WHOLE_TEXT_CHUNK):
        for _round in range(_PII_MAX_ROUNDS):
            chunk, changed, worked = _mask_pii_chunk(chunk, types, counts)
            if not worked:
                return text, "unavailable", {}
            if not changed:
                break
        out.append(chunk)
    masked = "".join(out)
    remaining = _pii_counts(masked, types)
    return masked, "masked", remaining or {}


# --------------------------------------------------------------------------- redact_item

def _item_text(item: EvidenceItem) -> tuple[str, int, bool]:
    """``(cleaned text, original length, truncated)`` for a text item."""
    content = item.content
    original = len(content)
    if isinstance(content, bytes):
        text = content[: MAX_TEXT_CHARS * 4 + 4].decode("utf-8", "replace")
    else:
        text = content
    truncated = len(text) > MAX_TEXT_CHARS
    return _clean_text(text[:MAX_TEXT_CHARS]), original, truncated


_PII_UNAVAILABLE_NOTE = "personal-data masking was requested but the scanner is unavailable"


def _text_digest(text: str) -> str:
    """SHA-256 of ``text`` in the bytes it is stored as."""
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _report_matches(item: EvidenceItem) -> bool:
    """True when the item carries a ``redacted`` report made for exactly its current text.

    A report alone is not proof: the content can be replaced after redaction and a
    report can be built by hand. Only the digest ties the two together.
    """
    report = item.redaction
    if report is None or not report.applied or not isinstance(item.content, str) or _is_binary(item):
        return False
    digest = report.content_sha256
    return isinstance(digest, str) and len(digest) == 64 and digest == _text_digest(item.content)


def redact_item(
    item: EvidenceItem,
    *,
    mask_personal_data: bool = False,
    pii_types: Iterable[str] | None = None,
) -> tuple[EvidenceItem, RedactionReport]:
    """Redact one item; returns a new item and what was done to it.

    Text is cleaned, cut to ``MAX_TEXT_CHARS`` and passed through every
    credential pass; with ``mask_personal_data`` the personal-data types in
    ``pii_types`` (default: contact, identity and financial types of
    ``pii_scan``) are replaced by ``PII_MASK`` as well. A binary item is
    returned unchanged with ``manual_review`` set, an item with
    ``redact=False`` unchanged with status ``disabled``. An item whose
    ``redacted`` report describes its current content (the report carries the
    SHA-256 of the text it was made for) is returned as it is, so the call is
    idempotent and the counts are kept; when masking is requested for such an
    item for the first time, only the masking pass runs. A report that does not
    match the content is not trusted and the item is redacted from scratch.

    Raises :class:`EvidencePackError` when ``item`` is not an ``EvidenceItem``.
    """
    if not isinstance(item, EvidenceItem):
        raise EvidencePackError("redact_item expects an EvidenceItem")
    wanted: frozenset = frozenset()
    if mask_personal_data:
        wanted = _default_mask_types() if pii_types is None else frozenset(
            _as_str(name, 64) for name in list(pii_types)[:200])
    if _report_matches(item):
        report = item.redaction
        if not mask_personal_data or report.personal_data != "off":
            return item, report
        counts = dict(report.counts)
        text, status, remaining = _mask_personal_data(item.content, wanted, counts)
        notes = [report.note] if report.note else []
        if status == "unavailable":
            notes.append(_PII_UNAVAILABLE_NOTE)
        report = replace(
            report, counts=dict(sorted(counts.items())), stored_chars=len(text),
            personal_data=status, personal_data_remaining=dict(sorted(remaining.items())),
            note="; ".join(notes), content_sha256=_text_digest(text),
        )
        return replace(item, content=text, redaction=report), report
    if _is_binary(item):
        report = RedactionReport(
            status="binary", manual_review=True, original_chars=len(item.content),
            stored_chars=len(item.content), note=MANUAL_REVIEW_NOTE,
        )
        return replace(item, redaction=report), report
    if not item.redact:
        report = RedactionReport(
            status="disabled", original_chars=len(item.content), stored_chars=len(item.content),
            note="stored without redaction at the caller's request",
        )
        return replace(item, redaction=report), report
    text, original, truncated = _item_text(item)
    text, counts = _redact_body(text)
    status = "off"
    remaining: dict = {}
    if mask_personal_data:
        text, status, remaining = _mask_personal_data(text, wanted, counts)
    notes = []
    if truncated:
        text = text.rstrip("\n") + (
            f"\n[TRUNCATED: the first {MAX_TEXT_CHARS} characters of {original} were kept]\n"
        )
        notes.append("truncated")
    if status == "unavailable":
        notes.append(_PII_UNAVAILABLE_NOTE)
    report = RedactionReport(
        status="redacted", counts=dict(sorted(counts.items())), truncated=truncated,
        original_chars=original, stored_chars=len(text), personal_data=status,
        personal_data_remaining=dict(sorted(remaining.items())), note="; ".join(notes),
        content_sha256=_text_digest(text),
    )
    return replace(item, content=text, redaction=report), report


# --------------------------------------------------------------------------- adding evidence

def _raw_message(value: Any) -> str | bytes:
    if value is None:
        return ""
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value
    raise EvidencePackError("request_raw and response_raw must be str or bytes")


def add_exchange(
    pack: EvidencePack,
    request_raw: Any,
    response_raw: Any,
    *,
    name: str,
    captured_at: str = "",
    description: str = "",
    source: str = "",
    combined: bool = False,
) -> tuple:
    """Store a request/response pair as redacted, readable text items.

    Adds ``<name>.request.txt`` and ``<name>.response.txt`` (kinds ``request``
    and ``response``), or one ``<name>.http.txt`` of kind ``http-exchange``
    with ``combined=True``. Redaction happens here, so the pack never holds the
    raw messages; personal-data masking follows ``pack.mask_personal_data``.
    Credential-shaped parts of ``name`` are replaced before it is used.
    An empty side is skipped. Returns the items that were added.

    Raises :class:`EvidencePackError` when both sides are empty, a side is not
    ``str``/``bytes``, or the pack is full.
    """
    if not isinstance(pack, EvidencePack):
        raise EvidencePackError("add_exchange expects an EvidencePack")
    request = _raw_message(request_raw)
    response = _raw_message(response_raw)
    if not request and not response:
        raise EvidencePackError("an exchange needs a request or a response")
    base = safe_entry_name(_redacted_name(name)[0], fallback="exchange")
    for suffix in (".request.txt", ".response.txt", ".http.txt", ".txt"):
        if base.lower().endswith(suffix):
            base = base[: -len(suffix)] or "exchange"
            break
    drafts = []
    if combined:
        parts = []
        for label, message in (("REQUEST", request), ("RESPONSE", response)):
            if message:
                body = message if isinstance(message, str) else message.decode("utf-8", "replace")
                parts.append(f"===== {label} =====\n{body.rstrip()}\n")
        drafts.append(("http-exchange", f"{base}.http.txt", "\n".join(parts)))
    else:
        if request:
            drafts.append(("request", f"{base}.request.txt", request))
        if response:
            drafts.append(("response", f"{base}.response.txt", response))
    if not isinstance(pack.items, list) or len(pack.items) + len(drafts) > MAX_ITEMS:
        raise EvidencePackError(f"a pack holds at most {MAX_ITEMS} items")
    added = []
    for kind, item_name, content in drafts:
        item = EvidenceItem(
            kind=kind, name=item_name, content=content, media_type="text/plain",
            captured_at=captured_at, description=description, source=source,
        )
        item, _report = redact_item(item, mask_personal_data=bool(pack.mask_personal_data))
        pack.items.append(item)
        added.append(item)
    return tuple(added)


def from_finding(finding: dict, scripts: dict | None = None) -> EvidencePack:
    """A pack from a finding of the active engine (``Finding.to_dict()`` or a saved scan).

    The recorded exchange (``detail["exchange"]``, already without session values) is redacted once more here and
    personal data is masked. ``scripts``: name -> text of generated reproduction scripts, stored as given because a
    masked script would not run. Raises :class:`EvidencePackError` when the finding holds no exchange.
    """
    from raven.active.evidence import check_exchange, raw_text
    detail = finding.get("detail") if isinstance(finding, dict) else None
    exchange = detail.get("exchange") if isinstance(detail, dict) else None
    try:
        check_exchange(exchange)
        steps = [("proof", exchange), *((f"{c['role']}-{n}", c) for n, c in enumerate(exchange["compare"], 1))]
        texts = [(name, step, *raw_text(step)) for name, step in steps]
    except (ValueError, KeyError, TypeError) as error:
        raise EvidencePackError(f"the finding holds no usable exchange: {error}") from None
    at = exchange["at"]
    pack = EvidencePack(finding_title=_line(finding.get("title"), _MAX_TITLE), created_at=_line(at, _MAX_TIMESTAMP), mask_personal_data=True)
    about = (f"{finding.get('title')}\n\nCheck: {finding.get('check_id')}\nSeverity: {finding.get('severity')}, confidence: "
             f"{finding.get('confidence')}\nEvidence: {finding.get('evidence')}\n")
    pack.add(redact_item(EvidenceItem(kind="note", name="finding.txt", content=about, media_type="text/plain", captured_at=at,
                                      description="What was found"), mask_personal_data=True)[0])
    for name, step, request, response in texts:
        add_exchange(pack, request, response, name=name, captured_at=at, source="RAVEN active engine",
                     description=f"{name}, sent as {step['who']}" + ("" if step["response"] else " (not sent during the scan)"))
    for name, text in (scripts or {}).items():
        pack.add(EvidenceItem(kind="file", name=name, content=text, media_type="text/plain", captured_at=at, redact=False,
                              description="Repeats the recorded requests; needs the session in an environment variable"))
    return pack


def from_report_input(report: ReportInput, *, created_at: str = "", captured_at: str = "") -> EvidencePack:
    """Start a pack from a :class:`raven.reportkit.templates.ReportInput`.

    Title, researcher handle and program name are copied; every evidence entry
    becomes a redacted exchange (and a note item when it has a note). Nothing is
    confirmed on the researcher's behalf. Raises ``TypeError`` for another type.
    """
    if not isinstance(report, ReportInput):
        raise TypeError("from_report_input expects a ReportInput")
    pack = EvidencePack(
        finding_title=_line(report.title, _MAX_TITLE),
        researcher_handle=_line(report.researcher_handle, _MAX_LINE),
        program_name=_line(report.program_name, _MAX_LINE),
        created_at=_line(created_at, _MAX_TIMESTAMP),
    )
    evidence = report.evidence if isinstance(report.evidence, (list, tuple)) else [report.evidence]
    for index, raw in enumerate(evidence[: MAX_ITEMS // 3], start=1):
        if raw is None or raw == "":
            continue
        entry = _ReportEvidence.from_any(raw)
        source = raw if isinstance(raw, dict) else {}
        request = source.get("request", entry.request)
        response = source.get("response", entry.response)
        request = request if isinstance(request, (str, bytes, bytearray)) else entry.request
        response = response if isinstance(response, (str, bytes, bytearray)) else entry.response
        label = _line(entry.label, _MAX_LINE)
        name = label or f"evidence-{index:02d}"
        if request or response:
            add_exchange(pack, request, response, name=name, captured_at=captured_at,
                         description=label)
        if entry.note:
            note = EvidenceItem(kind="note", name=f"{name}.note.md", content=entry.note,
                                media_type="text/markdown", captured_at=captured_at,
                                description=f"Note for {label}" if label else "")
            pack.add(redact_item(note, mask_personal_data=bool(pack.mask_personal_data))[0])
    return pack


# --------------------------------------------------------------------------- stored form

@dataclass(frozen=True)
class _Stored:
    """One item as it is written to the archive."""

    order: int
    item: EvidenceItem
    path: str
    data: bytes
    sha256: str
    media_type: str
    binary: bool
    report: RedactionReport
    renamed: bool
    name_redactions: int = 0


def _check_pack(pack: Any) -> list:
    if not isinstance(pack, EvidencePack):
        raise EvidencePackError("expected an EvidencePack")
    if not isinstance(pack.items, (list, tuple)):
        raise EvidencePackError("pack.items must be a list")
    if len(pack.items) > MAX_ITEMS:
        raise EvidencePackError(f"a pack holds at most {MAX_ITEMS} items")
    for item in pack.items:
        if not isinstance(item, EvidenceItem):
            raise EvidencePackError("items must be EvidenceItem objects")
        if not isinstance(item.content, (str, bytes)) or item.kind not in KINDS:
            raise EvidencePackError("an item was changed into an unusable state")
    return list(pack.items)


def _store_one(item: EvidenceItem, mask_personal_data: bool) -> tuple[bytes, RedactionReport, bool]:
    """``(stored bytes, report, binary)`` for one item."""
    item, report = redact_item(item, mask_personal_data=mask_personal_data)
    content = item.content
    data = content.encode("utf-8", "replace") if isinstance(content, str) else content
    return data, report, report.status == "binary"


def _stored_items(pack: EvidencePack) -> list:
    """Every item in its stored form; raises :class:`EvidencePackError` on a size limit."""
    stored = []
    seen = {MANIFEST_NAME.casefold(), README_NAME.casefold()}
    total = 0
    for order, item in enumerate(_check_pack(pack), start=1):
        data, report, binary = _store_one(item, bool(pack.mask_personal_data))
        if len(data) > MAX_ENTRY_BYTES:
            raise EvidencePackError(
                f"item {order} is larger than the per-item limit of {MAX_ENTRY_BYTES} bytes")
        total += len(data)
        if total > MAX_TOTAL_BYTES:
            raise EvidencePackError(f"the pack is larger than the limit of {MAX_TOTAL_BYTES} bytes")
        wanted = _entry_name(item, order, binary)
        name = _unique_name(wanted, seen)
        if not _entry_name_ok(_ITEM_DIR + name):
            # Never write a name the verifier would refuse; fall back to a numbered one.
            name = _unique_name(f"item-{order:03d}{_default_extension(item, binary)}", seen)
        media = _media_type(item.media_type) or ("application/octet-stream" if binary else "text/plain")
        given = _as_str(item.name, 1024)
        stored.append(_Stored(
            order=order, item=item, path=_ITEM_DIR + name, data=data,
            sha256=hashlib.sha256(data).hexdigest(), media_type=media, binary=binary,
            report=report, renamed=name != given,
            name_redactions=_redacted_name(item.name)[1],
        ))
    return stored


def _pack_hash(hashes: Iterable[str]) -> str:
    """SHA-256 over the item hashes in manifest order, each followed by a newline."""
    digest = hashlib.sha256()
    for value in hashes:
        digest.update(value.encode("ascii", "replace") + b"\n")
    return digest.hexdigest()


# --------------------------------------------------------------------------- manifest

def _manifest(pack: EvidencePack, stored: list) -> dict:
    tally: dict = {}
    by_kind: dict = {}
    redactions: dict = {}
    items = []
    for entry in stored:
        item = entry.item
        _bump(tally, "metadata", entry.name_redactions)
        by_kind[item.kind] = by_kind.get(item.kind, 0) + 1
        for kind, count in entry.report.counts.items():
            _bump(redactions, kind, count)
        items.append({
            "order": entry.order,
            "path": entry.path,
            "kind": item.kind,
            "sha256": entry.sha256,
            "size": len(entry.data),
            "media_type": entry.media_type,
            "captured_at": _meta(item.captured_at, _MAX_TIMESTAMP, tally),
            "description": _meta(item.description, _MAX_DESCRIPTION, tally),
            "source": _meta(item.source, _MAX_SOURCE, tally),
            "binary": entry.binary,
            "redacted": entry.report.applied,
            "redaction_status": entry.report.status,
            "redactions": dict(sorted(entry.report.counts.items())),
            "truncated": entry.report.truncated,
            "personal_data": entry.report.personal_data,
            "review": MANUAL_REVIEW_NOTE if entry.report.manual_review else "",
        })
    title = _meta(pack.finding_title, _MAX_TITLE, tally)
    handle = _meta(pack.researcher_handle, _MAX_LINE, tally)
    program = _meta(pack.program_name, _MAX_LINE, tally)
    statement = _meta(pack.attestation, _MAX_ATTESTATION, tally)
    created = _meta(pack.created_at, _MAX_TIMESTAMP, tally)
    return {
        "format": MANIFEST_FORMAT,
        "tool": {"name": TOOL_NAME, "version": _line(TOOL_VERSION, 40)},
        "title": title,
        "researcher_handle": handle,
        "program_name": program,
        "created_at": created,
        "attestation": {
            "statement": statement,
            "confirmed": pack.attestation_confirmed is True,
            "editable": True,
            "instruction": _ATTESTATION_INSTRUCTION,
        },
        "hash_algorithm": "sha256",
        "pack_sha256": _pack_hash(entry.sha256 for entry in stored),
        "pack_hash_method": (
            "SHA-256 of the items' lower-case hexadecimal SHA-256 digests in manifest "
            "order, each followed by one line feed"
        ),
        "counts": {
            "items": len(stored),
            "by_kind": dict(sorted(by_kind.items())),
            "bytes": sum(len(entry.data) for entry in stored),
            "redactions": dict(sorted(redactions.items())),
            "redactions_total": sum(redactions.values()),
            "metadata_redactions": tally.get("metadata", 0),
            "manual_review": sum(1 for entry in stored if entry.report.manual_review),
            "not_redacted": sum(1 for entry in stored if entry.report.status == "disabled"),
            "truncated": sum(1 for entry in stored if entry.report.truncated),
        },
        "items": items,
    }


def _build(pack: EvidencePack, include_readme: bool) -> tuple[dict, bytes, list]:
    stored = _stored_items(pack)
    manifest = _manifest(pack, stored)
    readme = b""
    if include_readme:
        readme = _render_readme(manifest).encode("utf-8", "replace")
        manifest["readme"] = {
            "path": README_NAME,
            "sha256": hashlib.sha256(readme).hexdigest(),
            "size": len(readme),
        }
    return manifest, readme, stored


def build_manifest(pack: EvidencePack, *, include_readme: bool = True) -> dict:
    """Manifest of the pack as a JSON-serialisable ``dict``.

    Per item: path in the bundle, SHA-256 and size of the stored bytes, media
    type, ``captured_at``, description, source and redaction counts by type.
    Pack level: title, counts, the pack hash (see ``pack_hash_method``), tool
    name and version, and the collection statement with its ``confirmed`` flag.
    Items that are not redacted yet are redacted for this call; the pack itself
    is not changed. Raises :class:`EvidencePackError` for an unusable pack.
    """
    return _build(pack, include_readme)[0]


def _manifest_bytes(manifest: dict) -> bytes:
    text = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
    return (text + "\n").encode("utf-8", "replace")


# --------------------------------------------------------------------------- Markdown

_MD_ESCAPE_RE = re.compile(r"([\\`*_{}\[\]()|~#!])")


def _md(text: Any, limit: int = 300) -> str:
    """One escaped table-safe line that cannot open a link, table cell, HTML or code."""
    line = _line(text, limit)
    line = line.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_ESCAPE_RE.sub(r"\\\1", line)


def _redaction_summary(counts: dict) -> str:
    return ", ".join(f"{_md(kind, 60)} x{int(count)}" for kind, count in sorted(counts.items()))


def _size_label(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KiB"
    return f"{size / (1024 * 1024):.1f} MiB"


def _index_table(manifest: dict) -> list:
    lines = [
        "| # | File | Kind | Captured at | Size | SHA-256 | Redactions | Description |",
        "|---|------|------|-------------|------|---------|------------|-------------|",
    ]
    for entry in manifest["items"]:
        description = _md(entry["description"], 300) or "(no description)"
        if entry["review"]:
            description += f" **({_md(entry['review'])})**"
        if entry["truncated"]:
            description += " (truncated)"
        if entry["redaction_status"] == "disabled":
            description += " (stored without redaction)"
        lines.append("| {order} | `{path}` | {kind} | {captured} | {size} | `{digest}` | {red} | {desc} |".format(
            order=entry["order"], path=entry["path"], kind=entry["kind"],
            captured=_md(entry["captured_at"], _MAX_TIMESTAMP) or "-",
            size=_size_label(entry["size"]), digest=entry["sha256"],
            red=_redaction_summary(entry["redactions"]) or "-", desc=description,
        ))
    return lines


def _statement_lines(manifest: dict) -> list:
    attestation = manifest["attestation"]
    state = "confirmed by the researcher" if attestation["confirmed"] else \
        "NOT YET CONFIRMED - confirm or edit before sending"
    return [f"> {_md(attestation['statement'], _MAX_ATTESTATION) or '(no statement)'}", "",
            f"Status: {state}."]


def _render_readme(manifest: dict) -> str:
    counts = manifest["counts"]
    lines = [
        f"# Evidence pack: {_md(manifest['title'], _MAX_TITLE) or '(untitled finding)'}",
        "",
        f"Prepared with {TOOL_NAME} {_md(manifest['tool']['version'], 40)}. This is an attachment "
        "for a report the researcher writes and sends by hand; nothing in it was submitted "
        "by the tool. Read every file before sending.",
        "",
        f"- Program: {_md(manifest['program_name']) or '-'}",
        f"- Researcher: {_md(manifest['researcher_handle']) or '-'}",
        f"- Created at: {_md(manifest['created_at'], _MAX_TIMESTAMP) or '-'}",
        f"- Items: {counts['items']} ({counts['bytes']} bytes)",
        f"- Redactions applied: {counts['redactions_total']}",
        f"- Pack hash: `{manifest['pack_sha256']}`",
        "",
        "## Collection statement",
        "",
    ]
    lines += _statement_lines(manifest)
    lines += [
        "",
        "## Contents and reproduction order",
        "",
        "The items are listed in the order in which they reproduce the finding. Follow "
        "them from the first to the last.",
        "",
    ]
    lines += _index_table(manifest) if manifest["items"] else ["(no items)"]
    lines += [
        "",
        "## How to verify",
        "",
        f"1. `{MANIFEST_NAME}` lists the SHA-256 and the size of every file under `{_ITEM_DIR}`.",
        "   Compute the digests (`sha256sum evidence/*`, `shasum -a 256 evidence/*` or",
        "   `Get-FileHash -Algorithm SHA256 evidence\\*`) and compare them with `items[].sha256`.",
        "2. The pack hash is the SHA-256 of those digests, lower-case hexadecimal, in manifest",
        "   order, each followed by one line feed. It must equal `pack_sha256`.",
        "3. With RAVEN: `raven.reportkit.evidence_pack.verify_zip(data)` performs both checks.",
        "",
        "The hashes show that the files are the ones listed. They are not a signature.",
        "",
        "## Redaction",
        "",
        f"- `{REDACTED}` and `...[redacted N chars]` replace credentials (headers, cookies,",
        "  tokens, keys, passwords). Cookie names and attributes are kept.",
        f"- `{PII_MASK}` replaces personal data when masking was requested.",
        "- Redaction is pattern based and does not replace reading the files.",
    ]
    review = [entry["path"] for entry in manifest["items"] if entry["review"]]
    if review:
        lines += ["", f"Items to {MANUAL_REVIEW_NOTE} (binary, not redacted automatically):", ""]
        lines += [f"- `{path}`" for path in review]
    plain = [entry["path"] for entry in manifest["items"] if entry["redaction_status"] == "disabled"]
    if plain:
        lines += ["", "Items stored without redaction at the researcher's request:", ""]
        lines += [f"- `{path}`" for path in plain]
    return "\n".join(lines) + "\n"


def render_index_markdown(pack: EvidencePack) -> str:
    """Evidence index table (Markdown) for pasting into the report body.

    Lists every item in reproduction order with its bundle path, kind, capture
    time, size, SHA-256, redaction counts and description, followed by the pack
    hash and the collection statement with its confirmation state. Untrusted
    text is escaped. Raises :class:`EvidencePackError` for an unusable pack.
    """
    manifest = _build(pack, False)[0]
    lines = ["### Evidence index", ""]
    lines += _index_table(manifest) if manifest["items"] else ["(no items)"]
    lines += ["", f"Pack hash (SHA-256 over the item hashes): `{manifest['pack_sha256']}`", ""]
    lines += _statement_lines(manifest)
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- zip

def build_zip(pack: EvidencePack, *, include_readme: bool = True, compress: bool = True) -> bytes:
    """Deterministic zip archive of the pack, as bytes.

    Contains ``manifest.json``, ``README.md`` (unless ``include_readme`` is
    false) and the items under ``evidence/``. Entries are written in sorted
    order with one fixed timestamp (from ``created_at``, else the zip epoch),
    fixed attributes and one compression setting, so the same pack yields the
    same bytes. ``compress=False`` stores the entries uncompressed.

    Raises :class:`EvidencePackError` for an unusable pack or a size limit.
    """
    manifest, readme, stored = _build(pack, include_readme)
    entries = [(MANIFEST_NAME, _manifest_bytes(manifest))]
    if include_readme:
        entries.append((README_NAME, readme))
    entries += [(entry.path, entry.data) for entry in stored]
    method = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    level = _COMPRESS_LEVEL if compress else None
    date_time = _zip_date_time(_line(pack.created_at, _MAX_TIMESTAMP))
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=method, allowZip64=False) as archive:
        for path, data in sorted(entries):
            info = zipfile.ZipInfo(path, date_time=date_time)
            info.create_system = 3              # same on every platform
            info.external_attr = 0o100644 << 16
            info.compress_type = method
            archive.writestr(info, data, compress_type=method, compresslevel=level)
    return buffer.getvalue()


_EOCD = struct.Struct("<4sHHHHIIH")
_EOCD_SIGNATURE = b"PK\x05\x06"
_ZIP64_LOCATOR_SIGNATURE = b"PK\x06\x07"
_ZIP64_LOCATOR_BYTES = 20
_HEX64_RE = re.compile(r"[0-9a-f]{64}")


def _entry_name_ok(name: str) -> bool:
    """True for the exact names this module writes: no traversal, drive, control or odd character."""
    if name in (MANIFEST_NAME, README_NAME):
        return True
    if not name.startswith(_ITEM_DIR):
        return False
    rest = name[len(_ITEM_DIR):]
    return bool(rest) and len(rest) <= MAX_NAME_BYTES and safe_entry_name(rest) == rest


def _problem(code: str, message: str, item: str = "", level: str = "error") -> Check:
    return Check(level=level, code=code, message=message, item=clip(item, 160))


class _LimitExceeded(Exception):
    """An entry or the archive grew past a size limit while it was being read."""


def _read_entry(archive: zipfile.ZipFile, info: zipfile.ZipInfo, budget: int, keep: bool) -> tuple:
    """``(sha256 hex, size, bytes or b"")`` for one entry, enforcing the limits while reading."""
    limit = min(info.file_size, MAX_ENTRY_BYTES, budget)
    digest = hashlib.sha256()
    size = 0
    kept = []
    with archive.open(info, "r") as handle:
        while True:
            chunk = handle.read(_READ_CHUNK)
            if not chunk:
                break
            size += len(chunk)
            if size > limit:
                raise _LimitExceeded()
            digest.update(chunk)
            if keep:
                kept.append(chunk)
    return digest.hexdigest(), size, b"".join(kept)


def verify_zip(data: Any) -> VerifyReport:
    """Re-read a pack and check every hash against its manifest.

    Nothing is extracted to disk. Before the archive is parsed the end record
    is checked: ZIP64 (also a ZIP64 locator in front of an ordinary end record,
    which would replace its counts) and multi-disk archives are refused, and the
    entry count and the central-directory size are capped. Before any entry is
    read the entry headers are checked: entry count, entry names (only the names
    :func:`build_zip` writes are accepted), duplicate names, compression method,
    encryption and the declared uncompressed sizes (per entry and in total).
    The same size limits are enforced again while each entry is read, so a
    header that understates a size cannot be used to expand more data. Hostile
    input never raises; every finding is a :class:`Check` in ``problems`` and
    ``ok`` is true only when there is none at level ``error``.
    """
    problems: list = []

    def failed(**fields: Any) -> VerifyReport:
        return VerifyReport(ok=False, problems=tuple(problems), **fields)

    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        problems.append(_problem("verify.not_bytes", "The pack must be passed as bytes."))
        return failed()
    if len(data) > MAX_ZIP_BYTES:
        problems.append(_problem("verify.too_large", f"The archive is larger than {MAX_ZIP_BYTES} bytes."))
        return failed()
    tail_start = max(0, len(data) - (65_535 + _EOCD.size))
    position = data.rfind(_EOCD_SIGNATURE, tail_start)
    if position < 0 or position + _EOCD.size > len(data):
        problems.append(_problem("verify.not_zip", "No zip end record was found."))
        return failed()
    _sig, disk, cd_disk, _on_disk, declared, cd_size, cd_offset, _comment = _EOCD.unpack_from(data, position)
    # zipfile lets a ZIP64 locator in front of the end record replace the entry count
    # and the central-directory size read above, whatever the end record itself says.
    locator = position - _ZIP64_LOCATOR_BYTES
    has_locator = locator >= 0 and data.startswith(_ZIP64_LOCATOR_SIGNATURE, locator)
    if has_locator or declared == 0xFFFF or cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF \
            or disk or cd_disk:
        problems.append(_problem("verify.unsupported", "ZIP64 and multi-disk archives are not accepted."))
        return failed()
    if declared > MAX_ENTRIES or cd_size > _MAX_CENTRAL_DIRECTORY_BYTES:
        problems.append(_problem(
            "verify.too_many_entries", f"The archive declares more than {MAX_ENTRIES} entries."))
        return failed(entries=declared)
    if cd_offset + cd_size > position:
        problems.append(_problem("verify.not_zip", "The central directory does not fit in the archive."))
        return failed()
    try:
        archive = zipfile.ZipFile(io.BytesIO(data), "r")
    except Exception:  # zipfile raises many different types on damaged archives
        problems.append(_problem("verify.not_zip", "The archive cannot be read as a zip file."))
        return failed()
    with archive:
        infos = archive.infolist()
        if len(infos) > MAX_ENTRIES:
            problems.append(_problem(
                "verify.too_many_entries", f"The archive holds more than {MAX_ENTRIES} entries."))
            return failed(entries=len(infos))
        # Header checks: nothing is decompressed until all of them pass.
        seen: set = set()
        declared_total = 0
        for info in infos:
            name = info.filename
            if not _entry_name_ok(name):
                problems.append(_problem("verify.bad_name", "An entry name is not one this tool writes.", name))
                continue
            if name.casefold() in seen:
                problems.append(_problem("verify.duplicate_name", "An entry name occurs twice.", name))
            seen.add(name.casefold())
            if info.flag_bits & 0x1:
                problems.append(_problem("verify.encrypted", "An entry is encrypted.", name))
            if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                problems.append(_problem("verify.compression", "An entry uses an unexpected compression method.", name))
            if info.file_size > MAX_ENTRY_BYTES:
                problems.append(_problem(
                    "verify.entry_too_large", f"An entry declares more than {MAX_ENTRY_BYTES} bytes.", name))
            declared_total += info.file_size
        if declared_total > MAX_TOTAL_BYTES + MAX_MANIFEST_BYTES * 2:
            problems.append(_problem(
                "verify.total_too_large", f"The entries declare more than {MAX_TOTAL_BYTES} bytes in total."))
        if problems:
            return failed(entries=len(infos))

        budget = MAX_TOTAL_BYTES + MAX_MANIFEST_BYTES * 2
        read: dict = {}
        manifest_bytes = b""
        total = 0
        for info in infos:
            name = info.filename
            keep = name == MANIFEST_NAME
            if keep and info.file_size > MAX_MANIFEST_BYTES:
                problems.append(_problem("verify.manifest_too_large", "The manifest is too large.", name))
                continue
            try:
                digest, size, kept = _read_entry(archive, info, budget - total, keep)
            except _LimitExceeded:
                problems.append(_problem("verify.size_limit", "An entry expands past the size limits.", name))
                return failed(entries=len(infos), total_bytes=total)
            except Exception:  # damaged data, wrong checksum, unsupported or encrypted entry
                problems.append(_problem("verify.unreadable", "An entry cannot be read (damaged data or checksum).", name))
                continue
            total += size
            read[name] = (digest, size)
            if keep:
                manifest_bytes = kept

    base = {"entries": len(infos), "total_bytes": total}
    if MANIFEST_NAME not in read:
        if not any(problem.item == MANIFEST_NAME for problem in problems):
            problems.append(_problem("verify.no_manifest", f"The archive has no {MANIFEST_NAME}."))
        return failed(**base)
    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except (ValueError, RecursionError):
        problems.append(_problem("verify.bad_manifest", "The manifest is not valid JSON.", MANIFEST_NAME))
        return failed(**base)
    items = manifest.get("items") if isinstance(manifest, dict) else None
    if not isinstance(items, list) or len(items) > MAX_ITEMS:
        problems.append(_problem("verify.bad_manifest", "The manifest has no usable item list.", MANIFEST_NAME))
        return failed(**base)
    tool = manifest.get("tool")
    base.update(
        format=_line(manifest.get("format"), 60),
        title=_meta(manifest.get("title"), _MAX_TITLE, {}),
        tool_version=_line(tool.get("version"), 40) if isinstance(tool, dict) else "",
        items_listed=len(items),
    )
    if manifest.get("format") != MANIFEST_FORMAT:
        problems.append(_problem("verify.format", "The manifest format is not the one this version writes.",
                                 MANIFEST_NAME, level="warning"))

    listed: set = set()
    hashes = []
    verified = 0
    for entry in items:
        path = entry.get("path") if isinstance(entry, dict) else None
        digest = entry.get("sha256") if isinstance(entry, dict) else None
        size = entry.get("size") if isinstance(entry, dict) else None
        if not isinstance(path, str) or not path.startswith(_ITEM_DIR) or not _entry_name_ok(path) \
                or not isinstance(digest, str) or not _HEX64_RE.fullmatch(digest) \
                or isinstance(size, bool) or not isinstance(size, int):
            problems.append(_problem("verify.bad_manifest_item", "A manifest item is malformed.",
                                     path if isinstance(path, str) else ""))
            continue
        if path in listed:
            problems.append(_problem("verify.duplicate_item", "A path is listed twice in the manifest.", path))
            continue
        listed.add(path)
        hashes.append(digest)
        if path not in read:
            problems.append(_problem("verify.missing_entry", "A listed item is missing from the archive.", path))
            continue
        actual_digest, actual_size = read[path]
        if actual_size != size:
            problems.append(_problem("verify.size_mismatch", "The size differs from the manifest.", path))
        elif actual_digest != digest:
            problems.append(_problem("verify.hash_mismatch", "The SHA-256 differs from the manifest.", path))
        else:
            verified += 1
    for name in sorted(read):
        if name.startswith(_ITEM_DIR) and name not in listed:
            problems.append(_problem("verify.unlisted_entry", "An entry is not listed in the manifest.", name))

    paths = [entry.get("path") for entry in items if isinstance(entry, dict)]
    recomputed = _pack_hash(read[path][0] for path in paths if isinstance(path, str) and path in read)
    if manifest.get("pack_sha256") != _pack_hash(hashes) or recomputed != manifest.get("pack_sha256"):
        problems.append(_problem("verify.pack_hash", "The pack hash does not match the item hashes.",
                                 MANIFEST_NAME))
    readme = manifest.get("readme")
    if isinstance(readme, dict):
        if README_NAME not in read:
            problems.append(_problem("verify.missing_entry", "The README listed in the manifest is missing.",
                                     README_NAME))
        elif read[README_NAME] != (readme.get("sha256"), readme.get("size")):
            problems.append(_problem("verify.hash_mismatch", "The README differs from the manifest.",
                                     README_NAME))
    elif README_NAME in read:
        problems.append(_problem("verify.unlisted_entry", "The README is not covered by the manifest.",
                                 README_NAME, level="warning"))
    ok = not any(problem.level == "error" for problem in problems)
    return VerifyReport(ok=ok, items_verified=verified, pack_sha256=recomputed,
                        problems=tuple(problems), **base)


# --------------------------------------------------------------------------- preflight

def _count_summary(counts: dict, labels: dict | None = None) -> str:
    parts = []
    for name, count in sorted(counts.items()):
        label = (labels or {}).get(name, name)
        parts.append(f"{clip(label, 60)} (x{int(count)})")
    return ", ".join(parts)


def _item_checks(entry: _Stored, out: list) -> None:
    item, report, path = entry.item, entry.report, entry.path

    def add(level: str, code: str, message: str) -> None:
        out.append(Check(level=level, code=code, message=message, item=path))

    if not _line(item.description, _MAX_DESCRIPTION):
        add("warning", "item.no_description", "The item has no description saying what it shows.")
    stamp = _line(item.captured_at, _MAX_TIMESTAMP)
    if not stamp:
        if item.kind in _EXCHANGE_KINDS:
            add("warning", "item.no_timestamp", "The exchange has no capture time.")
    elif _parse_iso(stamp) is None:
        add("warning", "item.bad_timestamp", "The capture time is not an ISO 8601 timestamp.")
    if not entry.data:
        add("warning", "item.empty", "The item is empty.")
    if len(entry.data) > LARGE_ITEM_BYTES:
        add("warning", "item.large", f"The item is very large ({_size_label(len(entry.data))}); "
            "attach only what proves the finding.")
    if entry.renamed:
        add("info", "item.renamed", "The item name was changed to a safe, unique entry name.")
    if report.truncated:
        add("warning", "item.truncated", f"Only the first {MAX_TEXT_CHARS} characters were kept.")
    if entry.binary:
        subject = "The screenshot" if item.kind == "screenshot" else "The binary item"
        add("warning", "item.manual_review",
            f"{subject} cannot be redacted automatically: {MANUAL_REVIEW_NOTE}.")
        return
    if report.status == "disabled":
        add("info", "item.not_redacted", "The item is stored without redaction at the caller's request.")
    if report.personal_data == "unavailable":
        add("warning", "pii.masking_unavailable",
            "Personal-data masking was requested but the scanner is not available.")

    # Second look at exactly what will be sent. Redaction can lengthen a text past
    # MAX_TEXT_CHARS; the part that is scanned then ends at a line or field boundary,
    # so a cut placeholder is not taken for a credential.
    decoded = entry.data[: MAX_TEXT_CHARS * 4 + 4].decode("utf-8", "replace")
    text = next(iter(_chunks(decoded, MAX_TEXT_CHARS)), "")
    if len(text) < len(decoded) or len(entry.data) > MAX_TEXT_CHARS * 4 + 4:
        add("warning", "item.partly_scanned",
            f"Only the first {len(text)} characters were scanned for remaining credentials.")
    text = _clean_text(text)
    _after, leftover = _redact_body(text)
    if leftover:
        summary = _count_summary(leftover)
        if report.status == "disabled":
            add("warning", "secrets.unredacted",
                f"Credential-shaped values observed in an item stored without redaction: {summary}.")
        else:
            add("error", "secrets.remaining",
                f"Credential-shaped values observed after redaction: {summary}. Review the file by hand.")
    personal = _pii_counts(text)
    if personal is None:
        return
    types = _pii_types()
    labels = {name: spec[1] for name, spec in types.items()}

    def of(*categories: str) -> dict:
        return {name: count for name, count in personal.items()
                if types.get(name, ("contact", ""))[0] in categories}

    secrets = of("credentials")
    people = of("contact", "identity", "financial")
    places = of("location")
    if secrets and not leftover:
        level = "warning" if report.status == "disabled" else "error"
        add(level, "secrets.remaining_labelled",
            f"Credential fields observed by the personal-data scan: {_count_summary(secrets, labels)}.")
    if people:
        add("warning", "pii.indicators",
            f"Personal-data indicators observed: {_count_summary(people, labels)}. Keep only data of "
            "your own test accounts; mask or remove other people's data.")
    if places:
        add("info", "pii.location_indicators",
            f"Location indicators observed: {_count_summary(places, labels)}. They are often part of "
            "the finding; mask them when they belong to other people.")


def preflight(pack: EvidencePack) -> list:
    """What to look at before the pack is attached, most important first.

    Checks the stored form of every item (after redaction): credential-shaped
    values that are still present, personal-data indicators, missing
    descriptions, exchanges without a capture time, screenshots and other
    binary items that need manual review, very large, empty, truncated or
    renamed items, and at pack level the title, the creation time and the
    unconfirmed collection statement. Each :class:`Check` is a review priority,
    not a verdict; messages name types and counts, never values. An unusable
    pack yields a single ``error`` check instead of an exception.
    """
    out: list = []
    try:
        stored = _stored_items(pack)
    except EvidencePackError as error:
        return [Check(level="error", code="pack.unusable", message=str(error))]
    if not stored:
        out.append(Check("error", "pack.empty", "The pack has no items."))
    if not _line(pack.finding_title, _MAX_TITLE):
        out.append(Check("warning", "pack.no_title", "The pack has no finding title."))
    created = _line(pack.created_at, _MAX_TIMESTAMP)
    if not created:
        out.append(Check("info", "pack.no_created_at",
                         "No creation time was supplied; archive entries carry the zip epoch."))
    elif _parse_iso(created) is None:
        out.append(Check("warning", "pack.bad_created_at", "The creation time is not an ISO 8601 timestamp."))
    if not _line(pack.attestation, _MAX_ATTESTATION):
        out.append(Check("error", "pack.no_statement", "The collection statement is empty."))
    elif pack.attestation_confirmed is not True:
        out.append(Check("warning", "pack.statement_unconfirmed",
                         "The collection statement is not confirmed. Read it, edit it if needed and "
                         "confirm it only if it is true."))
    if _pii is None:
        out.append(Check("info", "pii.scan_unavailable",
                         "The personal-data scanner is not available; check the text by hand."))
    for entry in stored:
        _item_checks(entry, out)
    metadata = _manifest(pack, stored)["counts"]["metadata_redactions"]
    if metadata:
        out.append(Check("warning", "pack.metadata_redacted",
                         f"Credential-shaped values were redacted in names, titles or "
                         f"descriptions (x{metadata})."))
    digests: dict = {}
    for entry in stored:
        digests.setdefault(entry.sha256, []).append(entry.path)
    for paths in digests.values():
        if len(paths) > 1:
            out.append(Check("info", "item.duplicate_content",
                             f"{len(paths)} items have identical content.", paths[0]))
    order = {entry.path: entry.order for entry in stored}
    out.sort(key=lambda check: (_LEVEL_RANK[check.level], order.get(check.item, 0), check.code))
    return out
