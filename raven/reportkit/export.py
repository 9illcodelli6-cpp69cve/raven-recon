"""Export of analyzer signals and candidate findings to standard formats.

Purpose
    Turn a list of :class:`raven.analyzers.base.Signal` objects and/or candidate
    finding dicts into text a researcher can open elsewhere: SARIF 2.1.0, CSV,
    JSON, JSON Lines, Markdown, one static HTML page, JUnit XML and the
    DefectDojo "Generic Findings Import" JSON. Every function returns a string
    (or a plain ``dict`` for SARIF and DefectDojo). Nothing here writes a file,
    opens a socket or submits anything; saving and sending stay with the caller.

    ``raven.export.export_report`` writes the workspace inventory (assets, URLs,
    changes) to disk and ``raven.reporting.ReportGenerator`` renders one finding
    with its evidence rows. This module is the third piece: many signals and
    candidates at once, in interchange formats, as in-memory strings.

Review wording
    A signal is a review priority, not a verdict. Items are ``candidate`` unless
    a finding dict says otherwise, and the exporters keep that visible: SARIF
    uses ``kind: "review"``, JUnit reports ``skipped`` instead of a failure,
    DefectDojo gets ``verified: false`` and a note in the description.

Redaction
    Every free-text field goes through :func:`redact_text` before it is placed in
    an :class:`ExportItem`: sensitive header values (Authorization, Cookie, API
    key headers), Bearer/Basic credentials, JWT-shaped strings, PEM private-key
    blocks, well-known token prefixes, passwords in URL userinfo and
    ``name=value`` pairs whose name looks secret. Header mappings inside evidence
    rows go through :class:`raven.reporting.Redactor`. The number of
    replacements is carried on each item and summed in :class:`ExportResult`.

Limits (read before relying on an export)
    * Redaction is pattern based. It cannot recognise a secret that has no
      recognisable shape or name (for example a random string in prose). Read an
      export before it leaves the machine.
    * Redaction errs on the side of hiding: ``Cookie: header is missing`` in
      prose loses the words after the colon, and ``token=...`` values are masked
      even when they are harmless.
    * :class:`ExportItem` objects passed back in are trusted as already
      normalised and redacted. Build them only through :func:`normalise_items`.
    * SARIF 2.1.0 (section 3.27.10) requires ``level`` to be ``"none"`` when
      ``kind`` is not ``"fail"``. Candidate results therefore carry ``"none"`` and
      keep the severity-mapped level in ``properties.priorityLevel`` and in the
      rule's ``defaultConfiguration.level``. ``strict_levels=False`` puts the
      mapped level on the result itself for consumers that ignore ``kind``.
    * The output is checked for shape by the tests of this module, not against
      the official SARIF JSON schema or a running DefectDojo instance. The
      DefectDojo field names were written from the documented Generic Findings
      Import format; ``extended=False`` limits the output to the core fields if
      an installation rejects one of the others.
    * Markdown escaping stops untrusted text from opening links, headings,
      tables, HTML or code fences. A bare URL in prose may still be auto-linked
      by a renderer (showing its own address), and ``@name`` / ``#123`` may still
      be turned into mentions or references by a hosting platform.
    * Inputs are bounded: at most ``MAX_ITEMS`` items and a fixed number of
      characters per field; longer text is cut and marked with an ellipsis.
    * No CVSS score is calculated here (see ``raven.reportkit.cvss``) and no
      severity is inferred; missing values stay empty.
"""
from __future__ import annotations

import csv
import hashlib
import html
import io
import itertools
import json
import math
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import quote, urlsplit

from raven.analyzers.base import SEVERITIES, Signal, bound, redact
from raven.reporting import Redactor

__all__ = [
    "CSV_COLUMNS",
    "DEFAULT_CSV_COLUMNS",
    "FORMATS",
    "MAX_ITEMS",
    "REVIEW_NOTICE",
    "SARIF_SCHEMA_URI",
    "SARIF_VERSION",
    "SEVERITY_ORDER",
    "STATUSES",
    "ExportError",
    "ExportFormat",
    "ExportItem",
    "ExportResult",
    "csv_safe_cell",
    "export",
    "normalise_items",
    "redact_text",
    "safe_filename",
    "to_csv",
    "to_defectdojo_generic",
    "to_html",
    "to_json",
    "to_jsonl",
    "to_junit_xml",
    "to_markdown",
    "to_sarif",
]

# --------------------------------------------------------------------------- constants

SEVERITY_ORDER = tuple(SEVERITIES) + ("critical",)
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITY_ORDER)}
_SEVERITY_ALIASES = {
    "informational": "info", "information": "info", "none": "info", "unknown": "info",
    "moderate": "medium", "med": "medium", "crit": "critical",
}

STATUSES = ("candidate", "confirmed", "dismissed")
_CONFIRMED_WORDS = frozenset({
    "confirmed", "verified", "valid", "triaged", "accepted", "resolved", "true_positive", "truepositive",
})
_DISMISSED_WORDS = frozenset({
    "dismissed", "false_positive", "falsepositive", "invalid", "rejected", "not_applicable",
    "notapplicable", "wontfix", "out_of_scope",
})

REVIEW_NOTICE = (
    "Signals are review priorities, not verified vulnerabilities. "
    "Items marked candidate need manual verification before they are reported."
)

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}
_FINGERPRINT_KEY = "ravenFingerprint/v1"

MAX_ITEMS = 200_000
_MAX_TITLE = 300
_MAX_URL = 2048
_MAX_LOCATION = 300
_MAX_RULE_ID = 120
_MAX_TEXT = 20_000
_MAX_EVIDENCE = 20_000
_MAX_REFERENCES = 20
_MAX_CWES = 10
_MAX_KEYS = 256
_MAX_EVIDENCE_ROWS = 50
_MAX_DEPTH = 6
_MAX_SECRET = 4096

_MARK = "[REDACTED]"
_URL_MARK = "REDACTED"
_HEADER_REDACTOR = Redactor()


class ExportError(ValueError):
    """Unusable input or option: wrong item type, unknown format, column or dialect."""


# --------------------------------------------------------------------------- text hygiene

_LINE_SEPS_RE = re.compile("[\u000b\u000c\u0085\u2028\u2029]")
# C0/C1 controls (tab and newline stay), bidi overrides and Unicode noncharacters.
_BAD_CHARS_RE = re.compile(
    "[\u0000-\u0008\u000e-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069\ufdd0-\ufdef\ufffe\uffff]"
)
_SURROGATE_RE = re.compile("[\ud800-\udfff]")
_XML_ILLEGAL_RE = re.compile("[^\u0009\u000a\u000d\u0020-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")


def _as_text(value: Any, limit: int) -> str:
    """Bounded ``str`` for any value; containers become sorted JSON."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, (bytes, bytearray)):
        return bound(value, limit)
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (Mapping, list, tuple, set, frozenset)):
        plain = _plain(value, _Tally(), 0, redact_values=False)
        return json.dumps(plain, ensure_ascii=False, sort_keys=True)[:limit]
    try:
        return bound(value, limit)
    except Exception:  # hostile __str__ or an int too large to print
        return ""


def _clean(value: Any, limit: int, *, single_line: bool = False) -> str:
    """Printable text without control, bidi-override or lone-surrogate characters."""
    text = _as_text(value, limit)
    if not (text.isascii() and text.isprintable()):
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        text = _LINE_SEPS_RE.sub("\n", text)
        text = _BAD_CHARS_RE.sub("", text)
        text = _SURROGATE_RE.sub("\ufffd", text)
    if single_line:
        return " ".join(text.split())
    return text.strip("\n").rstrip()


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: max(limit - 1, 0)].rstrip() + "\u2026"


# --------------------------------------------------------------------------- redaction

class _Tally:
    """Counts replacements made while one item is normalised."""

    __slots__ = ("count",)

    def __init__(self) -> None:
        self.count = 0


_MASKED_RE = re.compile(r"(?:\*{1,8}|REDACTED|\[REDACTED[^\]]{0,24}\]|.{0,8}\u2026\[redacted(?: \d{1,9} chars\])?)\Z")

_PEM_BEGIN_RE = re.compile("-----BEGIN" + r" [A-Z0-9 ]{0,40}PRIVATE KEY-----")
_PEM_END_RE = re.compile("-----END" + r" [A-Z0-9 ]{0,40}PRIVATE KEY-----")

_HEADER_NAMES = (
    "proxy-authorization", "authorization", "set-cookie", "cookie", "x-api-key", "x-auth-token",
    "x-csrf-token", "x-xsrf-token", "x-access-token", "x-amz-security-token",
)
_HEADER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9_-])(" + "|".join(re.escape(name) for name in _HEADER_NAMES)
    + r")(\\?[\"']?[ \t]{0,4}:[ \t]{0,4})"
)
_NEXT_HEADER_RE = re.compile(r"[ \t][A-Za-z][A-Za-z0-9-]{1,40}:[ \t]")
_AUTH_SCHEMES = frozenset({"bearer", "basic", "digest", "negotiate", "ntlm", "token"})
_SCHEME_RE = re.compile(r"(?i)(?:bearer|basic|digest|negotiate|ntlm|token)[ \t]{1,4}")

_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,8192}\.[A-Za-z0-9_-]{2,65536}\.[A-Za-z0-9_-]{0,2048}"
)
_BEARER_RE = re.compile(r"(?i)(?<![A-Za-z0-9_-])(bearer|basic)([ \t]{1,4})([A-Za-z0-9._~+/=-]{8,8192})")

# Assembled from pieces: the source never contains a contiguous credential shape.
_PREFIX_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + "sk" + r"_(?:live|test)_[0-9A-Za-z]{10,256}"
    + "|" + "rk" + r"_(?:live|test)_[0-9A-Za-z]{10,256}"
    + "|" + "A" + r"(?:KIA|SIA)[0-9A-Z]{16}"
    + "|" + "gh" + r"[pousr]_[0-9A-Za-z]{20,255}"
    + "|" + "github" + r"_pat_[0-9A-Za-z_]{20,255}"
    + "|" + "xox" + r"[abprs]-[0-9A-Za-z-]{10,255}"
    + "|" + "AI" + r"za[0-9A-Za-z_-]{30,64}"
    + "|" + "glpat" + r"-[0-9A-Za-z_-]{20,64}"
    + r")"
)
_USERINFO_RE = re.compile(r"(?i)([a-z][a-z0-9+.-]{1,15}://[^\s/?#@:]{0,256}:)([^\s/?#@]{1,1024})(@)")

_KV_RE = re.compile(r"(?<![A-Za-z0-9_.\-])([A-Za-z_][A-Za-z0-9_.\-]{0,63})(\\?[\"']?[ \t]{0,3}[=:][ \t]{0,3})")
_UNQUOTED_RE = re.compile(r"[^\s&\"'<>\\]{0,4096}")
_NEXT_TOKEN_RE = re.compile(r"[ \t]{1,4}([^\s&\"'<>\\]{1,4096})")
_TRIVIAL_VALUES = frozenset({"true", "false", "null", "none", "undefined", "nil", "yes", "no", "0", "1"})

_NAME_CONTAINS = ("password", "passwd", "passphrase", "secret", "apikey", "privatekey")
_NAME_SUFFIXES = (
    "token", "accesskey", "secretkey", "signingkey", "credential", "credentials", "signature",
    "sessionid", "sessid", "jwt", "authorization",
)
_NAME_EXACT = frozenset({"pwd", "pass", "auth", "session", "sid", "otp", "csrf", "xsrf", "sig"})


@lru_cache(maxsize=4096)
def _is_sensitive_name(name: str) -> bool:
    low = name.lower().replace("-", "_").replace(".", "_").strip("_")
    squashed = low.replace("_", "")
    if not squashed:
        return False
    if squashed.endswith(_NAME_SUFFIXES) or any(word in squashed for word in _NAME_CONTAINS):
        return True
    return low.rsplit("_", 1)[-1] in _NAME_EXACT


def _looks_opaque(value: str, *, long_enough: int = 20) -> bool:
    """True for token-like text, false for an ordinary word such as ``authentication``."""
    if len(value) < 8:
        return False
    if len(value) >= long_enough:
        return True
    return any(c.isdigit() or c in "+/=" for c in value) or any(c.isupper() for c in value[1:])


def _quoted_span(text: str, start: int) -> tuple[int, int] | None:
    """Span of a quoted value starting at ``start`` (``"x"`` or ``\\"x\\"``), if any."""
    size = len(text)
    i = start
    if i + 1 < size and text[i] == "\\" and text[i + 1] in "\"'":
        i += 1
    if i >= size or text[i] not in "\"'":
        return None
    begin = i + 1
    limit = min(size, begin + _MAX_SECRET)
    end = text.find(text[i], begin, limit)
    newline = text.find("\n", begin, limit)
    if end == -1 or (newline != -1 and newline < end):
        return None
    if end > begin and text[end - 1] == "\\":
        end -= 1
    return begin, end


def _mask_pem(text: str, mask: Callable[..., str]) -> str:
    out: list[str] = []
    pos = 0
    while True:
        begin = _PEM_BEGIN_RE.search(text, pos)
        if not begin:
            break
        end = _PEM_END_RE.search(text, begin.end())
        stop = end.end() if end else len(text)
        out.append(text[pos:begin.start()])
        out.append(mask(text[begin.start():stop]))
        pos = stop
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _mask_headers(text: str, mask: Callable[..., str]) -> str:
    out: list[str] = []
    pos = 0
    size = len(text)
    for match in _HEADER_RE.finditer(text):
        if match.start() < pos:
            continue
        span = _quoted_span(text, match.end())
        if span:
            begin, end = span
        else:
            begin = match.end()
            cap = min(size, begin + 8192)
            line_end = text.find("\n", begin, cap)
            line_end = cap if line_end == -1 else line_end
            # Single-line evidence carries several headers on one line.
            following = _NEXT_HEADER_RE.search(text, begin, line_end)
            end = following.start() if following else line_end
        while end > begin and text[end - 1] in " \t":
            end -= 1
        if match.group(1).lower().endswith("authorization"):
            scheme = _SCHEME_RE.match(text, begin, end)
            if scheme:
                begin = scheme.end()
        value = text[begin:end]
        if not value or _MASKED_RE.match(value):
            continue
        out.append(text[pos:begin])
        out.append(mask(value, marker=True))
        pos = end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _mask_pairs(text: str, mask: Callable[..., str]) -> str:
    out: list[str] = []
    pos = 0
    for match in _KV_RE.finditer(text):
        if match.start() < pos or not _is_sensitive_name(match.group(1)):
            continue
        span = _quoted_span(text, match.end())
        quoted = span is not None
        if span:
            begin, end = span
            scheme = _SCHEME_RE.match(text, begin, end)
            if scheme:
                begin = scheme.end()
        else:
            begin = match.end()
            if text.startswith(("\\\"", "\\'"), begin):
                begin += 1
            if text.startswith(("\"", "'"), begin):
                begin += 1  # opening quote without a closing one on the line
                quoted = True
            end = _UNQUOTED_RE.match(text, begin).end()
            if _MASKED_RE.match(text, begin, end):
                continue
            while end > begin and text[end - 1] in ",;.)]}":
                end -= 1
        value = text[begin:end]
        low = value.lower()
        if low in _AUTH_SCHEMES and span is None:
            token = _NEXT_TOKEN_RE.match(text, end)
            if not token:
                continue
            begin, end = token.start(1), token.end(1)
            value = text[begin:end]
        elif not value or low in _TRIVIAL_VALUES:
            continue
        elif ":" in match.group(2) and not quoted and not _looks_opaque(value, long_enough=16):
            # "token: missing" in prose is a sentence, not a credential.
            continue
        if _MASKED_RE.match(value):
            continue
        out.append(text[pos:begin])
        out.append(mask(value))
        pos = end
    if not out:
        return text
    out.append(text[pos:])
    return "".join(out)


def _redact(text: str, tally: _Tally, *, url: bool = False) -> str:
    """Apply every redaction pass to bounded text and add the replacements to ``tally``."""
    if len(text) < 4:
        return text

    def mask(value: str, keep: int = 0, marker: bool = False) -> str:
        tally.count += 1
        if url:
            return _URL_MARK
        if marker:
            return _MARK
        return redact(value, keep) or _MARK

    low = text.lower()
    if "-----begin" in low:
        text = _mask_pem(text, mask)
    has_colon = ":" in text
    if has_colon and ("cookie" in low or "authorization" in low or "x-a" in low or "-token" in low):
        text = _mask_headers(text, mask)
    if "eyJ" in text:
        text = _JWT_RE.sub(lambda m: mask(m.group(0), 4), text)
    if "bearer" in low or "basic" in low:
        def credential(match: re.Match) -> str:
            token = match.group(3)
            basic = match.group(1).lower() == "basic"
            if token == _URL_MARK or not _looks_opaque(token, long_enough=10_000 if basic else 20):
                return match.group(0)
            return match.group(1) + match.group(2) + mask(token, marker=True)
        text = _BEARER_RE.sub(credential, text)
    if _PREFIX_TOKEN_RE.search(text):
        text = _PREFIX_TOKEN_RE.sub(lambda m: mask(m.group(0), 4), text)
    if "@" in text and "://" in text:
        text = _USERINFO_RE.sub(
            lambda m: m.group(0) if _MASKED_RE.match(m.group(2)) else m.group(1) + mask(m.group(2)) + m.group(3),
            text,
        )
    if has_colon or "=" in text:
        text = _mask_pairs(text, mask)
    return text


def redact_text(text: Any, *, url: bool = False) -> tuple[str, int]:
    """Redact credential-shaped content in free text.

    Returns ``(redacted_text, replacements)``. With ``url=True`` the replacement
    is the bare word ``REDACTED`` so the result is still usable as a URL.
    The input is cut to 2,000,000 characters before any pattern runs.
    """
    tally = _Tally()
    return _redact(_clean(text, 2_000_000), tally, url=url), tally.count


def _field(value: Any, limit: int, tally: _Tally, *, single_line: bool = False, url: bool = False) -> str:
    # Redact on twice the limit so a secret straddling the cut is still recognised.
    text = _redact(_clean(value, limit * 2, single_line=single_line), tally, url=url)
    return _cut(text, limit)


def _plain(value: Any, tally: _Tally, depth: int, *, redact_values: bool = True) -> Any:
    """JSON-safe, bounded, key-sorted copy; secret-named keys and strings are masked."""
    if depth > _MAX_DEPTH:
        return "\u2026"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value if -(2 ** 63) <= value < 2 ** 63 else "(large integer)"
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, Mapping):
        pairs = sorted(
            ((_clean(key, 120, single_line=True), item) for key, item in itertools.islice(value.items(), _MAX_KEYS)),
            key=lambda pair: pair[0],
        )
        out: dict[str, Any] = {}
        for key, item in pairs:
            scalar = isinstance(item, (str, bytes, bytearray, int, float)) and not isinstance(item, bool)
            if redact_values and scalar and item != "" and _is_sensitive_name(key[:64]):
                text = _clean(item, _MAX_SECRET, single_line=True)
                if text and not _MASKED_RE.match(text):
                    tally.count += 1
                    text = redact(text, 0) or _MARK
                out[key] = text
            else:
                out[key] = _plain(item, tally, depth + 1, redact_values=redact_values)
        return out
    if isinstance(value, (list, tuple)):
        return [_plain(item, tally, depth + 1, redact_values=redact_values)
                for item in itertools.islice(value, _MAX_KEYS)]
    if isinstance(value, (set, frozenset)):
        texts = sorted(_clean(item, 2000, single_line=True) for item in itertools.islice(value, _MAX_KEYS))
        return [_redact(text, tally) if redact_values else text for text in texts]
    text = _clean(value, 2000)
    return _redact(text, tally) if redact_values else text


_EVIDENCE_KEY_ORDER = (
    "kind", "summary", "request_method", "method", "request_url", "url", "request_headers", "headers",
    "request", "response_status", "status", "response_headers", "response", "body",
)


def _evidence_row(row: Mapping, tally: _Tally) -> str:
    pairs = [(_clean(key, 80, single_line=True), item) for key, item in itertools.islice(row.items(), _MAX_KEYS)]
    order = {name: index for index, name in enumerate(_EVIDENCE_KEY_ORDER)}
    pairs.sort(key=lambda pair: (order.get(pair[0], len(order)), pair[0]))
    lines: list[str] = []
    for key, item in pairs:
        if item is None or item == "" or item == {} or item == []:
            continue
        if key.lower().endswith("headers"):
            headers = item
            if isinstance(headers, str):
                try:
                    headers = json.loads(headers[:_MAX_EVIDENCE])
                except (ValueError, RecursionError):
                    headers = None
            if isinstance(headers, Mapping):
                safe = {
                    _clean(name, 120, single_line=True): _clean(value, _MAX_SECRET, single_line=True)
                    for name, value in itertools.islice(headers.items(), _MAX_KEYS)
                }
                redacted = _HEADER_REDACTOR.redact_headers(safe)
                tally.count += sum(1 for name in safe if redacted[name] != safe[name])
                lines.append(f"{key}:")
                lines.extend(f"  {name}: {value}" for name, value in sorted(redacted.items()))
                continue
        scalar = isinstance(item, (str, bytes, bytearray, int, float)) and not isinstance(item, bool)
        if scalar and _is_sensitive_name(key[:64]):
            tally.count += 1
            lines.append(f"{key}: {redact(_clean(item, _MAX_SECRET, single_line=True), 0) or _MARK}")
            continue
        if isinstance(item, (Mapping, list, tuple, set, frozenset)):
            item = json.dumps(_plain(item, tally, 1), ensure_ascii=False, sort_keys=True)
        lines.append(f"{key}: {_as_text(item, _MAX_EVIDENCE)}")
    return "\n".join(lines)


def _evidence_text(value: Any, tally: _Tally) -> str:
    """Evidence as text: a string, one evidence-row mapping, or a list of either."""
    if isinstance(value, Mapping):
        raw = _evidence_row(value, tally)
    elif isinstance(value, (list, tuple)):
        parts = []
        for row in itertools.islice(value, _MAX_EVIDENCE_ROWS):
            parts.append(_evidence_row(row, tally) if isinstance(row, Mapping) else _as_text(row, _MAX_EVIDENCE))
        raw = "\n\n".join(part for part in parts if part)
    else:
        raw = value
    return _field(raw, _MAX_EVIDENCE, tally)


# --------------------------------------------------------------------------- items

@dataclass(frozen=True)
class ExportItem:
    """One normalised, redacted row shared by every exporter."""

    id: str                         # stable fingerprint of rule, asset, location and title
    rule_id: str                    # signal kind, or a derived id for a finding
    title: str
    severity: str = "info"          # info | low | medium | high | critical
    status: str = "candidate"       # candidate | confirmed | dismissed
    confidence: float | None = None
    url: str = ""                   # asset the item is about
    location: str = ""              # header name, JSON path, "line:col" ...
    description: str = ""
    evidence: str = ""
    mitigation: str = ""
    cwe: tuple = ()                 # CWE numbers as integers
    cvss_score: float | None = None
    cvss_vector: str = ""
    references: tuple = ()
    source: str = "finding"         # "signal" or "finding"
    analyzer: str = ""
    ref: str = ""                   # the caller's own id for a finding, if any
    detail: dict = field(default_factory=dict)
    redactions: int = 0

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK.get(self.severity, 0)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ref": self.ref,
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "status": self.status,
            "confidence": self.confidence,
            "url": self.url,
            "location": self.location,
            "description": self.description,
            "evidence": self.evidence,
            "mitigation": self.mitigation,
            "cwe": list(self.cwe),
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "references": list(self.references),
            "source": self.source,
            "analyzer": self.analyzer,
            "detail": dict(self.detail),
            "redactions": self.redactions,
        }


_WEB_URL_RE = re.compile(r"(?i)(?:https?|wss?)://[^\s/?#]")
_RULE_ID_BAD_RE = re.compile(r"[^A-Za-z0-9._/\-]{1,512}")
_SLUG_BAD_RE = re.compile(r"[^a-z0-9]{1,512}")
_CWE_TEXT_RE = re.compile(r"(?i)(?:CWE[-_: ]{0,2})?(\d{1,5})(?!\d)")
_CVSS_VECTOR_RE = re.compile(
    r"(?:CVSS:\d\.\d/)?[A-Za-z]{1,4}:[A-Za-z0-9.]{1,6}(?:/[A-Za-z]{1,4}:[A-Za-z0-9.]{1,6}){2,40}\Z"
)
_REFERENCE_SPLIT_RE = re.compile(r"[\s,]{1,64}")


def _is_web_url(text: str) -> bool:
    return bool(_WEB_URL_RE.match(text))


def _first(data: Mapping, *keys: str) -> Any:
    for key in keys:
        value = data.get(key)
        if value is not None and value != "":
            return value
    return None


def _severity(value: Any) -> str:
    word = _clean(value, 40, single_line=True).lower()
    word = _SEVERITY_ALIASES.get(word, word)
    return word if word in _SEVERITY_RANK else "info"


def _status(value: Any) -> str:
    word = _clean(value, 40, single_line=True).lower().replace("-", "_").replace(" ", "_")
    if word in _CONFIRMED_WORDS:
        return "confirmed"
    if word in _DISMISSED_WORDS:
        return "dismissed"
    return "candidate"


def _confidence(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        return None
    return round(number, 3)


def _cwes(value: Any) -> tuple:
    values = value if isinstance(value, (list, tuple, set, frozenset)) else [value]
    found: list[int] = []
    for entry in itertools.islice(values, 64):
        if isinstance(entry, bool) or entry is None:
            continue
        if isinstance(entry, int):
            numbers = [entry] if 0 < entry < 100_000 else []
        else:
            numbers = [int(n) for n in _CWE_TEXT_RE.findall(_clean(entry, 200, single_line=True))]
        for number in numbers:
            if 0 < number < 100_000 and number not in found:
                found.append(number)
    return tuple(found[:_MAX_CWES])


def _score(value: Any) -> float | None:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, str):
        try:
            value = float(value.strip()[:16])
        except ValueError:
            return None
    if not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    if not math.isfinite(number) or not 0.0 <= number <= 10.0:
        return None
    return round(number, 1)


def _cvss(data: Mapping) -> tuple[float | None, str]:
    raw = data.get("cvss")
    score_value: Any = _first(data, "cvss_score", "cvss_base_score")
    vector_value: Any = _first(data, "cvss_vector", "cvssv3", "vector")
    if isinstance(raw, Mapping):
        score_value = score_value if score_value is not None else _first(raw, "score", "base_score")
        vector_value = vector_value if vector_value is not None else _first(raw, "vector", "vector_string")
    elif isinstance(raw, str) and ":" in raw:
        vector_value = vector_value if vector_value is not None else raw
    elif raw is not None and score_value is None:
        score_value = raw
    vector = _clean(vector_value, 400, single_line=True)
    if not _CVSS_VECTOR_RE.match(vector):
        vector = ""
    return _score(score_value), vector


def _references(value: Any, tally: _Tally) -> tuple:
    if value is None:
        return ()
    if isinstance(value, (str, bytes, bytearray)):
        entries: Iterable = _REFERENCE_SPLIT_RE.split(_clean(value, _MAX_URL * 4))
    elif isinstance(value, (list, tuple, set, frozenset)):
        entries = sorted(value, key=str) if isinstance(value, (set, frozenset)) else value
    else:
        entries = [value]
    out: list[str] = []
    for entry in itertools.islice(entries, _MAX_REFERENCES * 4):
        text = _field(entry, _MAX_URL, tally, single_line=True, url=True)
        if text and text not in out:
            out.append(text)
        if len(out) >= _MAX_REFERENCES:
            break
    return tuple(out)


def _rule_id(value: Any) -> str:
    text = _RULE_ID_BAD_RE.sub("-", _clean(value, _MAX_RULE_ID, single_line=True)).strip("-./")
    return text[:_MAX_RULE_ID]


def _fingerprint(rule_id: str, url: str, location: str, title: str) -> str:
    joined = "\x1f".join((rule_id, url, location, title))
    return hashlib.sha256(joined.encode("utf-8", "replace")).hexdigest()[:32]


def _from_mapping(data: Mapping, *, source: str) -> ExportItem:
    tally = _Tally()
    title = _field(_first(data, "title", "name"), _MAX_TITLE, tally, single_line=True) or "Untitled item"
    detail_in = data.get("detail")
    detail_in = detail_in if isinstance(detail_in, Mapping) else {}
    url_value = _first(data, "asset", "url", "endpoint", "target")
    if url_value is None:
        candidate = detail_in.get("url")
        url_value = candidate if isinstance(candidate, str) and candidate else None
    raw_location = _clean(data.get("location"), _MAX_URL * 2, single_line=True)
    if url_value is None and _is_web_url(raw_location):
        # A signal whose location is the URL itself: export it as the asset.
        url_value, raw_location = raw_location, ""
    url = _field(url_value, _MAX_URL, tally, single_line=True, url=True)
    location = _field(raw_location, _MAX_LOCATION, tally, single_line=True)
    cwe_value = _first(data, "cwe", "cwe_id", "cwes")
    cwe = _cwes(cwe_value if cwe_value is not None else detail_in.get("cwe"))
    rule_id = _rule_id(_first(data, "rule_id", "kind"))
    if not rule_id:
        slug = _SLUG_BAD_RE.sub("-", title.lower()).strip("-")[:60].strip("-")
        rule_id = f"finding/cwe-{cwe[0]}" if cwe else f"finding/{slug or 'untitled'}"
    score, vector = _cvss(data)
    status = "candidate"
    if source == "finding":
        status = _status(_first(data, "status", "verification_status", "review_status"))
    return ExportItem(
        id=_fingerprint(rule_id, url, location, title),
        rule_id=rule_id,
        title=title,
        severity=_severity(data.get("severity")),
        status=status,
        confidence=_confidence(data.get("confidence")),
        url=url,
        location=location,
        description=_field(_first(data, "description", "summary", "details"), _MAX_TEXT, tally),
        evidence=_evidence_text(data.get("evidence"), tally),
        mitigation=_field(_first(data, "mitigation", "remediation", "recommendation", "fix"), _MAX_TEXT, tally),
        cwe=cwe,
        cvss_score=score,
        cvss_vector=vector,
        references=_references(data.get("references"), tally),
        source=source,
        analyzer=_rule_id(data.get("analyzer")),
        ref=_field(data.get("id"), 120, tally, single_line=True) if source == "finding" else "",
        detail=_plain(detail_in, tally, 0),
        redactions=tally.count,
    )


def _sort_key(item: ExportItem) -> tuple:
    confidence = item.confidence if item.confidence is not None else -1.0
    return (-item.rank, -confidence, item.rule_id, item.url, item.location, item.title, item.id)


def normalise_items(items: Any) -> list[ExportItem]:
    """Normalise signals and candidate-finding dicts into redacted ``ExportItem`` rows.

    Accepts an iterable (or a single item) of ``Signal``, mappings or
    ``ExportItem``. A signal is always a ``candidate``. A finding dict may use
    ``title``/``name``, ``severity``, ``asset``/``url``/``endpoint``,
    ``description``, ``evidence`` (text, an evidence-row mapping or a list),
    ``mitigation``/``remediation``, ``cwe``, ``cvss`` (score, vector or mapping),
    ``status``, ``references``, ``confidence``, ``rule_id``/``kind``, ``id``.
    Unknown severities become ``info`` and unknown statuses ``candidate``.

    The result is ordered by severity, confidence and a stable key, so the same
    input in any order produces the same export. Raises :class:`ExportError`
    for an item of another type or for more than ``MAX_ITEMS`` items.
    """
    if items is None:
        return []
    if isinstance(items, (Signal, ExportItem, Mapping)):
        items = [items]
    elif isinstance(items, (str, bytes, bytearray)):
        raise ExportError("items must be a list of Signal objects or finding dicts, not text")
    try:
        iterator = iter(items)
    except TypeError:
        raise ExportError("items must be a list of Signal objects or finding dicts") from None
    out: list[ExportItem] = []
    for index, item in enumerate(iterator):
        if index >= MAX_ITEMS:
            raise ExportError(f"too many items to export (limit {MAX_ITEMS})")
        if isinstance(item, ExportItem):
            out.append(item)
        elif isinstance(item, Signal):
            out.append(_from_mapping({
                "analyzer": item.analyzer, "kind": item.kind, "title": item.title,
                "severity": item.severity, "confidence": item.confidence, "evidence": item.evidence,
                "location": item.location, "detail": item.detail, "references": item.references,
            }, source="signal"))
        elif isinstance(item, Mapping):
            out.append(_from_mapping(item, source="finding"))
        else:
            raise ExportError(f"item {index} is {type(item).__name__}; expected Signal or a finding dict")
    out.sort(key=_sort_key)
    return out


def _counts(items: list[ExportItem]) -> list[tuple[str, int, int, int, int]]:
    """(severity, total, candidate, confirmed, dismissed) rows, highest severity first."""
    rows = []
    for severity in reversed(SEVERITY_ORDER):
        group = [item for item in items if item.severity == severity]
        if group:
            by_status = [sum(1 for item in group if item.status == status) for status in STATUSES]
            rows.append((severity, len(group), by_status[0], by_status[1], by_status[2]))
    return rows


def _cwe_label(item: ExportItem) -> str:
    return ", ".join(f"CWE-{number}" for number in item.cwe)


def _confidence_label(item: ExportItem) -> str:
    return "" if item.confidence is None else f"{item.confidence:.2f}"


def _cvss_label(item: ExportItem) -> str:
    parts = [] if item.cvss_score is None else [f"{item.cvss_score:.1f}"]
    if item.cvss_vector:
        parts.append(item.cvss_vector)
    return " ".join(parts)


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "") if _is_web_url(url) else ""
    except ValueError:
        return ""


# --------------------------------------------------------------------------- SARIF

_URI_SAFE = ":/?#@!$&'()*+,;=-._~%"
_BAD_PERCENT_RE = re.compile(r"%(?![0-9A-Fa-f]{2})")


def _uri(url: str) -> str:
    """Percent-encode whatever RFC 3986 does not allow, keeping the URL's structure."""
    safe = _URI_SAFE
    try:
        if "[" in urlsplit(url).netloc:
            safe += "[]"
    except ValueError:
        pass
    return _BAD_PERCENT_RE.sub("%25", quote(url, safe=safe))


def _sarif_location(item: ExportItem) -> dict | None:
    location: dict[str, Any] = {}
    logical = item.location
    if _is_web_url(item.url):
        location["physicalLocation"] = {"artifactLocation": {"uri": _uri(item.url)}}
    elif item.url:
        logical = f"{item.url} {item.location}".strip()
    if logical:
        location["logicalLocations"] = [{"name": logical}]
    return location or None


def _sarif_rule(item: ExportItem, cwes: list[int]) -> dict:
    help_lines = [item.mitigation] if item.mitigation else []
    help_lines.append(REVIEW_NOTICE)
    if item.references:
        help_lines.append("References: " + " ".join(item.references))
    rule: dict[str, Any] = {
        "id": item.rule_id,
        "shortDescription": {"text": item.title},
        "help": {"text": "\n\n".join(help_lines)},
        "defaultConfiguration": {"level": _SARIF_LEVEL[item.severity]},
        "properties": {"tags": ["security"] + [f"external/cwe/cwe-{number}" for number in cwes]},
    }
    link = next((ref for ref in item.references if _is_web_url(ref)), "")
    if link:
        rule["helpUri"] = _uri(link)
    return rule


def to_sarif(
    items: Any,
    *,
    tool_name: str = "RAVEN Recon",
    tool_version: str = "",
    run_properties: Mapping | None = None,
    strict_levels: bool = True,
) -> dict:
    """SARIF 2.1.0 log (one run) as a JSON-serialisable ``dict``.

    Rules are de-duplicated by rule id; the first item in export order supplies
    the rule text and CWE numbers of every item of that rule become
    ``external/cwe/cwe-N`` tags. A candidate becomes ``kind: "review"``, a
    confirmed finding ``kind: "fail"`` and a dismissed one ``kind:
    "informational"`` with a suppression. See the module docstring for
    ``strict_levels``.
    """
    rows = normalise_items(items)
    if run_properties is not None and not isinstance(run_properties, Mapping):
        raise ExportError("run_properties must be a mapping")
    rule_index: dict[str, int] = {}
    rule_items: list[ExportItem] = []
    rule_cwes: list[list[int]] = []
    results: list[dict] = []
    for item in rows:
        index = rule_index.get(item.rule_id)
        if index is None:
            index = rule_index[item.rule_id] = len(rule_items)
            rule_items.append(item)
            rule_cwes.append([])
        for number in item.cwe:
            if number not in rule_cwes[index]:
                rule_cwes[index].append(number)
        mapped = _SARIF_LEVEL[item.severity]
        if item.status == "confirmed":
            kind, level = "fail", mapped
        else:
            kind = "review" if item.status == "candidate" else "informational"
            level = "none" if strict_levels or item.status == "dismissed" else mapped
        message = item.title if not item.description else f"{item.title}\n\n{_cut(item.description, 1000)}"
        properties: dict[str, Any] = {
            "reviewStatus": item.status,
            "severity": item.severity,
            "priorityLevel": mapped,
            "confidence": item.confidence,
            "redactions": item.redactions,
        }
        if item.evidence:
            properties["evidence"] = _cut(item.evidence, 2000)
        if item.cwe:
            properties["cwe"] = [f"CWE-{number}" for number in item.cwe]
        if item.cvss_score is not None:
            properties["cvssScore"] = item.cvss_score
        if item.cvss_vector:
            properties["cvssVector"] = item.cvss_vector
        if item.analyzer:
            properties["analyzer"] = item.analyzer
        result: dict[str, Any] = {
            "ruleId": item.rule_id,
            "ruleIndex": index,
            "kind": kind,
            "level": level,
            "message": {"text": message},
        }
        location = _sarif_location(item)
        if location:
            result["locations"] = [location]
        result["partialFingerprints"] = {_FINGERPRINT_KEY: item.id}
        if item.status == "dismissed":
            result["suppressions"] = [{"kind": "external", "justification": "Dismissed during review."}]
        result["properties"] = properties
        results.append(result)
    driver: dict[str, Any] = {"name": _clean(tool_name, 120, single_line=True) or "RAVEN Recon"}
    version = _clean(tool_version, 60, single_line=True)
    if version:
        driver["version"] = version
    driver["rules"] = [
        _sarif_rule(item, sorted(rule_cwes[index])) for index, item in enumerate(rule_items)
    ]
    properties_out = {"reviewNotice": REVIEW_NOTICE}
    if run_properties:
        properties_out.update(_plain(run_properties, _Tally(), 0))
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [{"tool": {"driver": driver}, "results": results, "properties": properties_out}],
    }


# --------------------------------------------------------------------------- CSV

CSV_COLUMNS = (
    "id", "ref", "rule_id", "title", "severity", "status", "confidence", "url", "location",
    "description", "evidence", "mitigation", "cwe", "cvss_score", "cvss_vector", "references",
    "source", "analyzer", "detail", "redactions",
)
DEFAULT_CSV_COLUMNS = (
    "id", "severity", "status", "confidence", "title", "rule_id", "url", "location", "cwe",
    "cvss_score", "cvss_vector", "description", "evidence", "mitigation", "references", "source",
    "analyzer", "ref",
)
# Fullwidth forms are included because some spreadsheet locales accept them as operators.
_FORMULA_STARTS = ("=", "+", "-", "@", "\t", "\r", "\uff1d", "\uff0b", "\uff0d", "\uff20")


def csv_safe_cell(value: Any) -> str:
    """Cell text that a spreadsheet will not evaluate as a formula.

    A value starting with ``=``, ``+``, ``-``, ``@``, tab or carriage return gets
    a leading single quote, which spreadsheets show as literal text.
    """
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_FORMULA_STARTS) else text


def _csv_value(item: ExportItem, column: str) -> str:
    if column == "cwe":
        return "; ".join(f"CWE-{number}" for number in item.cwe)
    if column == "references":
        return "\n".join(item.references)
    if column == "detail":
        return json.dumps(item.detail, ensure_ascii=False, sort_keys=True) if item.detail else ""
    value = getattr(item, column)
    if value is None:
        return ""
    if column == "confidence":
        return f"{value:.3f}".rstrip("0").rstrip(".") if value else "0"
    return str(value)


def to_csv(
    items: Any,
    *,
    columns: Iterable[str] | None = None,
    dialect: str = "excel",
    bom: bool = False,
) -> str:
    """CSV text with a header row, safe against spreadsheet formula injection.

    ``columns`` selects and orders columns from ``CSV_COLUMNS``. ``dialect`` is a
    name registered with the ``csv`` module (``excel``, ``excel-tab``, ``unix``).
    ``bom=True`` prefixes a byte-order mark so Excel detects UTF-8.
    """
    rows = normalise_items(items)
    if columns is None:
        chosen = DEFAULT_CSV_COLUMNS
    elif isinstance(columns, (str, bytes)):
        raise ExportError("columns must be a list of column names")
    else:
        chosen = tuple(columns)
        unknown = [name for name in chosen if not isinstance(name, str) or name not in CSV_COLUMNS]
        if unknown or not chosen:
            raise ExportError(f"unknown or empty CSV columns: {unknown!r}; choose from {', '.join(CSV_COLUMNS)}")
    if not isinstance(dialect, str) or dialect not in csv.list_dialects():
        raise ExportError(f"unknown CSV dialect; choose from {', '.join(sorted(csv.list_dialects()))}")
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, dialect=dialect)
    writer.writerow(chosen)
    for item in rows:
        writer.writerow([csv_safe_cell(_csv_value(item, column)) for column in chosen])
    return ("\ufeff" if bom else "") + buffer.getvalue()


# --------------------------------------------------------------------------- JSON

def _json_line(data: Any, **options: Any) -> str:
    text = json.dumps(data, ensure_ascii=False, allow_nan=False, **options)
    # Valid JSON either way; escaped so line-oriented readers never split a record.
    return text.replace("\u2028", "\\u2028").replace("\u2029", "\\u2029").replace("\u0085", "\\u0085")


def to_jsonl(items: Any) -> str:
    """JSON Lines: one item object per line, keys in ``ExportItem.to_dict`` order."""
    rows = normalise_items(items)
    return "".join(_json_line(item.to_dict(), separators=(",", ":")) + "\n" for item in rows)


def to_json(items: Any, *, pretty: bool = True) -> str:
    """One JSON document: a small envelope (format, notice, counts) and the items."""
    rows = normalise_items(items)
    document = {
        "format": "raven-export/1",
        "notice": REVIEW_NOTICE,
        "count": len(rows),
        "redactions": sum(item.redactions for item in rows),
        "summary": [
            {"severity": severity, "items": total, "candidate": candidate,
             "confirmed": confirmed, "dismissed": dismissed}
            for severity, total, candidate, confirmed, dismissed in _counts(rows)
        ],
        "items": [item.to_dict() for item in rows],
    }
    if pretty:
        return _json_line(document, indent=2) + "\n"
    return _json_line(document, separators=(",", ":"))


# --------------------------------------------------------------------------- Markdown

_MD_ESCAPE_RE = re.compile(r"([\\`*_{}\[\]()|~])")
_MD_ORDERED_RE = re.compile(r"(\d{1,9})\.")
_BACKTICK_RUN_RE = re.compile(r"`{1,4096}")
_MD_GROUPS = ("severity", "status", "rule", "asset", "none")


def _md_line(text: str) -> str:
    """One escaped line that cannot open a link, heading, list, table, HTML or code."""
    text = " ".join(text.split())
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _MD_ESCAPE_RE.sub(r"\\\1", text)
    if text[:1] in ("#", "+", "-", "="):
        return "\\" + text
    match = _MD_ORDERED_RE.match(text)
    if match:
        return f"{match.group(1)}\\{text[match.end(1):]}"
    return text


def _md_block(text: str) -> list[str]:
    """Escaped lines of a multi-line field; blank lines stay paragraph breaks."""
    out: list[str] = []
    gap = False
    for raw in text.split("\n"):
        if not raw.strip():
            gap = True
            continue
        if gap and out:
            out.append("")
        gap = False
        out.append(_md_line(raw))
    return out


def _md_code(text: str, *, table: bool = False, limit: int = 300) -> str:
    """Inline code span whose content cannot close it; pipes are escaped inside tables."""
    text = _cut(" ".join(text.split()), limit)
    if not text:
        return ""
    run = max((len(found) for found in _BACKTICK_RUN_RE.findall(text)), default=0)
    if table:
        text = text.replace("\\", "\\\\").replace("|", "\\|")
    ticks = "`" * (run + 1)
    pad = " " if run else ""
    return f"{ticks}{pad}{text}{pad}{ticks}"


def _md_fence(body: str) -> list[str]:
    run = max((len(found) for found in _BACKTICK_RUN_RE.findall(body)), default=0)
    ticks = "`" * max(3, run + 1)
    return [f"{ticks}text", body, ticks]


def _group_items(items: list[ExportItem], group_by: str) -> list[tuple[str, list[tuple[int, ExportItem]]]]:
    """Groups of ``(number, item)``; numbers are positions in export order, starting at 1."""
    numbered = list(enumerate(items, 1))
    if group_by == "none":
        return [("Items", numbered)] if numbered else []
    if group_by == "severity":
        keyed = [(name.capitalize(), [pair for pair in numbered if pair[1].severity == name])
                 for name in reversed(SEVERITY_ORDER)]
    elif group_by == "status":
        keyed = [(name.capitalize(), [pair for pair in numbered if pair[1].status == name]) for name in STATUSES]
    else:
        labels: dict[str, list[tuple[int, ExportItem]]] = {}
        for number, item in numbered:
            if group_by == "rule":
                label = item.rule_id
            else:
                label = _host(item.url) or item.url or "(no asset)"
            labels.setdefault(label, []).append((number, item))
        keyed = sorted(labels.items(), key=lambda pair: (pair[0] == "(no asset)", pair[0]))
    return [(label, group) for label, group in keyed if group]


def to_markdown(items: Any, *, title: str = "", group_by: str = "severity") -> str:
    """Markdown report: summary table, one table per group and a section per item.

    ``group_by`` is one of ``severity``, ``status``, ``rule``, ``asset`` or
    ``none``. Untrusted text is escaped; URLs and identifiers are shown as code
    spans and evidence sits in a fence the content cannot close.
    """
    rows = normalise_items(items)
    if group_by not in _MD_GROUPS:
        raise ExportError(f"group_by must be one of {', '.join(_MD_GROUPS)}")
    heading = _md_line(_clean(title, 200, single_line=True)) or "RAVEN Recon export"
    lines = [f"# {heading}", "", f"> {REVIEW_NOTICE}", ""]
    lines.append(f"Items: {len(rows)} | Redactions applied: {sum(item.redactions for item in rows)}")
    lines += ["", "## Summary", "", "| Severity | Items | Candidate | Confirmed | Dismissed |",
              "|---|---:|---:|---:|---:|"]
    for severity, total, candidate, confirmed, dismissed in _counts(rows):
        lines.append(f"| {severity.capitalize()} | {total} | {candidate} | {confirmed} | {dismissed} |")
    if not rows:
        lines += ["", "No items.", ""]
        return "\n".join(lines)
    for label, group in _group_items(rows, group_by):
        lines += ["", f"## {_md_line(label)} ({len(group)})", "",
                  "| # | Severity | Status | Title | Asset | CWE |", "|---:|---|---|---|---|---|"]
        for number, item in group:
            asset = _md_code(item.url or item.location, table=True, limit=120)
            lines.append(
                f"| {number} | {item.severity} | {item.status} | {_md_line(_cut(item.title, 160))} "
                f"| {asset} | {_cwe_label(item)} |"
            )
        for number, item in group:
            lines += ["", f"### {number}. {_md_line(item.title)}", ""]
            facts = [("Severity", item.severity), ("Status", item.status),
                     ("Confidence", _confidence_label(item)), ("Rule", _md_code(item.rule_id)),
                     ("Asset", _md_code(item.url, limit=_MAX_URL)), ("Location", _md_code(item.location)),
                     ("CWE", _cwe_label(item)), ("CVSS", _md_code(_cvss_label(item))),
                     ("Fingerprint", _md_code(item.id))]
            lines += [f"- **{name}:** {value}" for name, value in facts if value]
            if item.description:
                lines += [""] + _md_block(item.description)
            if item.evidence:
                lines += ["", "**Evidence**", ""] + _md_fence(item.evidence)
            if item.mitigation:
                lines += ["", "**Mitigation**", ""] + _md_block(item.mitigation)
            if item.references:
                lines += ["", "**References**", ""]
                lines += [f"- {_md_code(ref, limit=_MAX_URL)}" for ref in item.references]
    lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------- HTML

_HTML_CSS = """
body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1b1f24;background:#fff;
margin:0 auto;max-width:1100px;padding:24px}
h1{font-size:26px;margin:0 0 8px}h2{font-size:20px;margin:32px 0 8px;border-bottom:1px solid #d0d7de;
padding-bottom:4px}h3{font-size:16px;margin:0 0 8px}
.notice{background:#fff8c5;border:1px solid #d4a72c;border-radius:6px;padding:8px 12px}
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{border:1px solid #d0d7de;padding:6px 8px;
text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#f6f8fa}
td.num,th.num{text-align:right}
article{border:1px solid #d0d7de;border-radius:6px;padding:12px 16px;margin:12px 0}
dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 12px;margin:0 0 8px}dt{font-weight:600}dd{margin:0;
overflow-wrap:anywhere}
pre{background:#f6f8fa;border:1px solid #d0d7de;border-radius:6px;padding:8px 12px;white-space:pre-wrap;
overflow-wrap:anywhere}code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
p.text{white-space:pre-wrap;overflow-wrap:anywhere}
.sev{display:inline-block;border-radius:10px;padding:0 8px;font-weight:600;border:1px solid #6e7781}
.sev-critical{background:#82071e;color:#fff}.sev-high{background:#cf222e;color:#fff}
.sev-medium{background:#bf8700;color:#fff}.sev-low{background:#ddf4ff}.sev-info{background:#f6f8fa}
@media print{body{max-width:none;padding:0;font-size:11pt}a{color:inherit;text-decoration:none}
article{break-inside:avoid;border-color:#999}table{font-size:9pt}.notice,pre,th{background:none}
.sev{background:none;color:#000}h2{break-after:avoid}}
""".strip()


def _h(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def to_html(items: Any, *, title: str = "", embed_css: bool = True) -> str:
    """One self-contained static HTML document without scripts or external resources.

    Every value is escaped with ``html.escape``; URLs are shown as text, never as
    links. A Content-Security-Policy meta tag forbids scripts, frames, forms and
    remote loads. ``embed_css=False`` leaves the style sheet out (and the policy
    then forbids styles too).
    """
    rows = normalise_items(items)
    heading = _h(_clean(title, 200, single_line=True) or "RAVEN Recon export")
    policy = "default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; "
    policy += "style-src 'unsafe-inline'" if embed_css else "style-src 'none'"
    out = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        f'<meta http-equiv="Content-Security-Policy" content="{policy}">',
        '<meta name="referrer" content="no-referrer">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>{heading}</title>",
    ]
    if embed_css:
        out.append(f"<style>\n{_HTML_CSS}\n</style>")
    out += [
        "</head>",
        "<body>",
        f'<h1 dir="auto">{heading}</h1>',
        f'<p class="notice">{_h(REVIEW_NOTICE)}</p>',
        f"<p>Items: {len(rows)} | Redactions applied: {sum(item.redactions for item in rows)}</p>",
        "<h2>Summary</h2>",
        "<table>",
        '<thead><tr><th>Severity</th><th class="num">Items</th><th class="num">Candidate</th>'
        '<th class="num">Confirmed</th><th class="num">Dismissed</th></tr></thead>',
        "<tbody>",
    ]
    for severity, total, candidate, confirmed, dismissed in _counts(rows):
        out.append(
            f'<tr><td><span class="sev sev-{_h(severity)}">{_h(severity)}</span></td><td class="num">{total}</td>'
            f'<td class="num">{candidate}</td><td class="num">{confirmed}</td><td class="num">{dismissed}</td></tr>'
        )
    out += ["</tbody>", "</table>"]
    if not rows:
        out += ["<p>No items.</p>", "</body>", "</html>", ""]
        return "\n".join(out)
    out += [
        "<h2>Items</h2>",
        "<table>",
        '<thead><tr><th class="num">#</th><th>Severity</th><th>Status</th><th>Title</th><th>Asset</th>'
        "<th>CWE</th></tr></thead>",
        "<tbody>",
    ]
    for number, item in enumerate(rows, 1):
        out.append(
            f'<tr><td class="num"><a href="#item-{number}">{number}</a></td>'
            f'<td><span class="sev sev-{_h(item.severity)}">{_h(item.severity)}</span></td><td>{_h(item.status)}</td>'
            f'<td dir="auto">{_h(item.title)}</td><td><code>{_h(_cut(item.url or item.location, 200))}</code></td>'
            f"<td>{_h(_cwe_label(item))}</td></tr>"
        )
    out += ["</tbody>", "</table>", "<h2>Details</h2>"]
    for number, item in enumerate(rows, 1):
        out.append(f'<article id="item-{number}">')
        out.append(f'<h3 dir="auto">{number}. {_h(item.title)}</h3>')
        out.append("<dl>")
        out.append(
            f'<dt>Severity</dt><dd><span class="sev sev-{_h(item.severity)}">{_h(item.severity)}</span></dd>'
        )
        facts = [("Status", item.status), ("Confidence", _confidence_label(item)), ("Rule", item.rule_id),
                 ("Asset", item.url), ("Location", item.location), ("CWE", _cwe_label(item)),
                 ("CVSS", _cvss_label(item)), ("Fingerprint", item.id)]
        out += [f"<dt>{name}</dt><dd><code>{_h(value)}</code></dd>" for name, value in facts if value]
        out.append("</dl>")
        if item.description:
            out.append(f'<p class="text" dir="auto">{_h(item.description)}</p>')
        if item.evidence:
            out.append(f"<h4>Evidence</h4>\n<pre><code>{_h(item.evidence)}</code></pre>")
        if item.mitigation:
            out.append(f'<h4>Mitigation</h4>\n<p class="text" dir="auto">{_h(item.mitigation)}</p>')
        if item.references:
            out.append("<h4>References</h4>\n<ul>")
            out += [f"<li><code>{_h(ref)}</code></li>" for ref in item.references]
            out.append("</ul>")
        out.append("</article>")
    out += ["</body>", "</html>", ""]
    return "\n".join(out)


# --------------------------------------------------------------------------- JUnit XML

def _x(value: Any) -> str:
    """Text that is legal in XML 1.0; ElementTree escapes the markup characters."""
    return _XML_ILLEGAL_RE.sub("", "" if value is None else str(value))


def to_junit_xml(items: Any, *, suite_name: str = "RAVEN Recon") -> str:
    """JUnit XML so CI systems can list signals.

    A candidate is a ``skipped`` test case (it needs review, it has not failed),
    a confirmed finding is a ``failure`` and a dismissed item passes. Details go
    to ``system-out``. No timestamp or host name is written.
    """
    rows = normalise_items(items)
    name = _x(_clean(suite_name, 120, single_line=True)) or "RAVEN Recon"
    failures = sum(1 for item in rows if item.status == "confirmed")
    skipped = sum(1 for item in rows if item.status == "candidate")
    totals = {"tests": str(len(rows)), "failures": str(failures), "errors": "0", "skipped": str(skipped), "time": "0"}
    root = ET.Element("testsuites", {"name": name, **totals})
    suite = ET.SubElement(root, "testsuite", {"name": name, **totals})
    for item in rows:
        where = item.url or item.location
        label = f"{item.title} [{_cut(where, 200)}]" if where else item.title
        case = ET.SubElement(suite, "testcase", {"classname": _x(item.rule_id), "name": _x(label), "time": "0"})
        notes = [f"severity: {item.severity}", f"status: {item.status}"]
        if item.confidence is not None:
            notes.append(f"confidence: {_confidence_label(item)}")
        notes += [f"{key}: {value}" for key, value in (
            ("asset", item.url), ("location", item.location), ("cwe", _cwe_label(item)),
            ("cvss", _cvss_label(item)), ("fingerprint", item.id)) if value]
        if item.evidence:
            notes.append("evidence:\n" + item.evidence)
        if item.status == "confirmed":
            failure = ET.SubElement(case, "failure", {"type": item.severity, "message": _x(f"confirmed: {item.title}")})
            failure.text = _x(item.description or item.title)
        elif item.status == "candidate":
            ET.SubElement(case, "skipped", {
                "message": f"candidate ({item.severity}): review signal, manual verification required"})
            if item.description:
                notes.append("description:\n" + item.description)
        ET.SubElement(case, "system-out").text = _x("\n".join(notes))
    ET.indent(root, space="  ")
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


# --------------------------------------------------------------------------- DefectDojo

_CVSS3_RE = re.compile(r"CVSS:3\.[01]/")


def to_defectdojo_generic(items: Any, *, extended: bool = True) -> dict:
    """DefectDojo "Generic Findings Import" document (``{"findings": [...]}``).

    Core fields: ``title``, ``severity`` (capitalised), ``description``,
    ``mitigation``, ``references``, ``cwe`` (first CWE number) and ``endpoints``
    (web URLs only). ``extended`` adds ``unique_id_from_tool``,
    ``vuln_id_from_tool``, ``active``, ``verified``, ``false_p`` and, when a
    CVSS 3.x vector or score is present, ``cvssv3`` / ``cvssv3_score``.
    """
    findings: list[dict] = []
    for item in normalise_items(items):
        parts = [item.description] if item.description else []
        if item.status == "candidate":
            parts.append("Review status: candidate. Unverified review signal; verify manually "
                         "before treating it as a vulnerability.")
        else:
            parts.append(f"Review status: {item.status}.")
        facts = [f"{key}: {value}" for key, value in (
            ("Asset", item.url), ("Location", item.location), ("Confidence", _confidence_label(item)),
            ("Rule", item.rule_id)) if value]
        if facts:
            parts.append("\n".join(facts))
        if item.evidence:
            parts.append("Evidence:\n" + item.evidence)
        finding: dict[str, Any] = {
            "title": _cut(item.title, 500),
            "severity": item.severity.capitalize(),
            "description": "\n\n".join(parts),
            "mitigation": item.mitigation,
            "references": "\n".join(item.references),
        }
        if item.cwe:
            finding["cwe"] = item.cwe[0]
        if _host(item.url) and item.url.lower().startswith("http"):
            finding["endpoints"] = [_uri(item.url)]
        if extended:
            finding["unique_id_from_tool"] = item.id
            finding["vuln_id_from_tool"] = item.rule_id
            finding["active"] = item.status != "dismissed"
            finding["verified"] = item.status == "confirmed"
            finding["false_p"] = item.status == "dismissed"
            version_three = bool(_CVSS3_RE.match(item.cvss_vector))
            if version_three:
                finding["cvssv3"] = item.cvss_vector
            if item.cvss_score is not None and (version_three or not item.cvss_vector):
                finding["cvssv3_score"] = item.cvss_score
        findings.append(finding)
    return {"findings": findings}


# --------------------------------------------------------------------------- dispatch

@dataclass(frozen=True)
class ExportFormat:
    """One entry of ``FORMATS``."""

    name: str
    media_type: str
    extension: str
    description: str

    def to_dict(self) -> dict:
        return {"name": self.name, "media_type": self.media_type,
                "extension": self.extension, "description": self.description}


@dataclass(frozen=True)
class ExportResult:
    """What :func:`export` produced. ``content`` is text; nothing was written."""

    format: str
    content: str
    media_type: str
    filename: str
    item_count: int
    redaction_count: int
    encoding: str = "utf-8"

    def to_bytes(self) -> bytes:
        return self.content.encode(self.encoding)

    def to_dict(self) -> dict:
        return {
            "format": self.format,
            "content": self.content,
            "media_type": self.media_type,
            "filename": self.filename,
            "item_count": self.item_count,
            "redaction_count": self.redaction_count,
            "encoding": self.encoding,
        }


FORMATS: dict[str, ExportFormat] = {
    "sarif": ExportFormat("sarif", "application/sarif+json", ".sarif", "SARIF 2.1.0 log"),
    "csv": ExportFormat("csv", "text/csv; charset=utf-8", ".csv", "CSV with formula-injection protection"),
    "jsonl": ExportFormat("jsonl", "application/x-ndjson", ".jsonl", "JSON Lines, one item per line"),
    "json": ExportFormat("json", "application/json", ".json", "JSON document with summary and items"),
    "markdown": ExportFormat("markdown", "text/markdown; charset=utf-8", ".md", "Markdown report"),
    "html": ExportFormat("html", "text/html; charset=utf-8", ".html", "Static HTML page without scripts"),
    "junit": ExportFormat("junit", "application/xml", ".junit.xml", "JUnit XML for CI systems"),
    "defectdojo": ExportFormat("defectdojo", "application/json", ".defectdojo.json",
                               "DefectDojo Generic Findings Import JSON"),
}
_FORMAT_ALIASES = {"md": "markdown", "ndjson": "jsonl", "junit-xml": "junit", "xml": "junit",
                   "sarif-json": "sarif", "defectdojo-generic": "defectdojo", "htm": "html"}


def _dump(document: dict) -> str:
    return _json_line(document, indent=2) + "\n"


_RENDERERS: dict[str, tuple[Callable[..., str], frozenset]] = {
    "sarif": (lambda rows, **kw: _dump(to_sarif(rows, **kw)),
              frozenset({"tool_name", "tool_version", "run_properties", "strict_levels"})),
    "csv": (to_csv, frozenset({"columns", "dialect", "bom"})),
    "jsonl": (to_jsonl, frozenset()),
    "json": (to_json, frozenset({"pretty"})),
    "markdown": (to_markdown, frozenset({"title", "group_by"})),
    "html": (to_html, frozenset({"title", "embed_css"})),
    "junit": (to_junit_xml, frozenset({"suite_name"})),
    "defectdojo": (lambda rows, **kw: _dump(to_defectdojo_generic(rows, **kw)), frozenset({"extended"})),
}

_FILENAME_BAD_RE = re.compile(r"[^A-Za-z0-9_-]{1,512}")
_RESERVED_NAMES = frozenset(
    {"con", "prn", "aux", "nul"} | {f"com{n}" for n in range(1, 10)} | {f"lpt{n}" for n in range(1, 10)}
)


def safe_filename(name: Any, fmt: str = "json") -> str:
    """Suggested download name: ASCII letters, digits, ``-`` and ``_`` plus the format's extension.

    Path separators, dots, control characters and anything else collapse to a
    single ``-``; reserved device names are prefixed. The caller still decides
    where (and whether) to save.
    """
    spec = FORMATS.get(_format_name(fmt))
    if spec is None:
        raise ExportError(f"unknown export format; choose from {', '.join(FORMATS)}")
    stem = _FILENAME_BAD_RE.sub("-", _clean(name, 200, single_line=True)).strip("-_")[:80].strip("-_")
    if not stem:
        stem = "raven-export"
    if stem.lower() in _RESERVED_NAMES:
        stem = "export-" + stem
    return stem + spec.extension


def _format_name(fmt: Any) -> str:
    if not isinstance(fmt, str):
        return ""
    name = fmt.strip().lower()[:40]
    return _FORMAT_ALIASES.get(name, name)


def export(items: Any, fmt: str, *, name: str = "raven-export", **options: Any) -> ExportResult:
    """Render ``items`` in the format ``fmt`` (a key of ``FORMATS``) and describe the result.

    ``options`` are passed to the exporter of that format; an option the format
    does not have raises :class:`ExportError`. ``name`` is the base of the
    suggested file name. Nothing is written or sent.
    """
    key = _format_name(fmt)
    if key not in FORMATS:
        raise ExportError(f"unknown export format; choose from {', '.join(FORMATS)}")
    renderer, allowed = _RENDERERS[key]
    unknown = sorted(str(option) for option in options if option not in allowed)
    if unknown:
        raise ExportError(f"format {key} has no option {', '.join(unknown)}")
    rows = normalise_items(items)
    spec = FORMATS[key]
    return ExportResult(
        format=key,
        content=renderer(rows, **options),
        media_type=spec.media_type,
        filename=safe_filename(name, key),
        item_count=len(rows),
        redaction_count=sum(item.redactions for item in rows),
    )
