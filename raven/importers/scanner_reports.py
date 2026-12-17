"""Offline importers for reports written by other security scanners.

A researcher who already ran a scanner against a target they were authorised to
test can hand its saved report to RAVEN. Each importer turns that report into
*candidates for manual verification*: plain dicts with a factual title, the
tool's severity mapped to RAVEN's ``info``/``low``/``medium``/``high`` review
priority, a confidence, the URL or code location, redacted evidence, CWE ids,
references and ``status: "unverified"``. Scanner output is a lead to verify,
never a finding; every candidate carries that note.

Formats:

* OWASP ZAP traditional report, XML and JSON (:func:`import_zap_report`);
* SARIF 2.1.0 from code scanners such as Semgrep or CodeQL (:func:`import_sarif`);
* Nikto JSON and XML (:func:`import_nikto`);
* WPScan JSON (:func:`import_wpscan_json`);
* testssl.sh JSON, flat and pretty (:func:`import_testssl_json`);
* Trivy JSON (:func:`import_trivy_json`) and Semgrep JSON (:func:`import_semgrep_json`);
* a findings CSV with a header row (:func:`import_generic_csv`).

:func:`detect_report_format` and :func:`import_scanner_report` pick the importer,
:func:`dedupe_issues` collapses repeated instances and :func:`to_signals` turns
candidates into review signals.

Limits, by design:

* Nothing is run, fetched, written or sent. The module only transforms the text
  or the already-parsed JSON object passed to it.
* XML is parsed with expat handlers that refuse every DOCTYPE and ENTITY
  declaration, so entities are never declared or expanded. One exception: the
  bare ``<!DOCTYPE niktoscan SYSTEM "...">`` line Nikto itself writes is
  accepted when it has no internal subset; the DTD it names is never loaded.
* Size, nesting depth, record counts and per-field lengths are capped. Malformed
  documents raise :class:`ImportError_`; malformed records inside a valid
  document are skipped with a reason.
* With a scope, URL-bearing items go through :func:`raven.importers.base.in_scope`
  and items outside it are dropped and counted. Items that only have a host are
  checked by host (and port when known); items with neither are dropped. Code
  and package locations (SARIF, Semgrep, Trivy) are not URLs: they are kept and
  a warning says the scope was not applied to them.
* Severity is the tool's own rating on RAVEN's four-step scale (``critical``
  becomes ``high``); the original value stays in ``tool_severity``. SARIF
  ``security-severity`` wins over ``level``; a ``level`` alone maps
  error/warning/note to high/medium/low. Nikto and WPScan do not rate their
  output, so fixed review priorities are used.
* Free text is redacted on a best-effort basis (credential headers, bearer
  tokens, JSON Web Tokens, vendor-prefixed keys, ``name=value`` pairs with a
  sensitive name, URL userinfo, PEM private keys) and clipped.
* Titles and rule ids never contain ``<`` or ``>``: entities are decoded and
  angle brackets are replaced by look-alike quotation marks. Descriptions and
  evidence are plain text that may quote markup literally; a renderer must
  escape them.
* ZAP ``desc``/``solution``/``otherinfo`` are HTML and are reduced to text;
  ``script`` and ``style`` content is dropped. Paragraphs, lists, tables and
  headings are set apart by a blank line; list items, table rows, ``div``
  blocks and line breaks start a new line.
* A URL, URL path or file location must be text. A number or any other type in
  such a field is treated as absent, never turned into a location.
* Nikto JSON does not record the scheme: ``https`` is used for port 443 and
  ``http`` otherwise. WPScan lists every known advisory of a component whose
  version it could not identify; those candidates get a low confidence.
* testssl ``OK``/``INFO``/``DEBUG`` lines are counted, not imported, unless
  ``include_info=True``; ``WARN``/``FATAL`` lines become warnings.
* CSV cells that start with ``=``, ``+``, ``-``, ``@``, a tab or a carriage
  return get a leading apostrophe so they cannot act as spreadsheet formulas
  when the data is exported again. Leading whitespace and non-printable
  characters do not hide such a prefix. Plain numbers are left alone.
* Imported requests (ZAP and Nikto only) carry a method and a URL, nothing else:
  these reports do not hold full requests.
"""
from __future__ import annotations

import codecs
import csv
import html
import io
import json
import math
import re
import xml.parsers.expat as _expat
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Optional
from urllib.parse import quote, urlsplit

from ..analyzers.base import SEVERITIES, Signal, bound, clip, redact, sort_signals
from ..scope import canonical_url, hostname
from .base import (
    ImportError_,
    ImportResult,
    ImportedRequest,
    MAX_IMPORT_BYTES,
    SENSITIVE_HEADERS,
    in_scope,
)

__all__ = [
    "ANALYZER",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "SUPPORTED_TOOLS",
    "MAX_REPORT_CHARS",
    "MAX_ISSUES",
    "ScannerImport",
    "import_zap_report",
    "import_sarif",
    "import_nikto",
    "import_wpscan_json",
    "import_testssl_json",
    "import_trivy_json",
    "import_semgrep_json",
    "import_generic_csv",
    "detect_report_format",
    "import_scanner_report",
    "dedupe_issues",
    "to_signals",
]

ANALYZER = "scanner_reports"
STATUS_UNVERIFIED = "unverified"
VERIFY_NOTE = "Imported scanner output is a lead to verify manually, not a finding."
SUPPORTED_TOOLS = ("zap", "sarif", "nikto", "wpscan", "testssl", "trivy", "semgrep", "csv")

MAX_REPORT_CHARS = min(32 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_ISSUES = 10_000
MAX_REQUESTS = 10_000
MAX_SKIPPED_RECORDED = 2_000
MAX_WARNINGS = 200
MAX_XML_DEPTH = 32
MAX_RECORD_ELEMENTS = 50_000       # elements inside one <alertitem> / <item>
MAX_NODE_TEXT_CHARS = 200_000
MAX_INSTANCES_PER_ALERT = 2_000
MAX_CONTAINER_ITEMS = 50_000       # runs, rules, hosts, sections: any list walked
MAX_CSV_ROWS = 50_000
MAX_CSV_COLUMNS = 100
MAX_TITLE_CHARS = 200
MAX_DESCRIPTION_CHARS = 2_000
MAX_SOLUTION_CHARS = 1_000
MAX_EVIDENCE_CHARS = 500
MAX_FIELD_CHARS = 300
MAX_URL_CHARS = 2_048
MAX_REFERENCES = 20
MAX_CWE = 20
MAX_EXTRA_KEYS = 50
MAX_INSTANCE_LOCATIONS = 10
MAX_HTML_INPUT_CHARS = 200_000
MAX_MASK_INPUT_CHARS = 16_384
PREFIX_SCAN_CHARS = 65_536
_XML_CHUNK_CHARS = 262_144

_SEVERITY_ORDER = ("high", "medium", "low", "info")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITIES)}

_TOOL_LABELS = {
    "zap": "ZAP", "sarif": "SARIF", "nikto": "Nikto", "wpscan": "WPScan",
    "testssl": "testssl", "trivy": "Trivy", "semgrep": "Semgrep", "csv": "CSV",
}
_TOOL_ALIASES = {
    "zap": "zap", "owasp-zap": "zap", "owasp_zap": "zap", "zaproxy": "zap",
    "zap-xml": "zap", "zap-json": "zap",
    "sarif": "sarif", "codeql": "sarif",
    "nikto": "nikto", "nikto-json": "nikto", "nikto-xml": "nikto",
    "wpscan": "wpscan", "testssl": "testssl", "testssl.sh": "testssl",
    "trivy": "trivy", "semgrep": "semgrep", "csv": "csv", "generic-csv": "csv",
}

# Characters a path may keep when it is percent-encoded for canonicalisation.
_TARGET_SAFE = "/%:@!$&'()*+,;=-._~?[]"

_XML_ENCODING_BYTES = re.compile(
    rb"\s{0,8}<\?xml[^>]{0,200}?encoding\s{0,4}=\s{0,4}[\"']([A-Za-z0-9._-]{1,40})[\"']"
)
_DOCUMENT_CODECS = {
    "utf-8": "utf-8", "utf8": "utf-8", "us-ascii": "utf-8", "ascii": "utf-8",
    "iso-8859-1": "latin-1", "iso8859-1": "latin-1", "latin-1": "latin-1",
    "latin1": "latin-1", "windows-1252": "cp1252", "cp1252": "cp1252",
}
_ROOT_TAG = re.compile(r"<([A-Za-z_][A-Za-z0-9_.:-]{0,63})(?=[\s/>])")

_SENSITIVE_WORDS = (
    "password", "passwd", "pwd", "passphrase", "secret", "token", "api_key",
    "api-key", "apikey", "access_key", "accesskey", "private_key", "privatekey",
    "session", "signature", "credential", "authorization", "auth_key", "auth-key",
    "cookie", "jwt",
)
# Vendor token prefixes are assembled from pieces so no literal resembles a key.
_TOKEN_PREFIXES = (
    "sk_" "live_", "sk_" "test_", "rk_" "live_", "AK" "IA", "AS" "IA", "gh" "p_",
    "gh" "o_", "gh" "s_", "gh" "u_", "github_" "pat_", "gl" "pat-", "xox" "b-",
    "xox" "p-", "xox" "a-", "AI" "za",
)
_PEM_EDGE = r"-{5}%s [A-Z0-9 ]{0,40}PRIVATE KEY-{5}"


def _first_letters(words: Iterable[str]) -> str:
    return "(?=[" + "".join(sorted({word[0] for word in words})) + "])"


# One pattern, one pass over bounded text. Every alternative starts with a cheap
# test and has bounded repeats, so masked text is never rescanned.
#   pem      - a PEM private key block (header, body up to the next dash, footer)
#   userinfo - "user:password" in front of "@" in a URL
#   header   - a credential-bearing header name and the rest of its line
#   scheme   - "Bearer <token>" / "Basic <token>"
#   token    - JSON Web Tokens and vendor-prefixed keys
#   key      - a sensitive name followed by ":" or "=" and a quoted or bare value
_MASK = re.compile(
    r"(?P<pem>" + _PEM_EDGE % "BEGIN" + r"[^-]{0,8192}(?:" + _PEM_EDGE % "END" + r")?)"
    r"|(?P<userinfo>(?<=://)[^\s/@:]{1,128}:[^\s/@]{1,256}(?=@))"
    r"|(?P<header>(?i:" + _first_letters(SENSITIVE_HEADERS) + r"\b(?:"
    + "|".join(re.escape(name) for name in sorted(SENSITIVE_HEADERS))
    + r"))[ \t]{0,4}:[ \t]{0,4})(?P<header_value>[^\r\n]{1,8192})"
    r"|(?P<scheme>(?i:\b(?:bearer|basic))\s{1,3})(?P<credential>[A-Za-z0-9._~+/=\-]{16,2048})"
    r"|(?P<token>(?<![A-Za-z0-9_\-])(?:"
    r"eyJ[A-Za-z0-9_\-]{8,2048}\.[A-Za-z0-9_\-]{4,2048}\.[A-Za-z0-9_\-]{0,2048}"
    r"|(?:" + "|".join(re.escape(prefix) for prefix in _TOKEN_PREFIXES) + r")"
    r"[A-Za-z0-9_\-]{12,512}))"
    r"|(?P<key>(?i:" + _first_letters(_SENSITIVE_WORDS) + r"(?:"
    + "|".join(re.escape(word) for word in _SENSITIVE_WORDS)
    + r"))[A-Za-z0-9_.\-]{0,40}[\"']?\s{0,3}[:=]\s{0,3})(?:"
    r"(?P<quote>[\"'])(?P<quoted>(?:[^\"'\\\r\n]|\\[^\r\n]){1,2048})(?P=quote)"
    r"|(?P<open>[\"']?)(?P<bare>[^\s\"'&<>]{1,2048}))"
)

_MASKED = re.compile(r"\u2026\[redacted [0-9]{1,6} chars\]")

_HTML_TAG = re.compile(r"</?([A-Za-z][A-Za-z0-9]{0,15})(?:[\s/][^<>]{0,1000})?>")
# Paragraph-level elements are set apart by a blank line, on both edges, so
# text that follows a closed list or paragraph does not read as part of it.
_HTML_PARAGRAPH = frozenset({
    "p", "ul", "ol", "table", "pre", "blockquote",
    "h1", "h2", "h3", "h4", "h5", "h6",
})
_HTML_BREAK = frozenset({"br", "hr"})
# Containers end the current line, if one was started; they never add a blank line.
_HTML_LINE = frozenset({"div", "tr"})
_HTML_DROP_CONTENT = {
    "script": re.compile(r"</script[^<>]{0,64}>", re.IGNORECASE),
    "style": re.compile(r"</style[^<>]{0,64}>", re.IGNORECASE),
}
# Look-alike quotation marks: a title stays readable but can never open a tag.
_ANGLE_TABLE = {ord("<"): "\u2039", ord(">"): "\u203a"}

_URL_IN_TEXT = re.compile(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=%-]{1,500}")
_CWE = re.compile(r"(?i)\bcwe[-_/: ]{0,2}0{0,6}([1-9][0-9]{0,5})\b")
_CVE = re.compile(r"(?i)\bCVE-([0-9]{4})-([0-9]{4,7})\b")
_BARE_CVE = re.compile(r"(?<![0-9])([0-9]{4})-([0-9]{4,7})(?![0-9])")
_METHOD = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,31}")
_WORD = re.compile(r"[A-Za-z]{2,20}")
_DECIMAL = re.compile(r"(?<![0-9.])([0-9]{1,2}\.[0-9]{1,2})(?![0-9.])")
_PLAIN_NUMBER = re.compile(r"[+-]?[0-9]{1,20}(?:[.,][0-9]{1,20})?%?")
_SARIF_PLACEHOLDER = re.compile(r"\{([0-9]{1,2})\}")
_ID_SEGMENT = re.compile(
    r"[0-9]{1,20}"
    r"|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|[0-9a-fA-F]{16,64}"
)
_LINE_SUFFIX = re.compile(r"(?::[0-9]{1,9}){1,2}\Z")
_SLUG = re.compile(r"[^a-z0-9]{1,200}")

_WORD_SEVERITY = {
    "critical": "high", "crit": "high", "severe": "high", "urgent": "high",
    "high": "high", "important": "high", "error": "high",
    "medium": "medium", "moderate": "medium", "med": "medium",
    "warning": "medium", "warn": "medium",
    "low": "low", "minor": "low", "note": "low",
    "info": "info", "informational": "info", "information": "info",
    "none": "info", "negligible": "info", "unknown": "info", "ok": "info",
    "debug": "info", "log": "info",
}
_WORD_CONFIDENCE = {
    "confirmed": 0.9, "certain": 0.9, "very-high": 0.8, "veryhigh": 0.8,
    "high": 0.7, "firm": 0.7, "medium": 0.5, "moderate": 0.5, "low": 0.3,
    "tentative": 0.3, "false": 0.05,
}
_ZAP_RISK = {"0": "info", "1": "low", "2": "medium", "3": "high"}
_ZAP_RISK_LABEL = {"0": "Informational", "1": "Low", "2": "Medium", "3": "High"}
_ZAP_CONFIDENCE = {
    "0": (0.05, "false positive"), "1": (0.3, "low"), "2": (0.5, "medium"),
    "3": (0.7, "high"), "4": (0.9, "confirmed"),
}
_SARIF_LEVEL = {"error": "high", "warning": "medium", "note": "low", "none": "info"}
_SARIF_PRECISION = {"very-high": 0.8, "high": 0.7, "medium": 0.5, "low": 0.3}
_SEMGREP_SEVERITY = {
    "CRITICAL": "high", "ERROR": "high", "HIGH": "high", "WARNING": "medium",
    "MEDIUM": "medium", "INFO": "low", "LOW": "low",
}
_SEMGREP_CONFIDENCE = {"HIGH": 0.7, "MEDIUM": 0.5, "LOW": 0.3}
_TESTSSL_SEVERITY = {
    "CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "INFO": "info",
}
_TESTSSL_NOT_IMPORTED = frozenset({"OK", "INFO", "DEBUG"})
_TRIVY_SEVERITY = {
    "CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "info",
}

_CSV_DELIMITERS = (",", ";", "\t", "|")
_CSV_FIELDS = (
    "title", "severity", "url", "host", "description", "cwe", "evidence",
    "parameter", "confidence", "references", "rule_id", "solution",
)
# Normalised header names (lower case, letters and digits only), best match first.
_CSV_ALIASES = {
    "title": ("title", "name", "issue", "issuename", "finding", "findingname",
              "vulnerability", "vulnerabilityname", "vulnname", "alert", "pluginname",
              "summary", "check"),
    "severity": ("severity", "risk", "risklevel", "risklabel", "criticality",
                 "priority", "level", "rating"),
    "url": ("url", "uri", "link", "endpoint", "affectedurl", "targeturl", "location",
            "target", "asset"),
    "host": ("host", "hostname", "domain", "fqdn", "ip", "ipaddress", "address",
             "server", "asset", "target"),
    "description": ("description", "desc", "details", "detail", "synopsis", "message"),
    "cwe": ("cwe", "cweid", "cweids", "weakness"),
    "evidence": ("evidence", "proof", "poc", "pluginoutput", "output", "snippet"),
    "parameter": ("parameter", "param", "paramname", "field"),
    "confidence": ("confidence", "certainty"),
    "references": ("references", "reference", "refs", "seealso"),
    "rule_id": ("ruleid", "rule", "pluginid", "plugin", "templateid", "checkid", "id"),
    "solution": ("solution", "remediation", "recommendation", "fix", "mitigation"),
}


# --------------------------------------------------------------------------- #
# Result type
# --------------------------------------------------------------------------- #

@dataclass
class ScannerImport:
    """Candidates recovered from one scanner report, what was skipped and why."""

    tool: str
    format: str = ""
    issues: list = field(default_factory=list)       # candidate dicts, document order
    requests: list = field(default_factory=list)     # list[ImportedRequest]
    skipped: list = field(default_factory=list)      # list[{"item": str, "reason": str}]
    warnings: list = field(default_factory=list)     # list[str]
    meta: dict = field(default_factory=dict)
    skip_counts: dict = field(default_factory=dict)  # reason -> exact count
    truncated: bool = False

    def skip(self, item: Any, reason: str) -> None:
        """Count a dropped item; the first ``MAX_SKIPPED_RECORDED`` are listed."""
        self.skip_counts[reason] = self.skip_counts.get(reason, 0) + 1
        if len(self.skipped) < MAX_SKIPPED_RECORDED:
            self.skipped.append({"item": _label(item), "reason": reason})

    def warn(self, message: str) -> None:
        if len(self.warnings) < MAX_WARNINGS and message not in self.warnings:
            self.warnings.append(message)

    @property
    def skipped_total(self) -> int:
        return sum(self.skip_counts.values())

    @property
    def counts(self) -> dict:
        """Number of candidates per review priority, highest first."""
        counts = {name: 0 for name in _SEVERITY_ORDER}
        for issue in self.issues:
            if isinstance(issue, dict):
                counts[_known_severity(issue.get("severity"))] += 1
        return counts

    def as_import_result(self) -> ImportResult:
        """The requests in the shared :class:`ImportResult` shape."""
        return ImportResult(
            source=self.tool,
            requests=list(self.requests),
            skipped=[dict(entry) for entry in self.skipped],
            warnings=list(self.warnings),
            meta=dict(self.meta),
        )

    def summary(self) -> dict:
        return {
            "tool": self.tool,
            "format": self.format,
            "issues": len(self.issues),
            "requests": len(self.requests),
            "skipped": self.skipped_total,
            "warnings": len(self.warnings),
            "counts": self.counts,
            "truncated": self.truncated,
        }

    def to_dict(self) -> dict:
        return {
            "tool": self.tool,
            "format": self.format,
            "note": VERIFY_NOTE,
            "issues": [_copy_issue(issue) for issue in self.issues if isinstance(issue, dict)],
            "requests": [_request_dict(request) for request in self.requests],
            "skipped": [dict(entry) for entry in self.skipped],
            "skipped_total": self.skipped_total,
            "skip_reasons": dict(sorted(self.skip_counts.items())),
            "warnings": list(self.warnings),
            "counts": self.counts,
            "truncated": self.truncated,
            "meta": _copy_values(self.meta),
        }


def _known_severity(value: Any) -> str:
    return value if isinstance(value, str) and value in _SEVERITY_RANK else "info"


def _copy_values(mapping: dict) -> dict:
    """A copy whose list and dict values are copies too (one level)."""
    return {
        key: (list(value) if isinstance(value, list) else
              dict(value) if isinstance(value, dict) else value)
        for key, value in mapping.items()
    }


def _copy_issue(issue: dict) -> dict:
    copy = dict(issue)
    for key in ("cwe", "references"):
        if isinstance(copy.get(key), (list, tuple)):
            copy[key] = list(copy[key])
    if isinstance(copy.get("extra"), dict):
        copy["extra"] = _copy_values(copy["extra"])
    return copy


def _request_dict(request: Any) -> dict:
    if not isinstance(request, ImportedRequest):
        return {}
    data = request.to_dict()
    data["url"] = _mask_text(bound(data.get("url", ""), MAX_URL_CHARS))
    return data


# --------------------------------------------------------------------------- #
# Text, redaction and small converters
# --------------------------------------------------------------------------- #

def _scalar(value: Any, limit: int = MAX_MASK_INPUT_CHARS) -> str:
    """Strings and numbers as bounded text; every other type is ``""``."""
    if isinstance(value, str):
        return value[:limit]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, int):
        try:
            return str(value)[:limit]
        except ValueError:      # integers beyond the interpreter's digit limit
            return ""
    if isinstance(value, float):
        return repr(value) if math.isfinite(value) else ""
    return ""


def _text(value: Any, limit: int = MAX_MASK_INPUT_CHARS) -> str:
    """Text values only, for URLs, paths and locations: a number is not one."""
    return _scalar(value, limit) if isinstance(value, (str, bytes, bytearray)) else ""


def _is_marker(match: Any, group: str) -> bool:
    """True when the value is exactly a redaction marker written by an earlier pass."""
    if not match.group(group).strip("*"):
        return True
    marker = _MASKED.match(match.string, match.start(group))
    return marker is not None and marker.end() >= match.end(group)


def _mask_match(match: Any) -> str:
    if match.group("pem") is not None:
        return "[redacted private key]"
    if match.group("userinfo") is not None:
        return "[redacted]"
    value = "header_value" if match.group("header") is not None else (
        "quoted" if match.group("quoted") is not None else
        "bare" if match.group("bare") is not None else "")
    if value and _is_marker(match, value):
        return match.group(0)       # masking twice must not change the text
    if match.group("header") is not None:
        return match.group("header") + redact(match.group("header_value"), keep=0)
    if match.group("scheme") is not None:
        return match.group("scheme") + redact(match.group("credential"))
    if match.group("token") is not None:
        return redact(match.group("token"))
    # Named values may be passwords, so not even a prefix is kept.
    if match.group("quoted") is not None:
        mark = match.group("quote")
        return match.group("key") + mark + redact(match.group("quoted"), keep=0) + mark
    return match.group("key") + match.group("open") + redact(match.group("bare"), keep=0)


def _mask_text(text: str) -> str:
    """Mask credential-shaped fragments of bounded free text (best effort)."""
    return _MASK.sub(_mask_match, text) if text else ""


def _bounded(text: str, limit: int = MAX_MASK_INPUT_CHARS) -> str:
    """Cut at ``limit`` on a whitespace boundary, so no half token is left to mask."""
    if len(text) <= limit:
        return text
    cut = text[:limit]
    index = len(cut)
    while index > 0 and not cut[index - 1].isspace():
        index -= 1
    return cut[:index] if index > 0 else cut


def _line(value: Any, limit: int = MAX_FIELD_CHARS) -> str:
    """A display-safe single line: scalar values only, redacted, clipped."""
    text = _scalar(value)
    return clip(_mask_text(_bounded(text)), limit) if text else ""


def _unescape(text: str) -> str:
    try:
        return html.unescape(text)
    except (ValueError, OverflowError):     # oversized numeric character references
        return text


def _safe_title(value: Any, limit: int = MAX_TITLE_CHARS) -> str:
    """A single line with entities decoded and angle brackets made inert."""
    text = _scalar(value, limit * 8 + 256)
    if not text:
        return ""
    text = _unescape(_bounded(text, limit * 8)).translate(_ANGLE_TABLE)
    return clip(_mask_text(text), limit)


def _finish_block(text: str, limit: int) -> str:
    """Normalise multi-line text: printable characters, tidy lines, redacted, cut."""
    text = "".join(
        char if (char == "\n" or char.isprintable()) else " "
        for char in text.replace("\r", "\n")
    )
    lines: list = []
    for line in text.split("\n"):
        line = " ".join(line.split())
        if line or (lines and lines[-1]):
            lines.append(line)
    result = _mask_text("\n".join(lines).strip())
    return result if len(result) <= limit else result[: max(limit - 1, 0)].rstrip() + "\u2026"


def _block(value: Any, limit: int = MAX_DESCRIPTION_CHARS) -> str:
    """Plain multi-line text from a scalar value; markup is kept literally."""
    text = _scalar(value)
    return _finish_block(_bounded(text), limit) if text else ""


def _html_to_text(value: Any, limit: int = MAX_DESCRIPTION_CHARS) -> str:
    """Plain text from a small HTML fragment: tags dropped, entities decoded.

    Single forward pass; markup is never interpreted beyond tag names, and the
    content of ``script`` and ``style`` elements is dropped.
    """
    text = _scalar(value, MAX_HTML_INPUT_CHARS)
    if not text:
        return ""
    out: list = []
    size = len(text)
    pos = 0
    line_open = False       # visible text was written since the last line break
    while pos < size:
        lt = text.find("<", pos)
        chunk = text[pos:] if lt < 0 else text[pos:lt]
        if chunk:
            out.append(chunk)
            line_open = line_open or not chunk.isspace()
        if lt < 0:
            break
        if text.startswith("<!--", lt):
            end = text.find("-->", lt + 4)
            pos = size if end < 0 else end + 3
            continue
        tag = _HTML_TAG.match(text, lt)
        if tag is None:
            out.append("<")
            line_open = True
            pos = lt + 1
            continue
        name = tag.group(1).lower()
        closing = text[lt + 1] == "/"
        pos = tag.end()
        if name in _HTML_DROP_CONTENT and not closing:
            end_tag = _HTML_DROP_CONTENT[name].search(text, pos)
            if end_tag is None:
                break
            pos = end_tag.end()
        elif name == "li":
            if not closing:
                out.append("\n- ")
                line_open = False
        elif name in _HTML_PARAGRAPH:
            out.append("\n\n")
            line_open = False
        elif name in _HTML_BREAK or (name in _HTML_LINE and line_open):
            out.append("\n")
            line_open = False
        elif name in ("td", "th"):
            out.append(" ")
    return _finish_block(_bounded(_unescape("".join(out))), limit)


def _label(value: Any) -> str:
    return clip(_mask_text(_bounded(_scalar(value, 2_000), 1_200)), 300)


def _refs(values: Iterable[Any]) -> list:
    """Distinct http(s) links found in the given values, redacted and bounded."""
    found: list = []
    for value in values:
        for match in _URL_IN_TEXT.finditer(_scalar(value, 8_000)):
            link = _mask_text(match.group(0).rstrip(".,;:)"))
            if link not in found:
                found.append(link)
            if len(found) >= MAX_REFERENCES:
                return found
    return found


def _cwes(values: Iterable[Any]) -> list:
    """``["CWE-79", ...]`` from text such as tags or classification strings."""
    numbers: set = set()
    for value in values:
        for number in _CWE.findall(_scalar(value, 2_000)):
            numbers.add(int(number))
    return [f"CWE-{number}" for number in sorted(numbers)[:MAX_CWE]]


def _cwe_number(value: Any) -> list:
    """A bare CWE number as ZAP or a CSV column gives it; 0 and -1 mean none."""
    text = _scalar(value, 64).strip()
    if text.isascii() and text.isdigit() and len(text) <= 6 and int(text) > 0:
        return [f"CWE-{int(text)}"]
    return _cwes([text])


def _cves(values: Iterable[Any], bare: bool = False) -> list:
    pattern = _BARE_CVE if bare else _CVE
    found: list = []
    for value in values:
        for year, number in pattern.findall(_scalar(value, 2_000)):
            cve = f"CVE-{year}-{number}"
            if cve not in found:
                found.append(cve)
            if len(found) >= MAX_REFERENCES:
                return found
    return found


def _items(value: Any, limit: int = MAX_CONTAINER_ITEMS) -> list:
    """A bounded list view: lists are cut, a single dict becomes one item."""
    if isinstance(value, list):
        return value[:limit]
    if isinstance(value, dict):
        return [value]
    return []


def _dict(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _int(value: Any, low: int = 0, high: int = 10 ** 9) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, float) and math.isfinite(value) and value == int(value):
        value = int(value)
    if isinstance(value, str):
        value = value.strip()
        if not (value.isascii() and value.isdigit() and len(value) <= 10):
            return None
        value = int(value)
    if isinstance(value, int) and low <= value <= high:
        return value
    return None


def _score(value: Any) -> Optional[float]:
    """A CVSS-style score between 0 and 10, or ``None``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        value = value.strip()[:16]
        try:
            value = float(value)
        except ValueError:
            return None
    if isinstance(value, (int, float)) and math.isfinite(value) and 0.0 <= value <= 10.0:
        return float(value)
    return None


def _score_severity(score: float) -> str:
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0.0 else "info"


def _word_severity(value: Any) -> Optional[str]:
    """Severity from a label such as ``"High"``, ``"Medium (High)"`` or ``"7.5"``."""
    text = _scalar(value, 80)
    for word in _WORD.findall(text)[:5]:
        mapped = _WORD_SEVERITY.get(word.lower())
        if mapped:
            return mapped
    decimal = _DECIMAL.search(text)
    if decimal:
        score = _score(decimal.group(1))
        if score is not None:
            return _score_severity(score)
    return None


def _host(value: Any) -> str:
    text = _scalar(value, 300).strip()
    if not text:
        return ""
    try:
        return hostname(text)
    except (ValueError, UnicodeError):
        return ""


def _canon(value: Any) -> str:
    """Canonical http(s) URL, or ``""`` when the value is not one."""
    text = _text(value, 8_300).strip()
    if not text[:8].lower().startswith(("http://", "https://")):
        return ""
    try:
        return canonical_url(text)
    except (ValueError, UnicodeError):
        pass
    try:
        # Scanner URLs may carry raw payload characters; encode them and retry.
        return canonical_url(quote(text, safe=_TARGET_SAFE + "#"))
    except (ValueError, UnicodeError):
        return ""


def _origin(scheme: str, host: str, port: Optional[int]) -> str:
    if not host:
        return ""
    authority = f"[{host}]" if ":" in host else host
    if port:
        authority += f":{port}"
    try:
        return canonical_url(f"{scheme}://{authority}/")
    except (ValueError, UnicodeError):
        return ""


def _join(origin: str, path: Any) -> str:
    """``origin`` plus a path from the report (or the path itself when absolute).

    A path that is not text is ignored, which leaves the origin itself.
    """
    text = _text(path, 8_300).strip()
    absolute = _canon(text)
    if absolute or not origin:
        return absolute
    if not text.startswith("/"):
        text = "/" + text
    try:
        return canonical_url(origin.rstrip("/") + quote(text, safe=_TARGET_SAFE))
    except (ValueError, UnicodeError):
        return origin


def _url_host(url: str) -> str:
    try:
        return urlsplit(url).hostname or ""
    except ValueError:
        return ""


def _show_url(url: str) -> str:
    return _mask_text(url)[:MAX_URL_CHARS]


def _method(value: Any) -> str:
    text = _scalar(value, 40).strip()
    return text.upper() if _METHOD.fullmatch(text) else ""


def _confidence(value: Any, default: float = 0.3) -> tuple[float, str]:
    """``(score, label)`` from a label, a 0-1 fraction or a 0-100 percentage."""
    if isinstance(value, bool):
        return default, ""
    if isinstance(value, (int, float)) and math.isfinite(value):
        number = float(value)
    else:
        text = _scalar(value, 40).strip().lower().rstrip("%").strip()
        if not text:
            return default, ""
        mapped = _WORD_CONFIDENCE.get(text.replace(" ", "-").replace("_", "-"))
        if mapped is None:
            mapped = _WORD_CONFIDENCE.get(text.split(" ")[0])
        if mapped is not None:
            return mapped, _line(text, 40)
        try:
            number = float(text)
        except ValueError:
            return default, _line(text, 40)
        if not math.isfinite(number):
            return default, ""
    if number < 0:
        return default, ""
    if number > 1.0:
        number = min(number, 100.0) / 100.0
    # A tool's own certainty never counts as more than 0.9 before a human checks.
    return round(min(number, 0.9), 3), clip(value, 40)


def _candidate(tool: str, *, title: str, fallback: str = "", severity: str = "info",
               tool_severity: str = "", confidence: float = 0.3, tool_confidence: str = "",
               url: str = "", location: str = "", host: str = "", parameter: str = "",
               description: str = "", solution: str = "", evidence: str = "",
               cwe: Iterable[str] = (), references: Iterable[str] = (), rule_id: str = "",
               extra: Optional[dict] = None, label: str = "") -> dict:
    """Assemble one candidate; values are expected to be sanitised already."""
    label = label or _TOOL_LABELS.get(tool, tool)
    name = title or fallback
    shown = f"{label} reported: {name}" if name else f"{label} reported an unnamed issue"
    return {
        # Fallback names (rule ids, types) arrive here without the title cleaning.
        "title": clip(shown, MAX_TITLE_CHARS + 60).translate(_ANGLE_TABLE),
        "severity": _known_severity(severity),
        "tool_severity": tool_severity,
        "confidence": round(min(max(float(confidence), 0.0), 1.0), 3),
        "tool_confidence": tool_confidence,
        "url": url,
        "location": location,
        "host": host or _url_host(url),
        "parameter": parameter,
        "description": description,
        "solution": solution,
        "evidence": evidence,
        "cwe": list(cwe),
        "references": list(references),
        "tool": tool,
        "tool_rule_id": rule_id.translate(_ANGLE_TABLE),
        "status": STATUS_UNVERIFIED,
        "note": VERIFY_NOTE,
        "instances": 1,
        "extra": {key: value for key, value in (extra or {}).items()
                  if value not in ("", None, [], {})},
    }


# --------------------------------------------------------------------------- #
# Collecting, scope and caps
# --------------------------------------------------------------------------- #

def _host_allowed(host: str, port: Optional[int], scope: Any) -> bool:
    if port:
        # Only host and port are compared, so the scheme used here does not matter.
        return in_scope(_origin("https", host, port), scope)
    try:
        return bool(scope.allows_host(host))
    except Exception:
        return False


class _Collector:
    """Applies the scope and the caps while an importer walks a report."""

    def __init__(self, tool: str, fmt: str, scope: Any):
        self.result = ScannerImport(tool=tool, format=fmt)
        self.scope = scope
        self.unscoped = 0
        self._request_keys: set = set()

    @property
    def full(self) -> bool:
        return self.result.truncated

    def skip(self, item: Any, reason: str) -> None:
        self.result.skip(item, reason)

    def warn(self, message: str) -> None:
        self.result.warn(message)

    def add(self, label: str, issue: dict, *, url: str = "", host: str = "",
            port: Optional[int] = None, scoped: bool = True) -> bool:
        if self.scope is not None:
            if not scoped:
                self.unscoped += 1
            elif url:
                if not in_scope(url, self.scope):
                    self.skip(label, "out of scope")
                    return False
            elif host:
                if not _host_allowed(host, port, self.scope):
                    self.skip(label, "out of scope")
                    return False
            else:
                self.skip(label, "no URL or host to check against the scope")
                return False
        if len(self.result.issues) >= MAX_ISSUES:
            if not self.result.truncated:
                self.result.truncated = True
                self.warn(f"issue limit of {MAX_ISSUES} reached; remaining items were not read")
            return False
        self.result.issues.append(issue)
        return True

    def request(self, method: str, url: str, name: str, tags: tuple) -> None:
        if not method or not url or (method, url) in self._request_keys:
            return
        if len(self.result.requests) >= MAX_REQUESTS:
            self.warn(f"request limit of {MAX_REQUESTS} reached; further requests were not kept")
            return
        self._request_keys.add((method, url))
        self.result.requests.append(ImportedRequest(
            method=method, url=url, name=name, source=self.result.tool, tags=tags))

    def finish(self, **meta: Any) -> ScannerImport:
        if self.unscoped:
            self.warn(
                f"scope was not applied to {self.unscoped} code or package locations; "
                "they are not URLs"
            )
        self.result.meta.update(meta)
        self.result.meta["truncated"] = self.result.truncated
        return self.result


# --------------------------------------------------------------------------- #
# Document loading
# --------------------------------------------------------------------------- #

def _decode(raw: bytes) -> str:
    """Decode a report here, so every later check sees the characters that are parsed."""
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


def _text_of(data: Any) -> str:
    """The report as bounded, non-empty text, or :class:`ImportError_`."""
    if isinstance(data, (bytes, bytearray)):
        if len(data) > MAX_REPORT_CHARS:
            raise ImportError_(f"report is larger than {MAX_REPORT_CHARS} bytes")
        text = _decode(bytes(data))
    elif isinstance(data, str):
        text = data
    else:
        raise ImportError_("expected the report as str, bytes or a parsed JSON object")
    if len(text) > MAX_REPORT_CHARS:
        raise ImportError_(f"report is larger than {MAX_REPORT_CHARS} characters")
    if text.startswith("\ufeff"):
        text = text[1:]
    if not text.strip():
        raise ImportError_("report is empty")
    return text


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except RecursionError:
        raise ImportError_("JSON is nested too deeply") from None
    except ValueError as exc:
        raise ImportError_(f"malformed JSON: {clip(exc, 200)}") from None


def _json_of(data: Any) -> Any:
    if isinstance(data, (dict, list)):
        return data
    return _parse_json(_text_of(data))


class _Node:
    """One element of a record: tag, attributes, children and its own text."""

    __slots__ = ("tag", "attrs", "children", "parts", "size")

    def __init__(self, tag: str, attrs: dict):
        self.tag = tag
        self.attrs = attrs
        self.children: list = []
        self.parts: list = []
        self.size = 0

    @property
    def text(self) -> str:
        return "".join(self.parts)

    def first(self, tag: str) -> Optional["_Node"]:
        for child in self.children:
            if child.tag == tag:
                return child
        return None

    def value(self, tag: str) -> str:
        child = self.first(tag)
        return child.text if child is not None else ""


def _walk_xml(text: str, roots: tuple, context_tag: str, record_tag: str,
              on_record: Callable[[dict, _Node], None], *,
              doctype_names: tuple = ()) -> dict:
    """Stream the document, calling ``on_record(context_attrs, node)`` per record.

    ``context_attrs`` are the attributes of the nearest enclosing ``context_tag``.
    Returns the attributes of the root element. DOCTYPE and ENTITY declarations
    are refused by the parser handlers, before anything could be expanded.
    """
    # The text is fed as UTF-8, and this encoding overrides whatever is declared.
    parser = _expat.ParserCreate("utf-8")
    parser.buffer_text = True
    state = {"depth": 0, "context": {}, "context_depth": 0, "root": {}, "inner": 0}
    stack: list = []

    def refuse_doctype(name: str, sysid: Any, pubid: Any, has_internal_subset: int) -> None:
        if name in doctype_names and not has_internal_subset and pubid is None:
            return
        raise ImportError_("document contains a DOCTYPE declaration; DTDs and entities are refused")

    def refuse_entity(*_args: Any) -> None:
        raise ImportError_("document contains an ENTITY declaration; DTDs and entities are refused")

    def start(name: str, attrs: dict) -> None:
        state["depth"] += 1
        if state["depth"] > MAX_XML_DEPTH:
            raise ImportError_(f"XML is nested deeper than {MAX_XML_DEPTH} levels")
        if state["depth"] == 1:
            if name not in roots:
                raise ImportError_(f"unexpected root element {clip(name, 60)!r}")
            state["root"] = attrs
        if stack:
            state["inner"] += 1
            if state["inner"] > MAX_RECORD_ELEMENTS:
                raise ImportError_(f"a record holds more than {MAX_RECORD_ELEMENTS} elements")
            node = _Node(name, attrs)
            stack[-1].children.append(node)
            stack.append(node)
        elif name == record_tag:
            state["inner"] = 0
            stack.append(_Node(name, attrs))
        elif name == context_tag:
            state["context"] = attrs
            state["context_depth"] = state["depth"]

    def end(_name: str) -> None:
        depth = state["depth"]
        state["depth"] -= 1
        if stack:
            node = stack.pop()
            if not stack:
                on_record(state["context"], node)
        elif depth == state["context_depth"]:
            # The context element closed: later records are not inside it.
            state["context"] = {}
            state["context_depth"] = 0

    def chars(data: str) -> None:
        if stack:
            node = stack[-1]
            room = MAX_NODE_TEXT_CHARS - node.size
            if room > 0:
                node.parts.append(data[:room])
                node.size += min(len(data), room)

    parser.StartDoctypeDeclHandler = refuse_doctype
    parser.EntityDeclHandler = refuse_entity
    parser.UnparsedEntityDeclHandler = refuse_entity
    parser.ExternalEntityRefHandler = refuse_entity
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = chars
    try:
        for pos in range(0, len(text), _XML_CHUNK_CHARS):
            parser.Parse(text[pos:pos + _XML_CHUNK_CHARS].encode("utf-8", "replace"), False)
        parser.Parse(b"", True)
    except _expat.ExpatError as exc:
        raise ImportError_(f"malformed XML: {clip(exc, 200)}") from None
    return state["root"]


def _xml_root(text: str) -> str:
    """Name of the root element from a bounded prefix, without parsing."""
    head = text[:PREFIX_SCAN_CHARS]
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
            return root.group(1) if root else ""
        if end < 0:
            return ""
        pos = end + step
    return ""


# --------------------------------------------------------------------------- #
# OWASP ZAP
# --------------------------------------------------------------------------- #

_ZAP_ALERT_FIELDS = frozenset({
    "pluginid", "alertRef", "alert", "name", "riskcode", "confidence", "riskdesc",
    "confidencedesc", "desc", "solution", "otherinfo", "reference", "cweid",
    "wascid", "uri", "method", "param", "attack", "evidence",
})
_ZAP_INSTANCE_FIELDS = ("uri", "method", "param", "attack", "evidence", "otherinfo")


def _zap_node_to_alert(node: _Node) -> dict:
    """The dict the JSON report would hold for one ``<alertitem>``."""
    alert: dict = {}
    for child in node.children:
        if child.tag == "instances":
            alert["instances"] = [
                {part.tag: part.text for part in instance.children
                 if part.tag in _ZAP_INSTANCE_FIELDS}
                for instance in child.children[:MAX_INSTANCES_PER_ALERT + 1]
                if instance.tag == "instance"
            ]
        elif child.tag in _ZAP_ALERT_FIELDS and child.tag not in alert:
            alert[child.tag] = child.text
    return alert


def _zap_alert(c: _Collector, site_url: str, alert: Any, stats: dict) -> None:
    if not isinstance(alert, dict):
        c.skip("alert", "alert is not an object")
        return
    stats["alerts"] += 1
    name = _safe_title(alert.get("alert") or alert.get("name"), 160)
    plugin = _line(alert.get("pluginid"), 40)
    riskcode = _scalar(alert.get("riskcode"), 8).strip()
    riskdesc = _line(alert.get("riskdesc"), 60)
    severity = _ZAP_RISK.get(riskcode) or _word_severity(riskdesc) or "info"
    tool_severity = _ZAP_RISK_LABEL.get(riskcode) or riskdesc.split(" (")[0]
    code = _scalar(alert.get("confidence"), 8).strip()
    if code in _ZAP_CONFIDENCE:
        confidence, tool_confidence = _ZAP_CONFIDENCE[code]
    else:
        confidence, tool_confidence = _confidence(alert.get("confidencedesc") or code)
    description = _html_to_text(alert.get("desc"))
    solution = _html_to_text(alert.get("solution"), MAX_SOLUTION_CHARS)
    other = _html_to_text(alert.get("otherinfo"), MAX_FIELD_CHARS)
    references = _refs([alert.get("reference")])
    cwe = _cwe_number(alert.get("cweid"))
    wasc = _int(_scalar(alert.get("wascid"), 12), 1, 10 ** 6)
    alert_ref = _line(alert.get("alertRef"), 40)

    instances = _items(alert.get("instances"), MAX_INSTANCES_PER_ALERT + 1)
    if len(instances) > MAX_INSTANCES_PER_ALERT:
        instances = instances[:MAX_INSTANCES_PER_ALERT]
        c.warn(f"an alert has more than {MAX_INSTANCES_PER_ALERT} instances; "
               "the rest were not read")
    if not instances:
        # Reports of old ZAP versions put the instance fields on the alert itself.
        instances = [alert if alert.get("uri") else {"uri": site_url}]
    for instance in instances:
        if c.full:
            return
        stats["instances"] += 1
        if not isinstance(instance, dict):
            c.skip(f"{plugin} {name}", "instance is not an object")
            continue
        url = _canon(instance.get("uri"))
        method = _method(instance.get("method"))
        label = f"{plugin or '?'} {name} {method} {url or _scalar(instance.get('uri'), 300)}"
        if not url and _scalar(instance.get("uri"), 16).strip():
            c.skip(label, "no usable URL")
            continue
        issue = _candidate(
            "zap", title=name, fallback=f"alert {plugin}" if plugin else "",
            severity=severity, tool_severity=tool_severity,
            confidence=confidence, tool_confidence=tool_confidence,
            url=_show_url(url), parameter=_line(instance.get("param"), 200),
            description=description, solution=solution,
            evidence=_line(instance.get("evidence"), MAX_EVIDENCE_CHARS),
            cwe=cwe, references=references, rule_id=plugin,
            extra={
                "method": method,
                "attack": _line(instance.get("attack"), MAX_FIELD_CHARS),
                "other_info": _html_to_text(instance.get("otherinfo"), MAX_FIELD_CHARS) or other,
                "alert_ref": alert_ref,
                "wasc_id": wasc,
            },
        )
        if c.add(label, issue, url=url):
            c.request(method, url, clip(f"{method} {urlsplit(url).path or '/'}", 160),
                      ("scanner:zap",) + ((f"rule:{plugin}",) if plugin else ()))


def _zap_site_url(site: dict, xml: bool) -> str:
    name = site.get("name" if xml else "@name")
    return _canon(name)


def _zap_xml(text: str, scope: Any) -> ScannerImport:
    c = _Collector("zap", "zap-xml", scope)
    stats = {"alerts": 0, "instances": 0}

    def on_record(site: dict, node: _Node) -> None:
        if not c.full:
            _zap_alert(c, _zap_site_url(site, True), _zap_node_to_alert(node), stats)

    root = _walk_xml(text, ("OWASPZAPReport",), "site", "alertitem", on_record)
    return c.finish(
        zap_version=_line(root.get("version"), 40),
        generated=_line(root.get("generated"), 80),
        **stats,
    )


def _zap_json(doc: Any, scope: Any) -> ScannerImport:
    if not isinstance(doc, dict) or not isinstance(doc.get("site"), (list, dict)):
        raise ImportError_("not a ZAP JSON report (no site array)")
    c = _Collector("zap", "zap-json", scope)
    stats = {"alerts": 0, "instances": 0}
    for site in _items(doc.get("site")):
        if not isinstance(site, dict):
            c.skip("site", "site is not an object")
            continue
        site_url = _zap_site_url(site, False)
        for alert in _items(site.get("alerts")):
            if c.full:
                break
            _zap_alert(c, site_url, alert, stats)
    return c.finish(
        zap_version=_line(doc.get("@version"), 40),
        generated=_line(doc.get("@generated"), 80),
        **stats,
    )


def import_zap_report(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import an OWASP ZAP traditional report, XML or JSON.

    Every alert instance becomes one candidate (use :func:`dedupe_issues` to
    collapse them) and, when it names a method, one :class:`ImportedRequest`
    with that method and URL. ``riskcode`` 0-3 maps to info/low/medium/high and
    the confidence code to a score. Instances whose URL is unusable or outside
    ``scope`` are skipped with a reason.

    Raises :class:`ImportError_` for oversized, empty, malformed or DTD-bearing
    documents and for anything that is not a ZAP report.
    """
    if isinstance(text_or_obj, (dict, list)):
        return _zap_json(text_or_obj, scope)
    text = _text_of(text_or_obj)
    if text.lstrip()[:1] == "<":
        return _zap_xml(text, scope)
    return _zap_json(_parse_json(text), scope)


# --------------------------------------------------------------------------- #
# SARIF 2.1.0
# --------------------------------------------------------------------------- #

def _sarif_text(value: Any) -> str:
    """``text`` of a SARIF message or multiformat string object."""
    return _scalar(_dict(value).get("text"))


def _sarif_message(result: dict, rule: dict) -> str:
    message = _dict(result.get("message"))
    text = _scalar(message.get("text"))
    if not text:
        key = _scalar(message.get("id"), 200)
        text = _sarif_text(_dict(rule.get("messageStrings")).get(key)) if key else ""
    arguments = [_scalar(item, 500) for item in _items(message.get("arguments"), 20)]
    if arguments and text:
        def fill(match: Any) -> str:
            index = int(match.group(1))
            return arguments[index] if index < len(arguments) else match.group(0)
        text = _SARIF_PLACEHOLDER.sub(fill, text)
    return text


def _sarif_rules(component: Any) -> tuple[list, dict]:
    rules = [rule for rule in _items(_dict(component).get("rules")) if isinstance(rule, dict)]
    by_id: dict = {}
    for rule in rules:
        rule_id = _scalar(rule.get("id"), 300)
        if rule_id and rule_id not in by_id:
            by_id[rule_id] = rule
    return rules, by_id


def _sarif_rule(result: dict, components: list) -> tuple[str, dict]:
    """``(rule id, rule object)`` for a result; the rule is ``{}`` when not described."""
    reference = _dict(result.get("rule"))
    rule_id = _scalar(result.get("ruleId"), 300) or _scalar(reference.get("id"), 300)
    index = _int(result.get("ruleIndex"))
    if index is None:
        index = _int(reference.get("index"))
    component = _int(_dict(reference.get("toolComponent")).get("index"))
    # Component 0 is the driver; extensions follow in document order.
    rules, by_id = components[component + 1] if (
        component is not None and component + 1 < len(components)) else components[0]
    if index is not None and index < len(rules):
        rule = rules[index]
        found = _scalar(rule.get("id"), 300)
        if not rule_id or found == rule_id or rule_id.startswith(found + "/"):
            return rule_id or found, rule
    if rule_id in by_id:
        return rule_id, by_id[rule_id]
    for _rules, ids in components:
        if rule_id in ids:
            return rule_id, ids[rule_id]
    return rule_id, {}


def _sarif_cwe(result: dict, rule: dict) -> list:
    values: list = []
    for holder in (rule, result):
        properties = _dict(holder.get("properties"))
        values.extend(_items(properties.get("tags"), 200))
        cwe = properties.get("cwe")
        values.extend(_items(cwe, 50) if isinstance(cwe, list) else [cwe])
    taxa = [_dict(item.get("target")) for item in _items(rule.get("relationships"), 50)
            if isinstance(item, dict)]
    taxa.extend(item for item in _items(result.get("taxa"), 50) if isinstance(item, dict))
    for target in taxa:
        component = _scalar(_dict(target.get("toolComponent")).get("name"), 40)
        if "cwe" in component.lower():
            identifier = _scalar(target.get("id"), 40).strip()
            values.append(identifier if not identifier.isdigit() else f"CWE-{identifier}")
    return _cwes(values)


def _sarif_location(result: dict, run: dict) -> tuple[str, str, str, int]:
    """``(location text, url, snippet, location count)`` of a result."""
    locations = [item for item in _items(result.get("locations"), 200) if isinstance(item, dict)]
    if not locations:
        return "", "", "", 0
    first = locations[0]
    physical = _dict(first.get("physicalLocation"))
    artifact = _dict(physical.get("artifactLocation"))
    uri = _text(artifact.get("uri"), 8_300).strip()
    if not uri:
        index = _int(artifact.get("index"))
        artifacts = run.get("artifacts")
        if index is not None and isinstance(artifacts, list) and index < len(artifacts):
            uri = _text(_dict(_dict(artifacts[index]).get("location")).get("uri"), 8_300).strip()
    region = _dict(physical.get("region"))
    snippet = _sarif_text(region.get("snippet"))
    url = _canon(uri)
    if url:
        return "", url, snippet, len(locations)
    if uri[:8].lower().startswith("file://"):
        uri = uri[7:]
    text = _line(uri, 500)
    if not text:
        logical = _items(first.get("logicalLocations"), 5)
        text = _line(_dict(logical[0]).get("fullyQualifiedName"), 500) if logical else ""
    line = _int(region.get("startLine"), 1)
    column = _int(region.get("startColumn"), 1)
    if text and line:
        text += f":{line}" + (f":{column}" if column else "")
    return text, "", snippet, len(locations)


def _sarif_result(c: _Collector, run: dict, driver_name: str, components: list,
                  result: Any) -> None:
    if not isinstance(result, dict):
        c.skip("result", "result is not an object")
        return
    rule_id, rule = _sarif_rule(result, components)
    kind = _line(result.get("kind"), 40) or "fail"
    shown_id = _line(rule_id, 200)
    if kind in ("pass", "notApplicable"):
        c.skip(f"{shown_id} ({kind})", "result is not a failure")
        return
    level = _scalar(result.get("level"), 20).strip().lower()
    if level not in _SARIF_LEVEL:
        level = _scalar(_dict(rule.get("defaultConfiguration")).get("level"), 20).strip().lower()
    if level not in _SARIF_LEVEL:
        level = "warning" if kind == "fail" else "none"
    rule_properties = _dict(rule.get("properties"))
    score = _score(rule_properties.get("security-severity"))
    if score is None:
        score = _score(_dict(result.get("properties")).get("security-severity"))
    severity = _score_severity(score) if score is not None else _SARIF_LEVEL[level]
    tool_severity = level if score is None else f"{level} (security-severity {score:g})"
    precision = _scalar(rule_properties.get("precision"), 20).strip().lower()

    message = _sarif_message(result, rule)
    short = _sarif_text(rule.get("shortDescription")) or _scalar(rule.get("name"), 400)
    full = _sarif_text(rule.get("fullDescription"))
    description = _block(message)
    extra_text = _block(full, 600)
    if extra_text and extra_text not in description:
        description = (description + "\n\n" + extra_text).strip()[:MAX_DESCRIPTION_CHARS]
    location, url, snippet, location_count = _sarif_location(result, run)

    fingerprints: dict = {}
    for source in ("partialFingerprints", "fingerprints"):
        for key, value in list(_dict(result.get(source)).items())[:10]:
            if len(fingerprints) < 10:
                fingerprints[_line(key, 60)] = _line(value, 100)
    title = _safe_title(short) or _safe_title(rule_id) or _safe_title(message.split("\n")[0], 120)
    issue = _candidate(
        "sarif", title=title, label=_safe_title(driver_name, 60) or "SARIF",
        severity=severity, tool_severity=tool_severity,
        confidence=_SARIF_PRECISION.get(precision, 0.4), tool_confidence=precision
        if precision in _SARIF_PRECISION else "",
        url=_show_url(url), location=location,
        description=description, evidence=_line(snippet, MAX_EVIDENCE_CHARS),
        cwe=_sarif_cwe(result, rule),
        references=_refs([rule.get("helpUri")]), rule_id=shown_id,
        extra={
            "driver": _line(driver_name, 80),
            "kind": kind if kind != "fail" else "",
            "locations": location_count if location_count > 1 else None,
            "fingerprints": fingerprints,
            "suppressed": True if _items(result.get("suppressions"), 1) else None,
        },
    )
    c.add(f"{shown_id} {url or location}", issue, url=url, scoped=bool(url))


def import_sarif(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import a SARIF 2.1.0 log (Semgrep, CodeQL and similar code scanners).

    Each result becomes one candidate. The rule is looked up by ``ruleIndex`` or
    ``ruleId`` in the driver and its extensions; ``security-severity`` (rule or
    result property) maps 7.0+/4.0+/above 0 to high/medium/low, otherwise
    ``level`` maps error/warning/note/none to high/medium/low/info. CWE ids come
    from rule and result tags, a ``cwe`` property and CWE taxonomy references.
    A code location is kept as ``location`` text (``file:line:column``) and is
    not subject to ``scope``; an http(s) artifact URI becomes ``url`` and is.
    Results of kind ``pass`` or ``notApplicable`` are skipped.

    Raises :class:`ImportError_` when the document is not a SARIF log.
    """
    doc = _json_of(text_or_obj)
    if not isinstance(doc, dict) or not isinstance(doc.get("runs"), list):
        raise ImportError_("not a SARIF log (no runs array)")
    c = _Collector("sarif", "sarif", scope)
    version = _line(doc.get("version"), 20)
    if version and not version.startswith("2.1"):
        c.warn(f"SARIF version {version} is not 2.1.x; fields may differ")
    drivers: list = []
    results_seen = 0
    for run in _items(doc.get("runs"), 200):
        if not isinstance(run, dict):
            c.skip("run", "run is not an object")
            continue
        tool = _dict(run.get("tool"))
        driver = _dict(tool.get("driver"))
        driver_name = _scalar(driver.get("name"), 200).strip() or "SARIF tool"
        shown = _line(driver_name, 80)
        if shown not in drivers and len(drivers) < 50:
            drivers.append(shown)
        components = [_sarif_rules(driver)]
        components.extend(_sarif_rules(item) for item in _items(tool.get("extensions"), 200))
        for result in _items(run.get("results")):
            if c.full:
                break
            results_seen += 1
            _sarif_result(c, run, driver_name, components, result)
    return c.finish(sarif_version=version, drivers=drivers, results=results_seen)


# --------------------------------------------------------------------------- #
# Nikto
# --------------------------------------------------------------------------- #

def _nikto_item(c: _Collector, origin: str, host: str, port: Optional[int], *, rule_id: Any,
                method: Any, path: Any, message: Any, references: Any, osvdb: Any,
                banner: str) -> None:
    text = _block(message, MAX_DESCRIPTION_CHARS)
    shown_id = _line(rule_id, 40)
    if not text:
        c.skip(f"nikto item {shown_id}", "no message")
        return
    url = _join(origin, path)
    verb = _method(method)
    osvdb_id = _int(_scalar(osvdb, 12), 1)
    issue = _candidate(
        "nikto", title=_safe_title(text.split("\n")[0], 140),
        severity="info", confidence=0.3, url=_show_url(url), host=host,
        description=text, references=_refs([references]), rule_id=shown_id,
        extra={"method": verb, "osvdb": osvdb_id, "banner": banner},
    )
    label = f"{shown_id} {verb} {url or host}"
    if c.add(label, issue, url=url, host=host, port=port) and url:
        c.request(verb, url, clip(f"{verb} {urlsplit(url).path or '/'}", 160),
                  ("scanner:nikto",) + ((f"rule:{shown_id}",) if shown_id else ()))


def _nikto_json(doc: Any, scope: Any) -> ScannerImport:
    entries = _items(doc)
    if not entries or not any(
            isinstance(entry, dict) and isinstance(entry.get("vulnerabilities"), list)
            for entry in entries):
        raise ImportError_("not a Nikto JSON report (no vulnerabilities array)")
    c = _Collector("nikto", "nikto-json", scope)
    hosts = 0
    for entry in entries:
        if not isinstance(entry, dict) or not isinstance(entry.get("vulnerabilities"), list):
            c.skip("host entry", "no vulnerabilities array")
            continue
        hosts += 1
        host = _host(entry.get("host")) or _host(entry.get("ip"))
        port = _int(entry.get("port"), 1, 65535)
        if port not in (None, 80, 443):
            c.warn("Nikto JSON does not record the scheme; http was assumed for ports other "
                   "than 443")
        origin = _origin("https" if port == 443 else "http", host, port)
        banner = _line(entry.get("banner"), 120)
        for item in _items(entry.get("vulnerabilities")):
            if c.full:
                break
            if not isinstance(item, dict):
                c.skip("nikto item", "item is not an object")
                continue
            _nikto_item(
                c, origin, host, port, rule_id=item.get("id"), method=item.get("method"),
                path=item.get("url"), message=item.get("msg"),
                references=item.get("references"), osvdb=item.get("OSVDB"), banner=banner)
    return c.finish(hosts=hosts)


def _nikto_xml(text: str, scope: Any) -> ScannerImport:
    c = _Collector("nikto", "nikto-xml", scope)
    seen_hosts: set = set()

    def on_record(details: dict, node: _Node) -> None:
        if c.full:
            return
        origin = _canon(details.get("sitename"))
        host = _host(details.get("targethostname")) or _host(details.get("targetip"))
        port = _int(details.get("targetport"), 1, 65535)
        if origin:
            host = host or _url_host(origin)
        else:
            origin = _origin("https" if port == 443 else "http", host, port)
        seen_hosts.add(host)
        _nikto_item(
            c, origin, host, port, rule_id=node.attrs.get("id"),
            method=node.attrs.get("method"),
            path=node.value("uri") or node.value("namelink"),
            message=node.value("description"), references=node.value("references"),
            osvdb=node.attrs.get("osvdbid"), banner=_line(details.get("targetbanner"), 120))

    root = _walk_xml(text, ("niktoscan", "niktoscans"), "scandetails", "item", on_record,
                     doctype_names=("niktoscan", "niktoscans"))
    return c.finish(hosts=len(seen_hosts), nikto_version=_line(root.get("version"), 40))


def import_nikto(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Nikto output: JSON (``-Format json``) or XML (``-Format xml``).

    JSON: a host object, or a list of them, with ``host``, ``ip``, ``port``,
    ``banner`` and ``vulnerabilities`` (``id``, ``method``, ``url``, ``msg``,
    ``references`` or ``OSVDB``). XML: ``niktoscan`` / ``scandetails`` /
    ``item`` with ``description`` and ``uri``. Nikto does not rate its output,
    so every candidate has severity ``info``; each item also yields an
    :class:`ImportedRequest` with its method and URL.

    Raises :class:`ImportError_` for malformed documents; JSON written by old
    Nikto versions is sometimes not valid JSON and is refused as such.
    """
    if isinstance(text_or_obj, (dict, list)):
        return _nikto_json(text_or_obj, scope)
    text = _text_of(text_or_obj)
    if text.lstrip()[:1] == "<":
        return _nikto_xml(text, scope)
    return _nikto_json(_parse_json(text), scope)


# --------------------------------------------------------------------------- #
# WPScan
# --------------------------------------------------------------------------- #

_WPSCAN_KEYS = ("interesting_findings", "version", "main_theme", "plugins", "themes")
_WPSCAN_NOT_IMPORTED = (
    "users", "config_backups", "db_exports", "timthumbs", "medias", "password_attack",
)


def _wpscan_refs(value: Any) -> tuple[list, list]:
    """``(links, CVE ids)`` from a WPScan ``references`` object."""
    references = _dict(value)
    cves = _cves(_items(references.get("cve"), 50), bare=True)
    return _refs(_items(references.get("url"), 50)), cves


def _wpscan_vulns(c: _Collector, target: str, kind: str, slug: str, component: dict,
                  number: Optional[str] = None) -> None:
    location = _canon(component.get("location")) or target
    if number is None:
        number = _line(_dict(component.get("version")).get("number"), 40)
    for vuln in _items(component.get("vulnerabilities")):
        if c.full:
            return
        if not isinstance(vuln, dict):
            c.skip(f"{kind} {slug}", "vulnerability is not an object")
            continue
        title = _safe_title(vuln.get("title"), 180)
        if not title:
            c.skip(f"{kind} {slug}", "vulnerability without a title")
            continue
        links, cves = _wpscan_refs(vuln.get("references"))
        known = f"installed version {number}" if number else "installed version not identified"
        issue = _candidate(
            "wpscan", title=title, severity="medium",
            # Without a version WPScan lists every advisory of the component.
            confidence=0.5 if number else 0.2,
            tool_confidence="version match" if number else "version unknown",
            url=_show_url(location),
            description=f"Advisory listed for {kind} {slug} ({known}).",
            references=links, rule_id=clip(f"{kind}:{slug}", 120),
            extra={
                "component": slug, "component_type": kind, "installed_version": number,
                "fixed_in": _line(vuln.get("fixed_in"), 40), "cve": cves,
            },
        )
        c.add(f"{kind} {slug}: {title}", issue, url=location)


def import_wpscan_json(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import WPScan ``--format json`` output.

    Imported: ``interesting_findings`` (info), the WordPress ``version`` (low
    when WPScan calls it insecure, else info) and the advisory titles listed
    under ``vulnerabilities`` of the version, ``main_theme``, ``plugins`` and
    ``themes`` (medium, with ``fixed_in`` and CVE ids in ``extra``). Enumerated
    users, backups and media are not imported; a warning names what was left.

    Raises :class:`ImportError_` when the document is not WPScan output.
    """
    doc = _json_of(text_or_obj)
    if not isinstance(doc, dict) or not (
            "target_url" in doc or any(key in doc for key in _WPSCAN_KEYS)):
        raise ImportError_("not a WPScan JSON report")
    c = _Collector("wpscan", "wpscan-json", scope)
    target = _canon(doc.get("effective_url")) or _canon(doc.get("target_url"))
    if "scan_aborted" in doc:
        c.warn(f"WPScan aborted the scan: {_line(doc.get('scan_aborted'), 200)}")

    for finding in _items(doc.get("interesting_findings")):
        if c.full:
            break
        if not isinstance(finding, dict):
            c.skip("interesting finding", "finding is not an object")
            continue
        url = _canon(finding.get("url")) or target
        kind = _line(finding.get("type"), 60)
        confidence, tool_confidence = _confidence(finding.get("confidence"))
        entries = [_scalar(item, 300) for item in _items(finding.get("interesting_entries"), 20)]
        links, _cve = _wpscan_refs(finding.get("references"))
        issue = _candidate(
            "wpscan", title=_safe_title(finding.get("to_s"), 180), fallback=kind,
            severity="info", confidence=confidence, tool_confidence=tool_confidence,
            url=_show_url(url), evidence=_line("; ".join(entries), MAX_EVIDENCE_CHARS),
            references=links, rule_id=kind,
            extra={"found_by": _line(finding.get("found_by"), 120)},
        )
        c.add(f"interesting finding {kind} {url}", issue, url=url)

    version = doc.get("version")
    if isinstance(version, dict) and not c.full:
        number = _line(version.get("number"), 40)
        status = _line(version.get("status"), 40)
        confidence, tool_confidence = _confidence(version.get("confidence"))
        if number:
            issue = _candidate(
                "wpscan",
                title=_safe_title(f"WordPress version {number} identified"
                                  + (f" ({status})" if status else "")),
                severity="low" if status.lower() == "insecure" else "info",
                tool_severity=status, confidence=confidence, tool_confidence=tool_confidence,
                url=_show_url(target), rule_id="wordpress-version",
                extra={"found_by": _line(version.get("found_by"), 120),
                       "release_date": _line(version.get("release_date"), 40)},
            )
            c.add(f"wordpress version {number}", issue, url=target)
        _wpscan_vulns(c, target, "wordpress", "core", version, number)

    main_theme = doc.get("main_theme")
    if isinstance(main_theme, dict):
        slug = _line(main_theme.get("slug"), 80) or "main theme"
        _wpscan_vulns(c, target, "theme", slug, main_theme)
    for kind, key in (("plugin", "plugins"), ("theme", "themes")):
        for slug, component in list(_dict(doc.get(key)).items())[:MAX_CONTAINER_ITEMS]:
            if c.full:
                break
            if isinstance(component, dict):
                _wpscan_vulns(c, target, kind, _line(slug, 80) or kind, component)

    left = [key for key in _WPSCAN_NOT_IMPORTED if doc.get(key)]
    if left:
        c.warn("WPScan sections not imported: " + ", ".join(left))
    return c.finish(target=_show_url(target))


# --------------------------------------------------------------------------- #
# testssl.sh
# --------------------------------------------------------------------------- #

def _testssl_finding(c: _Collector, entry: Any, host: str, ip: str, port: Optional[int],
                     include_info: bool, tally: dict) -> None:
    if not isinstance(entry, dict):
        c.skip("testssl entry", "entry is not an object")
        return
    rule_id = _line(entry.get("id"), 80)
    level = _scalar(entry.get("severity"), 20).strip().upper()
    finding = _line(entry.get("finding"), MAX_EVIDENCE_CHARS)
    if not rule_id or not level:
        c.skip(f"testssl entry {rule_id}", "no id or severity")
        return
    if "ip" in entry and not host:
        name, _slash, address = _scalar(entry.get("ip"), 300).partition("/")
        host, ip = _host(name) or _host(address), _host(address)
    if port is None:
        port = _int(entry.get("port"), 1, 65535)
    where = f"{host}:{port}" if host and port else host
    if level in ("WARN", "FATAL"):
        c.warn(f"testssl {level.lower()} for {where or 'unknown host'}: {rule_id}: "
               f"{clip(finding, 160)}")
        return
    if level not in _TESTSSL_SEVERITY and level not in _TESTSSL_NOT_IMPORTED:
        c.skip(f"{rule_id} {where}", "unknown severity value")
        return
    if level in _TESTSSL_NOT_IMPORTED and not (include_info and level == "INFO"):
        tally[level] = tally.get(level, 0) + 1
        return
    issue = _candidate(
        "testssl", title=_safe_title(f"{rule_id}: {finding}" if finding else rule_id, 160),
        severity=_TESTSSL_SEVERITY[level], tool_severity=level, confidence=0.6,
        location=where, host=host, description=finding,
        cwe=_cwes([entry.get("cwe")]), rule_id=rule_id,
        extra={"ip": ip if ip != host else "", "port": port,
               "cve": _cves([entry.get("cve")])},
    )
    c.add(f"{rule_id} {where}", issue, host=host, port=port)


def import_testssl_json(text_or_obj: Any, *, scope: Any = None,
                        include_info: bool = False) -> ScannerImport:
    """Import testssl.sh JSON: ``--jsonfile`` (flat list) or ``--jsonfile-pretty``.

    Each entry has ``id``, ``severity`` and ``finding``; the flat form also has
    ``ip`` (``"host/address"``) and ``port``, the pretty form groups entries
    under ``scanResult`` items with ``targetHost``, ``ip`` and ``port``.
    ``LOW`` to ``CRITICAL`` entries become candidates located at ``host:port``.
    ``OK``, ``INFO`` and ``DEBUG`` entries are only counted in
    ``meta["not_imported"]`` (``include_info=True`` imports ``INFO``), and
    ``WARN`` / ``FATAL`` entries become warnings.

    Raises :class:`ImportError_` when the document is not testssl output.
    """
    doc = _json_of(text_or_obj)
    c = _Collector("testssl", "testssl-json", scope)
    tally: dict = {}
    include = bool(include_info)
    if isinstance(doc, list):
        if not any(isinstance(item, dict) and "id" in item and "finding" in item
                   for item in doc[:MAX_CONTAINER_ITEMS]):
            raise ImportError_("not a testssl JSON report (no id/finding entries)")
        c.result.format = "testssl-json-flat"
        for entry in _items(doc, 500_000):
            if c.full:
                break
            _testssl_finding(c, entry, "", "", None, include, tally)
    elif isinstance(doc, dict) and isinstance(doc.get("scanResult"), list):
        c.result.format = "testssl-json-pretty"
        for target in _items(doc.get("scanResult")):
            if not isinstance(target, dict):
                c.skip("scan result", "scan result is not an object")
                continue
            host = _host(target.get("targetHost")) or _host(target.get("ip"))
            ip = _host(target.get("ip"))
            port = _int(target.get("port"), 1, 65535)
            for section in list(target.values())[:200]:
                if not isinstance(section, list):
                    continue
                for entry in section[:MAX_CONTAINER_ITEMS]:
                    if c.full:
                        break
                    if isinstance(entry, dict) and "id" in entry:
                        _testssl_finding(c, entry, host, ip, port, include, tally)
    else:
        raise ImportError_("not a testssl JSON report")
    return c.finish(not_imported=dict(sorted(tally.items())))


# --------------------------------------------------------------------------- #
# Trivy
# --------------------------------------------------------------------------- #

def _trivy_severity(value: Any) -> tuple[str, str]:
    level = _scalar(value, 20).strip().upper()
    return _TRIVY_SEVERITY.get(level, "info"), level if level in _TRIVY_SEVERITY else ""


def import_trivy_json(text_or_obj: Any) -> ScannerImport:
    """Import a Trivy JSON report (``--format json``, schema version 2).

    ``Results[].Vulnerabilities`` become candidates named after the advisory id
    and package, ``Results[].Misconfigurations`` with status ``FAIL`` after the
    check id, and ``Results[].Secrets`` after the rule that matched (the matched
    text is never copied). Locations are the Trivy target, not URLs, so there is
    no scope filter. Licence results are not imported.

    Raises :class:`ImportError_` when the document is not a Trivy report.
    """
    doc = _json_of(text_or_obj)
    if not isinstance(doc, dict) or not (
            isinstance(doc.get("Results"), list) or "SchemaVersion" in doc):
        raise ImportError_("not a Trivy JSON report (no Results array)")
    c = _Collector("trivy", "trivy-json", None)
    passed = 0
    for entry in _items(doc.get("Results")):
        if not isinstance(entry, dict):
            c.skip("result", "result is not an object")
            continue
        target = _line(entry.get("Target"), 300)
        kind = _line(entry.get("Type"), 40)
        for vuln in _items(entry.get("Vulnerabilities")):
            if c.full:
                break
            if not isinstance(vuln, dict):
                c.skip(f"vulnerability in {target}", "vulnerability is not an object")
                continue
            advisory = _line(vuln.get("VulnerabilityID"), 60)
            package = _line(vuln.get("PkgName"), 120)
            installed = _line(vuln.get("InstalledVersion"), 60)
            if not advisory and not package:
                c.skip(f"vulnerability in {target}", "no advisory id or package")
                continue
            severity, level = _trivy_severity(vuln.get("Severity"))
            summary = _block(vuln.get("Title"), 300)
            detail = _block(vuln.get("Description"), MAX_DESCRIPTION_CHARS - 320)
            path = _line(vuln.get("PkgPath"), 300)
            issue = _candidate(
                "trivy",
                title=_safe_title(f"{advisory or 'advisory'} in {package} {installed}".strip()),
                severity=severity, tool_severity=level, confidence=0.6,
                tool_confidence="version match",
                location=f"{target} ({path})" if path else target,
                description="\n\n".join(part for part in (summary, detail) if part),
                cwe=_cwes(_items(vuln.get("CweIDs"), 50)),
                references=_refs([vuln.get("PrimaryURL")] + _items(vuln.get("References"), 50)),
                rule_id=advisory,
                extra={
                    "package": package, "installed_version": installed,
                    "fixed_version": _line(vuln.get("FixedVersion"), 120),
                    "advisory_status": _line(vuln.get("Status"), 40),
                    "target_type": kind, "cve": _cves([advisory]),
                },
            )
            c.add(f"{advisory} {package} {target}", issue, scoped=False)
        for check in _items(entry.get("Misconfigurations")):
            if c.full:
                break
            if not isinstance(check, dict):
                c.skip(f"misconfiguration in {target}", "check is not an object")
                continue
            if _scalar(check.get("Status"), 20).strip().upper() == "PASS":
                passed += 1
                continue
            check_id = _line(check.get("ID") or check.get("AVDID"), 60)
            severity, level = _trivy_severity(check.get("Severity"))
            cause = _dict(check.get("CauseMetadata"))
            line = _int(cause.get("StartLine"), 1)
            issue = _candidate(
                "trivy",
                title=_safe_title(f"{check_id} {_scalar(check.get('Title'), 400)}".strip()),
                severity=severity, tool_severity=level, confidence=0.6,
                location=f"{target}:{line}" if line and target else target,
                description="\n\n".join(part for part in (
                    _block(check.get("Message"), 600),
                    _block(check.get("Description"), 1_200)) if part),
                solution=_block(check.get("Resolution"), MAX_SOLUTION_CHARS),
                references=_refs([check.get("PrimaryURL")] + _items(check.get("References"), 50)),
                rule_id=check_id,
                extra={"target_type": kind, "check_type": _line(check.get("Type"), 80)},
            )
            c.add(f"{check_id} {target}", issue, scoped=False)
        for secret in _items(entry.get("Secrets")):
            if c.full:
                break
            if not isinstance(secret, dict):
                c.skip(f"secret in {target}", "secret is not an object")
                continue
            rule_id = _line(secret.get("RuleID"), 80)
            severity, level = _trivy_severity(secret.get("Severity"))
            line = _int(secret.get("StartLine"), 1)
            name = _scalar(secret.get("Title"), 300) or rule_id
            issue = _candidate(
                "trivy", title=_safe_title(f"secret pattern matched: {name}"),
                severity=severity, tool_severity=level, confidence=0.5,
                location=f"{target}:{line}" if line and target else target,
                description="A secret-detection rule matched; the matched text was not imported.",
                rule_id=rule_id,
                extra={"category": _line(secret.get("Category"), 60), "target_type": kind},
            )
            c.add(f"secret {rule_id} {target}", issue, scoped=False)
    return c.finish(
        artifact=_line(doc.get("ArtifactName"), 200),
        artifact_type=_line(doc.get("ArtifactType"), 60),
        passed_checks=passed,
    )


# --------------------------------------------------------------------------- #
# Semgrep
# --------------------------------------------------------------------------- #

def import_semgrep_json(text_or_obj: Any) -> ScannerImport:
    """Import Semgrep ``--json`` output.

    Each ``results[]`` entry (``check_id``, ``path``, ``start``, ``extra`` with
    ``message``, ``severity``, ``metadata``, ``lines``) becomes one candidate
    located at ``path:line:column``. ERROR/WARNING/INFO map to
    high/medium/low; ``metadata.confidence``, ``metadata.cwe`` and
    ``metadata.references`` are used when present. Locations are files, so
    there is no scope filter.

    Raises :class:`ImportError_` when the document is not Semgrep output.
    """
    doc = _json_of(text_or_obj)
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
        raise ImportError_("not a Semgrep JSON report (no results array)")
    c = _Collector("semgrep", "semgrep-json", None)
    for result in _items(doc.get("results")):
        if c.full:
            break
        if not isinstance(result, dict):
            c.skip("result", "result is not an object")
            continue
        check_id = _line(result.get("check_id"), 200)
        path = _line(_text(result.get("path")), 500)
        if not check_id:
            c.skip(f"result in {path}", "no check_id")
            continue
        start = _dict(result.get("start"))
        line = _int(start.get("line"), 1)
        column = _int(start.get("col"), 1)
        location = path
        if path and line:
            location += f":{line}" + (f":{column}" if column else "")
        extra = _dict(result.get("extra"))
        metadata = _dict(extra.get("metadata"))
        level = _scalar(extra.get("severity"), 20).strip().upper()
        label = _scalar(metadata.get("confidence"), 20).strip().upper()
        lines = _scalar(extra.get("lines"))
        if lines.strip().lower() == "requires login":
            lines = ""
        cwe = metadata.get("cwe")
        issue = _candidate(
            "semgrep", title=_safe_title(check_id),
            severity=_SEMGREP_SEVERITY.get(level, "info"), tool_severity=_line(level, 20),
            confidence=_SEMGREP_CONFIDENCE.get(label, 0.4),
            tool_confidence=label.lower() if label in _SEMGREP_CONFIDENCE else "",
            location=location, description=_block(extra.get("message")),
            evidence=_line(lines, MAX_EVIDENCE_CHARS),
            cwe=_cwes(_items(cwe, 50) if isinstance(cwe, list) else [cwe]),
            references=_refs(_items(metadata.get("references"), 50)
                             + [metadata.get("source"), metadata.get("shortlink")]),
            rule_id=check_id,
            extra={
                "category": _line(metadata.get("category"), 60),
                "suppressed": True if extra.get("is_ignored") is True else None,
            },
        )
        c.add(f"{check_id} {location}", issue, scoped=False)
    errors = len(_items(doc.get("errors")))
    if errors:
        c.warn(f"Semgrep recorded {errors} errors during the scan; coverage may be incomplete")
    return c.finish(semgrep_version=_line(doc.get("version"), 40))


# --------------------------------------------------------------------------- #
# Generic CSV
# --------------------------------------------------------------------------- #

def _normal_header(value: Any) -> str:
    return "".join(char for char in _scalar(value, 200).lower() if char.isalnum())


def _csv_delimiter(text: str) -> str:
    """The delimiter that splits the first non-empty line into the most cells."""
    for raw in text[:PREFIX_SCAN_CHARS].split("\n", 20)[:20]:
        if raw.strip():
            line = re.sub(r'"[^"]{0,2000}"', "", raw[:8_192])
            counts = [line.count(mark) for mark in _CSV_DELIMITERS]
            return _CSV_DELIMITERS[counts.index(max(counts))]
    return ","


def _csv_auto_mapping(headers: list, taken: dict) -> dict:
    """Field -> column index by header aliases; ``taken`` holds explicit choices."""
    mapping = dict(taken)
    used = set(mapping.values())
    normal = [_normal_header(header) for header in headers]
    for name in _CSV_FIELDS:
        if name in mapping:
            continue
        for alias in _CSV_ALIASES[name]:
            index = next((i for i, header in enumerate(normal)
                          if header == alias and i not in used), None)
            if index is not None:
                mapping[name] = index
                used.add(index)
                break
    return mapping


def _csv_explicit_mapping(mapping: Any, headers: list) -> dict:
    if mapping is None:
        return {}
    if not isinstance(mapping, dict):
        raise ValueError("mapping must be a dict of field name to column header or index")
    resolved: dict = {}
    lowered = [header.strip().lower() for header in headers]
    normal = [_normal_header(header) for header in headers]
    for name, column in mapping.items():
        if name not in _CSV_FIELDS:
            raise ValueError(f"unknown mapping field {clip(name, 40)!r}; use one of {_CSV_FIELDS}")
        if isinstance(column, int) and not isinstance(column, bool):
            index = column if 0 <= column < len(headers) else None
        else:
            wanted = _scalar(column, 200).strip().lower()
            index = lowered.index(wanted) if wanted in lowered else None
            if index is None and _normal_header(wanted) in normal:
                index = normal.index(_normal_header(wanted))
        if index is None:
            raise ImportError_(f"CSV has no column {clip(column, 60)!r} for field {name!r}")
        resolved[name] = index
    return resolved


def _defuse(value: str, stats: dict) -> str:
    """Neutralise a spreadsheet formula prefix; plain numbers are left alone.

    Leading whitespace and non-printable characters are skipped first. They are
    dropped when the cell is cleaned for display, which would otherwise leave
    the formula character at the start of the value.
    """
    stripped = value.strip(" ")
    if not stripped:
        return value
    start = 0
    while start < len(stripped) and (
            stripped[start].isspace() or not stripped[start].isprintable()):
        start += 1
    lead = stripped[start:]
    if not lead:
        return ""
    if stripped[0] in "\t\r" or (lead[0] in "=+-@" and not _PLAIN_NUMBER.fullmatch(lead)):
        stats["neutralised_cells"] += 1
        return "'" + lead
    return value


def _header_key(header: str, index: int) -> str:
    """A header as a safe ``extra`` key: one line, no markup, no formula prefix."""
    name = _defuse(_line(header, 60).translate(_ANGLE_TABLE), {"neutralised_cells": 0})
    return name or f"column_{index + 1}"


def import_generic_csv(text: Any, *, mapping: Optional[dict] = None,
                       scope: Any = None) -> ScannerImport:
    """Import a CSV of findings that has a header row.

    Columns are matched by common header names (title/name, severity/risk,
    url/host/asset, description, cwe, evidence, parameter, confidence,
    references, rule id, solution). ``mapping`` overrides that per field:
    ``{"title": "Vuln Name", "severity": 3}`` maps a field to a header (case
    insensitive) or a 0-based column index. Columns that are not mapped are kept
    under ``extra`` by header name. The delimiter (comma, semicolon, tab or
    pipe) is taken from the header line.

    Severity labels and decimal CVSS scores are mapped; any other value imports
    as ``info`` with a warning. The url/host cell is used as a URL when it is
    one, else as a host name, else as ``location`` text. Formula prefixes are
    neutralised (see the module docstring).

    Raises :class:`ImportError_` when the text is empty, has no usable title
    column, or a mapped header is missing; ``ValueError`` for a malformed
    ``mapping`` argument.
    """
    if isinstance(text, (dict, list)):
        raise ImportError_("expected CSV text, not a parsed object")
    content = _text_of(text).replace("\x00", "")
    c = _Collector("csv", "csv", scope)
    stats = {"neutralised_cells": 0}
    delimiter = _csv_delimiter(content)
    reader = csv.reader(io.StringIO(content, newline=""), delimiter=delimiter)
    headers: list = []
    columns: dict = {}
    extra_columns: list = []
    rows = 0
    unknown_severity = 0
    try:
        for row in reader:
            if not any(cell.strip() for cell in row):
                continue
            if not headers:
                headers = [cell.strip().lstrip("\ufeff")[:200] for cell in row[:MAX_CSV_COLUMNS]]
                if len(row) > MAX_CSV_COLUMNS:
                    c.warn(f"only the first {MAX_CSV_COLUMNS} columns were read")
                columns = _csv_auto_mapping(headers, _csv_explicit_mapping(mapping, headers))
                if not any(name in columns for name in ("title", "rule_id", "description")):
                    raise ImportError_(
                        "CSV header has no recognisable title column; pass mapping={'title': ...}")
                mapped = set(columns.values())
                extra_columns = [
                    (index, _header_key(header, index))
                    for index, header in enumerate(headers) if index not in mapped
                ][:MAX_EXTRA_KEYS]
                continue
            if rows >= MAX_CSV_ROWS:
                c.result.truncated = True
                c.warn(f"row limit of {MAX_CSV_ROWS} reached; remaining rows were not read")
                break
            rows += 1
            if c.full:
                break
            line_no = reader.line_num

            def cell(name: str, _row: list = row) -> str:
                index = columns.get(name)
                return _row[index] if index is not None and index < len(_row) else ""

            raw_title = cell("title").strip()
            rule_id = _line(_defuse(cell("rule_id"), stats), 120)
            description = _block(_defuse(cell("description"), stats))
            title = _safe_title(_defuse(raw_title, stats)) or rule_id or _safe_title(
                description.split("\n")[0], 100)
            if not title:
                c.skip(f"line {line_no}", "no title")
                continue
            raw_severity = cell("severity").strip()
            severity = _word_severity(raw_severity)
            if severity is None:
                severity = "info"
                if raw_severity:
                    unknown_severity += 1
            confidence, tool_confidence = _confidence(_defuse(cell("confidence"), stats))

            url = ""
            host = ""
            location = ""
            for name in ("url", "host"):
                value = cell(name).strip()
                if not value:
                    continue
                if not url:
                    url = _canon(value)
                    if url:
                        continue
                if not host:
                    host = _host(value)
                    if host:
                        continue
                location = location or _line(_defuse(value, stats), 300)
            extra: dict = {}
            for index, header in extra_columns:
                if index < len(row) and row[index].strip():
                    extra[header] = _line(_defuse(row[index], stats), MAX_FIELD_CHARS)
            issue = _candidate(
                "csv", title=title, severity=severity,
                tool_severity=_line(_defuse(raw_severity, stats), 40),
                confidence=confidence, tool_confidence=tool_confidence,
                url=_show_url(url), location=location, host=host or _url_host(url),
                parameter=_line(_defuse(cell("parameter"), stats), 200),
                description=description,
                solution=_block(_defuse(cell("solution"), stats), MAX_SOLUTION_CHARS),
                evidence=_line(_defuse(cell("evidence"), stats), MAX_EVIDENCE_CHARS),
                cwe=_cwe_number(cell("cwe")), references=_refs([cell("references")]),
                rule_id=rule_id, extra=extra,
            )
            c.add(f"line {line_no}: {title}", issue, url=url, host=host)
    except csv.Error as exc:
        c.warn(f"CSV parsing stopped near line {reader.line_num}: {clip(exc, 120)}")
    if not headers:
        raise ImportError_("CSV has no header row")
    if unknown_severity:
        c.warn(f"{unknown_severity} rows had a severity value that was not recognised; "
               "they were imported as info")
    return c.finish(
        rows=rows,
        delimiter={"\t": "tab"}.get(delimiter, delimiter),
        columns={name: _header_key(headers[index], index)
                 for name, index in sorted(columns.items())},
        neutralised_cells=stats["neutralised_cells"],
    )


def _looks_like_csv(text: str) -> bool:
    delimiter = _csv_delimiter(text)
    for raw in text[:PREFIX_SCAN_CHARS].split("\n", 20)[:20]:
        if raw.strip():
            try:
                row = next(csv.reader([raw[:8_192]], delimiter=delimiter), [])
            except csv.Error:
                return False
            columns = _csv_auto_mapping([cell.strip() for cell in row[:MAX_CSV_COLUMNS]], {})
            return len(row) >= 2 and "title" in columns and len(columns) >= 2
    return False


# --------------------------------------------------------------------------- #
# Detection and dispatch
# --------------------------------------------------------------------------- #

def _detect_object(doc: Any) -> Optional[str]:
    if isinstance(doc, dict):
        if isinstance(doc.get("runs"), list) and (
                "version" in doc or "sarif" in _scalar(doc.get("$schema"), 300).lower()):
            return "sarif"
        if isinstance(doc.get("site"), (list, dict)) and (
                any(key in doc for key in ("@version", "@generated", "@programName"))
                or any(isinstance(site, dict) and "alerts" in site
                       for site in _items(doc.get("site"), 50))):
            return "zap"
        if isinstance(doc.get("Results"), list) or (
                "SchemaVersion" in doc and "ArtifactName" in doc):
            return "trivy"
        if isinstance(doc.get("scanResult"), list):
            return "testssl"
        if isinstance(doc.get("results"), list):
            results = doc["results"]
            if any(key in doc for key in ("errors", "paths", "skipped_rules")) or any(
                    isinstance(item, dict) and "check_id" in item for item in results[:20]):
                return "semgrep"
        if "interesting_findings" in doc or (
                "target_url" in doc and any(key in doc for key in _WPSCAN_KEYS)):
            return "wpscan"
        if isinstance(doc.get("vulnerabilities"), list) and ("host" in doc or "ip" in doc):
            return "nikto"
        return None
    if isinstance(doc, list):
        sample = [item for item in doc[:50] if isinstance(item, dict)]
        if any("id" in item and "finding" in item and "severity" in item for item in sample):
            return "testssl"
        if any(isinstance(item.get("vulnerabilities"), list) and ("host" in item or "ip" in item)
               for item in sample):
            return "nikto"
    return None


def _detect(data: Any) -> tuple[Optional[str], Any]:
    """``(tool, payload)``; the payload is the parsed JSON object or the text."""
    if isinstance(data, (dict, list)):
        return _detect_object(data), data
    text = _text_of(data)
    first = text.lstrip()[:1]
    if first == "<":
        root = _xml_root(text)
        tool = {"OWASPZAPReport": "zap", "niktoscan": "nikto", "niktoscans": "nikto"}.get(root)
        return tool, text
    if first in ("{", "["):
        doc = _parse_json(text)
        return _detect_object(doc), doc
    return ("csv" if _looks_like_csv(text) else None), text


def detect_report_format(text_or_obj: Any) -> Optional[str]:
    """One of :data:`SUPPORTED_TOOLS`, or ``None`` when the report is not recognised.

    XML is recognised by its root element from a bounded prefix; JSON is parsed
    and recognised by its top-level keys; CSV by a header row with a title
    column and at least one more known column. Never raises. A positive answer
    does not mean the import will succeed.
    """
    try:
        return _detect(text_or_obj)[0]
    except ImportError_:
        return None


def import_scanner_report(text_or_obj: Any, *, tool: Optional[str] = None,
                          scope: Any = None) -> ScannerImport:
    """Import a report with the importer for ``tool``, or detect the format.

    ``tool`` is one of :data:`SUPPORTED_TOOLS` (a few aliases such as
    ``"owasp-zap"`` are accepted); ``None`` or ``"auto"`` detects it. Trivy and
    Semgrep reports hold code and package locations, so ``scope`` is not applied
    to them and a warning says so.

    Raises :class:`ImportError_` for an unknown tool name, an unrecognised
    format, or whatever the chosen importer raises.
    """
    payload = text_or_obj
    if tool is None or (isinstance(tool, str) and tool.strip().lower() == "auto"):
        name, payload = _detect(text_or_obj)
        if name is None:
            raise ImportError_(
                "unrecognised report format; supported: " + ", ".join(SUPPORTED_TOOLS))
    else:
        name = _TOOL_ALIASES.get(str(tool).strip().lower()[:40])
        if name is None:
            raise ImportError_(
                f"unknown tool {clip(tool, 40)!r}; supported: " + ", ".join(SUPPORTED_TOOLS))
    if name == "zap":
        return import_zap_report(payload, scope=scope)
    if name == "sarif":
        return import_sarif(payload, scope=scope)
    if name == "nikto":
        return import_nikto(payload, scope=scope)
    if name == "wpscan":
        return import_wpscan_json(payload, scope=scope)
    if name == "testssl":
        return import_testssl_json(payload, scope=scope)
    if name == "csv":
        return import_generic_csv(payload, scope=scope)
    result = import_trivy_json(payload) if name == "trivy" else import_semgrep_json(payload)
    if scope is not None and result.issues:
        result.warn(
            f"scope was not applied to {len(result.issues)} code or package locations; "
            "they are not URLs"
        )
    return result


# --------------------------------------------------------------------------- #
# Deduplication and signals
# --------------------------------------------------------------------------- #

def _family(issue: dict) -> str:
    """URL with id-like path segments generalised and the query removed, or the file."""
    url = _text(issue.get("url"), MAX_URL_CHARS)
    if url:
        try:
            parts = urlsplit(url)
        except ValueError:
            return url.split("?", 1)[0]
        segments = [
            "{id}" if _ID_SEGMENT.fullmatch(segment) else segment
            for segment in parts.path.split("/")[:64]
        ]
        return f"{parts.scheme}://{parts.netloc}{'/'.join(segments)}"
    location = _text(issue.get("location"), MAX_URL_CHARS)
    return _LINE_SUFFIX.sub("", location) or _text(issue.get("host"), 300)


def _instances(issue: dict) -> int:
    count = issue.get("instances")
    return count if isinstance(count, int) and not isinstance(count, bool) and count > 0 else 1


def dedupe_issues(issues: Iterable[Any]) -> list[dict]:
    """Collapse candidates with the same tool, rule, URL family and parameter.

    The URL family is the URL without its query and with numeric, UUID and long
    hexadecimal path segments generalised; for code locations it is the file
    without line and column. The first candidate of a group is kept (as a copy)
    with ``instances`` set to the group size, the highest severity and
    confidence of the group, and up to ``MAX_INSTANCE_LOCATIONS`` distinct
    places under ``extra["instance_locations"]``. Order follows first
    appearance; entries that are not dicts are ignored; inputs are not modified.
    """
    groups: dict = {}
    try:
        iterator = iter(issues)
    except TypeError:
        return []
    for issue in iterator:
        if not isinstance(issue, dict):
            continue
        rule = _scalar(issue.get("tool_rule_id"), 300) or _scalar(issue.get("title"), 400)
        key = (_scalar(issue.get("tool"), 40), rule, _family(issue),
               _scalar(issue.get("parameter"), 300))
        place = _text(issue.get("url"), MAX_URL_CHARS) or _text(
            issue.get("location"), MAX_URL_CHARS)
        group = groups.get(key)
        if group is None:
            merged = _copy_issue(issue)
            merged["instances"] = _instances(issue)
            merged["severity"] = _known_severity(issue.get("severity"))
            groups[key] = (merged, [place] if place else [])
            continue
        merged, places = group
        merged["instances"] += _instances(issue)
        severity = _known_severity(issue.get("severity"))
        if _SEVERITY_RANK[severity] > _SEVERITY_RANK[merged["severity"]]:
            merged["severity"] = severity
        confidence = issue.get("confidence")
        current = merged.get("confidence")
        if isinstance(confidence, (int, float)) and not isinstance(confidence, bool) and (
                not isinstance(current, (int, float)) or confidence > current):
            merged["confidence"] = confidence
        if place and place not in places and len(places) < MAX_INSTANCE_LOCATIONS:
            places.append(place)
    result: list = []
    for merged, places in groups.values():
        if len(places) > 1:
            extra = dict(merged["extra"]) if isinstance(merged.get("extra"), dict) else {}
            extra["instance_locations"] = list(places)
            merged["extra"] = extra
        result.append(merged)
    return result


def _slug(value: Any, fallback: str) -> str:
    return _SLUG.sub("-", _scalar(value, 200).lower()).strip("-")[:60].strip("-") or fallback


def to_signals(issues: Iterable[Any]) -> list[Signal]:
    """Review signals for candidates, highest review priority first.

    Accepts candidate dicts (or a :class:`ScannerImport`). Each signal keeps the
    tool's rating as a priority, never a verdict: ``detail`` carries
    ``status: "unverified"`` and the standing note. Titles are sanitised again,
    so a dict built elsewhere cannot carry markup into a signal title.
    Duplicate (kind, location, parameter) entries are emitted once.
    """
    if isinstance(issues, ScannerImport):
        issues = issues.issues
    signals: list = []
    seen: set = set()
    try:
        iterator = iter(issues)
    except TypeError:
        return []
    for issue in iterator:
        if not isinstance(issue, dict):
            continue
        tool = _slug(issue.get("tool"), "scanner")
        rule_id = _line(issue.get("tool_rule_id"), 200).translate(_ANGLE_TABLE)
        title = _safe_title(issue.get("title"), MAX_TITLE_CHARS + 60)
        if not title:
            continue
        kind = f"scanner.{tool}.{_slug(rule_id or title, 'issue')}"
        location = _line(_text(issue.get("url")), MAX_URL_CHARS) or _line(
            _text(issue.get("location")), 500)
        parameter = _line(issue.get("parameter"), 200)
        key = (kind, location, parameter)
        if key in seen:
            continue
        seen.add(key)
        confidence = issue.get("confidence")
        if isinstance(confidence, bool) or not isinstance(confidence, (int, float)) \
                or not math.isfinite(confidence):
            confidence = 0.3
        cwe = [_line(item, 20) for item in _items(issue.get("cwe"), MAX_CWE)]
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=kind,
            title=title,
            severity=_known_severity(issue.get("severity")),
            confidence=min(max(float(confidence), 0.0), 1.0),
            evidence=_line(issue.get("evidence"), MAX_EVIDENCE_CHARS),
            location=location,
            detail={
                "tool": tool,
                "tool_rule_id": rule_id,
                "tool_severity": _line(issue.get("tool_severity"), 60),
                "parameter": parameter,
                "cwe": [item for item in cwe if item],
                "instances": _instances(issue),
                "status": STATUS_UNVERIFIED,
                "note": VERIFY_NOTE,
            },
            references=tuple(_refs(_items(issue.get("references"), MAX_REFERENCES))),
        ))
    return sort_signals(signals)
