"""Offline importer for Checkmarx SAST JSON results.

The researcher ran Checkmarx over source code they were authorised to review and
saved the JSON result. This importer reads that saved document and turns each
result into a *candidate for manual verification*, in the same shape
:mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.semgrep` returns: a plain dict with a factual title,
Checkmarx's severity mapped to RAVEN's ``info``/``low``/``medium``/``high``
review priority, a confidence, the ``file:line`` source location, redacted
evidence, CWE ids and ``status: "unverified"``. **Signals are review
priorities, never verdicts.** A Checkmarx result is a lead to verify by hand,
never a finding, and nothing here says anything is "vulnerable" or
"exploitable" — a fact the captured data does not establish is left to be
confirmed.

This is a *source-code* finding importer, like
:func:`raven.importers.semgrep.import_semgrep`: each location is a ``file:line``
position (never a web URL), so the ``scope`` cannot filter it. It reuses that
module's / :mod:`scanner_reports`'s helpers and returns the same
:class:`ScannerImport` result type. It reads Checkmarx's own JSON, distinct from
the Semgrep (:mod:`raven.importers.semgrep`), Trivy and Snyk formats.

What it handles, tolerating the field-name variation across Checkmarx products:

* a top-level object with a ``results`` array, or ``scanResults`` /
  ``vulnerabilities`` (one level of nesting under those keys is tolerated too);
* each result's query/rule name (``queryName`` or ``name``), ``severity``
  (``High``/``Medium``/``Low``/``Info``, or the numeric CxSAST code), source
  location from ``fileName``/``sourceFileName`` + ``line``/``sourceLine`` (and,
  when those are absent, the first entry of a ``nodes`` array that carries a
  ``fileName``/``line``), a ``description`` or ``comment``, and a ``cweId``.

Limits, by design:

* Nothing is run, fetched, written or sent; Checkmarx is never invoked. Only the
  text or already-parsed object handed in is transformed. JSON is parsed with
  the standard library and nothing else.
* ``High``/``Medium``/``Low``/``Info`` map to RAVEN's
  ``high``/``medium``/``low``/``info`` review priority (a priority for a human,
  never a verdict); the original string stays in ``tool_severity``. An unknown
  severity falls back to ``info``.
* ``cweId`` is carried as a neutral CWE id reference; no reference is followed.
* Evidence (a captured code snippet, when the first node carries one) is the
  researcher's OWN captured source, with credential-shaped fragments redacted by
  the base helpers and clipped; no crafted string is ever invented or emitted.
  Descriptions are clipped.
* Source locations are files, not URLs, so ``scope`` cannot filter them: every
  candidate is kept and, when a ``scope`` is supplied, a warning records that it
  was not applied to the code locations.
* Every field is bounded; a result past the issue cap is dropped and the result
  is marked truncated. A malformed document, or one that is not Checkmarx
  output, raises :class:`raven.importers.base.ImportError_`; a malformed result
  inside a valid document is skipped with a reason, never raised.
"""
from __future__ import annotations

import json
from typing import Any

from .base import ImportError_
from .scanner_reports import (
    MAX_EVIDENCE_CHARS,
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    _Collector,
    _block,
    _candidate,
    _cwe_number,
    _dict,
    _int,
    _line,
    _safe_title,
    _scalar,
    _text,
    _text_of,
    _word_severity,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "DEFAULT_CONFIDENCE",
    "MAX_RESULTS",
    "MAX_NODES",
    "ScannerImport",
    "import_checkmarx",
]

TOOL = "checkmarx"
FORMATS = ("checkmarx-json",)

# Checkmarx severity string -> RAVEN review priority. A review priority is a
# place in a human's queue, never a statement that anything is confirmed.
_CHECKMARX_SEVERITY = {
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "info",
    "INFORMATION": "info",
    "INFORMATIONAL": "info",
    "CRITICAL": "high",
}
# Some CxSAST exports write the severity as a numeric code instead of a word.
_NUMERIC_SEVERITY = {"4": "high", "3": "high", "2": "medium", "1": "low", "0": "info"}

# Checkmarx does not state a per-result confidence, so the certainty of the
# observation sits at a single neutral value well below a conclusion: a match is
# a lead to verify by hand.
DEFAULT_CONFIDENCE = 0.4

MAX_RESULTS = 50_000
MAX_NODES = 10_000

# Field-name variants across Checkmarx products, most specific first.
_RESULT_KEYS = ("results", "scanResults", "vulnerabilities")
_QUERY_KEYS = ("queryName", "name", "query", "ruleName", "rule")
_FILE_KEYS = ("fileName", "sourceFileName", "sourceFile", "fileNameFrom", "file")
_LINE_KEYS = ("line", "sourceLine", "lineNumber", "lineNo")
_COLUMN_KEYS = ("column", "sourceColumn", "col", "columnNo")
_DESCRIPTION_KEYS = ("description", "comment", "remark", "details")
_CWE_KEYS = ("cweId", "cwe", "cweID", "cwe_id")
_SNIPPET_KEYS = ("snippet", "code", "codeSnippet", "line_snippet", "sourceSnippet")


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _first(mapping: dict, keys: tuple) -> Any:
    """The value of the first present key, so field-name variants are tolerated."""
    for key in keys:
        if key in mapping:
            return mapping.get(key)
    return None


def _nodes(value: Any) -> list:
    """A bounded list of result ``nodes`` (each a dict), skipping non-dict entries."""
    if not isinstance(value, list):
        return []
    return [node for node in value[:MAX_NODES] if isinstance(node, dict)]


def _severity(value: Any) -> str:
    """Map a Checkmarx severity (word or numeric code) to a review priority."""
    raw = _scalar(value, 40).strip()
    mapped = _CHECKMARX_SEVERITY.get(raw.upper())
    if mapped is None:
        mapped = _NUMERIC_SEVERITY.get(raw)
    if mapped is None:
        mapped = _word_severity(raw)
    return mapped or "info"


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #

def _load_document(data: Any) -> Any:
    """A parsed document from an object, or from bounded str/bytes via stdlib json."""
    if isinstance(data, (dict, list)):
        return data
    if isinstance(data, (str, bytes, bytearray)):
        text = _text_of(data)               # bounds size; raises when empty/oversized
        try:
            return json.loads(text)
        except ValueError as exc:           # malformed JSON is reported, never raised raw
            raise ImportError_(f"malformed JSON: {str(exc)[:200]}") from None
    raise ImportError_("expected Checkmarx output as str, bytes or a parsed JSON object")


def _find_results(doc: dict) -> list:
    """The results array, tolerating ``results``/``scanResults``/``vulnerabilities``.

    One level of nesting under those keys (e.g. ``{"scanResults": {"results":
    [...]}}``) is tolerated. Returns ``None`` when no such array is present.
    """
    for key in _RESULT_KEYS:
        value = doc.get(key)
        if isinstance(value, list):
            return value
    for key in _RESULT_KEYS:
        inner = doc.get(key)
        if isinstance(inner, dict):
            for nested in _RESULT_KEYS:
                value = inner.get(nested)
                if isinstance(value, list):
                    return value
    return None


# --------------------------------------------------------------------------- #
# One result -> one candidate
# --------------------------------------------------------------------------- #

def _checkmarx_result(c: _Collector, result: Any) -> None:
    if not isinstance(result, dict):
        c.skip("result", "result is not an object")
        return

    query = _line(_first(result, _QUERY_KEYS), 200)
    nodes = _nodes(result.get("nodes"))
    first_node = nodes[0] if nodes else {}
    last_node = nodes[-1] if nodes else {}

    file_name = _line(_text(_first(result, _FILE_KEYS)), 500)
    line = _int(_first(result, _LINE_KEYS), 1)
    column = _int(_first(result, _COLUMN_KEYS), 1)
    if not file_name and first_node:
        file_name = _line(_text(_first(first_node, _FILE_KEYS)), 500)
        line = line or _int(_first(first_node, _LINE_KEYS), 1)
        column = column or _int(_first(first_node, _COLUMN_KEYS), 1)

    if not query:
        c.skip(f"result in {file_name}" if file_name else "result", "no query/rule name")
        return

    location = file_name
    if file_name and line:
        location += f":{line}" + (f":{column}" if column else "")

    raw_severity = _scalar(_first(result, ("severity", "severityName")), 40).strip()
    snippet = _first(result, _SNIPPET_KEYS)
    if snippet is None and first_node:
        snippet = _first(first_node, _SNIPPET_KEYS)

    issue = _candidate(
        "checkmarx", title=_safe_title(query), fallback=file_name, label="Checkmarx",
        severity=_severity(raw_severity),
        tool_severity=_line(raw_severity, 40),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(_first(result, _DESCRIPTION_KEYS)),
        evidence=_line(_text(snippet), MAX_EVIDENCE_CHARS),
        cwe=_cwe_number(_first(result, _CWE_KEYS)),
        rule_id=query,
        extra={
            "category": _line(_first(result, ("group", "category", "queryPath")), 120),
            "state": _line(_first(result, ("state", "status", "resultState")), 60),
            "end_line": _int(_first(last_node, _LINE_KEYS), 1) if last_node else None,
        },
    )
    # Source locations are files, not URLs, so the scope cannot be applied to them.
    c.add(f"{query} {location}", issue, scoped=False)


def import_checkmarx(text: Any, *, scope: Any = None) -> ScannerImport:
    """Import Checkmarx SAST JSON results.

    Each result (in a top-level ``results``, ``scanResults`` or
    ``vulnerabilities`` array) becomes one candidate in the
    :class:`ScannerImport` shape, located at ``file:line`` from the result's
    ``fileName``/``line`` (or the first ``nodes`` entry that carries them). The
    query/rule name (``queryName`` or ``name``) is the rule; ``severity``
    (``High``/``Medium``/``Low``/``Info``, or the numeric CxSAST code) maps to
    RAVEN's ``high``/``medium``/``low``/``info`` review priority (an unknown
    severity falls back to ``info``); the ``description`` or ``comment`` is
    carried as clipped text; and ``cweId`` is carried as a neutral CWE id
    reference. A result is an unverified lead, never a finding.

    Source locations are files, so ``scope`` cannot filter them: every candidate
    is kept and, when a ``scope`` is supplied, a warning notes it was not applied
    to the code locations. A malformed JSON document, or one that is not
    Checkmarx output, raises :class:`ImportError_`; a malformed result inside a
    valid document is skipped with a reason.
    """
    doc = _load_document(text)
    if not isinstance(doc, dict):
        raise ImportError_("not a Checkmarx JSON report (expected a top-level object)")
    results = _find_results(doc)
    if results is None:
        raise ImportError_("not a Checkmarx JSON report (no results array)")

    c = _Collector(TOOL, FORMATS[0], scope)
    truncated = len(results) > MAX_RESULTS
    for result in results[:MAX_RESULTS]:
        if c.full:
            break
        _checkmarx_result(c, result)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"result limit of {MAX_RESULTS} reached; remaining results were not read")

    return c.finish(
        results=min(len(results), MAX_RESULTS),
        checkmarx_version=_line(_first(doc, ("scanId", "scanID", "version", "reportId")), 40),
    )
