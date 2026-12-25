"""Offline importer for Bandit's ``-f json`` output (Python SAST).

The researcher ran Bandit (``bandit -f json -r <path>``) over Python source they
were authorised to review and saved the result. This importer reads that saved
document and turns each finding into a *candidate for manual verification*, in
the same shape :mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.semgrep` returns: a plain dict with a factual title,
Bandit's severity mapped to RAVEN's ``info``/``low``/``medium``/``high`` review
priority, a confidence, the ``file:line`` source location, redacted evidence,
CWE ids, references and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** A Bandit result is a lead to
verify by hand, never a finding.

This is a *source-code* finding importer: each location is a ``file:line``
position (like a SARIF code location or a Semgrep result), never a web URL, so
it is modelled on :func:`scanner_reports.import_semgrep_json`'s code-location
handling rather than on a web-scanner importer. It is distinct from Semgrep and
Checkmarx: Bandit is Python-specific and writes its own ``results`` objects. It
reuses :mod:`scanner_reports`' helpers and reads Bandit's own JSON object, never
a SARIF export.

What it handles, from the native ``bandit -f json`` object:

* a top-level object with a ``results`` array (a top-level ``metrics`` object
  alongside is tolerated and ignored); each result's ``test_id`` (e.g. ``B105``),
  ``test_name``, ``filename``, ``line_number``, ``issue_severity``
  (``LOW``/``MEDIUM``/``HIGH``), ``issue_confidence``
  (``LOW``/``MEDIUM``/``HIGH``), ``issue_text``, ``more_info`` (a URL) and
  ``issue_cwe`` (``{"id": ..., "link": ...}``).
* Each result becomes one candidate located at ``filename:line_number`` with
  ``test_id + test_name`` as the rule.

Limits, by design:

* Nothing is run, fetched, written or sent; Bandit is never invoked. Only the
  text or already-parsed object handed in is transformed. JSON is parsed with
  the standard library and nothing else.
* ``HIGH``/``MEDIUM``/``LOW`` map to RAVEN's ``high``/``medium``/``low`` review
  priority (a priority for a human, never a verdict); the original string stays
  in ``tool_severity``. An unknown severity falls back to ``info``.
  ``issue_confidence`` (``HIGH``/``MEDIUM``/``LOW``) sets a bounded, neutral
  confidence; a tool's own certainty is a lead, never a conclusion.
* ``issue_cwe.id`` is carried as a CWE id and ``issue_cwe.link`` / ``more_info``
  that are http(s) links are carried as references. No reference is ever
  followed.
* Source locations are files, not URLs, so ``scope`` cannot filter them: every
  candidate is kept and, when a ``scope`` is supplied, a warning records that it
  was not applied to the code locations.
* Evidence (``code``) is the researcher's OWN captured source, with
  credential-shaped fragments redacted by the base helpers and clipped; no
  crafted string is ever invented or emitted. ``issue_text`` is clipped.
* Every field is bounded; a result past the result cap is dropped and the
  result is marked truncated. A malformed document, or one that is not Bandit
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
    _items,
    _line,
    _refs,
    _safe_title,
    _scalar,
    _text,
    _text_of,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "DEFAULT_CONFIDENCE",
    "MAX_RESULTS",
    "ScannerImport",
    "import_bandit",
]

TOOL = "bandit"
FORMATS = ("bandit-json",)

# Bandit issue_severity -> RAVEN review priority. A review priority is a place in
# a human's queue, never a statement that anything is confirmed.
_BANDIT_SEVERITY = {
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNDEFINED": "info",
}

# issue_confidence -> a bounded, neutral confidence. A tool's own certainty is
# capped well below a conclusion; a match is a lead to verify.
_BANDIT_CONFIDENCE = {"HIGH": 0.7, "MEDIUM": 0.5, "LOW": 0.3}

# A Bandit result with no stated confidence is still only a lead to verify, so
# the certainty of the observation sits at a single neutral value.
DEFAULT_CONFIDENCE = 0.4

MAX_RESULTS = 50_000


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _cwe_id(value: Any) -> list:
    """CWE ids from ``issue_cwe`` (a ``{"id": ..., "link": ...}`` object, or a
    bare number/string in older Bandit output)."""
    if isinstance(value, dict):
        return _cwe_number(value.get("id"))
    if isinstance(value, bool) or value is None:
        return []
    if isinstance(value, (int, str)):
        return _cwe_number(value)
    return []


def _cwe_link(value: Any) -> str:
    """The ``issue_cwe.link`` URL, if any, as text (never a non-string type)."""
    return _text(value.get("link"), 2_000) if isinstance(value, dict) else ""


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #

def _load_document(data: Any) -> Any:
    """A parsed document from an object, or from bounded str/bytes via stdlib json."""
    if isinstance(data, dict):
        return data
    if isinstance(data, (str, bytes, bytearray)):
        text = _text_of(data)               # bounds size; raises when empty/oversized
        try:
            return json.loads(text)
        except ValueError as exc:           # malformed JSON is reported, never raised raw
            raise ImportError_(f"malformed JSON: {str(exc)[:200]}") from None
    raise ImportError_("expected Bandit output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One result -> one candidate
# --------------------------------------------------------------------------- #

def _bandit_result(c: _Collector, result: Any) -> None:
    if not isinstance(result, dict):
        c.skip("result", "result is not an object")
        return
    test_id = _line(result.get("test_id"), 40)
    test_name = _line(result.get("test_name"), 200)
    filename = _line(_text(result.get("filename")), 500)
    if not test_id:
        c.skip(f"result in {filename}" if filename else "result", "no test_id")
        return

    rule = " ".join(part for part in (test_id, test_name) if part)
    line = _int(result.get("line_number"), 1)
    location = filename
    if filename and line:
        location += f":{line}"

    severity = _scalar(result.get("issue_severity"), 20).strip().upper()
    confidence = _scalar(result.get("issue_confidence"), 20).strip().upper()
    issue_cwe = result.get("issue_cwe")

    issue = _candidate(
        "bandit", label="Bandit", title=_safe_title(rule), fallback=filename,
        severity=_BANDIT_SEVERITY.get(severity, "info"),
        tool_severity=_line(severity, 20),
        confidence=_BANDIT_CONFIDENCE.get(confidence, DEFAULT_CONFIDENCE),
        tool_confidence=confidence.lower() if confidence in _BANDIT_CONFIDENCE else "",
        location=location,
        description=_block(result.get("issue_text")),
        evidence=_line(result.get("code"), MAX_EVIDENCE_CHARS),
        cwe=_cwe_id(issue_cwe),
        references=_refs([result.get("more_info"), _cwe_link(issue_cwe)]),
        rule_id=rule,
        extra={
            "test_id": test_id,
            "col_offset": _int(result.get("col_offset"), 0),
        },
    )
    # Source locations are files, not URLs, so the scope cannot be applied to them.
    c.add(f"{rule} {location}", issue, scoped=False)


def import_bandit(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Bandit's native ``-f json`` output (Python SAST).

    Each ``results[]`` entry (``test_id``, ``test_name``, ``filename``,
    ``line_number``, ``issue_severity``, ``issue_confidence``, ``issue_text``,
    ``more_info`` and ``issue_cwe``) becomes one candidate in the
    :class:`ScannerImport` shape, located at ``filename:line_number`` with
    ``test_id + test_name`` as the rule. ``HIGH``/``MEDIUM``/``LOW`` map to
    RAVEN's ``high``/``medium``/``low`` review priority (an unknown severity
    falls back to ``info``); ``issue_confidence`` sets a bounded, neutral
    confidence; ``issue_cwe.id`` is carried as a CWE id and ``more_info`` /
    ``issue_cwe.link`` links as references. A result is an unverified lead,
    never a finding.

    Source locations are files, so ``scope`` cannot filter them: every candidate
    is kept and, when a ``scope`` is supplied, a warning notes it was not applied
    to the code locations. A malformed JSON document, or one that is not Bandit
    output, raises :class:`ImportError_`; a malformed result inside a valid
    document is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
        raise ImportError_("not a Bandit JSON report (no results array)")

    c = _Collector(TOOL, FORMATS[0], scope)
    results = doc["results"]
    truncated = len(results) > MAX_RESULTS
    for result in results[:MAX_RESULTS]:
        if c.full:
            break
        _bandit_result(c, result)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"result limit of {MAX_RESULTS} reached; remaining results were not read")

    errors = len(_items(doc.get("errors")))
    if errors:
        c.warn(f"Bandit recorded {errors} errors during the scan; coverage may be incomplete")
    return c.finish(results=min(len(results), MAX_RESULTS))
