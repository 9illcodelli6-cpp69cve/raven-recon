"""Offline importer for tfsec's JSON output (``tfsec --format json``).

The researcher ran tfsec, a Terraform static-analysis security scanner, against
infrastructure-as-code they were authorised to review and saved the result.
This importer reads that saved document and turns each reported result into a
*candidate for manual verification*, in the same shape
:mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.checkov` returns: a plain dict with a factual title,
tfsec's severity mapped to RAVEN's ``info``/``low``/``medium``/``high`` review
priority, a confidence, the file-and-resource location, references and
``status: "unverified"``.
**Signals are review priorities, never verdicts.** A tfsec result is a lead to
verify by hand, never a finding.

This is a *Terraform IaC static-analysis* importer, distinct from the Checkov
IaC-policy importer (:mod:`raven.importers.checkov`): a different tool, a
different rule-id namespace (tfsec's ``aws-s3-...`` style ids, not Checkov's
``CKV_...``) and a different schema (a top-level ``results`` array, each entry
with a ``location`` object of ``filename``/``start_line``/``end_line``). Like
the code/package locations in the SARIF/Trivy/Checkov importers, a tfsec
location is a file path and a resource address, not a web URL, so ``scope`` is
not applied to it.

What it handles, from ``tfsec --format json`` output:

* a top-level object with a ``results`` array (``null`` means no results);
* each ``results[]`` entry (``rule_id``, ``long_id``, ``rule_description``,
  ``rule_provider``, ``severity`` (``CRITICAL``/``HIGH``/``MEDIUM``/``LOW``),
  ``location`` (``{"filename", "start_line", "end_line"}``), ``resource``,
  ``links`` (an array of documentation URLs) and ``resolution``) becomes one
  candidate located at ``filename:start_line (resource)``.

Limits, by design:

* Nothing is run, fetched, written or sent; tfsec is never invoked. Only the
  text or already-parsed object handed in is transformed, and JSON is parsed
  with the standard library and nothing else.
* ``CRITICAL``/``HIGH`` map to ``high``, ``MEDIUM`` to ``medium``, ``LOW`` to
  ``low`` and a missing or unknown ``severity`` to ``info`` review priority (a
  priority for a human, never a verdict); the original string stays in
  ``tool_severity``.
* The ``links`` http(s) URLs are carried as neutral references and
  ``resolution`` as a neutral remediation note. No reference is ever followed.
* File and resource locations are not URLs, so ``scope`` cannot filter them:
  every candidate is kept and, when a ``scope`` is supplied, a warning records
  that it was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. A result past the cap is dropped and the import is
  marked truncated. A malformed document, or one that is not tfsec output,
  raises :class:`raven.importers.base.ImportError_`; a malformed record inside a
  valid document is skipped with a reason, never raised.
"""
from __future__ import annotations

import json
from typing import Any, Optional

from .base import ImportError_
from .scanner_reports import (
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    MAX_SOLUTION_CHARS,
    ScannerImport,
    _block,
    _candidate,
    _Collector,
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
    "MAX_PATH_CHARS",
    "MAX_RESOURCE_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_LINKS",
    "ScannerImport",
    "import_tfsec",
]

TOOL = "tfsec"
FORMATS = ("tfsec-json",)

# tfsec severity string -> RAVEN review priority. A review priority is a place
# in a human's queue, never a statement that anything is confirmed.
_TFSEC_SEVERITY = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "info",
    "NONE": "info",
    "UNKNOWN": "info",
}

# tfsec does not state a per-result confidence, so the certainty of the
# observation sits at a single neutral value: a result is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_RESULTS = 50_000
MAX_PATH_CHARS = 300
MAX_RESOURCE_CHARS = 200
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500
MAX_LINKS = 50


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _severity(value: Any) -> tuple[str, str]:
    """``(review priority, tool_severity)`` from tfsec's ``severity`` field.

    A missing or unknown severity maps to ``info`` review priority and leaves
    ``tool_severity`` empty.
    """
    level = _scalar(value, 20).strip().upper()
    return _TFSEC_SEVERITY.get(level, "info"), level if level in _TFSEC_SEVERITY else ""


def _start_line(location: Any) -> Optional[int]:
    """The ``start_line`` of a tfsec ``location`` object as a line number."""
    return _int(_dict(location).get("start_line"), 0)


def _location(filename: str, line: Optional[int], resource: str) -> str:
    """``filename:line (resource)`` from already-sanitised parts."""
    base = filename
    if base and line:
        base = f"{base}:{line}"
    if base and resource:
        return _line(f"{base} ({resource})", MAX_LOCATION_CHARS)
    return _line(base or resource or "", MAX_LOCATION_CHARS)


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
    raise ImportError_("expected tfsec output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One result -> one candidate
# --------------------------------------------------------------------------- #

def _tfsec_result(c: _Collector, result: Any) -> None:
    if not isinstance(result, dict):
        c.skip("result", "result is not an object")
        return
    rule_id = _line(result.get("rule_id"), MAX_ID_CHARS)
    rule_description = _safe_title(result.get("rule_description"))
    if not rule_id and not rule_description:
        c.skip("result", "no rule_id or rule_description")
        return

    location_obj = result.get("location")
    filename = _line(_text(_dict(location_obj).get("filename")), MAX_PATH_CHARS)
    resource = _line(_text(result.get("resource")), MAX_RESOURCE_CHARS)
    line = _start_line(location_obj)
    location = _location(filename, line, resource)
    severity, tool_severity = _severity(result.get("severity"))

    issue = _candidate(
        "tfsec",
        label="tfsec",
        title=rule_description,
        fallback=rule_id,
        severity=severity,
        tool_severity=tool_severity,
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        # ``resolution`` is tfsec's own remediation text, carried neutrally.
        solution=_block(result.get("resolution"), MAX_SOLUTION_CHARS),
        # ``links`` are documentation URLs; they are neutral references only.
        references=_refs(_items(result.get("links"), MAX_LINKS)),
        rule_id=rule_id,
        extra={
            "kind": "iac_misconfiguration",
            "rule_provider": _line(result.get("rule_provider"), 60),
            "long_id": _line(result.get("long_id"), MAX_ID_CHARS),
            "resource": resource,
            "file_path": filename,
        },
    )
    # File and resource locations are not URLs, so the scope is not applied.
    c.add(f"{rule_id or rule_description} {location}", issue, scoped=False)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_tfsec(text: Any, *, scope: Any = None) -> ScannerImport:
    """Import tfsec's JSON output (``tfsec --format json``).

    Accepts a top-level object with a ``results`` array (``null`` means no
    results). Each ``results[]`` entry becomes one candidate located at
    ``filename:start_line (resource)``, in the :class:`ScannerImport` shape.
    ``CRITICAL``/``HIGH`` map to RAVEN's ``high``, ``MEDIUM`` to ``medium``,
    ``LOW`` to ``low`` and a missing or unknown ``severity`` to ``info`` review
    priority; the ``links`` URLs are carried as references and ``resolution`` as
    a neutral note. Each result is an unverified lead, never a finding.

    File and resource locations are not URLs, so ``scope`` cannot filter them:
    every candidate is kept and, when a ``scope`` is supplied, a warning notes
    it was not applied. A malformed JSON document, or one that is not tfsec
    output, raises :class:`ImportError_`; a malformed record inside a valid
    document is skipped with a reason.
    """
    doc = _load_document(text)
    if not isinstance(doc, dict) or "results" not in doc:
        raise ImportError_("not a tfsec JSON report (no results array)")

    raw = doc.get("results")
    if raw is None:                 # tfsec writes null when there are no results
        raw = []
    if not isinstance(raw, list):
        raise ImportError_("tfsec 'results' is not an array")

    c = _Collector(TOOL, FORMATS[0], scope)
    truncated = len(raw) > MAX_RESULTS
    for result in _items(raw, MAX_RESULTS):
        if c.full:
            break
        _tfsec_result(c, result)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"result limit of {MAX_RESULTS} reached; remaining results were not read")

    return c.finish(results=min(len(raw), MAX_RESULTS))
