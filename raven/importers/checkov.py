"""Offline importer for Checkov's JSON output (``checkov -o json``).

The researcher ran Checkov against infrastructure-as-code they were authorised
to review (Terraform, CloudFormation, Kubernetes manifests, a Dockerfile, and
the like) and saved the result. This importer reads that saved document and
turns each *failed* policy check into a *candidate for manual verification*, in
the same shape :mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.trivy` returns: a plain dict with a factual title,
Checkov's severity mapped to RAVEN's ``info``/``low``/``medium``/``high`` review
priority, a confidence, the file-and-resource location, references and
``status: "unverified"``.
**Signals are review priorities, never verdicts.** A Checkov failed check is a
lead to verify by hand, never a finding.

This is an *IaC-policy* scan importer, distinct from the dependency/config scan
of :mod:`raven.importers.trivy` (Trivy has misconfigurations too, but Checkov is
IaC-policy-specific, with its own ``CKV_...`` check ids and a ``failed_checks``
schema) and from the SAST importers. Checkov locations are file paths and
resource addresses, not web URLs, so (like the code/package locations in the
SARIF/Trivy importers) ``scope`` is not applied to them.

What it handles, from ``checkov -o json`` output:

* a top-level object with ``check_type`` and ``results``
  (``{"failed_checks": [...], "passed_checks": [...]}``);
* the multi-framework variant whose top level is a *list* of such objects.
* each ``failed_checks[]`` entry (``check_id``, ``check_name``, ``file_path``,
  ``file_line_range`` (``[start, end]``), ``resource``, ``guideline`` (a URL),
  ``severity`` (sometimes ``null``) and ``bc_check_id``) becomes one candidate
  located at ``file_path:line (resource)``. ``passed_checks`` are ignored.

Limits, by design:

* Nothing is run, fetched, written or sent; Checkov is never invoked. Only the
  text or already-parsed object handed in is transformed, and JSON is parsed
  with the standard library and nothing else.
* ``CRITICAL``/``HIGH`` map to ``high``, ``MEDIUM`` to ``medium``, ``LOW`` to
  ``low`` and a missing/unknown ``severity`` to ``info`` review priority (a
  priority for a human, never a verdict); the original string stays in
  ``tool_severity``.
* The ``guideline`` http(s) link is carried as a neutral reference. No reference
  is ever followed.
* File and resource locations are not URLs, so ``scope`` cannot filter them:
  every candidate is kept and, when a ``scope`` is supplied, a warning records
  that it was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. A result past the cap is dropped and the import is
  marked truncated. A malformed document, or one that is not Checkov output,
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
    ScannerImport,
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
    "MAX_FRAMEWORKS",
    "MAX_PATH_CHARS",
    "MAX_RESOURCE_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "ScannerImport",
    "import_checkov",
]

TOOL = "checkov"
FORMATS = ("checkov-json",)

# Checkov severity string -> RAVEN review priority. A review priority is a place
# in a human's queue, never a statement that anything is confirmed.
_CHECKOV_SEVERITY = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFO": "info",
    "NONE": "info",
    "UNKNOWN": "info",
}

# Checkov does not state a per-check confidence, so the certainty of the
# observation sits at a single neutral value: a failed check is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_FRAMEWORKS = 500
MAX_PATH_CHARS = 300
MAX_RESOURCE_CHARS = 200
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _severity(value: Any) -> tuple[str, str]:
    """``(review priority, tool_severity)`` from Checkov's ``severity`` field.

    A missing or ``null`` severity (common in Checkov output) maps to ``info``
    and leaves ``tool_severity`` empty.
    """
    level = _scalar(value, 20).strip().upper()
    return _CHECKOV_SEVERITY.get(level, "info"), level if level in _CHECKOV_SEVERITY else ""


def _first_line(value: Any) -> Optional[int]:
    """The first entry of ``file_line_range`` (``[start, end]``) as a line number."""
    items = value if isinstance(value, list) else []
    return _int(items[0], 0) if items else None


def _location(file_path: str, line: Optional[int], resource: str) -> str:
    """``file_path:line (resource)`` from already-sanitised parts."""
    base = file_path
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
    raise ImportError_("expected Checkov output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One failed check -> one candidate
# --------------------------------------------------------------------------- #

def _checkov_failed_check(c: _Collector, check_type: str, check: Any) -> None:
    if not isinstance(check, dict):
        c.skip("failed check", "failed check is not an object")
        return
    check_id = _line(check.get("check_id"), MAX_ID_CHARS)
    check_name = _safe_title(check.get("check_name"))
    if not check_id and not check_name:
        c.skip("failed check", "no check_id or check_name")
        return

    file_path = _line(_text(check.get("file_path")), MAX_PATH_CHARS)
    resource = _line(_text(check.get("resource")), MAX_RESOURCE_CHARS)
    line = _first_line(check.get("file_line_range"))
    location = _location(file_path, line, resource)
    severity, tool_severity = _severity(check.get("severity"))

    issue = _candidate(
        "checkov",
        label="Checkov",
        title=check_name,
        fallback=check_id,
        severity=severity,
        tool_severity=tool_severity,
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        # ``guideline`` is a documentation URL; it is a neutral reference only.
        references=_refs([check.get("guideline")]),
        rule_id=check_id,
        extra={
            "kind": "iac_misconfiguration",
            "check_type": check_type,
            "resource": resource,
            "file_path": file_path,
            "bc_check_id": _line(check.get("bc_check_id"), MAX_ID_CHARS),
        },
    )
    # File and resource locations are not URLs, so the scope is not applied.
    c.add(f"{check_id or check_name} {location}", issue, scoped=False)


def _checkov_framework(c: _Collector, framework: Any, tally: dict) -> None:
    if not isinstance(framework, dict):
        c.skip("framework", "framework entry is not an object")
        return
    check_type = _line(framework.get("check_type"), 60)
    results = _dict(framework.get("results"))
    passed = _items(results.get("passed_checks"))
    tally["passed_checks"] += len(passed)      # counted, never imported
    for check in _items(results.get("failed_checks")):
        if c.full:
            return
        _checkov_failed_check(c, check_type, check)
        tally["failed_checks"] += 1


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_checkov(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Checkov's JSON output (``checkov -o json``).

    Accepts a top-level object with ``check_type`` and ``results``, or the
    multi-framework variant whose top level is a *list* of such objects. Each
    ``results.failed_checks[]`` entry becomes one candidate located at
    ``file_path:line (resource)``, in the :class:`ScannerImport` shape;
    ``passed_checks`` are ignored (only counted). ``CRITICAL``/``HIGH`` map to
    RAVEN's ``high``, ``MEDIUM`` to ``medium``, ``LOW`` to ``low`` and a missing
    or unknown ``severity`` to ``info`` review priority; the ``guideline`` URL is
    carried as a reference. Each failed check is an unverified lead, never a
    finding.

    File and resource locations are not URLs, so ``scope`` cannot filter them:
    every candidate is kept and, when a ``scope`` is supplied, a warning notes it
    was not applied. A malformed JSON document, or one that is not Checkov
    output, raises :class:`ImportError_`; a malformed record inside a valid
    document is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if isinstance(doc, list):
        frameworks = doc
    elif isinstance(doc, dict):
        frameworks = [doc]
    else:
        raise ImportError_("expected a Checkov report object or a list of them")

    recognized = [
        fw for fw in frameworks[:MAX_FRAMEWORKS]
        if isinstance(fw, dict) and ("results" in fw or "check_type" in fw)
    ]
    if frameworks and not recognized:
        raise ImportError_("not a Checkov JSON report (no results or check_type)")

    c = _Collector(TOOL, FORMATS[0], scope)
    tally = {"failed_checks": 0, "passed_checks": 0}
    truncated = len(frameworks) > MAX_FRAMEWORKS
    for framework in frameworks[:MAX_FRAMEWORKS]:
        if c.full:
            break
        _checkov_framework(c, framework, tally)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"framework limit of {MAX_FRAMEWORKS} reached; remaining frameworks were not read")

    return c.finish(
        frameworks=min(len(frameworks), MAX_FRAMEWORKS),
        failed_checks=tally["failed_checks"],
        passed_checks=tally["passed_checks"],
    )
