"""Offline importer for kube-bench's JSON output (``kube-bench --json``).

The researcher ran kube-bench — the CIS Kubernetes Benchmark checker — against a
cluster they were authorised to review and saved the result. This importer reads
that saved document and turns each *failed* or *warned* benchmark result into a
*candidate for manual verification*, in the same shape
:mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.checkov` returns: a plain dict with a factual title, the
result's status mapped to RAVEN's ``info``/``low``/``medium``/``high`` review
priority, a confidence, the control-and-section location, a neutral remediation
note and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** A failed benchmark check is a
lead to verify by hand, never a finding.

This is a *host/cluster CIS-benchmark* scan importer, distinct from the
IaC-policy scan of :mod:`raven.importers.checkov` (both read host/cluster
configuration posture, but Checkov parses ``CKV_...`` policy checks over
infrastructure-as-code *files*, while kube-bench reports numbered CIS benchmark
checks — ``test_number`` such as ``1.2.1`` — grouped under controls and sections,
with no file at all). A kube-bench check is located at a control and a section,
not a file or a URL, so (like the code/package locations in the
SARIF/Trivy/Checkov importers) ``scope`` is not applied to it.

What it handles, from ``kube-bench --json`` output:

* a top-level object with a ``Controls`` array (``kube-bench`` also emits
  ``Totals``; it is ignored);
* the variant whose top level is a *list* of such control objects, and a single
  control object on its own.
* each control (``id``, ``text``, ``node_type``, ``version``) holds ``tests``;
  each test (``section``, ``desc``) holds ``results``; each result
  (``test_number``, ``test_desc``, ``status``, ``scored``, ``remediation`` and
  sometimes ``expected_result``/``actual_value``) whose ``status`` is ``FAIL`` or
  ``WARN`` becomes one candidate located at ``control <id> / section <section>``.
  ``PASS`` and ``INFO`` results are ignored (only counted in ``meta``).

Limits, by design:

* Nothing is run, fetched, written or sent; kube-bench is never invoked. Only the
  text or already-parsed object handed in is transformed, and JSON is parsed with
  the standard library and nothing else.
* ``FAIL`` maps to ``medium`` and ``WARN`` to ``low`` review priority (a priority
  for a human, never a verdict); the original status stays in ``tool_severity``.
  ``PASS``/``INFO``/any other status is not imported, only counted.
* kube-bench does not rate a per-check confidence, so the certainty of the
  observation sits at a single neutral value: a failed check is a lead to verify.
* Control and section locations are not URLs, so ``scope`` cannot filter them:
  every candidate is kept and, when a ``scope`` is supplied, a warning records
  that it was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. The researcher's own captured ``actual_value`` is
  carried as redacted, clipped evidence, never a payload RAVEN built. A result
  past the cap is dropped and the import is marked truncated. A malformed
  document, or one that is not kube-bench output, raises
  :class:`raven.importers.base.ImportError_`; a malformed record inside a valid
  document is skipped with a reason, never raised.
"""
from __future__ import annotations

import json
from typing import Any, Optional

from .base import ImportError_
from .scanner_reports import (
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    ScannerImport,
    _block,
    _candidate,
    _Collector,
    _items,
    _line,
    _safe_title,
    _scalar,
    _text_of,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "DEFAULT_CONFIDENCE",
    "MAX_CONTROLS",
    "MAX_ID_CHARS",
    "MAX_DESC_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_REMEDIATION_CHARS",
    "MAX_VALUE_CHARS",
    "ScannerImport",
    "import_kube_bench",
]

TOOL = "kube-bench"
FORMATS = ("kube-bench-json",)

# kube-bench result status -> RAVEN review priority. Only FAIL and WARN are
# imported; a review priority is a place in a human's queue, never a statement
# that anything is confirmed.
_KUBE_BENCH_STATUS = {
    "FAIL": "medium",
    "WARN": "low",
}
# Statuses that are counted but never imported, each under its own meta tally.
_COUNTED_ONLY = {
    "PASS": "passed",
    "INFO": "info",
}

# kube-bench does not state a per-check confidence, so the certainty of the
# observation sits at a single neutral value: a failed check is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_CONTROLS = 1_000
MAX_ID_CHARS = 100
MAX_DESC_CHARS = 60
MAX_LOCATION_CHARS = 500
MAX_REMEDIATION_CHARS = 2_000
MAX_VALUE_CHARS = 300


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _status(value: Any) -> str:
    """kube-bench's ``status`` as an upper-case token (``FAIL``/``WARN``/...)."""
    return _scalar(value, 20).strip().upper()


def _scored_note(value: Any) -> str:
    """A neutral note for the ``scored`` flag: a label, never a verdict."""
    if value is True:
        return "scored"
    if value is False:
        return "not scored"
    return ""


def _location(control_id: str, section: str) -> str:
    """``control <id> / section <section>`` from already-sanitised parts.

    There is no file or URL here: a kube-bench check is a host/cluster benchmark
    item, located only by its control and section.
    """
    parts = []
    if control_id:
        parts.append(f"control {control_id}")
    if section:
        parts.append(f"section {section}")
    return _line(" / ".join(parts), MAX_LOCATION_CHARS)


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
    raise ImportError_("expected kube-bench output as str, bytes or a parsed JSON object")


def _controls(doc: Any) -> Optional[list]:
    """The list of control objects, or ``None`` when this is not kube-bench output."""
    if isinstance(doc, dict):
        controls = doc.get("Controls")
        if isinstance(controls, list):
            return controls
        if isinstance(controls, dict):
            return [controls]
        if "tests" in doc:                  # a single control object on its own
            return [doc]
        return None
    if isinstance(doc, list):
        return doc
    return None


# --------------------------------------------------------------------------- #
# One FAIL/WARN result -> one candidate
# --------------------------------------------------------------------------- #

def _kube_bench_result(c: _Collector, control_id: str, section: str, result: Any,
                       tally: dict, *, node_type: str, benchmark_version: str,
                       section_desc: str) -> None:
    if not isinstance(result, dict):
        c.skip("result", "result entry is not an object")
        return
    tally["results"] += 1
    status = _status(result.get("status"))
    severity = _KUBE_BENCH_STATUS.get(status)
    if severity is None:
        tally[_COUNTED_ONLY.get(status, "ignored")] += 1
        return                              # PASS/INFO/other: counted, never imported
    tally["fail" if status == "FAIL" else "warn"] += 1

    test_number = _line(result.get("test_number"), MAX_ID_CHARS)
    test_desc = _safe_title(result.get("test_desc"))
    if not test_number and not test_desc:
        c.skip("result", "no test_number or test_desc")
        return

    location = _location(control_id, section)
    issue = _candidate(
        "kube-bench",
        label="kube-bench",
        title=test_desc,
        fallback=test_number,
        severity=severity,
        tool_severity=status,
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        # The remediation line kube-bench prints is a neutral fix note, not a payload.
        solution=_block(result.get("remediation"), MAX_REMEDIATION_CHARS),
        # The researcher's OWN captured value, redacted and clipped — never crafted.
        evidence=_line(result.get("actual_value"), MAX_VALUE_CHARS),
        rule_id=test_number,
        extra={
            "kind": "cis_benchmark_check",
            "status": status,
            "scored": _scored_note(result.get("scored")),
            "node_type": node_type,
            "section": section,
            "section_desc": section_desc,
            "control": control_id,
            "benchmark_version": benchmark_version,
            "expected": _line(result.get("expected_result"), MAX_VALUE_CHARS),
        },
    )
    # Control and section are not URLs, so the scope is not applied here.
    c.add(f"{test_number or test_desc} {location}", issue, scoped=False)


def _kube_bench_test(c: _Collector, control_id: str, node_type: str,
                     benchmark_version: str, test: Any, tally: dict) -> None:
    if not isinstance(test, dict):
        c.skip("test", "test entry is not an object")
        return
    section = _line(test.get("section"), MAX_ID_CHARS)
    section_desc = _safe_title(test.get("desc"), MAX_DESC_CHARS * 4)
    tally["tests"] += 1
    for result in _items(test.get("results")):
        if c.full:
            return
        _kube_bench_result(
            c, control_id, section, result, tally,
            node_type=node_type, benchmark_version=benchmark_version,
            section_desc=section_desc,
        )


def _kube_bench_control(c: _Collector, control: Any, tally: dict) -> None:
    if not isinstance(control, dict):
        c.skip("control", "control entry is not an object")
        return
    control_id = _line(control.get("id"), MAX_ID_CHARS)
    node_type = _line(control.get("node_type"), MAX_DESC_CHARS)
    benchmark_version = _line(control.get("version"), MAX_DESC_CHARS)
    tally["controls"] += 1
    for test in _items(control.get("tests")):
        if c.full:
            return
        _kube_bench_test(c, control_id, node_type, benchmark_version, test, tally)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_kube_bench(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import kube-bench's JSON output (``kube-bench --json``).

    Accepts a top-level object with a ``Controls`` array, the variant whose top
    level is a *list* of such control objects, or a single control object. Each
    control's ``tests[].results[]`` entry whose ``status`` is ``FAIL`` or ``WARN``
    becomes one candidate located at ``control <id> / section <section>``, in the
    :class:`ScannerImport` shape; ``PASS``/``INFO`` results are ignored (only
    counted in ``meta``). ``FAIL`` maps to RAVEN's ``medium`` and ``WARN`` to
    ``low`` review priority; the original status is kept in ``tool_severity``, the
    remediation line is carried as a neutral fix note and the researcher's own
    ``actual_value`` as redacted evidence. Each imported result is an unverified
    lead, never a finding.

    Control and section locations are not URLs, so ``scope`` cannot filter them:
    every candidate is kept and, when a ``scope`` is supplied, a warning notes it
    was not applied. A malformed JSON document, or one that is not kube-bench
    output, raises :class:`ImportError_`; a malformed record inside a valid
    document is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    controls = _controls(doc)
    if controls is None:
        raise ImportError_("not a kube-bench JSON report (no Controls)")

    recognized = [
        ctrl for ctrl in controls[:MAX_CONTROLS]
        if isinstance(ctrl, dict) and "tests" in ctrl
    ]
    if controls and not recognized:
        raise ImportError_("not a kube-bench JSON report (no control tests)")

    c = _Collector(TOOL, FORMATS[0], scope)
    tally = {
        "controls": 0, "tests": 0, "results": 0,
        "fail": 0, "warn": 0, "passed": 0, "info": 0, "ignored": 0,
    }
    truncated = len(controls) > MAX_CONTROLS
    for control in controls[:MAX_CONTROLS]:
        if c.full:
            break
        _kube_bench_control(c, control, tally)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"control limit of {MAX_CONTROLS} reached; remaining controls were not read")

    return c.finish(**tally)
