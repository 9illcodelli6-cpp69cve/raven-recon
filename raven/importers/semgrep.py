"""Offline importer for Semgrep's native ``--json`` output.

The researcher ran Semgrep (``semgrep --json``) over source code they were
authorised to review and saved the result. This importer reads that saved
document and turns each finding into a *candidate for manual verification*, in
the same shape :mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.nuclei_output` returns: a plain dict with a factual
title, Semgrep's severity mapped to RAVEN's ``info``/``low``/``medium``/``high``
review priority, a confidence, the ``file:line:column`` source location,
redacted evidence, CWE ids, references and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** A Semgrep result is a lead
to verify by hand, never a finding.

This is a *source-code* finding importer: each location is a ``file:line``
position (like a SARIF code location), never a web URL, so it is modelled on
:func:`scanner_reports.import_sarif`'s code-location handling rather than on a
web-scanner importer. It complements :func:`scanner_reports.import_semgrep_json`
and reuses that module's helpers; it reads Semgrep's own JSON object, never
Semgrep's SARIF export.

What it handles, from the native ``semgrep --json`` object:

* a top-level object with a ``results`` array; each result's ``check_id``,
  ``path``, ``start``/``end`` (``line``/``col``) and ``extra`` block
  (``message``, ``severity``, ``lines`` and ``metadata`` with ``cwe``,
  ``owasp``, ``references``, ``category``, ``confidence``).
* Each result becomes one candidate located at ``path:line:column``.

Limits, by design:

* Nothing is run, fetched, written or sent; Semgrep is never invoked. Only the
  text or already-parsed object handed in is transformed. JSON is parsed with
  the standard library and nothing else.
* ``ERROR``/``WARNING``/``INFO`` map to RAVEN's ``high``/``medium``/``low``
  review priority (a priority for a human, never a verdict); the original
  string stays in ``tool_severity``. An unknown severity falls back to ``info``.
  ``metadata.confidence`` (``HIGH``/``MEDIUM``/``LOW``) sets a bounded, neutral
  confidence; a tool's own certainty is a lead, never a conclusion.
* ``metadata.cwe`` is carried as CWE ids and ``metadata.owasp`` as neutral
  category labels; ``metadata.references`` (and ``source``/``shortlink``) that
  are http(s) links are carried as references. No reference is ever followed.
* Source locations are files, not URLs, so ``scope`` cannot filter them: every
  candidate is kept and, when a ``scope`` is supplied, a warning records that it
  was not applied to the code locations.
* Evidence (``extra.lines``) is the researcher's OWN captured source, with
  credential-shaped fragments redacted by the base helpers and clipped; no
  crafted string is ever invented or emitted. Messages are clipped.
* Every field is bounded; a result past the result cap is dropped and the
  result is marked truncated. A malformed document, or one that is not Semgrep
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
    _cwes,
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
    "MAX_OWASP",
    "ScannerImport",
    "import_semgrep",
]

TOOL = "semgrep"
FORMATS = ("semgrep-json",)

# Semgrep severity string -> RAVEN review priority. Semgrep writes ERROR /
# WARNING / INFO natively; the extra words are tolerated. A review priority is a
# place in a human's queue, never a statement that anything is confirmed.
_SEMGREP_SEVERITY = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "low",
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}

# metadata.confidence -> a bounded, neutral confidence. A tool's own certainty
# is capped well below a conclusion; a match is a lead to verify.
_SEMGREP_CONFIDENCE = {"HIGH": 0.7, "MEDIUM": 0.5, "LOW": 0.3}

# A Semgrep result with no stated confidence is still only a lead to verify, so
# the certainty of the observation sits at a single neutral value.
DEFAULT_CONFIDENCE = 0.4

MAX_RESULTS = 50_000
MAX_OWASP = 20


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _owasp(value: Any) -> list:
    """Distinct, bounded OWASP category labels (Semgrep stores a list or string)."""
    if isinstance(value, list):
        candidates = value[:MAX_OWASP * 2]
    elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
        candidates = [value]
    else:
        candidates = []
    out: list = []
    for item in candidates:
        label = _line(item, 120)
        if label and label not in out:
            out.append(label)
        if len(out) >= MAX_OWASP:
            break
    return out


def _cwe_values(value: Any) -> list:
    """CWE ids from ``metadata.cwe`` (Semgrep writes a list or a single string)."""
    values = _items(value, 50) if isinstance(value, list) else [value]
    return _cwes(values)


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
    raise ImportError_("expected Semgrep output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One result -> one candidate
# --------------------------------------------------------------------------- #

def _semgrep_result(c: _Collector, result: Any) -> None:
    if not isinstance(result, dict):
        c.skip("result", "result is not an object")
        return
    check_id = _line(result.get("check_id"), 200)
    path = _line(_text(result.get("path")), 500)
    if not check_id:
        c.skip(f"result in {path}" if path else "result", "no check_id")
        return

    start = _dict(result.get("start"))
    line = _int(start.get("line"), 1)
    column = _int(start.get("col"), 1)
    location = path
    if path and line:
        location += f":{line}" + (f":{column}" if column else "")
    end = _dict(result.get("end"))

    extra = _dict(result.get("extra"))
    metadata = _dict(extra.get("metadata"))
    level = _scalar(extra.get("severity"), 20).strip().upper()
    conf_label = _scalar(metadata.get("confidence"), 20).strip().upper()
    lines = _scalar(extra.get("lines"))
    if lines.strip().lower() == "requires login":
        # Semgrep's placeholder for a snippet it could not read; not researcher data.
        lines = ""

    issue = _candidate(
        "semgrep", title=_safe_title(check_id), fallback=path,
        severity=_SEMGREP_SEVERITY.get(level, "info"), tool_severity=_line(level, 20),
        confidence=_SEMGREP_CONFIDENCE.get(conf_label, DEFAULT_CONFIDENCE),
        tool_confidence=conf_label.lower() if conf_label in _SEMGREP_CONFIDENCE else "",
        location=location,
        description=_block(extra.get("message")),
        evidence=_line(lines, MAX_EVIDENCE_CHARS),
        cwe=_cwe_values(metadata.get("cwe")),
        references=_refs(
            _items(metadata.get("references"), 50)
            + [metadata.get("source"), metadata.get("shortlink")]
        ),
        rule_id=check_id,
        extra={
            "category": _line(metadata.get("category"), 60),
            "owasp": _owasp(metadata.get("owasp")),
            "end_line": _int(end.get("line"), 1),
            "suppressed": True if extra.get("is_ignored") is True else None,
        },
    )
    # Source locations are files, not URLs, so the scope cannot be applied to them.
    c.add(f"{check_id} {location}", issue, scoped=False)


def import_semgrep(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Semgrep's native ``--json`` output.

    Each ``results[]`` entry (``check_id``, ``path``, ``start``/``end`` and an
    ``extra`` block with ``message``, ``severity`` and ``metadata``) becomes one
    candidate in the :class:`ScannerImport` shape, located at
    ``path:line:column``. ``ERROR``/``WARNING``/``INFO`` map to RAVEN's
    ``high``/``medium``/``low`` review priority (an unknown severity falls back
    to ``info``); ``metadata.confidence`` sets a bounded, neutral confidence;
    ``metadata.cwe`` is carried as CWE ids, ``metadata.owasp`` as neutral
    category labels, and ``metadata.references`` links as references. A result is
    an unverified lead, never a finding.

    Source locations are files, so ``scope`` cannot filter them: every candidate
    is kept and, when a ``scope`` is supplied, a warning notes it was not
    applied to the code locations. A malformed JSON document, or one that is not
    Semgrep output, raises :class:`ImportError_`; a malformed result inside a
    valid document is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
        raise ImportError_("not a Semgrep JSON report (no results array)")

    c = _Collector(TOOL, FORMATS[0], scope)
    results = doc["results"]
    truncated = len(results) > MAX_RESULTS
    for result in results[:MAX_RESULTS]:
        if c.full:
            break
        _semgrep_result(c, result)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"result limit of {MAX_RESULTS} reached; remaining results were not read")

    errors = len(_items(doc.get("errors")))
    if errors:
        c.warn(f"Semgrep recorded {errors} errors during the scan; coverage may be incomplete")
    return c.finish(
        results=min(len(results), MAX_RESULTS),
        semgrep_version=_line(doc.get("version"), 40),
    )
