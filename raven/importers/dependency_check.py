"""Offline importer for OWASP Dependency-Check's JSON report.

The researcher ran OWASP Dependency-Check against a project they were authorised
to scan and saved its ``dependency-check.json`` report. This importer reads that
saved document and turns each recorded vulnerability into a *candidate for manual
verification*, in the same shape :mod:`raven.importers.scanner_reports` uses and
that :mod:`raven.importers.trivy` returns: a plain dict with a factual title,
Dependency-Check's severity mapped to RAVEN's ``info``/``low``/``medium``/``high``
review priority, a confidence, the dependency file as the location, redacted
evidence, CWE ids, references and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** A Dependency-Check entry is a
lead to verify by hand, never a finding.

This is a *dependency / software-composition* scan importer. It is distinct from
:func:`raven.importers.semgrep.import_semgrep` (SAST over source), from the Trivy
importer :func:`raven.importers.trivy.import_trivy`, and from a web-scanner
importer: a Dependency-Check location is a dependency file on disk, not a web
URL, so (like the Trivy package coordinates) ``scope`` is not applied to it.

What it handles, from the native ``dependency-check.json`` output:

* a top-level object with a ``dependencies`` array; each dependency carries
  ``fileName``, ``filePath`` and a ``vulnerabilities`` array.
* each ``vulnerabilities[]`` entry (``name`` such as ``CVE-...``, ``severity``,
  ``description``, ``cvssv3``/``cvssv2`` score, ``references`` of ``{url,...}``,
  ``cwes`` and ``vulnerableSoftware``) becomes one candidate located at the
  dependency's ``fileName`` (with ``filePath``).

Limits, by design:

* Nothing is run, fetched, written or sent; Dependency-Check is never invoked.
  Only the text or already-parsed object handed in is transformed, and JSON is
  parsed with the standard library and nothing else.
* ``CRITICAL``/``HIGH`` map to ``high``, ``MEDIUM`` to ``medium``, ``LOW`` to
  ``low`` and any other (or missing) value to ``info`` review priority (a
  priority for a human, never a verdict); the original string stays in
  ``tool_severity``.
* The CVSS base score (``cvssv3`` first, then ``cvssv2``) is carried as a neutral
  note; ``cwes`` as CWE ids and ``references``/url links as references. No
  reference is ever followed.
* Dependency file locations are not URLs, so ``scope`` cannot filter them: every
  candidate is kept and, when a ``scope`` is supplied, a warning records that it
  was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. A dependency past the cap is dropped and the import
  is marked truncated. A malformed document, or one that is not Dependency-Check
  output, raises :class:`raven.importers.base.ImportError_`; a malformed record
  inside a valid document is skipped with a reason, never raised.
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
    _cwes,
    _dict,
    _items,
    _line,
    _refs,
    _safe_title,
    _scalar,
    _score,
    _text,
    _text_of,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "DEFAULT_CONFIDENCE",
    "MAX_DEPENDENCIES",
    "MAX_FILE_CHARS",
    "MAX_PATH_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_SOFTWARE",
    "ScannerImport",
    "import_dependency_check",
]

TOOL = "dependency_check"
FORMATS = ("dependency-check-json",)

# Dependency-Check severity string -> RAVEN review priority. A review priority is
# a place in a human's queue, never a statement that anything is confirmed.
_DC_SEVERITY = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}

# Dependency-Check does not state a per-entry confidence, so the certainty of the
# observation sits at a single neutral value: a match is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_DEPENDENCIES = 50_000
MAX_FILE_CHARS = 300
MAX_PATH_CHARS = 500
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500
MAX_SOFTWARE = 20


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _dependency_location(file_name: str, file_path: str) -> str:
    """``fileName (filePath)`` from already-sanitised parts."""
    if file_name and file_path and file_path != file_name:
        return _line(f"{file_name} ({file_path})", MAX_LOCATION_CHARS)
    return _line(file_name or file_path or "", MAX_LOCATION_CHARS)


def _cvss_value(block: Any, key: str) -> Optional[float]:
    """A 0-10 CVSS base score from an object's ``key``, or a bare number."""
    if isinstance(block, dict):
        return _score(block.get(key))
    return _score(block)


def _cvss(vuln: dict) -> tuple[Optional[float], str]:
    """``(score, label)`` from ``cvssv3`` first, then ``cvssv2``; else ``(None, "")``."""
    score = _cvss_value(vuln.get("cvssv3"), "baseScore")
    if score is not None:
        return score, "CVSSv3"
    score = _cvss_value(vuln.get("cvssv2"), "score")
    if score is not None:
        return score, "CVSSv2"
    return None, ""


def _cvss_note(score: Optional[float], label: str) -> str:
    """A neutral note from the CVSS base score (no attack or verdict wording)."""
    if score is None:
        return ""
    return _line(
        f"Dependency-Check reports a {label or 'CVSS'} base score of {score:g}.",
        MAX_LOCATION_CHARS,
    )


def _reference_urls(vuln: dict) -> list:
    """Distinct http(s) links from the ``references`` array of ``{url, ...}``."""
    urls: list = []
    for ref in _items(vuln.get("references"), 50):
        if isinstance(ref, dict):
            url = _text(ref.get("url"), 8_000)
            if url:
                urls.append(url)
        else:
            urls.append(_scalar(ref, 8_000))
    return _refs(urls)


def _software(vuln: dict) -> list:
    """Bounded list of the affected-software labels, text entries only."""
    found: list = []
    for item in _items(vuln.get("vulnerableSoftware"), 50):
        text = _line(item, MAX_ID_CHARS)
        if text:
            found.append(text)
        if len(found) >= MAX_SOFTWARE:
            break
    return found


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
    raise ImportError_("expected Dependency-Check output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One entry -> one candidate
# --------------------------------------------------------------------------- #

def _dc_vulnerability(c: _Collector, file_name: str, file_path: str, vuln: Any) -> None:
    if not isinstance(vuln, dict):
        c.skip("vulnerability", "vulnerability is not an object")
        return
    name = _line(vuln.get("name"), MAX_ID_CHARS)
    if not name:
        c.skip("vulnerability", "no vulnerability name")
        return

    severity = _scalar(vuln.get("severity"), 20).strip().upper()
    score, label = _cvss(vuln)
    location = _dependency_location(file_name, file_path)
    issue = _candidate(
        "dependency_check",
        label="Dependency-Check",
        title=_safe_title(name),
        fallback=name or file_name,
        severity=_DC_SEVERITY.get(severity, "info"),
        tool_severity=_line(severity, 20),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(vuln.get("description")),
        solution=_cvss_note(score, label),
        cwe=_cwes(_items(vuln.get("cwes"), 50)),
        references=_reference_urls(vuln),
        rule_id=name,
        extra={
            "kind": "dependency",
            "file_name": file_name,
            "file_path": file_path,
            "cvss_score": score,
            "cvss_version": label,
            "software": _software(vuln),
        },
    )
    # Dependency file locations are not URLs, so the scope cannot be applied.
    c.add(f"{name} {location}", issue, scoped=False)


def _dc_dependency(c: _Collector, dep: Any) -> None:
    if not isinstance(dep, dict):
        c.skip("dependency", "dependency is not an object")
        return
    file_name = _line(dep.get("fileName"), MAX_FILE_CHARS)
    file_path = _line(dep.get("filePath"), MAX_PATH_CHARS)
    for vuln in _items(dep.get("vulnerabilities")):
        if c.full:
            return
        _dc_vulnerability(c, file_name, file_path, vuln)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_dependency_check(text: Any, *, scope: Any = None) -> ScannerImport:
    """Import OWASP Dependency-Check's JSON report (``dependency-check.json``).

    Accepts the top-level object with a ``dependencies`` array. Each
    ``vulnerabilities[]`` entry of each dependency becomes one candidate located
    at the dependency's ``fileName`` (with ``filePath``), in the
    :class:`ScannerImport` shape. ``CRITICAL``/``HIGH`` map to RAVEN's ``high``,
    ``MEDIUM`` to ``medium``, ``LOW`` to ``low`` and any other value to ``info``
    review priority; the CVSS base score becomes a neutral note; ``cwes`` are
    carried as CWE ids and ``references`` url links as references. Each entry is
    an unverified lead, never a finding.

    Dependency file locations are not URLs, so ``scope`` cannot filter them:
    every candidate is kept and, when a ``scope`` is supplied, a warning notes it
    was not applied. A malformed JSON document, or one that is not
    Dependency-Check output, raises :class:`ImportError_`; a malformed record
    inside a valid document is skipped with a reason.
    """
    doc = _load_document(text)
    if not (isinstance(doc, dict) and isinstance(doc.get("dependencies"), list)):
        raise ImportError_("not an OWASP Dependency-Check report (no dependencies array)")
    deps = doc["dependencies"]

    c = _Collector(TOOL, FORMATS[0], scope)
    truncated = len(deps) > MAX_DEPENDENCIES
    for dep in deps[:MAX_DEPENDENCIES]:
        if c.full:
            break
        _dc_dependency(c, dep)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"dependency limit of {MAX_DEPENDENCIES} reached; "
               "remaining dependencies were not read")

    scan_info = _dict(doc.get("scanInfo"))
    project_info = _dict(doc.get("projectInfo"))
    return c.finish(
        dependencies=min(len(deps), MAX_DEPENDENCIES),
        engine_version=_line(scan_info.get("engineVersion"), 40),
        report_schema=_line(doc.get("reportSchema"), 40),
        project=_line(project_info.get("name"), MAX_FILE_CHARS),
    )
