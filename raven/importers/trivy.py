"""Offline importer for Trivy's native JSON output (``trivy ... -f json``).

The researcher ran Trivy against an artifact they were authorised to scan (a
container image, filesystem, repository or IaC config) and saved the result.
This importer reads that saved document and turns each vulnerability and each
misconfiguration into a *candidate for manual verification*, in the same shape
:mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.semgrep` returns: a plain dict with a factual title,
Trivy's severity mapped to RAVEN's ``info``/``low``/``medium``/``high`` review
priority, a confidence, the package or config location, redacted evidence, CWE
ids, references and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** A Trivy entry is a lead to
verify by hand, never a finding.

This is a *dependency / configuration* scan importer. It is distinct from
:func:`raven.importers.semgrep.import_semgrep` (SAST over source), from a
secrets importer such as gitleaks, and from a web-scanner importer such as
nuclei: Trivy's locations are package coordinates and config targets, not web
URLs, so (like the SARIF/Semgrep code locations in
:mod:`raven.importers.scanner_reports`) ``scope`` is not applied to them.

What it handles, from the native ``trivy -f json`` output:

* a top-level object with a ``Results`` array; each Result carries ``Target``,
  ``Class`` and ``Type`` and the arrays ``Vulnerabilities`` and/or
  ``Misconfigurations``.
* the newer top-level that is itself a *list* of Result objects.
* each ``Vulnerabilities[]`` entry (``VulnerabilityID``, ``PkgName``,
  ``InstalledVersion``, ``FixedVersion``, ``Severity``, ``Title``,
  ``Description``, ``CweIDs``, ``References``, ``PrimaryURL``) becomes one
  candidate located at ``Target: PkgName@InstalledVersion``.
* each ``Misconfigurations[]`` entry (``ID``, ``Title``, ``Severity``,
  ``Message``, ``Resolution``, ``References``, ``PrimaryURL``) becomes one
  candidate located at ``Target``.

Limits, by design:

* Nothing is run, fetched, written or sent; Trivy is never invoked. Only the
  text or already-parsed object handed in is transformed, and JSON is parsed
  with the standard library and nothing else.
* ``CRITICAL``/``HIGH`` map to ``high``, ``MEDIUM`` to ``medium``, ``LOW`` to
  ``low`` and ``UNKNOWN`` (or an unknown value) to ``info`` review priority (a
  priority for a human, never a verdict); the original string stays in
  ``tool_severity``.
* ``FixedVersion`` is carried as a neutral remediation note; ``CweIDs`` as CWE
  ids and ``References``/``PrimaryURL`` http(s) links as references. No
  reference is ever followed.
* Package and config locations are not URLs, so ``scope`` cannot filter them:
  every candidate is kept and, when a ``scope`` is supplied, a warning records
  that it was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. A result past the result cap is dropped and the
  import is marked truncated. A malformed document, or one that is not Trivy
  output, raises :class:`raven.importers.base.ImportError_`; a malformed record
  inside a valid document is skipped with a reason, never raised.
"""
from __future__ import annotations

import json
from typing import Any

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
    "MAX_TARGET_CHARS",
    "MAX_PKG_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "ScannerImport",
    "import_trivy",
]

TOOL = "trivy"
FORMATS = ("trivy-json",)

# Trivy severity string -> RAVEN review priority. A review priority is a place in
# a human's queue, never a statement that anything is confirmed.
_TRIVY_SEVERITY = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "UNKNOWN": "info",
}

# Trivy does not state a per-entry confidence, so the certainty of the
# observation sits at a single neutral value: a match is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_RESULTS = 50_000
MAX_TARGET_CHARS = 300
MAX_PKG_CHARS = 200
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _component_location(target: str, pkg: str, installed: str) -> str:
    """``Target: PkgName@InstalledVersion`` from already-sanitised parts."""
    target = _line(target, MAX_TARGET_CHARS)
    if pkg and installed:
        component = f"{pkg}@{installed}"
    else:
        component = pkg
    if target and component:
        return _line(f"{target}: {component}", MAX_LOCATION_CHARS)
    return _line(target or component or "", MAX_LOCATION_CHARS)


def _fixed_note(installed: str, fixed: str) -> str:
    """A neutral remediation note from ``FixedVersion`` (no attack wording)."""
    if not fixed:
        return ""
    if installed:
        return _line(
            f"Trivy reports a fixed version {fixed} (installed {installed}).",
            MAX_LOCATION_CHARS,
        )
    return _line(f"Trivy reports a fixed version: {fixed}", MAX_LOCATION_CHARS)


def _references(entry: dict) -> list:
    """Distinct http(s) links from ``References`` and ``PrimaryURL``."""
    return _refs(_items(entry.get("References"), 50) + [entry.get("PrimaryURL")])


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
    raise ImportError_("expected Trivy output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One entry -> one candidate
# --------------------------------------------------------------------------- #

def _trivy_vulnerability(c: _Collector, target: str, cls: str, typ: str, vuln: Any) -> None:
    if not isinstance(vuln, dict):
        c.skip("vulnerability", "vulnerability is not an object")
        return
    vid = _line(vuln.get("VulnerabilityID"), MAX_ID_CHARS)
    pkg = _line(vuln.get("PkgName"), MAX_PKG_CHARS)
    installed = _line(vuln.get("InstalledVersion"), MAX_ID_CHARS)
    fixed = _line(vuln.get("FixedVersion"), MAX_ID_CHARS)
    if not vid and not pkg:
        c.skip("vulnerability", "no VulnerabilityID or package name")
        return

    severity = _scalar(vuln.get("Severity"), 20).strip().upper()
    location = _component_location(target, pkg, installed)
    issue = _candidate(
        "trivy",
        title=_safe_title(vuln.get("Title")),
        fallback=vid or pkg,
        severity=_TRIVY_SEVERITY.get(severity, "info"),
        tool_severity=_line(severity, 20),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(vuln.get("Description")),
        solution=_fixed_note(installed, fixed),
        cwe=_cwes(_items(vuln.get("CweIDs"), 50)),
        references=_references(vuln),
        rule_id=vid,
        extra={
            "kind": "vulnerability",
            "pkg_name": pkg,
            "installed_version": installed,
            "fixed_version": fixed,
            "target": _line(target, MAX_TARGET_CHARS),
            "class": cls,
            "type": typ,
        },
    )
    # Package coordinates are not URLs, so the scope cannot be applied to them.
    c.add(f"{vid or pkg} {location}", issue, scoped=False)


def _trivy_misconfiguration(c: _Collector, target: str, cls: str, typ: str, mis: Any) -> None:
    if not isinstance(mis, dict):
        c.skip("misconfiguration", "misconfiguration is not an object")
        return
    mid = _line(mis.get("ID"), MAX_ID_CHARS)
    title = _safe_title(mis.get("Title"))
    if not mid and not title:
        c.skip("misconfiguration", "no ID or Title")
        return

    severity = _scalar(mis.get("Severity"), 20).strip().upper()
    location = _line(target, MAX_LOCATION_CHARS)
    issue = _candidate(
        "trivy",
        title=title,
        fallback=mid,
        severity=_TRIVY_SEVERITY.get(severity, "info"),
        tool_severity=_line(severity, 20),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(mis.get("Message")),
        solution=_line(mis.get("Resolution"), MAX_LOCATION_CHARS),
        references=_references(mis),
        rule_id=mid,
        extra={
            "kind": "misconfiguration",
            "target": _line(target, MAX_TARGET_CHARS),
            "status": _line(mis.get("Status"), 40),
            "class": cls,
            "type": typ,
        },
    )
    # Config locations are not URLs, so the scope cannot be applied to them.
    c.add(f"{mid or title} {location}", issue, scoped=False)


def _trivy_result(c: _Collector, result: Any) -> None:
    if not isinstance(result, dict):
        c.skip("result", "result is not an object")
        return
    target = _text(result.get("Target"))
    cls = _line(result.get("Class"), 60)
    typ = _line(result.get("Type"), 60)

    for vuln in _items(result.get("Vulnerabilities")):
        if c.full:
            return
        _trivy_vulnerability(c, target, cls, typ, vuln)
    for mis in _items(result.get("Misconfigurations")):
        if c.full:
            return
        _trivy_misconfiguration(c, target, cls, typ, mis)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_trivy(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Trivy's native JSON output (``trivy ... -f json``).

    Accepts the top-level object with a ``Results`` array, or the newer
    top-level that is itself a list of Result objects. Each
    ``Vulnerabilities[]`` entry becomes one candidate located at
    ``Target: PkgName@InstalledVersion`` and each ``Misconfigurations[]`` entry
    one located at ``Target``, all in the :class:`ScannerImport` shape.
    ``CRITICAL``/``HIGH`` map to RAVEN's ``high``, ``MEDIUM`` to ``medium``,
    ``LOW`` to ``low`` and ``UNKNOWN`` (or an unknown value) to ``info`` review
    priority; ``FixedVersion`` becomes a neutral remediation note; ``CweIDs``
    are carried as CWE ids and ``References``/``PrimaryURL`` as references. Each
    entry is an unverified lead, never a finding.

    Package and config locations are not URLs, so ``scope`` cannot filter them:
    every candidate is kept and, when a ``scope`` is supplied, a warning notes
    it was not applied. A malformed JSON document, or one that is not Trivy
    output, raises :class:`ImportError_`; a malformed record inside a valid
    document is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if isinstance(doc, list):
        results = doc
        root: dict = {}
    elif isinstance(doc, dict) and isinstance(doc.get("Results"), list):
        results = doc["Results"]
        root = doc
    else:
        raise ImportError_("not a Trivy JSON report (no Results array)")

    c = _Collector(TOOL, FORMATS[0], scope)
    truncated = len(results) > MAX_RESULTS
    for result in results[:MAX_RESULTS]:
        if c.full:
            break
        _trivy_result(c, result)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"result limit of {MAX_RESULTS} reached; remaining results were not read")

    return c.finish(
        results=min(len(results), MAX_RESULTS),
        artifact_name=_line(root.get("ArtifactName"), MAX_TARGET_CHARS),
        artifact_type=_line(root.get("ArtifactType"), 60),
        schema_version=_int(root.get("SchemaVersion"), 0),
    )
