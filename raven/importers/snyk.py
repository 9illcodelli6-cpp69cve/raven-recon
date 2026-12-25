"""Offline importer for Snyk's native JSON output (``snyk test --json`` /
``snyk container test --json``).

The researcher ran Snyk against a project or image they were authorised to scan
and saved the result. This importer reads that saved document and turns each
reported dependency issue into a *candidate for manual verification*, in the
same shape :mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.trivy` and :mod:`raven.importers.semgrep` return: a plain
dict with a factual title, Snyk's severity mapped to RAVEN's
``info``/``low``/``medium``/``high`` review priority, a confidence, the package
location, redacted evidence, CWE ids, references and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** A Snyk entry is a lead to
verify by hand, never a finding.

This is a *dependency / software-composition* scan importer. It is distinct
from :func:`raven.importers.trivy.import_trivy` (which also reads a dependency
and misconfiguration scanner, but Trivy's own native format), from
:func:`raven.importers.semgrep.import_semgrep` (SAST over source) and from a
secrets importer such as gitleaks. Snyk's locations are package coordinates and
dependency paths, not web URLs, so (like the SARIF/Semgrep/Trivy code and
package locations) ``scope`` is not applied to them.

What it handles, from the native ``snyk test --json`` output:

* a top-level object with a ``vulnerabilities`` array. Each entry carries
  ``id`` (a ``SNYK-...`` identifier), ``title``, ``severity``
  (critical/high/medium/low), ``packageName``, ``version``, ``from`` (the
  dependency path as an array), ``identifiers`` (``{"CVE": [...], "CWE": [...]}``),
  ``fixedIn`` (an array of fixed versions) and ``references``.
* the newer top-level that is itself a *list* of such result objects
  (``snyk test --all-projects --json`` writes one object per project).
* each ``vulnerabilities[]`` entry becomes one candidate located at
  ``packageName@version`` with the ``from`` dependency path appended.

Limits, by design:

* Nothing is run, fetched, written or sent; Snyk is never invoked. Only the
  text or already-parsed object handed in is transformed, and JSON is parsed
  with the standard library and nothing else.
* ``critical``/``high`` map to ``high``, ``medium`` to ``medium``, ``low`` to
  ``low`` and an unknown or missing value to ``info`` review priority (a
  priority for a human, never a verdict); the original string stays in
  ``tool_severity``.
* ``fixedIn`` is carried as a neutral remediation note; ``identifiers.CWE`` as
  CWE ids, ``identifiers.CVE`` as neutral cross-references in ``extra`` and
  ``references`` http(s) links as references. No reference is ever followed.
* Repeated entries with the same ``id`` and ``packageName`` are collapsed into
  one candidate whose ``instances`` count records how often it was seen.
* Package and dependency-path locations are not URLs, so ``scope`` cannot
  filter them: every candidate is kept and, when a ``scope`` is supplied, a
  warning records that it was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. An entry past the project cap is dropped and the
  import is marked truncated. A malformed document, or one that is not Snyk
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
    _cves,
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
    "MAX_PROJECTS",
    "MAX_PKG_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_DEP_PATH",
    "MAX_FIXED",
    "MAX_IDENTIFIERS",
    "ScannerImport",
    "import_snyk",
]

TOOL = "snyk"
FORMATS = ("snyk-json",)

# Snyk severity string -> RAVEN review priority. Snyk writes lower-case
# critical/high/medium/low natively. A review priority is a place in a human's
# queue, never a statement that anything is confirmed.
_SNYK_SEVERITY = {
    "critical": "high",
    "high": "high",
    "medium": "medium",
    "low": "low",
}

# Snyk does not state a per-entry confidence, so the certainty of the
# observation sits at a single neutral value: a match is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_PROJECTS = 50_000
MAX_PKG_CHARS = 200
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500
MAX_DEP_PATH = 64          # entries of a single ``from`` dependency path
MAX_FIXED = 50             # entries of a single ``fixedIn`` array
MAX_IDENTIFIERS = 50       # entries of ``identifiers.CVE`` / ``identifiers.CWE``


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _dep_path(value: Any) -> list:
    """The ``from`` dependency path as a bounded list of sanitised labels."""
    parts: list = []
    for item in _items(value, MAX_DEP_PATH):
        label = _line(item, MAX_PKG_CHARS)
        if label:
            parts.append(label)
    return parts


def _location(pkg: str, version: str, dep_parts: list) -> str:
    """``packageName@version`` with the dependency path appended, from parts."""
    if pkg and version:
        component = f"{pkg}@{version}"
    else:
        component = pkg or version
    if dep_parts:
        path = " > ".join(dep_parts)
        if component:
            return _line(f"{component} (via {path})", MAX_LOCATION_CHARS)
        return _line(path, MAX_LOCATION_CHARS)
    return _line(component, MAX_LOCATION_CHARS)


def _fixed_versions(value: Any) -> list:
    """Sanitised, non-empty entries of the ``fixedIn`` array."""
    fixed: list = []
    for item in _items(value, MAX_FIXED):
        label = _line(item, MAX_ID_CHARS)
        if label and label not in fixed:
            fixed.append(label)
    return fixed


def _fixed_note(version: str, fixed: list) -> str:
    """A neutral remediation note from ``fixedIn`` (no attack wording)."""
    if not fixed:
        return ""
    joined = ", ".join(fixed)
    if version:
        return _line(
            f"Snyk reports a fixed version in: {joined} (installed {version}).",
            MAX_LOCATION_CHARS,
        )
    return _line(f"Snyk reports a fixed version in: {joined}", MAX_LOCATION_CHARS)


def _reference_urls(entry: dict) -> list:
    """Distinct http(s) links from the ``references`` array.

    A reference may be a bare URL string or an object with a ``url`` field; any
    other shape contributes nothing. No reference is ever followed.
    """
    values: list = []
    for ref in _items(entry.get("references"), MAX_IDENTIFIERS):
        if isinstance(ref, dict):
            values.append(ref.get("url"))
        else:
            values.append(ref)
    return _refs(values)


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
    raise ImportError_("expected Snyk output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One entry -> one candidate
# --------------------------------------------------------------------------- #

def _snyk_vulnerability(c: _Collector, project: str, manager: str,
                        vuln: Any, seen: dict) -> None:
    if not isinstance(vuln, dict):
        c.skip("vulnerability", "vulnerability is not an object")
        return
    vid = _line(vuln.get("id"), MAX_ID_CHARS)
    pkg = _line(vuln.get("packageName"), MAX_PKG_CHARS)
    version = _line(vuln.get("version"), MAX_ID_CHARS)
    if not vid and not pkg:
        c.skip("vulnerability", "no id or packageName")
        return

    key = (vid, pkg)
    existing = seen.get(key)
    if existing is not None:
        # Repeated id+package: collapse into the first candidate seen.
        existing["instances"] = existing.get("instances", 1) + 1
        return

    severity = _scalar(vuln.get("severity"), 20).strip().lower()
    identifiers = _dict(vuln.get("identifiers"))
    dep_parts = _dep_path(vuln.get("from"))
    fixed = _fixed_versions(vuln.get("fixedIn"))
    location = _location(pkg, version, dep_parts)
    issue = _candidate(
        "snyk",
        label="Snyk",
        title=_safe_title(vuln.get("title")),
        fallback=vid or pkg,
        severity=_SNYK_SEVERITY.get(severity, "info"),
        tool_severity=_line(severity, 20),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(vuln.get("description")),
        solution=_fixed_note(version, fixed),
        cwe=_cwes(_items(identifiers.get("CWE"), MAX_IDENTIFIERS)),
        references=_reference_urls(vuln),
        rule_id=vid,
        extra={
            "kind": "dependency",
            "package_name": pkg,
            "version": version,
            "from": dep_parts,
            "fixed_in": fixed,
            "cve": _cves(_items(identifiers.get("CVE"), MAX_IDENTIFIERS)),
            "package_manager": manager,
            "project": project,
        },
    )
    # Package coordinates are not URLs, so the scope cannot be applied to them.
    if c.add(f"{vid or pkg} {location}", issue, scoped=False):
        seen[key] = issue


def _snyk_project(c: _Collector, project: Any, seen: dict) -> None:
    if not isinstance(project, dict):
        c.skip("project", "project is not an object")
        return
    name = _line(project.get("projectName"), MAX_PKG_CHARS)
    manager = _line(project.get("packageManager"), 60)
    for vuln in _items(project.get("vulnerabilities")):
        if c.full:
            return
        _snyk_vulnerability(c, name, manager, vuln, seen)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_snyk(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Snyk's native JSON output (``snyk test --json``).

    Accepts the top-level object with a ``vulnerabilities`` array, or the newer
    top-level that is itself a list of such result objects (one per project).
    Each ``vulnerabilities[]`` entry becomes one candidate located at
    ``packageName@version`` with its ``from`` dependency path appended, all in
    the :class:`ScannerImport` shape. ``critical``/``high`` map to RAVEN's
    ``high``, ``medium`` to ``medium``, ``low`` to ``low`` and an unknown or
    missing value to ``info`` review priority; ``fixedIn`` becomes a neutral
    remediation note; ``identifiers.CWE`` are carried as CWE ids,
    ``identifiers.CVE`` as neutral cross-references and ``references`` as
    references. Repeated entries with the same ``id`` and ``packageName`` are
    collapsed. Each entry is an unverified lead, never a finding.

    Package and dependency-path locations are not URLs, so ``scope`` cannot
    filter them: every candidate is kept and, when a ``scope`` is supplied, a
    warning notes it was not applied. A malformed JSON document, or one that is
    not Snyk output, raises :class:`ImportError_`; a malformed record inside a
    valid document is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if isinstance(doc, list):
        projects = doc
        root: dict = {}
    elif isinstance(doc, dict) and isinstance(doc.get("vulnerabilities"), list):
        projects = [doc]
        root = doc
    else:
        raise ImportError_("not a Snyk JSON report (no vulnerabilities array)")

    c = _Collector(TOOL, FORMATS[0], scope)
    seen: dict = {}
    truncated = len(projects) > MAX_PROJECTS
    for project in projects[:MAX_PROJECTS]:
        if c.full:
            break
        _snyk_project(c, project, seen)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"project limit of {MAX_PROJECTS} reached; remaining projects were not read")

    return c.finish(
        projects=min(len(projects), MAX_PROJECTS),
        project_name=_line(root.get("projectName"), MAX_PKG_CHARS),
        package_manager=_line(root.get("packageManager"), 60),
        unique_count=_int(root.get("uniqueCount"), 0),
    )
