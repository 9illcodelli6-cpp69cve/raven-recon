"""Offline importer for ``npm audit --json`` output.

The researcher ran ``npm audit`` against a project they were authorised to
review and saved the JSON result. This importer reads that saved document and
turns each reported dependency entry into a *candidate for manual
verification*, in the same shape :mod:`raven.importers.scanner_reports` uses and
that :mod:`raven.importers.snyk` returns: a plain dict with a factual title,
npm's severity mapped to RAVEN's ``info``/``low``/``medium``/``high`` review
priority, a confidence, the package location, redacted evidence, CWE ids,
references and ``status: "unverified"``. **Signals are review priorities, never
verdicts.** An npm audit entry is a lead to verify by hand, never a finding.

This is a *dependency / software-composition* importer, distinct from
:func:`raven.importers.snyk.import_snyk` (Snyk's own native format),
:func:`raven.importers.scanner_reports.import_trivy_json` and the SARIF-based
dependency-check path. It is npm-audit-specific and reads *both* schema
versions npm has shipped:

* npm v7+ (audit report schema 2): a top-level object whose ``vulnerabilities``
  value is an *object keyed by package name*. Each package has ``name``,
  ``severity`` (``info``/``low``/``moderate``/``high``/``critical``), ``via``
  (an array of plain package names and/or advisory objects carrying ``title``,
  ``url``, ``cwe``, ``source`` and ``range``), ``range`` and ``fixAvailable``
  (a boolean, or an object ``{name, version, isSemVerMajor}``).
* npm v6 (audit report schema 1): a top-level object whose ``advisories`` value
  is an *object keyed by advisory id*. Each advisory has ``module_name``,
  ``title``, ``severity``, ``cwe`` (a string or a list), ``url``,
  ``vulnerable_versions``, ``patched_versions``, ``recommendation`` and
  ``findings`` (``{version, paths}`` entries).

The schema is detected from which of those two objects is present.

Limits, by design:

* Nothing is run, fetched, written or sent; npm is never invoked. Only the text
  or already-parsed object handed in is transformed, and JSON is parsed with the
  standard library and nothing else.
* ``critical``/``high`` map to ``high`` review priority, ``moderate`` to
  ``medium``, ``low`` to ``low`` and ``info`` (or an unknown/missing value) to
  ``info`` -- a priority for a human, never a verdict; npm's own string stays in
  ``tool_severity``.
* ``fixAvailable`` / ``patched_versions`` become a neutral remediation note; the
  affected range, CWE ids and advisory url(s) are carried as neutral references
  and notes. No reference is ever followed.
* Entries that describe the same package/module and title are collapsed into one
  candidate whose ``instances`` count records how often it was seen.
* Package coordinates and dependency paths are not URLs, so ``scope`` cannot
  filter them: every candidate is kept and, when a ``scope`` is supplied, a
  warning records that it was not applied to them (as for Snyk/Trivy locations).
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. An entry past the cap is dropped and the import is
  marked truncated. A malformed document, or one that is not npm audit output,
  raises :class:`raven.importers.base.ImportError_`; a malformed record inside a
  valid document is skipped with a reason, never raised.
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
    "MAX_ENTRIES",
    "MAX_VIA",
    "MAX_PATHS",
    "MAX_NAME_CHARS",
    "MAX_ID_CHARS",
    "MAX_RANGE_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_SOURCES",
    "MAX_IDENTIFIERS",
    "ScannerImport",
    "import_npm_audit",
]

TOOL = "npm_audit"
FORMATS = ("npm-audit-v2", "npm-audit-v1")

# npm severity word -> RAVEN review priority. npm writes lower-case
# info/low/moderate/high/critical. A review priority is a place in a human's
# queue, never a statement that anything is confirmed.
_NPM_SEVERITY = {
    "critical": "high",
    "high": "high",
    "moderate": "medium",
    "low": "low",
    "info": "info",
}

# npm audit does not state a per-entry confidence, so the certainty of the
# observation sits at a single neutral value: a match is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_ENTRIES = 50_000       # packages (schema 2) or advisories (schema 1)
MAX_VIA = 500              # entries of a single ``via`` array
MAX_PATHS = 64             # dependency paths kept from one finding
MAX_NAME_CHARS = 200
MAX_ID_CHARS = 100
MAX_RANGE_CHARS = 200
MAX_LOCATION_CHARS = 500
MAX_SOURCES = 100          # advisory source ids kept per package
MAX_IDENTIFIERS = 50       # entries of a CVE / CWE list


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _location(name: str, range_value: str) -> str:
    """``package@range`` from the package name and its affected range value."""
    if name and range_value:
        component = f"{name}@{range_value}"
    else:
        component = name or range_value
    return _line(component, MAX_LOCATION_CHARS)


def _cwe_values(value: Any) -> list:
    """CWE ids from a value that may be a single string or a list of strings."""
    values = _items(value, MAX_IDENTIFIERS) if isinstance(value, list) else [value]
    return _cwes(values)


def _fix_note_v2(fix: Any, range_value: str) -> str:
    """A neutral remediation note from ``fixAvailable`` and the affected range.

    ``fixAvailable`` is a boolean, or an object ``{name, version,
    isSemVerMajor}``. No attack or verdict wording is added.
    """
    parts: list = []
    if range_value:
        parts.append(f"npm reports the affected range: {range_value}.")
    if isinstance(fix, dict):
        name = _line(fix.get("name"), MAX_NAME_CHARS)
        version = _line(fix.get("version"), MAX_ID_CHARS)
        if name and version:
            major = " (a semver-major update)" if fix.get("isSemVerMajor") is True else ""
            parts.append(f"npm reports a fix in {name}@{version}{major}.")
        else:
            parts.append("npm reports a fix is available.")
    elif fix is True:
        parts.append("npm reports a fix is available.")
    elif fix is False:
        parts.append("npm reports no automatic fix is available.")
    return _line(" ".join(parts), MAX_LOCATION_CHARS)


def _fix_note_v1(patched: str, recommendation: str) -> str:
    """A neutral remediation note from ``patched_versions`` / ``recommendation``."""
    parts: list = []
    if patched:
        parts.append(f"npm reports a patched range: {patched}.")
    if recommendation:
        parts.append(recommendation)
    return _line(" ".join(parts), MAX_LOCATION_CHARS)


def _via(value: Any) -> dict:
    """Summarise a schema-2 ``via`` array.

    Returns the advisory titles, http(s) reference links, CWE ids, advisory
    source ids and the names of the dependencies named as plain strings. Any
    entry of another shape contributes nothing. No url is ever followed.
    """
    titles: list = []
    url_values: list = []
    cwe_values: list = []
    sources: list = []
    names: list = []
    for item in _items(value, MAX_VIA):
        if isinstance(item, dict):
            title = _safe_title(item.get("title"), MAX_NAME_CHARS)
            if title and title not in titles:
                titles.append(title)
            url_values.append(item.get("url"))
            cwe = item.get("cwe")
            cwe_values.extend(_items(cwe, MAX_IDENTIFIERS) if isinstance(cwe, list) else [cwe])
            source = _int(item.get("source"), 0)
            if source is not None and source not in sources and len(sources) < MAX_SOURCES:
                sources.append(source)
        else:
            name = _line(item, MAX_NAME_CHARS)
            if name and name not in names:
                names.append(name)
    return {
        "titles": titles,
        "references": _refs(url_values),
        "cwe": _cwes(cwe_values),
        "sources": sources,
        "names": names,
    }


def _finding_versions_and_paths(value: Any) -> tuple[list, list]:
    """Installed versions and bounded dependency paths from schema-1 ``findings``."""
    versions: list = []
    paths: list = []
    for finding in _items(value, MAX_IDENTIFIERS):
        if not isinstance(finding, dict):
            continue
        version = _line(finding.get("version"), MAX_ID_CHARS)
        if version and version not in versions:
            versions.append(version)
        for path in _items(finding.get("paths"), MAX_PATHS):
            label = _line(path, MAX_LOCATION_CHARS)
            if label and label not in paths and len(paths) < MAX_PATHS:
                paths.append(label)
    return versions, paths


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
    raise ImportError_("expected npm audit output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# Schema 2 (npm v7+): the ``vulnerabilities`` object
# --------------------------------------------------------------------------- #

def _v2_package(c: _Collector, key: str, package: Any, seen: dict) -> None:
    if not isinstance(package, dict):
        c.skip(f"package {key}", "package is not an object")
        return
    name = _line(package.get("name"), MAX_NAME_CHARS) or _line(key, MAX_NAME_CHARS)
    if not name:
        c.skip("package", "no package name")
        return
    severity = _scalar(package.get("severity"), 20).strip().lower()
    range_value = _line(package.get("range"), MAX_RANGE_CHARS)
    via = _via(package.get("via"))
    title = via["titles"][0] if via["titles"] else ""

    identity = title or name
    dedupe_key = (name, identity)
    existing = seen.get(dedupe_key)
    if existing is not None:
        existing["instances"] = existing.get("instances", 1) + 1
        return

    location = _location(name, range_value)
    issue = _candidate(
        "npm_audit",
        label="npm audit",
        title=title,
        fallback=name,
        severity=_NPM_SEVERITY.get(severity, "info"),
        tool_severity=_line(severity, 20),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        solution=_fix_note_v2(package.get("fixAvailable"), range_value),
        cwe=via["cwe"],
        references=via["references"],
        rule_id=name,
        extra={
            "kind": "dependency",
            "package": name,
            "range": range_value,
            "direct": True if package.get("isDirect") is True else None,
            "advisory_titles": via["titles"][1:],
            "advisory_sources": via["sources"],
            "via": via["names"],
            "advisory_count": len(via["titles"]) or None,
        },
    )
    # Package coordinates are not URLs, so the scope cannot be applied to them.
    if c.add(f"{name} {location}", issue, scoped=False):
        seen[dedupe_key] = issue


def _import_v2(doc: dict, scope: Any) -> ScannerImport:
    c = _Collector(TOOL, FORMATS[0], scope)
    seen: dict = {}
    entries = list(_dict(doc.get("vulnerabilities")).items())
    truncated = len(entries) > MAX_ENTRIES
    for key, package in entries[:MAX_ENTRIES]:
        if c.full:
            break
        _v2_package(c, _scalar(key, MAX_NAME_CHARS), package, seen)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"package limit of {MAX_ENTRIES} reached; remaining packages were not read")
    metadata = _dict(doc.get("metadata"))
    return c.finish(
        schema=2,
        audit_report_version=_int(doc.get("auditReportVersion"), 0),
        packages=min(len(entries), MAX_ENTRIES),
        total_dependencies=_int(_dict(metadata.get("dependencies")).get("total"), 0),
    )


# --------------------------------------------------------------------------- #
# Schema 1 (npm v6): the ``advisories`` object
# --------------------------------------------------------------------------- #

def _v1_advisory(c: _Collector, key: str, advisory: Any, seen: dict) -> None:
    if not isinstance(advisory, dict):
        c.skip(f"advisory {key}", "advisory is not an object")
        return
    module = _line(advisory.get("module_name"), MAX_NAME_CHARS)
    advisory_id = _line(advisory.get("id"), MAX_ID_CHARS) or _line(key, MAX_ID_CHARS)
    title = _safe_title(advisory.get("title"), MAX_NAME_CHARS)
    if not module and not advisory_id:
        c.skip("advisory", "no module_name or id")
        return

    identity = title or advisory_id
    dedupe_key = (module, identity)
    existing = seen.get(dedupe_key)
    if existing is not None:
        existing["instances"] = existing.get("instances", 1) + 1
        return

    severity = _scalar(advisory.get("severity"), 20).strip().lower()
    range_value = _line(advisory.get("vulnerable_versions"), MAX_RANGE_CHARS)
    patched = _line(advisory.get("patched_versions"), MAX_RANGE_CHARS)
    recommendation = _block(advisory.get("recommendation"), MAX_LOCATION_CHARS)
    versions, paths = _finding_versions_and_paths(advisory.get("findings"))
    location = _location(module, range_value)
    issue = _candidate(
        "npm_audit",
        label="npm audit",
        title=title,
        fallback=module or advisory_id,
        severity=_NPM_SEVERITY.get(severity, "info"),
        tool_severity=_line(severity, 20),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(advisory.get("overview")),
        solution=_fix_note_v1(patched, recommendation),
        cwe=_cwe_values(advisory.get("cwe")),
        references=_refs([advisory.get("url")] + _items(advisory.get("references"), MAX_IDENTIFIERS)),
        rule_id=module or advisory_id,
        extra={
            "kind": "dependency",
            "module": module,
            "advisory_id": advisory_id,
            "range": range_value,
            "patched": patched,
            "installed_versions": versions,
            "paths": paths,
            "cve": _cves(_items(advisory.get("cves"), MAX_IDENTIFIERS)),
        },
    )
    # Package coordinates are not URLs, so the scope cannot be applied to them.
    if c.add(f"{module or advisory_id} {location}", issue, scoped=False):
        seen[dedupe_key] = issue


def _import_v1(doc: dict, scope: Any) -> ScannerImport:
    c = _Collector(TOOL, FORMATS[1], scope)
    seen: dict = {}
    entries = list(_dict(doc.get("advisories")).items())
    truncated = len(entries) > MAX_ENTRIES
    for key, advisory in entries[:MAX_ENTRIES]:
        if c.full:
            break
        _v1_advisory(c, _scalar(key, MAX_ID_CHARS), advisory, seen)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"advisory limit of {MAX_ENTRIES} reached; remaining advisories were not read")
    metadata = _dict(doc.get("metadata"))
    return c.finish(
        schema=1,
        advisories=min(len(entries), MAX_ENTRIES),
        total_dependencies=_int(metadata.get("totalDependencies"), 0),
    )


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_npm_audit(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import ``npm audit --json`` output (npm v6 schema 1 or npm v7+ schema 2).

    Detects the schema from which object is present: a ``vulnerabilities``
    object keyed by package name (npm v7+) or an ``advisories`` object keyed by
    id (npm v6). Each package / advisory becomes one candidate located at
    ``package@range``, in the :class:`ScannerImport` shape. ``critical``/``high``
    map to RAVEN's ``high``, ``moderate`` to ``medium``, ``low`` to ``low`` and
    ``info`` or an unknown value to ``info`` review priority; ``fixAvailable`` /
    ``patched_versions`` become a neutral remediation note; CWE ids and advisory
    url(s) are carried as references. Entries describing the same package/module
    and title are collapsed, recording the count in ``instances``. Each entry is
    an unverified lead, never a finding.

    Package and dependency-path locations are not URLs, so ``scope`` cannot
    filter them: every candidate is kept and, when a ``scope`` is supplied, a
    warning notes it was not applied. A malformed JSON document, or one that is
    not npm audit output, raises :class:`ImportError_`; a malformed record
    inside a valid document is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if isinstance(doc, dict) and isinstance(doc.get("vulnerabilities"), dict):
        return _import_v2(doc, scope)
    if isinstance(doc, dict) and isinstance(doc.get("advisories"), dict):
        return _import_v1(doc, scope)
    raise ImportError_(
        "not an npm audit report (expected a 'vulnerabilities' object for npm v7+ "
        "or an 'advisories' object for npm v6)"
    )
