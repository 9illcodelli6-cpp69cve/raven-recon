"""Offline importer for Retire.js JSON output (``retire --outputformat json``).

Retire.js scans JavaScript a researcher already captured — files on disk or
bundles pulled from an authorised target — and lists the known-advisory entries
recorded for each library it recognises. This importer reads that saved document
and turns every advisory entry into a *candidate for manual verification*, in the
same shape :mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.trivy` returns: a plain dict with a factual title,
Retire.js's severity mapped to RAVEN's ``info``/``low``/``medium``/``high`` review
priority, a confidence, the JavaScript file as the location, redacted evidence,
CWE ids, references and ``status: "unverified"``.
**Signals are review priorities for a human, never verdicts.** A Retire.js entry
is a lead to verify by hand, never a finding.

This is a *JavaScript-library* importer. It is distinct from the dependency /
SCA importers :mod:`raven.importers.trivy`, :mod:`raven.importers.snyk` and
:mod:`raven.importers.dependency_check`: Retire.js identifies a specific library
version inside one concrete JavaScript file (or bundle URL) and ties each entry
to that file, which supports JS-bundle review. Like those SCA locations, a
Retire.js file path is a code location, not a web URL, so ``scope`` is not
applied to it.

What it handles, from ``retire --outputformat json``:

* a top-level object with a ``data`` array, or a bare array of the same entries.
* each entry carries ``file`` (the scanned JS file or bundle URL) and a
  ``results`` array.
* each result carries ``component`` (library name), ``version`` and a
  ``vulnerabilities`` array (the advisory entries recorded for that version).
* each advisory entry carries ``severity`` (``low``/``medium``/``high``/
  ``critical``), ``identifiers`` (``{"CVE": [...], "summary": ..., "issue":
  ...}``) and ``info`` (an array of advisory URLs). It becomes one candidate
  located at the ``file``, with ``component@version`` and the first identifier in
  its rule, the ``summary`` as description, and ``identifiers.CVE`` plus the
  ``info`` URLs carried as neutral references.

Limits, by design:

* Nothing is run, fetched, written or sent; Retire.js is never invoked. Only the
  text or already-parsed object handed in is transformed, and JSON is parsed with
  the standard library and nothing else.
* ``critical``/``high`` map to ``high``, ``medium`` to ``medium``, ``low`` to
  ``low`` and an unknown value to ``info`` review priority (a priority for a
  human, never a verdict); the original string stays in ``tool_severity``.
* ``identifiers.CVE`` ids and ``info`` http(s) links are carried as references;
  no reference is ever followed. The ``summary`` is the researcher's own text,
  clipped and redacted by the base helpers — nothing is invented or emitted.
* A JavaScript file location is not a URL, so ``scope`` cannot filter it: every
  candidate is kept and, when a ``scope`` is supplied, a warning records that it
  was not applied to the code locations.
* Every field is bounded and redacted. A file past the cap is dropped and the
  import is marked truncated. A malformed document, or one that is not Retire.js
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
    _items,
    _line,
    _refs,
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
    "MAX_FILES",
    "MAX_PKG_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_REFS",
    "ScannerImport",
    "import_retirejs",
]

TOOL = "retirejs"
FORMATS = ("retirejs-json",)
LABEL = "Retire.js"

# Retire.js severity string -> RAVEN review priority. A review priority is a
# place in a human's queue, never a statement that anything is confirmed.
_RETIRE_SEVERITY = {
    "critical": "high",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
}

# Retire.js states no per-entry confidence. It identifies a concrete library
# version inside one file, so the certainty of the observation sits at a single
# neutral value: a match is a lead to verify, never a finding.
DEFAULT_CONFIDENCE = 0.5

MAX_FILES = 50_000
MAX_PKG_CHARS = 200
MAX_ID_CHARS = 160
MAX_LOCATION_CHARS = 500
MAX_REFS = 30


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _severity(value: Any) -> tuple[str, str]:
    """``(review priority, original label)`` from a Retire.js severity string."""
    level = _scalar(value, 20).strip().lower()
    return _RETIRE_SEVERITY.get(level, "info"), _line(value, 20)


def _cve_ids(identifiers: dict) -> list:
    """CVE ids from ``identifiers.CVE`` whether it is a list or a bare string."""
    cve = identifiers.get("CVE")
    return _cves(_items(cve, 50) + [cve])


def _references(identifiers: dict, info: Any) -> list:
    """``identifiers.CVE`` ids followed by distinct ``info`` http(s) links."""
    links = _refs(_items(info, 50) + [info])
    out: list = []
    for ref in _cve_ids(identifiers) + links:
        if ref and ref not in out:
            out.append(ref)
        if len(out) >= MAX_REFS:
            break
    return out


def _rule(component: str, version: str, primary: str) -> str:
    """``component@version`` plus the first identifier, for the rule id."""
    if component and version:
        coord = f"{component}@{version}"
    else:
        coord = component or version
    rule = f"{coord} {primary}".strip() if coord else primary
    return _line(rule, MAX_ID_CHARS)


def _title(component: str, version: str, primary: str) -> str:
    """A neutral title: the library, its version and the first identifier."""
    libname = f"{component} {version}".strip()
    if libname and primary:
        return f"{libname} ({primary})"
    return libname or primary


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
    raise ImportError_("expected Retire.js output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One advisory entry -> one candidate
# --------------------------------------------------------------------------- #

def _retire_vuln(c: _Collector, file_text: str, component: str, version: str,
                 detection: str, vuln: Any) -> None:
    if not isinstance(vuln, dict):
        c.skip(f"advisory in {file_text or '?'}", "advisory entry is not an object")
        return
    identifiers = _dict(vuln.get("identifiers"))
    cves = _cve_ids(identifiers)
    primary = (
        cves[0] if cves else
        _line(identifiers.get("issue"), 60)
        or _line(identifiers.get("githubID"), 60)
        or _line(identifiers.get("bug"), 60)
    )
    summary = _block(identifiers.get("summary"))
    if not (component or version or primary or summary):
        c.skip(f"advisory in {file_text or '?'}",
               "entry without component, version or identifier")
        return

    severity, tool_severity = _severity(vuln.get("severity"))
    issue = _candidate(
        TOOL,
        title=_safe_title(_title(component, version, primary)),
        fallback=component or version or primary or "advisory",
        label=LABEL,
        severity=severity,
        tool_severity=tool_severity,
        confidence=DEFAULT_CONFIDENCE,
        tool_confidence="version match" if version else "",
        location=_line(file_text, MAX_LOCATION_CHARS),
        description=summary,
        cwe=_cwes([summary]),
        references=_references(identifiers, vuln.get("info")),
        rule_id=_rule(component, version, primary),
        extra={
            "component": component,
            "installed_version": version,
            "file": _line(file_text, MAX_LOCATION_CHARS),
            "detection": detection,
            "at_or_above": _line(vuln.get("atOrAbove"), 40),
            "below": _line(vuln.get("below"), 40),
            "cve": cves,
            "issue": _line(identifiers.get("issue"), 80),
        },
    )
    # A JS file location is a code location, not a URL: the scope cannot filter it.
    c.add(f"{component or version or primary} {file_text}", issue, scoped=False)


def _retire_result(c: _Collector, file_text: str, result: Any) -> None:
    if not isinstance(result, dict):
        c.skip(f"result in {file_text or '?'}", "result is not an object")
        return
    component = _line(result.get("component"), MAX_PKG_CHARS)
    version = _line(result.get("version"), MAX_ID_CHARS)
    detection = _line(result.get("detection"), 60)
    for vuln in _items(result.get("vulnerabilities")):
        if c.full:
            return
        _retire_vuln(c, file_text, component, version, detection, vuln)


def _retire_entry(c: _Collector, entry: Any) -> None:
    if not isinstance(entry, dict):
        c.skip("file entry", "file entry is not an object")
        return
    file_text = _line(entry.get("file"), MAX_LOCATION_CHARS)
    for result in _items(entry.get("results")):
        if c.full:
            return
        _retire_result(c, file_text, result)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_retirejs(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Retire.js JSON output (``retire --outputformat json``).

    Accepts the top-level object with a ``data`` array, or a bare array of the
    same entries. Each ``data[]`` entry names a scanned JavaScript ``file`` and a
    ``results`` array; each result names a ``component`` and ``version`` and lists
    the advisory entries recorded for that version under ``vulnerabilities``. Each
    advisory entry becomes one candidate in the :class:`ScannerImport` shape,
    located at the ``file``, with ``component@version`` and the first identifier
    in its rule, the ``summary`` as description, and ``identifiers.CVE`` plus the
    ``info`` URLs carried as references. ``critical``/``high`` map to RAVEN's
    ``high``, ``medium`` to ``medium``, ``low`` to ``low`` and an unknown value to
    ``info`` review priority. Each entry is an unverified lead, never a finding.

    A JavaScript file location is not a URL, so ``scope`` cannot filter it: every
    candidate is kept and, when a ``scope`` is supplied, a warning notes it was
    not applied. A malformed JSON document, or one that is not Retire.js output,
    raises :class:`ImportError_`; a malformed record inside a valid document is
    skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if isinstance(doc, list):
        entries = doc
        root: dict = {}
    elif isinstance(doc, dict) and isinstance(doc.get("data"), list):
        entries = doc["data"]
        root = doc
    else:
        raise ImportError_("not a Retire.js JSON report (no data array)")

    c = _Collector(TOOL, FORMATS[0], scope)
    truncated = len(entries) > MAX_FILES
    for entry in entries[:MAX_FILES]:
        if c.full:
            break
        _retire_entry(c, entry)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"file limit of {MAX_FILES} reached; remaining files were not read")

    return c.finish(
        files=min(len(entries), MAX_FILES),
        retire_version=_line(root.get("version"), 40),
    )
