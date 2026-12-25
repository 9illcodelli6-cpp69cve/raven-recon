"""Offline importer for Clair's JSON vulnerability report (clairctl / Clair v4).

The researcher ran Clair (via ``clairctl`` or the Clair v4 API) against a
container image they were authorised to scan and saved the JSON report. This
importer reads that saved document and turns each vulnerability into a
*candidate for manual verification*, in the same shape
:mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.grype` and :mod:`raven.importers.trivy` return: a plain
dict with a factual title, Clair's ``normalized_severity`` mapped to RAVEN's
``info``/``low``/``medium``/``high`` review priority, a confidence, the package
location, redacted evidence, references and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** A Clair entry is a lead to
verify by hand, never a finding.

This is a *container image / software-composition* scan importer. It is
distinct from :func:`raven.importers.grype.import_grype` and
:func:`raven.importers.trivy.import_trivy` (which read Grype's ``matches`` array
and Trivy's ``Results`` array): Clair's v4 report keys its ``vulnerabilities``
as an *object* by vulnerability id and rates each with a ``normalized_severity``
field. Like those importers, Clair's locations are package coordinates, not web
URLs, so ``scope`` is not applied to them.

What it handles, from the Clair v4 report JSON (clairctl / Clair ``VulnerabilityReport``):

* a top-level object whose ``vulnerabilities`` is an *object* keyed by an opaque
  vulnerability id. Each value carries ``name`` (e.g. a ``CVE-`` id),
  ``description``, ``links`` (http(s) URLs in one space-separated string, or a
  list), ``normalized_severity`` (``Critical``/``High``/``Medium``/``Low``/
  ``Negligible``/``Unknown``), ``package`` (``{"name", "version"}``),
  ``fixed_in_version`` and ``repository`` (``{"name"}``).
* each value becomes one candidate located at ``package.name@package.version``,
  with the repository name appended when present. The object is walked in sorted
  key order, so the output order is stable.

Limits, by design:

* Nothing is run, fetched, written or sent; Clair is never invoked. Only the
  text or already-parsed object handed in is transformed, and JSON is parsed
  with the standard library and nothing else.
* ``Critical``/``High`` map to ``high``, ``Medium`` to ``medium``, ``Low`` to
  ``low`` and ``Negligible``/``Unknown`` (or a missing/unknown value) to ``info``
  review priority (a priority for a human, never a verdict); the original string
  stays in ``tool_severity``.
* ``fixed_in_version`` is carried as a neutral remediation note and the ``links``
  http(s) URLs as references. No reference is ever followed.
* Package locations are not URLs, so ``scope`` cannot filter them: every
  candidate is kept and, when a ``scope`` is supplied, a warning records that it
  was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. A vulnerability past the cap is dropped and the
  import is marked truncated. A malformed document, or one that is not a Clair
  report, raises :class:`raven.importers.base.ImportError_`; a malformed record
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
    "MAX_VULNS",
    "MAX_NAME_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_LINKS",
    "ScannerImport",
    "import_clair",
]

TOOL = "clair"
FORMATS = ("clair-json",)

# Clair's ``normalized_severity`` string -> RAVEN review priority. Clair writes
# capitalised Critical/High/Medium/Low/Negligible/Unknown. A review priority is a
# place in a human's queue, never a statement that anything is confirmed. A
# missing or unrecognised value falls back to the neutral ``info`` priority.
_CLAIR_SEVERITY = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "NEGLIGIBLE": "info",
    "UNKNOWN": "info",
}

# Clair does not state a per-entry confidence, so the certainty of the
# observation sits at a single neutral value: a match is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_VULNS = 50_000
MAX_NAME_CHARS = 200
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500
MAX_LINKS = 50          # http(s) URLs read from one ``links`` value


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _package_location(pkg_name: str, version: str, repository: str) -> str:
    """``name@version (repository)`` from already-sanitised parts."""
    if pkg_name and version:
        component = f"{pkg_name}@{version}"
    else:
        component = pkg_name or version
    if repository and component:
        component = f"{component} ({repository})"
    return _line(component or repository or "", MAX_LOCATION_CHARS)


def _fixed_note(version: str, fixed: str) -> str:
    """A neutral remediation note from ``fixed_in_version`` (no attack wording)."""
    if not fixed:
        return ""
    if version:
        return _line(
            f"Clair reports a fixed version {fixed} (installed {version}).",
            MAX_LOCATION_CHARS,
        )
    return _line(f"Clair reports a fixed version: {fixed}", MAX_LOCATION_CHARS)


def _references(vuln: dict) -> list:
    """Distinct http(s) links from ``links`` (a space-separated string or a list)."""
    links = vuln.get("links")
    return _refs([links] + _items(links, MAX_LINKS))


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
    raise ImportError_("expected Clair output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One vulnerability -> one candidate
# --------------------------------------------------------------------------- #

def _clair_vuln(c: _Collector, key: str, vuln: Any) -> None:
    if not isinstance(vuln, dict):
        c.skip("vulnerability", "vulnerability is not an object")
        return
    name = _line(vuln.get("name"), MAX_ID_CHARS)
    pkg = _dict(vuln.get("package"))
    pkg_name = _line(pkg.get("name"), MAX_NAME_CHARS)
    version = _line(pkg.get("version"), MAX_ID_CHARS)
    if not name and not pkg_name:
        c.skip("vulnerability", "no name or package name")
        return

    repository = _line(_dict(vuln.get("repository")).get("name"), MAX_NAME_CHARS)
    fixed = _line(vuln.get("fixed_in_version"), MAX_ID_CHARS)
    severity = _scalar(vuln.get("normalized_severity"), 20).strip().upper()
    location = _package_location(pkg_name, version, repository)
    issue = _candidate(
        "clair",
        label="Clair",
        title=_safe_title(vuln.get("name")),
        fallback=name or _line(key, MAX_ID_CHARS),
        severity=_CLAIR_SEVERITY.get(severity, "info"),
        tool_severity=_line(vuln.get("normalized_severity"), 20),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(vuln.get("description")),
        solution=_fixed_note(version, fixed),
        references=_references(vuln),
        rule_id=name,
        extra={
            "kind": "vulnerability",
            "package_name": pkg_name,
            "package_version": version,
            "repository": repository,
            "fixed_in_version": fixed,
        },
    )
    # Package coordinates are not URLs, so the scope cannot be applied to them.
    c.add(f"{name or pkg_name} {location}", issue, scoped=False)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_clair(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Clair's v4 vulnerability report JSON (clairctl / Clair v4 API).

    Accepts the top-level object whose ``vulnerabilities`` is an *object* keyed
    by vulnerability id. Each value becomes one candidate located at
    ``package.name@package.version`` (with the repository name appended when
    present), in the :class:`ScannerImport` shape. ``Critical``/``High`` map to
    RAVEN's ``high``, ``Medium`` to ``medium``, ``Low`` to ``low`` and
    ``Negligible``/``Unknown`` (or a missing/unknown value) to ``info`` review
    priority; ``fixed_in_version`` becomes a neutral remediation note and
    ``links`` are carried as references. The object is walked in sorted key
    order, so the output order is stable. Each entry is an unverified lead, never
    a finding.

    Package locations are not URLs, so ``scope`` cannot filter them: every
    candidate is kept and, when a ``scope`` is supplied, a warning notes it was
    not applied. A malformed JSON document, or one that is not a Clair report,
    raises :class:`ImportError_`; a malformed record inside a valid document is
    skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if isinstance(doc, dict) and isinstance(doc.get("vulnerabilities"), dict):
        vulns = doc["vulnerabilities"]
    else:
        raise ImportError_("not a Clair JSON report (no vulnerabilities object)")

    c = _Collector(TOOL, FORMATS[0], scope)
    keys = sorted(vulns)
    truncated = len(keys) > MAX_VULNS
    for key in keys[:MAX_VULNS]:
        if c.full:
            break
        _clair_vuln(c, key, vulns.get(key))
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"vulnerability limit of {MAX_VULNS} reached; remaining entries were not read")

    return c.finish(vulnerabilities=min(len(keys), MAX_VULNS))
