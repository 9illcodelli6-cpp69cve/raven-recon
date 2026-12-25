"""Offline importer for pip-audit's native JSON output (``pip-audit -f json``).

The researcher ran pip-audit against a Python environment or requirements file
they were authorised to scan and saved the result. This importer reads that
saved document and turns each reported dependency advisory into a *candidate for
manual verification*, in the same shape :mod:`raven.importers.scanner_reports`
uses and that :mod:`raven.importers.snyk`,
:mod:`raven.importers.dependency_check` and :mod:`raven.importers.npm_audit`
return: a plain dict with a factual title, a review priority, a confidence, the
package location, redacted evidence, references and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** A pip-audit entry is a lead
to verify by hand, never a finding.

This is a *dependency / software-composition* scan importer for the Python
(PyPI) ecosystem. It is distinct from :func:`raven.importers.snyk.import_snyk`
and :func:`raven.importers.npm_audit.import_npm_audit` (which read other SCA
tools' own native shapes), from :func:`raven.importers.dependency_check` (OWASP
Dependency-Check's format) and from :func:`raven.importers.bandit` (which is
SAST over Python source); pip-audit has its own schema and complements bandit by
looking at installed package versions rather than code. pip-audit locations are
package coordinates, not web URLs, so (like the other dependency importers'
package locations) ``scope`` is not applied to them.

What it handles, from the native ``pip-audit -f json`` output:

* a top-level object with a ``dependencies`` array, OR a bare array that is
  itself the list of dependencies (some pip-audit modes write the bare list).
* each dependency carries ``name``, ``version`` and ``vulns`` (an array). Each
  entry of ``vulns`` carries ``id`` (a ``PYSEC-``/``GHSA-``/``CVE-``
  identifier), ``fix_versions`` (an array), ``description`` and ``aliases`` (an
  array of other identifiers such as CVE/GHSA ids).
* each ``vulns[]`` entry becomes one candidate located at ``name@version``.

Limits, by design:

* Nothing is run, fetched, written or sent; pip-audit is never invoked. Only the
  text or already-parsed object handed in is transformed, and JSON is parsed
  with the standard library and nothing else.
* pip-audit does not rate its entries, so a single neutral ``medium`` review
  priority is used for every candidate (a place in a human's queue, never a
  statement that anything is confirmed); a note records that it is unrated.
* ``fix_versions`` is carried as a neutral remediation note; ``aliases`` are
  carried as cross-references and the CVE ids among them (and the id itself)
  are extracted into ``extra.cve``. No reference is ever followed.
* Repeated entries with the same ``id`` and ``name``/``version`` are collapsed
  into one candidate whose ``instances`` count records how often it was seen.
* Package locations are not URLs, so ``scope`` cannot filter them: every
  candidate is kept and, when a ``scope`` is supplied, a warning records that it
  was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. An entry past the dependency cap is dropped and the
  import is marked truncated. A malformed document, or one that is not pip-audit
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
    _items,
    _line,
    _refs,
    _text_of,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "DEFAULT_CONFIDENCE",
    "REVIEW_PRIORITY",
    "SEVERITY_NOTE",
    "MAX_DEPENDENCIES",
    "MAX_PKG_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_ALIASES",
    "MAX_FIXED",
    "ScannerImport",
    "import_pip_audit",
]

TOOL = "pip-audit"
FORMATS = ("pip-audit-json",)

# pip-audit does not emit a severity. Every candidate sits at one neutral review
# priority: a place in a human's queue, never a statement that anything is
# confirmed. The note below travels with each candidate so the absence of a
# tool rating is never mistaken for a low rating.
REVIEW_PRIORITY = "medium"
SEVERITY_NOTE = (
    "pip-audit does not rate its entries; the medium review priority is a "
    "neutral placeholder, not a severity rating."
)

# pip-audit states no per-entry confidence, so the certainty of the observation
# sits at a single neutral value: a match is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_DEPENDENCIES = 50_000
MAX_PKG_CHARS = 200
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500
MAX_ALIASES = 50           # entries of a single ``aliases`` array
MAX_FIXED = 50             # entries of a single ``fix_versions`` array


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _component(name: str, version: str) -> str:
    """``name@version`` as a bounded label, from already-sanitised parts."""
    if name and version:
        text = f"{name}@{version}"
    else:
        text = name or version
    return _line(text, MAX_LOCATION_CHARS)


def _aliases(value: Any) -> list:
    """Sanitised, de-duplicated entries of the ``aliases`` array."""
    out: list = []
    for item in _items(value, MAX_ALIASES):
        label = _line(item, MAX_ID_CHARS)
        if label and label not in out:
            out.append(label)
    return out


def _fixed_versions(value: Any) -> list:
    """Sanitised, non-empty entries of the ``fix_versions`` array."""
    out: list = []
    for item in _items(value, MAX_FIXED):
        label = _line(item, MAX_ID_CHARS)
        if label and label not in out:
            out.append(label)
    return out


def _fix_note(version: str, fixed: list) -> str:
    """A neutral remediation note from ``fix_versions`` (no attack wording)."""
    if not fixed:
        return ""
    joined = ", ".join(fixed)
    if version:
        return _line(
            f"pip-audit lists a fixed version in: {joined} (installed {version}).",
            MAX_LOCATION_CHARS,
        )
    return _line(f"pip-audit lists a fixed version in: {joined}", MAX_LOCATION_CHARS)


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
    raise ImportError_("expected pip-audit output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One entry -> one candidate
# --------------------------------------------------------------------------- #

def _pip_vuln(c: _Collector, name: str, version: str, component: str,
              vuln: Any, seen: dict) -> None:
    if not isinstance(vuln, dict):
        c.skip("vuln", "vuln is not an object")
        return
    vid = _line(vuln.get("id"), MAX_ID_CHARS)
    if not vid and not name:
        c.skip("vuln", "no id or package name")
        return

    key = (vid, name, version)
    existing = seen.get(key)
    if existing is not None:
        # Repeated id+package: collapse into the first candidate seen.
        existing["instances"] = existing.get("instances", 1) + 1
        return

    aliases = _aliases(vuln.get("aliases"))
    fixed = _fixed_versions(vuln.get("fix_versions"))
    issue = _candidate(
        "pip-audit",
        label="pip-audit",
        title="",
        fallback=vid or component,
        severity=REVIEW_PRIORITY,
        tool_severity="",
        confidence=DEFAULT_CONFIDENCE,
        location=component,
        description=_block(vuln.get("description")),
        solution=_fix_note(version, fixed),
        references=_refs([vuln.get("description")]),
        rule_id=vid,
        extra={
            "kind": "dependency",
            "ecosystem": "PyPI",
            "package_name": name,
            "version": version,
            "aliases": aliases,
            "cve": _cves(aliases + [vid]),
            "fix_versions": fixed,
            "severity_note": SEVERITY_NOTE,
        },
    )
    # Package coordinates are not URLs, so the scope cannot be applied to them.
    if c.add(f"{vid or name} {component}", issue, scoped=False):
        seen[key] = issue


def _pip_dependency(c: _Collector, dep: Any, seen: dict) -> None:
    if not isinstance(dep, dict):
        c.skip("dependency", "dependency is not an object")
        return
    name = _line(dep.get("name"), MAX_PKG_CHARS)
    version = _line(dep.get("version"), MAX_ID_CHARS)
    component = _component(name, version)
    for vuln in _items(dep.get("vulns")):
        if c.full:
            return
        _pip_vuln(c, name, version, component, vuln, seen)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_pip_audit(text: Any, *, scope: Any = None) -> ScannerImport:
    """Import pip-audit's native JSON output (``pip-audit -f json``).

    Accepts the top-level object with a ``dependencies`` array, or a bare array
    that is itself the list of dependencies. Each dependency's ``vulns[]`` entry
    becomes one candidate located at ``name@version`` in the
    :class:`ScannerImport` shape. pip-audit states no severity, so every
    candidate sits at a single neutral ``medium`` review priority (a priority for
    a human, never a verdict) with a note that it is unrated; ``fix_versions``
    becomes a neutral remediation note; ``aliases`` are carried as
    cross-references and the CVE ids among them (and the id itself) are extracted
    into ``extra.cve``. Repeated entries with the same ``id`` and
    ``name``/``version`` are collapsed. Each entry is an unverified lead, never a
    finding.

    Package locations are not URLs, so ``scope`` cannot filter them: every
    candidate is kept and, when a ``scope`` is supplied, a warning notes it was
    not applied. A malformed JSON document, or one that is not pip-audit output,
    raises :class:`ImportError_`; a malformed record inside a valid document is
    skipped with a reason.
    """
    doc = _load_document(text)
    if isinstance(doc, list):
        dependencies = doc
    elif isinstance(doc, dict) and isinstance(doc.get("dependencies"), list):
        dependencies = doc["dependencies"]
    else:
        raise ImportError_("not a pip-audit JSON report (no dependencies array)")

    c = _Collector(TOOL, FORMATS[0], scope)
    seen: dict = {}
    truncated = len(dependencies) > MAX_DEPENDENCIES
    for dep in dependencies[:MAX_DEPENDENCIES]:
        if c.full:
            break
        _pip_dependency(c, dep, seen)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(
            f"dependency limit of {MAX_DEPENDENCIES} reached; "
            "remaining dependencies were not read"
        )

    return c.finish(dependencies=min(len(dependencies), MAX_DEPENDENCIES))
