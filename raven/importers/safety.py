"""Offline importer for the ``safety`` tool's JSON output (``safety check --json``).

The researcher ran safety against a Python environment or requirements file they
were authorised to scan and saved the result. This importer reads that saved
document and turns each reported dependency advisory into a *candidate for manual
verification*, in the same shape :mod:`raven.importers.scanner_reports` uses and
that :mod:`raven.importers.pip_audit`, :mod:`raven.importers.snyk` and
:mod:`raven.importers.npm_audit` return: a plain dict with a factual title, a
review priority, a confidence, the package location, redacted evidence,
references and ``status: "unverified"``. **Signals are review priorities, never
verdicts.** A safety entry is a lead to verify by hand, never a finding.

This is a *dependency / software-composition* scan importer for the Python
(PyPI) ecosystem. It is distinct from :func:`raven.importers.pip_audit.import_pip_audit`
and :func:`raven.importers.snyk.import_snyk` (which read other SCA tools' own
native shapes) and from :func:`raven.importers.bandit` (SAST over Python
source): safety has its own schema. safety's locations are package coordinates,
not web URLs, so (like the other dependency importers' package locations)
``scope`` is not applied to them.

What it handles, from the native ``safety ... --json`` output, in both common
shapes:

* the modern object shape: a top-level object with a ``vulnerabilities`` array.
  Each entry carries ``package_name``, ``analyzed_version``, ``vulnerability_id``
  (a safety numeric id or a ``CVE-...`` id), ``advisory`` (the description text),
  ``vulnerable_spec`` (the affected version range), ``CVE``, ``severity`` (often
  ``null``) and ``more_info_url``.
* the very old shape: a bare array whose entries are five-element lists,
  ``[package_name, vulnerable_spec, analyzed_version, advisory, vuln_id]``.

Each entry becomes one candidate located at ``package_name@analyzed_version``.

Limits, by design:

* Nothing is run, fetched, written or sent; safety is never invoked. Only the
  text or already-parsed object handed in is transformed, and JSON is parsed with
  the standard library and nothing else.
* safety's ``severity`` is often ``null``. When a rating is present it maps
  ``critical``/``high`` to ``high``, ``medium``/``moderate`` to ``medium`` and
  ``low`` to ``low``; an absent or unrecognised value falls back to a single
  neutral ``medium`` review priority (a place in a human's queue, never a
  statement that anything is confirmed) and a note records that it is unrated.
* ``vulnerable_spec`` is carried as a neutral affected-range note and in
  ``extra.affected_spec``; the ``CVE`` id (and any in the identifier itself) is
  extracted into ``extra.cve`` and ``more_info_url`` becomes a reference. No
  reference is ever followed.
* Repeated entries with the same identifier and ``package_name``/version are
  collapsed into one candidate whose ``instances`` count records how often it was
  seen.
* Package locations are not URLs, so ``scope`` cannot filter them: every
  candidate is kept and, when a ``scope`` is supplied, a warning records that it
  was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. An entry past the cap is dropped and the import is
  marked truncated. A malformed document, or one that is not safety output,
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
    _items,
    _line,
    _refs,
    _scalar,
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
    "MAX_ENTRIES",
    "MAX_PKG_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_SPEC_CHARS",
    "ScannerImport",
    "import_safety",
]

TOOL = "safety"
FORMATS = ("safety-json",)

# safety's own severity string -> RAVEN review priority. A review priority is a
# place in a human's queue, never a statement that anything is confirmed.
_SAFETY_SEVERITY = {
    "critical": "high",
    "high": "high",
    "medium": "medium",
    "moderate": "medium",
    "low": "low",
}

# When safety states no rating (its ``severity`` is often ``null``), the entry
# sits at one neutral review priority; the note below travels with the candidate
# so the absence of a tool rating is never mistaken for a low rating.
REVIEW_PRIORITY = "medium"
SEVERITY_NOTE = (
    "safety did not rate this entry; the medium review priority is a neutral "
    "placeholder, not a severity rating."
)

# safety states no per-entry confidence, so the certainty of the observation
# sits at a single neutral value: a match is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_ENTRIES = 50_000
MAX_PKG_CHARS = 200
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500
MAX_SPEC_CHARS = 300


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


def _spec_note(version: str, spec: str) -> str:
    """A neutral affected-range note from ``vulnerable_spec`` (no attack wording)."""
    if not spec:
        return ""
    if version:
        return _line(
            f"safety lists the affected version range as: {spec} (installed {version}).",
            MAX_LOCATION_CHARS,
        )
    return _line(f"safety lists the affected version range as: {spec}", MAX_LOCATION_CHARS)


def _severity(raw: Any) -> tuple[str, str, bool]:
    """``(review_priority, tool_severity, unrated)`` from safety's ``severity``.

    safety often writes ``null`` (or a nested object) here; anything that is not
    a recognised rating word leaves the entry unrated at the neutral default.
    """
    word = _scalar(raw, 40).strip().lower()
    mapped = _SAFETY_SEVERITY.get(word)
    if mapped:
        return mapped, _line(raw, 40), False
    return REVIEW_PRIORITY, "", True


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
    raise ImportError_("expected safety output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One normalised entry -> one candidate
# --------------------------------------------------------------------------- #

def _emit(c: _Collector, *, name: str, version: str, vid: str, advisory: str,
          spec: str, cve_values: list, more_info_url: str, severity_raw: Any,
          seen: dict) -> None:
    """Build and add one candidate from already-extracted, sanitised parts."""
    if not vid and not name:
        c.skip("entry", "no identifier or package name")
        return

    component = _component(name, version)
    key = (vid, name, version)
    existing = seen.get(key)
    if existing is not None:
        # Repeated identifier + package: collapse into the first candidate seen.
        existing["instances"] = existing.get("instances", 1) + 1
        return

    priority, tool_severity, unrated = _severity(severity_raw)
    cve = _cves([v for v in cve_values if v] + [vid])
    issue = _candidate(
        "safety",
        label="safety",
        title="",
        fallback=vid or component,
        severity=priority,
        tool_severity=tool_severity,
        confidence=DEFAULT_CONFIDENCE,
        location=component,
        description=_block(advisory),
        solution=_spec_note(version, spec),
        references=_refs([more_info_url]),
        rule_id=vid,
        extra={
            "kind": "dependency",
            "ecosystem": "PyPI",
            "package_name": name,
            "version": version,
            "affected_spec": spec,
            "cve": cve,
            "severity_note": SEVERITY_NOTE if unrated else "",
        },
    )
    # Package coordinates are not URLs, so the scope cannot be applied to them.
    if c.add(f"{vid or name} {component}", issue, scoped=False):
        seen[key] = issue


def _from_object(c: _Collector, vuln: Any, seen: dict) -> None:
    """One entry of the modern object shape's ``vulnerabilities`` array."""
    if not isinstance(vuln, dict):
        c.skip("vulnerability", "entry is not an object")
        return
    _emit(
        c,
        name=_line(vuln.get("package_name"), MAX_PKG_CHARS),
        version=_line(vuln.get("analyzed_version"), MAX_ID_CHARS),
        vid=_line(vuln.get("vulnerability_id"), MAX_ID_CHARS),
        advisory=vuln.get("advisory"),
        spec=_line(vuln.get("vulnerable_spec"), MAX_SPEC_CHARS),
        cve_values=[_line(vuln.get("CVE"), MAX_ID_CHARS)],
        more_info_url=vuln.get("more_info_url"),
        severity_raw=vuln.get("severity"),
        seen=seen,
    )


def _from_array(c: _Collector, item: Any, seen: dict) -> None:
    """One entry of the very old bare-array shape (a 5-element list)."""
    if not isinstance(item, list):
        c.skip("entry", "entry is not a list")
        return
    row = list(item[:5]) + [None] * (5 - len(item[:5]))
    name, spec, version, advisory, vid = row
    _emit(
        c,
        name=_line(name, MAX_PKG_CHARS),
        version=_line(version, MAX_ID_CHARS),
        vid=_line(vid, MAX_ID_CHARS),
        advisory=advisory,
        spec=_line(spec, MAX_SPEC_CHARS),
        cve_values=[],
        more_info_url="",
        severity_raw=None,
        seen=seen,
    )


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_safety(text: Any, *, scope: Any = None) -> ScannerImport:
    """Import the ``safety`` tool's native JSON output.

    Accepts the modern object shape (a top-level object with a
    ``vulnerabilities`` array of entries carrying ``package_name``,
    ``analyzed_version``, ``vulnerability_id``, ``advisory``, ``vulnerable_spec``,
    ``CVE``, ``severity`` and ``more_info_url``) and the very old shape (a bare
    array of ``[package_name, vulnerable_spec, analyzed_version, advisory,
    vuln_id]`` five-element lists). Each entry becomes one candidate located at
    ``package_name@analyzed_version`` in the :class:`ScannerImport` shape.

    safety's ``severity`` is often ``null``: when present it maps
    ``critical``/``high`` to ``high``, ``medium``/``moderate`` to ``medium`` and
    ``low`` to ``low``; otherwise every candidate sits at a single neutral
    ``medium`` review priority (a priority for a human, never a verdict) with a
    note that it is unrated. ``vulnerable_spec`` becomes a neutral affected-range
    note; the ``CVE`` id is carried as a cross-reference and ``more_info_url`` as
    a reference. Repeated entries with the same identifier and
    ``package_name``/version are collapsed. Each entry is an unverified lead,
    never a finding.

    Package locations are not URLs, so ``scope`` cannot filter them: every
    candidate is kept and, when a ``scope`` is supplied, a warning notes it was
    not applied. A malformed JSON document, or one that is not safety output,
    raises :class:`ImportError_`; a malformed record inside a valid document is
    skipped with a reason.
    """
    doc = _load_document(text)
    if isinstance(doc, dict) and isinstance(doc.get("vulnerabilities"), list):
        entries = doc["vulnerabilities"]
        handle = _from_object
    elif isinstance(doc, list):
        entries = doc
        handle = _from_array
    else:
        raise ImportError_("not a safety JSON report (no vulnerabilities array)")

    c = _Collector(TOOL, FORMATS[0], scope)
    seen: dict = {}
    truncated = len(entries) > MAX_ENTRIES
    for entry in entries[:MAX_ENTRIES]:
        if c.full:
            break
        handle(c, entry, seen)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"entry limit of {MAX_ENTRIES} reached; remaining entries were not read")

    return c.finish(entries=min(len(entries), MAX_ENTRIES))
