"""Offline importer for Grype's native JSON output (``grype -o json``).

The researcher ran Grype against an artifact they were authorised to scan (a
container image, filesystem or SBOM) and saved the result. This importer reads
that saved document and turns each entry of Grype's ``matches`` array into a
*candidate for manual verification*, in the same shape
:mod:`raven.importers.scanner_reports` uses and that
:mod:`raven.importers.trivy` and :mod:`raven.importers.snyk` return: a plain
dict with a factual title, Grype's severity mapped to RAVEN's
``info``/``low``/``medium``/``high`` review priority, a confidence, the package
location, redacted evidence, references and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** A Grype match is a lead to
verify by hand, never a finding.

This is a *dependency / container software-composition* scan importer. It is
distinct from :func:`raven.importers.trivy.import_trivy` and
:func:`raven.importers.snyk.import_snyk` (which read Trivy's and Snyk's own
native formats): Grype reports its own ``matches`` schema. Like those
importers, Grype's locations are package coordinates and on-disk paths, not web
URLs, so ``scope`` is not applied to them.

What it handles, from the native ``grype -o json`` output:

* a top-level object with a ``matches`` array. Each match carries
  ``vulnerability`` (``id`` — a ``CVE-``/``GHSA-`` identifier — ``severity``,
  ``dataSource``, ``urls`` and ``description``), ``artifact`` (``name``,
  ``version``, ``type`` and ``locations``, an array of ``{"path": ...}``) and
  ``relatedVulnerabilities`` (an array whose entries carry an ``id``).
* each ``matches[]`` entry becomes one candidate located at
  ``name@version (type)`` with the first artifact location path appended.

Limits, by design:

* Nothing is run, fetched, written or sent; Grype is never invoked. Only the
  text or already-parsed object handed in is transformed, and JSON is parsed
  with the standard library and nothing else.
* ``Critical``/``High`` map to ``high``, ``Medium`` to ``medium``, ``Low`` to
  ``low`` and ``Negligible``/``Unknown`` (or an unknown value) to ``info``
  review priority (a priority for a human, never a verdict); the original
  string stays in ``tool_severity``.
* ``dataSource`` and ``urls`` http(s) links are carried as references and the
  ids of ``relatedVulnerabilities`` as neutral cross-references in ``extra``.
  No reference is ever followed.
* Repeated matches with the same vulnerability ``id`` and artifact
  ``name@version`` are collapsed into one candidate whose ``instances`` count
  records how often it was seen.
* Package and path locations are not URLs, so ``scope`` cannot filter them:
  every candidate is kept and, when a ``scope`` is supplied, a warning records
  that it was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. A match past the match cap is dropped and the
  import is marked truncated. A malformed document, or one that is not Grype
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
    "MAX_MATCHES",
    "MAX_NAME_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_PATHS",
    "MAX_RELATED",
    "ScannerImport",
    "import_grype",
]

TOOL = "grype"
FORMATS = ("grype-json",)

# Grype severity string -> RAVEN review priority. Grype writes capitalised
# Critical/High/Medium/Low/Negligible/Unknown natively. A review priority is a
# place in a human's queue, never a statement that anything is confirmed.
_GRYPE_SEVERITY = {
    "CRITICAL": "high",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "NEGLIGIBLE": "info",
    "UNKNOWN": "info",
}

# Grype does not state a per-entry confidence, so the certainty of the
# observation sits at a single neutral value: a match is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_MATCHES = 50_000
MAX_NAME_CHARS = 200
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500
MAX_PATHS = 10          # location paths read from one artifact
MAX_RELATED = 50        # entries of ``relatedVulnerabilities``


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _artifact_path(artifact: dict) -> str:
    """The first non-empty ``locations[].path`` of the artifact, sanitised."""
    for loc in _items(artifact.get("locations"), MAX_PATHS):
        if isinstance(loc, dict):
            path = _line(loc.get("path"), MAX_LOCATION_CHARS)
            if path:
                return path
    return ""


def _match_location(name: str, version: str, typ: str, path: str) -> str:
    """``name@version (type) at path`` from already-sanitised parts."""
    if name and version:
        component = f"{name}@{version}"
    else:
        component = name or version
    if typ and component:
        component = f"{component} ({typ})"
    if component and path:
        return _line(f"{component} at {path}", MAX_LOCATION_CHARS)
    return _line(component or path or "", MAX_LOCATION_CHARS)


def _references(vuln: dict) -> list:
    """Distinct http(s) links from ``dataSource`` and the ``urls`` array."""
    return _refs([vuln.get("dataSource")] + _items(vuln.get("urls"), MAX_RELATED))


def _related_ids(match: dict) -> list:
    """Sanitised, distinct ids of the ``relatedVulnerabilities`` entries.

    These are cross-reference identifiers (CVE-/GHSA-), not URLs, and are never
    followed; they are carried only as neutral context for a human reviewer.
    """
    ids: list = []
    for item in _items(match.get("relatedVulnerabilities"), MAX_RELATED):
        if isinstance(item, dict):
            rid = _line(item.get("id"), MAX_ID_CHARS)
            if rid and rid not in ids:
                ids.append(rid)
    return ids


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
    raise ImportError_("expected Grype output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One match -> one candidate
# --------------------------------------------------------------------------- #

def _grype_match(c: _Collector, match: Any, seen: dict) -> None:
    if not isinstance(match, dict):
        c.skip("match", "match is not an object")
        return
    vuln = _dict(match.get("vulnerability"))
    artifact = _dict(match.get("artifact"))

    vid = _line(vuln.get("id"), MAX_ID_CHARS)
    name = _line(artifact.get("name"), MAX_NAME_CHARS)
    version = _line(artifact.get("version"), MAX_ID_CHARS)
    if not vid and not name:
        c.skip("match", "no vulnerability id or artifact name")
        return

    key = (vid, name, version)
    existing = seen.get(key)
    if existing is not None:
        # Repeated id + artifact: collapse into the first candidate seen.
        existing["instances"] = existing.get("instances", 1) + 1
        return

    typ = _line(artifact.get("type"), 60)
    path = _artifact_path(artifact)
    severity = _scalar(vuln.get("severity"), 20).strip().upper()
    related = _related_ids(match)
    location = _match_location(name, version, typ, path)
    issue = _candidate(
        "grype",
        label="Grype",
        title=_safe_title(vuln.get("title")),
        fallback=vid or name,
        severity=_GRYPE_SEVERITY.get(severity, "info"),
        tool_severity=_line(vuln.get("severity"), 20),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(vuln.get("description")),
        references=_references(vuln),
        rule_id=vid,
        extra={
            "kind": "match",
            "artifact_name": name,
            "artifact_version": version,
            "artifact_type": typ,
            "artifact_path": path,
            "data_source": _line(vuln.get("dataSource"), MAX_LOCATION_CHARS),
            "related": related,
        },
    )
    # Package / path coordinates are not URLs, so the scope cannot be applied.
    if c.add(f"{vid or name} {location}", issue, scoped=False):
        seen[key] = issue


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_grype(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import Grype's native JSON output (``grype -o json``).

    Accepts the top-level object with a ``matches`` array. Each ``matches[]``
    entry becomes one candidate located at ``name@version (type)`` with the
    first artifact location path appended, all in the :class:`ScannerImport`
    shape. ``Critical``/``High`` map to RAVEN's ``high``, ``Medium`` to
    ``medium``, ``Low`` to ``low`` and ``Negligible``/``Unknown`` (or an unknown
    value) to ``info`` review priority; ``dataSource``/``urls`` are carried as
    references and the ids of ``relatedVulnerabilities`` as neutral
    cross-references. Repeated matches with the same vulnerability ``id`` and
    artifact ``name@version`` are collapsed. Each match is an unverified lead,
    never a finding.

    Package and path locations are not URLs, so ``scope`` cannot filter them:
    every candidate is kept and, when a ``scope`` is supplied, a warning notes
    it was not applied. A malformed JSON document, or one that is not Grype
    output, raises :class:`ImportError_`; a malformed record inside a valid
    document is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if isinstance(doc, dict) and isinstance(doc.get("matches"), list):
        matches = doc["matches"]
        root = doc
    else:
        raise ImportError_("not a Grype JSON report (no matches array)")

    c = _Collector(TOOL, FORMATS[0], scope)
    seen: dict = {}
    truncated = len(matches) > MAX_MATCHES
    for match in matches[:MAX_MATCHES]:
        if c.full:
            break
        _grype_match(c, match, seen)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"match limit of {MAX_MATCHES} reached; remaining matches were not read")

    source = _dict(root.get("source"))
    target = _dict(source.get("target"))
    return c.finish(
        matches=min(len(matches), MAX_MATCHES),
        source_type=_line(source.get("type"), 60),
        artifact_name=_line(target.get("userInput") if isinstance(target, dict) else None,
                            MAX_NAME_CHARS),
    )
