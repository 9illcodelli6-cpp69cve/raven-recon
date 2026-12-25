"""Offline importer for OSV-Scanner's native JSON output (``osv-scanner --format json``).

The researcher ran OSV-Scanner against a project, lockfile, SBOM or image they
were authorised to scan and saved the result. This importer reads that saved
document and turns each reported OSV record into a *candidate for manual
verification*, in the same shape :mod:`raven.importers.scanner_reports` uses and
that :mod:`raven.importers.trivy` and :mod:`raven.importers.snyk` return: a plain
dict with a factual title, a review priority derived from the record's CVSS
score, a confidence, the package location, redacted evidence, CWE ids,
references and ``status: "unverified"``.
**Signals are review priorities, never verdicts.** An OSV record is a lead to
verify by hand, never a finding.

This is a *dependency / software-composition* scan importer, and it reads the
universal OSV-Scanner format. It is distinct from
:func:`raven.importers.trivy.import_trivy` (Trivy's own native format),
:func:`raven.importers.snyk.import_snyk` (Snyk's native format),
:func:`raven.importers.dependency_check.import_dependency_check` and the
npm-audit importer: those read their own vendor shapes, while OSV-Scanner emits
the vendor-neutral OSV schema. Like them, OSV-Scanner's locations are package
coordinates and lockfile paths, not web URLs, so ``scope`` is not applied to
them.

What it handles, from the native ``osv-scanner --format json`` output:

* a top-level object with a ``results`` array. Each result carries a ``source``
  object (``path``/``type``) and a ``packages`` array.
* each ``packages[]`` entry carries a ``package`` object (``name``/``version``/
  ``ecosystem``), a ``vulnerabilities`` array of OSV records and, often, a
  ``groups`` array pairing record ``ids`` with a numeric ``max_severity``.
* each ``vulnerabilities[]`` OSV record (``id``, ``summary``, ``details``,
  ``aliases``, ``severity`` of ``{"type","score"}`` CVSS vectors, ``references``
  of ``{"type","url"}``) becomes one candidate located at
  ``source.path: name@version (ecosystem)``.

Limits, by design:

* Nothing is run, fetched, written or sent; OSV-Scanner is never invoked. Only
  the text or already-parsed object handed in is transformed, and JSON is parsed
  with the standard library and nothing else.
* The review priority is derived from the record's CVSS score: a score from a
  ``CVSS:3.0``/``CVSS:3.1`` vector in ``severity[].score`` (the base score is
  computed from the vector arithmetically), or a numeric ``max_severity`` from
  the enclosing ``groups`` entry. ``>= 7`` maps to ``high`` (this covers the
  critical ``>= 9`` band too), ``>= 4`` to ``medium``, a positive lower score to
  ``low`` and an absent/unparseable score to ``info`` review priority (a
  priority for a human, never a verdict).
* ``aliases`` (CVE/GHSA ids) are carried as neutral cross-references in
  ``extra``; ``references[].url`` http(s) links as references. No reference is
  ever followed.
* Package and lockfile-path locations are not URLs, so ``scope`` cannot filter
  them: every candidate is kept and, when a ``scope`` is supplied, a warning
  records that it was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. A result past the result cap is dropped and the
  import is marked truncated. A malformed document, or one that is not
  OSV-Scanner output, raises :class:`raven.importers.base.ImportError_`; a
  malformed record inside a valid document is skipped with a reason, never
  raised.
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
    _cves,
    _cwes,
    _dict,
    _int,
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
    "MAX_RESULTS",
    "MAX_PKG_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_ALIASES",
    "MAX_REFERENCES",
    "MAX_SEVERITIES",
    "MAX_GROUPS",
    "ScannerImport",
    "import_osv",
]

TOOL = "osv"
FORMATS = ("osv-scanner-json",)

# OSV-Scanner does not state a per-record confidence, so the certainty of the
# observation sits at a single neutral value: a match is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

MAX_RESULTS = 50_000
MAX_PKG_CHARS = 200
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500
MAX_ALIASES = 50          # entries of a single ``aliases`` / ``groups[].ids`` array
MAX_REFERENCES = 50       # entries of a single ``references`` array
MAX_SEVERITIES = 20       # entries of a single ``severity`` array
MAX_GROUPS = 1_000        # ``groups`` entries read per package
MAX_VECTOR_CHARS = 256    # characters of one CVSS vector string that are read


# --------------------------------------------------------------------------- #
# CVSS v3 base-score arithmetic (string parsing + arithmetic only)
# --------------------------------------------------------------------------- #

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_IMPACT = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}


def _roundup(value: float) -> float:
    """CVSS v3.1 round-up: smallest one-decimal number >= ``value``."""
    scaled = round(value * 100_000)
    if scaled % 10_000 == 0:
        return scaled / 100_000.0
    return (scaled // 10_000 + 1) / 10.0


def _vector_metrics(vector: str) -> dict:
    """``{"AV": "N", ...}`` from a ``KEY:VAL/KEY:VAL`` string; first value wins."""
    metrics: dict = {}
    for part in vector.split("/"):
        key, sep, val = part.partition(":")
        if not sep:
            continue
        key = key.strip().upper()
        val = val.strip().upper()
        if key and val and key not in metrics:
            metrics[key] = val
    return metrics


def _cvss_base_score(raw: str) -> Optional[float]:
    """Base score 0.0-10.0 from a CVSS v3.0/v3.1 vector string, else ``None``.

    Only the base metrics are read and only the base score is computed, by the
    published arithmetic; nothing is fetched and no string is emitted.
    """
    vector = raw.strip()
    if not vector:
        return None
    metrics = _vector_metrics(vector)
    if metrics.get("CVSS") not in ("3.0", "3.1"):
        return None
    try:
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        ui = _UI[metrics["UI"]]
        changed = metrics["S"] == "C"
        pr = (_PR_CHANGED if changed else _PR_UNCHANGED)[metrics["PR"]]
        conf = _IMPACT[metrics["C"]]
        integ = _IMPACT[metrics["I"]]
        avail = _IMPACT[metrics["A"]]
    except KeyError:
        return None
    iss = 1.0 - (1.0 - conf) * (1.0 - integ) * (1.0 - avail)
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        impact = 6.42 * iss
    if impact <= 0.0:
        return 0.0
    exploitability = 8.22 * av * ac * ui * pr
    total = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return _roundup(min(total, 10.0))


def _priority(score: Optional[float]) -> str:
    """RAVEN review priority from a CVSS score.

    A score ``>= 7`` is ``high`` (the critical ``>= 9`` band included), ``>= 4``
    is ``medium`` and a positive lower score is ``low``. A score of ``0.0`` (the
    CVSS "None" band) and an absent/unparseable score are both ``info``.
    """
    if score is None:
        return "info"
    if score >= 7.0:          # covers the critical (>= 9) band too
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0.0 else "info"


def _score_label(score: Optional[float]) -> str:
    """A neutral display of the score the priority was derived from."""
    return _line(f"CVSS {score}", 20) if score is not None else ""


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _location(source_path: str, pkg: str, version: str, ecosystem: str) -> str:
    """``source.path: name@version (ecosystem)`` from already-sanitised parts."""
    if pkg and version:
        component = f"{pkg}@{version}"
    else:
        component = pkg or version
    if component and ecosystem:
        component = f"{component} ({ecosystem})"
    if source_path and component:
        return _line(f"{source_path}: {component}", MAX_LOCATION_CHARS)
    return _line(source_path or component or "", MAX_LOCATION_CHARS)


def _alias_list(value: Any) -> list:
    """Sanitised, distinct, non-empty entries of an id array (CVE/GHSA ids)."""
    out: list = []
    for item in _items(value, MAX_ALIASES):
        label = _line(item, MAX_ID_CHARS)
        if label and label not in out:
            out.append(label)
    return out


def _reference_urls(record: dict) -> list:
    """Distinct http(s) links from the ``references`` array.

    A reference is an object with a ``url`` field (OSV's shape) or a bare URL
    string; any other shape contributes nothing. No reference is ever followed.
    """
    values: list = []
    for ref in _items(record.get("references"), MAX_REFERENCES):
        values.append(ref.get("url") if isinstance(ref, dict) else ref)
    return _refs(values)


def _record_scores(record: dict) -> list:
    """Base scores from the record's own ``severity`` CVSS vectors."""
    scores: list = []
    for sev in _items(record.get("severity"), MAX_SEVERITIES):
        if not isinstance(sev, dict):
            continue
        raw = _scalar(sev.get("score"), MAX_VECTOR_CHARS).strip()
        if not raw:
            continue
        value = _cvss_base_score(raw)
        if value is None:
            value = _score(raw)       # tolerate a plain numeric score string
        if value is not None:
            scores.append(value)
    return scores


def _group_scores(package: dict) -> dict:
    """``{record_id: [max_severity, ...]}`` from the package's ``groups`` array."""
    mapping: dict = {}
    for group in _items(package.get("groups"), MAX_GROUPS):
        if not isinstance(group, dict):
            continue
        value = _score(group.get("max_severity"))
        if value is None:
            continue
        for gid in _items(group.get("ids"), MAX_ALIASES):
            key = _line(gid, MAX_ID_CHARS)
            if key:
                mapping.setdefault(key, []).append(value)
    return mapping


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
    raise ImportError_("expected OSV-Scanner output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One record -> one candidate
# --------------------------------------------------------------------------- #

def _osv_record(c: _Collector, source_path: str, source_type: str, pkg: str,
                version: str, ecosystem: str, group_scores: dict, record: Any) -> None:
    if not isinstance(record, dict):
        c.skip("vulnerability", "record is not an object")
        return
    rid = _line(record.get("id"), MAX_ID_CHARS)
    if not rid and not pkg:
        c.skip("vulnerability", "no record id or package name")
        return

    summary = record.get("summary")
    details = record.get("details")
    aliases = _alias_list(record.get("aliases"))
    scores = _record_scores(record) + group_scores.get(rid, [])
    score = max(scores) if scores else None
    location = _location(source_path, pkg, version, ecosystem)
    db = _dict(record.get("database_specific"))

    issue = _candidate(
        "osv",
        label="OSV-Scanner",
        title=_safe_title(summary),
        fallback=rid or pkg,
        severity=_priority(score),
        tool_severity=_score_label(score),
        confidence=DEFAULT_CONFIDENCE,
        location=location,
        description=_block(details if details else summary),
        cwe=_cwes(_items(db.get("cwe_ids"), MAX_ALIASES) + [summary, details]),
        references=_reference_urls(record),
        rule_id=rid,
        extra={
            "kind": "dependency",
            "package_name": pkg,
            "version": version,
            "ecosystem": ecosystem,
            "source_path": source_path,
            "source_type": source_type,
            "aliases": aliases,
            "cve": _cves(aliases),
            "cvss_score": score,
        },
    )
    # Package coordinates are not URLs, so the scope cannot be applied to them.
    c.add(f"{rid or pkg} {location}", issue, scoped=False)


def _osv_package(c: _Collector, source_path: str, source_type: str, package: Any) -> None:
    if not isinstance(package, dict):
        c.skip("package", "package is not an object")
        return
    info = _dict(package.get("package"))
    pkg = _line(info.get("name"), MAX_PKG_CHARS)
    version = _line(info.get("version"), MAX_ID_CHARS)
    ecosystem = _line(info.get("ecosystem"), 60)
    group_scores = _group_scores(package)
    for record in _items(package.get("vulnerabilities")):
        if c.full:
            return
        _osv_record(c, source_path, source_type, pkg, version, ecosystem,
                    group_scores, record)


def _osv_result(c: _Collector, result: Any) -> None:
    if not isinstance(result, dict):
        c.skip("result", "result is not an object")
        return
    source = _dict(result.get("source"))
    source_path = _line(source.get("path"), MAX_LOCATION_CHARS)
    source_type = _line(source.get("type"), 60)
    for package in _items(result.get("packages")):
        if c.full:
            return
        _osv_package(c, source_path, source_type, package)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_osv(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import OSV-Scanner's native JSON output (``osv-scanner --format json``).

    Accepts the top-level object with a ``results`` array. Each
    ``vulnerabilities[]`` OSV record becomes one candidate located at
    ``source.path: name@version (ecosystem)``, in the :class:`ScannerImport`
    shape. The review priority is derived from the record's CVSS score (a
    ``CVSS:3.0``/``CVSS:3.1`` vector in ``severity[].score`` whose base score is
    computed arithmetically, or a numeric ``max_severity`` from the enclosing
    ``groups`` entry): ``>= 7`` maps to RAVEN's ``high`` (critical ``>= 9``
    included), ``>= 4`` to ``medium``, a positive lower score to ``low`` and an
    absent/unparseable score to ``info`` review priority. ``aliases`` are
    carried as neutral cross-references and ``references[].url`` as references.
    Each record is an unverified lead, never a finding.

    Package and lockfile-path locations are not URLs, so ``scope`` cannot filter
    them: every candidate is kept and, when a ``scope`` is supplied, a warning
    notes it was not applied. A malformed JSON document, or one that is not
    OSV-Scanner output, raises :class:`ImportError_`; a malformed record inside a
    valid document is skipped with a reason.
    """
    doc = _load_document(text_or_obj)
    if not (isinstance(doc, dict) and isinstance(doc.get("results"), list)):
        raise ImportError_("not an OSV-Scanner JSON report (no results array)")

    results = doc["results"]
    c = _Collector(TOOL, FORMATS[0], scope)
    truncated = len(results) > MAX_RESULTS
    for result in results[:MAX_RESULTS]:
        if c.full:
            break
        _osv_result(c, result)
    if truncated and not c.full:
        c.result.truncated = True
        c.warn(f"result limit of {MAX_RESULTS} reached; remaining results were not read")

    return c.finish(
        results=min(len(results), MAX_RESULTS),
        schema_version=_int(doc.get("SchemaVersion"), 0),
    )
