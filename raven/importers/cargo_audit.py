"""Offline importer for cargo-audit's native JSON output (``cargo audit --json``).

The researcher ran cargo-audit against a ``Cargo.lock`` of a Rust project they
were authorised to scan and saved the result. This importer reads that saved
document and turns each RustSec advisory match into a *candidate for manual
verification*, in the same shape :mod:`raven.importers.scanner_reports` uses and
that :mod:`raven.importers.pip_audit` returns: a plain dict with a factual title,
a review priority, a confidence, the package location, redacted evidence,
references and ``status: "unverified"``. **Signals are review priorities, never
verdicts.** A cargo-audit entry is a lead to verify by hand, never a finding.

This is a *dependency / software-composition* scan importer for the Rust
(crates.io) ecosystem, over the RustSec advisory database. It is distinct from
:func:`raven.importers.pip_audit.import_pip_audit` (the Python/PyPI equivalent):
cargo-audit has its own schema — a top-level ``vulnerabilities`` object with a
``list`` of advisory matches, plus a ``warnings`` object keyed by kind
(``unmaintained``, ``yanked`` and so on) — and names advisories with
``RUSTSEC-YYYY-NNNN`` ids and a ``cvss`` field.

What it handles, from the native ``cargo audit --json`` output:

* a top-level object carrying ``vulnerabilities`` ``{"count": N, "list": [...]}``.
  Each entry of ``list`` carries an ``advisory`` object (``id``, ``title``,
  ``description``, ``url``, ``aliases`` of CVE/other ids, ``categories``,
  ``cvss``), a ``versions`` object (``patched``, ``unaffected``) and a
  ``package`` object (``name``, ``version``). Each list entry becomes one
  candidate located at ``name@version``.
* a top-level ``warnings`` object keyed by kind, whose values are arrays of
  ``{"kind", "package": {...}, "advisory": {...} | null}``. Each warning becomes
  one lower-priority candidate (``yanked`` -> low, everything else -> info).

Limits, by design:

* Nothing is run, fetched, written or sent; cargo-audit is never invoked. Only
  the text or already-parsed object handed in is transformed, and JSON is parsed
  with the standard library and nothing else. No reference is ever followed.
* Each advisory's ``cvss`` gives a neutral review priority when present
  (>= 7 high, >= 4 medium, else low — a place in a human's queue, never a
  statement that anything is confirmed); a missing ``cvss`` yields a neutral
  ``medium`` placeholder with a note that it is unrated.
* ``versions.patched`` becomes a neutral remediation note; ``aliases`` and the
  advisory ``url`` are carried as references, and the CVE ids among the aliases
  (and a CVE id used as the rule when the advisory has none) are extracted into
  ``extra.cve``.
* Repeated entries with the same advisory id and ``name``/``version`` are
  collapsed into one candidate whose ``instances`` count records how often it
  was seen.
* Package locations are not URLs, so ``scope`` cannot filter them: every
  candidate is kept and, when a ``scope`` is supplied, a warning records that it
  was not applied to them.
* Every field is bounded and redacted by the base helpers; no crafted string is
  ever invented or emitted. Entries past the caps are dropped and the import is
  marked truncated. A malformed document, or one that is not cargo-audit output,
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
    _safe_title,
    _score,
    _text_of,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "DEFAULT_CONFIDENCE",
    "MISSING_SCORE_PRIORITY",
    "SEVERITY_NOTE",
    "WARNING_PRIORITY",
    "MAX_ENTRIES",
    "MAX_WARNING_ENTRIES",
    "MAX_PKG_CHARS",
    "MAX_ID_CHARS",
    "MAX_LOCATION_CHARS",
    "MAX_ALIASES",
    "MAX_VERSIONS",
    "MAX_CATEGORIES",
    "ScannerImport",
    "import_cargo_audit",
]

TOOL = "cargo-audit"
FORMATS = ("cargo-audit-json",)

# cargo-audit states no per-entry confidence, so the certainty of the
# observation sits at a single neutral value: a match is a lead to verify.
DEFAULT_CONFIDENCE = 0.4

# When an advisory carries no usable cvss score the candidate sits at one neutral
# review priority: a place in a human's queue, never a statement that anything is
# confirmed. The note travels with the candidate so the absence of a score is
# never mistaken for a low rating.
MISSING_SCORE_PRIORITY = "medium"
SEVERITY_NOTE = (
    "This advisory carries no cvss score; the medium review priority is a "
    "neutral placeholder, not a severity rating."
)

# Warnings are advisory notices, not scored matches. yanked crates sit a little
# above the rest; everything else (unmaintained, unsound, notice) is info.
WARNING_PRIORITY = {"yanked": "low", "unsound": "low"}
_DEFAULT_WARNING_PRIORITY = "info"

MAX_ENTRIES = 50_000            # vulnerabilities.list entries
MAX_WARNING_ENTRIES = 50_000    # warning entries across all kinds
MAX_PKG_CHARS = 200
MAX_ID_CHARS = 100
MAX_LOCATION_CHARS = 500
MAX_ALIASES = 50                # entries of a single ``aliases`` array
MAX_VERSIONS = 50               # entries of a ``patched``/``unaffected`` array
MAX_CATEGORIES = 20             # entries of a ``categories`` array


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


def _string_list(value: Any, cap: int, limit: int) -> list:
    """Sanitised, de-duplicated, non-empty entries of a string array."""
    out: list = []
    for item in _items(value, cap):
        label = _line(item, limit)
        if label and label not in out:
            out.append(label)
    return out


def _priority(score: Any) -> tuple[str, str]:
    """``(review priority, note)`` from a cvss score; note only when absent."""
    value = _score(score)
    if value is None:
        return MISSING_SCORE_PRIORITY, SEVERITY_NOTE
    if value >= 7.0:            # covers the >= 9 range too
        return "high", ""
    if value >= 4.0:
        return "medium", ""
    return "low", ""


def _patched_note(version: str, patched: list) -> str:
    """A neutral remediation note from ``versions.patched`` (no attack wording)."""
    if not patched:
        return ""
    joined = ", ".join(patched)
    if version:
        return _line(
            f"RustSec lists a patched version in: {joined} (installed {version}).",
            MAX_LOCATION_CHARS,
        )
    return _line(f"RustSec lists a patched version in: {joined}", MAX_LOCATION_CHARS)


def _references(aliases: list, advisory: dict) -> list:
    """The advisory url plus the alias ids, de-duplicated and bounded."""
    out: list = list(aliases)
    for url in _refs([advisory.get("url")]):
        if url not in out:
            out.append(url)
    return out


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
    raise ImportError_("expected cargo-audit output as str, bytes or a parsed JSON object")


# --------------------------------------------------------------------------- #
# One vulnerability entry -> one candidate
# --------------------------------------------------------------------------- #

def _cargo_vuln(c: _Collector, entry: Any, seen: dict) -> None:
    if not isinstance(entry, dict):
        c.skip("vulnerability", "vulnerability entry is not an object")
        return
    advisory = entry.get("advisory")
    advisory = advisory if isinstance(advisory, dict) else {}
    package = entry.get("package")
    package = package if isinstance(package, dict) else {}
    versions = entry.get("versions")
    versions = versions if isinstance(versions, dict) else {}

    name = _line(package.get("name"), MAX_PKG_CHARS)
    version = _line(package.get("version"), MAX_ID_CHARS)
    component = _component(name, version)

    aliases = _string_list(advisory.get("aliases"), MAX_ALIASES, MAX_ID_CHARS)
    vid = _line(advisory.get("id"), MAX_ID_CHARS)
    cves = _cves(aliases + ([vid] if vid else []))
    rule_id = vid or (cves[0] if cves else "")
    if not rule_id and not name:
        c.skip("vulnerability", "no advisory id or package name")
        return

    key = (rule_id, name, version)
    existing = seen.get(key)
    if existing is not None:
        existing["instances"] = existing.get("instances", 1) + 1
        return

    severity, note = _priority(advisory.get("cvss"))
    patched = _string_list(versions.get("patched"), MAX_VERSIONS, MAX_ID_CHARS)
    unaffected = _string_list(versions.get("unaffected"), MAX_VERSIONS, MAX_ID_CHARS)
    categories = _string_list(advisory.get("categories"), MAX_CATEGORIES, MAX_ID_CHARS)

    issue = _candidate(
        "cargo-audit",
        label="cargo-audit",
        title=_safe_title(advisory.get("title")),
        fallback=rule_id or component,
        severity=severity,
        tool_severity="",
        confidence=DEFAULT_CONFIDENCE,
        location=component,
        description=_block(advisory.get("description")),
        solution=_patched_note(version, patched),
        references=_references(aliases, advisory),
        rule_id=rule_id,
        extra={
            "kind": "dependency",
            "ecosystem": "crates.io",
            "package_name": name,
            "version": version,
            "aliases": aliases,
            "cve": cves,
            "patched": patched,
            "unaffected": unaffected,
            "categories": categories,
            "cvss": _line(advisory.get("cvss"), MAX_ID_CHARS),
            "severity_note": note,
        },
    )
    # Package coordinates are not URLs, so the scope cannot be applied to them.
    if c.add(f"{rule_id or name} {component}", issue, scoped=False):
        seen[key] = issue


# --------------------------------------------------------------------------- #
# One warning entry -> one candidate
# --------------------------------------------------------------------------- #

def _cargo_warning(c: _Collector, key_kind: str, entry: Any, seen: dict) -> None:
    if not isinstance(entry, dict):
        c.skip("warning", "warning entry is not an object")
        return
    advisory = entry.get("advisory")
    advisory = advisory if isinstance(advisory, dict) else {}
    package = entry.get("package")
    package = package if isinstance(package, dict) else {}

    kind = _line(entry.get("kind"), MAX_ID_CHARS) or key_kind
    name = _line(package.get("name"), MAX_PKG_CHARS)
    version = _line(package.get("version"), MAX_ID_CHARS)
    component = _component(name, version)
    if not kind and not name:
        c.skip("warning", "no warning kind or package name")
        return

    aliases = _string_list(advisory.get("aliases"), MAX_ALIASES, MAX_ID_CHARS)
    adv_id = _line(advisory.get("id"), MAX_ID_CHARS)
    rule_id = f"{kind}:{adv_id}" if (kind and adv_id) else (adv_id or kind)
    severity = WARNING_PRIORITY.get(kind, _DEFAULT_WARNING_PRIORITY)

    key = (rule_id, name, version)
    existing = seen.get(key)
    if existing is not None:
        existing["instances"] = existing.get("instances", 1) + 1
        return

    title = _safe_title(advisory.get("title"))
    fallback = f"{kind} advisory for {component}" if component else (f"{kind} advisory" if kind else rule_id)
    issue = _candidate(
        "cargo-audit",
        label="cargo-audit",
        title=title,
        fallback=fallback,
        severity=severity,
        tool_severity="",
        confidence=DEFAULT_CONFIDENCE,
        location=component,
        description=_block(advisory.get("description")),
        references=_references(aliases, advisory),
        rule_id=rule_id,
        extra={
            "kind": "warning",
            "warning_kind": kind,
            "ecosystem": "crates.io",
            "package_name": name,
            "version": version,
            "aliases": aliases,
            "cve": _cves(aliases + ([adv_id] if adv_id else [])),
        },
    )
    if c.add(f"{kind} {component}", issue, scoped=False):
        seen[key] = issue


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_cargo_audit(text: Any, *, scope: Any = None) -> ScannerImport:
    """Import cargo-audit's native JSON output (``cargo audit --json``).

    Reads the top-level object's ``vulnerabilities.list`` and ``warnings``
    (keyed by kind). Each advisory match becomes one candidate located at
    ``name@version`` in the :class:`ScannerImport` shape, with a neutral review
    priority from the advisory's ``cvss`` when present (>= 7 high, >= 4 medium,
    else low; a priority for a human, never a verdict) or a neutral ``medium``
    placeholder with a note when absent. ``versions.patched`` becomes a neutral
    remediation note; ``aliases`` and the advisory url are carried as references
    and the CVE ids among them are extracted into ``extra.cve``. Each warning
    becomes one lower-priority candidate (``yanked`` low, everything else info).
    Repeated entries with the same advisory id and ``name``/``version`` are
    collapsed. Every entry is an unverified lead, never a finding.

    Package locations are not URLs, so ``scope`` cannot filter them: every
    candidate is kept and, when a ``scope`` is supplied, a warning notes it was
    not applied. A malformed JSON document, or one that is not cargo-audit
    output, raises :class:`ImportError_`; a malformed record inside a valid
    document is skipped with a reason.
    """
    doc = _load_document(text)
    if not isinstance(doc, dict):
        raise ImportError_("not a cargo-audit JSON report (expected a top-level object)")
    vulns_obj = doc.get("vulnerabilities")
    warnings_obj = doc.get("warnings")
    if not isinstance(vulns_obj, dict) and not isinstance(warnings_obj, dict):
        raise ImportError_(
            "not a cargo-audit JSON report (no vulnerabilities or warnings object)"
        )

    c = _Collector(TOOL, FORMATS[0], scope)
    seen: dict = {}

    entries = _items(vulns_obj.get("list") if isinstance(vulns_obj, dict) else None, MAX_ENTRIES + 1)
    vuln_truncated = len(entries) > MAX_ENTRIES
    for entry in entries[:MAX_ENTRIES]:
        if c.full:
            break
        _cargo_vuln(c, entry, seen)
    if vuln_truncated and not c.full:
        c.result.truncated = True
        c.warn(
            f"vulnerability limit of {MAX_ENTRIES} reached; "
            "remaining entries were not read"
        )

    warning_count = 0
    if isinstance(warnings_obj, dict) and not c.full:
        for key_kind in sorted(warnings_obj, key=str):
            if c.full:
                break
            key_label = _line(key_kind, MAX_ID_CHARS)
            for entry in _items(warnings_obj.get(key_kind), MAX_WARNING_ENTRIES):
                if c.full or warning_count >= MAX_WARNING_ENTRIES:
                    break
                warning_count += 1
                _cargo_warning(c, key_label, entry, seen)

    return c.finish(
        vulnerabilities=min(len(entries), MAX_ENTRIES),
        warnings_imported=warning_count,
    )
