"""Offline importer for WPScan's native JSON output (``wpscan --format json``).

The researcher ran WPScan against a WordPress target they were authorised to
test and saved the result. This importer reads that saved JSON and turns each
advisory and each interesting finding into a *candidate for manual
verification*, in the same shape :mod:`raven.importers.scanner_reports` uses: a
plain dict with a factual title, a neutral review priority on RAVEN's
``info``/``low``/``medium``/``high`` scale, a confidence, the target location,
redacted evidence, CVE/reference ids and ``status: "unverified"``. **Signals are
review priorities, never verdicts.** A WPScan advisory is a lead to verify by
hand, never a finding.

This complements :mod:`scanner_reports`, which also reads WPScan JSON
(:func:`~raven.importers.scanner_reports.import_wpscan_json`); this module is the
WordPress-specific standalone entry point and shares its helpers.

What it handles (``wpscan --format json``):

* a top-level object with ``target_url`` and sections ``version`` (with a
  ``vulnerabilities`` array), ``plugins`` and ``themes`` (an object keyed by
  component slug, each with ``version`` and a ``vulnerabilities`` array),
  ``main_theme`` and ``interesting_findings`` (an array with ``url``,
  ``to_s``/``type`` and ``references``).
* each vulnerability entry's ``title``, ``references`` (a ``{"cve": [...],
  "url": [...], "wpvulndb": [...]}`` object) and ``fixed_in``.

Limits, by design:

* Nothing is run, fetched, written or sent; WPScan is never invoked. Only the
  text or already-parsed JSON object handed in is transformed (stdlib ``json``).
* Each advisory under ``version``/``plugins``/``themes`` becomes one candidate at
  a neutral ``medium`` review priority; each interesting finding becomes one at
  ``info``. WPScan rates nothing numerically, so ``tool_severity`` is empty and
  the review priority is a fixed, neutral value.
* The component slug and its installed version are recorded on the candidate;
  ``target_url`` is the location and, with a ``scope``, URL-bearing items go
  through :func:`raven.importers.base.in_scope`.
* ``references.cve`` ids and ``references.url`` links are carried as neutral
  references; ``fixed_in`` is carried as a neutral remediation note.
* Evidence (``interesting_entries``) is the researcher's OWN captured data,
  redacted and clipped; no crafted string is ever invented or emitted.
* Every field is bounded; a malformed document, an empty one or one that is not
  WPScan output raises :class:`raven.importers.base.ImportError_`; a malformed
  record inside a valid document is skipped with a reason, never raised.
"""
from __future__ import annotations

from typing import Any, Optional

from ..analyzers.base import clip
from .base import ImportError_
from .scanner_reports import (
    STATUS_UNVERIFIED,
    VERIFY_NOTE,
    MAX_CONTAINER_ITEMS,
    MAX_EVIDENCE_CHARS,
    MAX_SOLUTION_CHARS,
    ScannerImport,
    _Collector,
    _candidate,
    _canon,
    _confidence,
    _cves,
    _dict,
    _items,
    _json_of,
    _line,
    _refs,
    _safe_title,
    _scalar,
    _show_url,
)

__all__ = [
    "TOOL",
    "FORMATS",
    "STATUS_UNVERIFIED",
    "VERIFY_NOTE",
    "VULN_PRIORITY",
    "FINDING_PRIORITY",
    "VERSION_MATCH_CONFIDENCE",
    "VERSION_UNKNOWN_CONFIDENCE",
    "MAX_COMPONENTS",
    "MAX_VULNS_PER_COMPONENT",
    "MAX_FINDINGS",
    "ScannerImport",
    "import_wpscan",
]

TOOL = "wpscan"
FORMATS = ("wpscan-json",)

# WPScan gives no numeric severity, so the review priority of every candidate is
# a fixed, neutral value — an advisory is a lead for a human, never a verdict.
VULN_PRIORITY = "medium"
FINDING_PRIORITY = "info"

# Confidence tracks whether WPScan matched the installed version to the advisory;
# with no identified version WPScan lists every known advisory of the component,
# so those leads are weaker. Never above 0.9 before a human checks.
VERSION_MATCH_CONFIDENCE = 0.5
VERSION_UNKNOWN_CONFIDENCE = 0.2

MAX_COMPONENTS = MAX_CONTAINER_ITEMS
MAX_VULNS_PER_COMPONENT = 2_000
MAX_FINDINGS = 50_000
MAX_ENTRIES_PER_FINDING = 20

# Top-level keys that mark a document as WPScan output.
_WPSCAN_KEYS = ("target_url", "version", "main_theme", "plugins", "themes",
                "interesting_findings")
# Sections this importer does not turn into candidates; a warning names any seen.
_WPSCAN_NOT_IMPORTED = (
    "users", "config_backups", "db_exports", "timthumbs", "medias",
    "password_attack", "not_fully_configured",
)


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _component_version(component: dict) -> str:
    """The installed version WPScan recorded for a component (dict or string)."""
    value = component.get("version")
    if isinstance(value, dict):
        return _line(value.get("number"), 40)
    return _line(value, 40)


def _references(value: Any) -> tuple[list, list]:
    """``(references, cve ids)`` from a WPScan ``references`` object.

    ``references`` is CVE ids followed by the advisory links, carried as neutral
    references; ``cve`` ids are returned again so they can also go in ``extra``.
    WPScan writes CVE ids bare (``"2021-1234"``) under the ``cve`` key.
    """
    refs = _dict(value)
    cves = _cves(_items(refs.get("cve"), 50), bare=True)
    links = _refs(_items(refs.get("url"), 50))
    return cves + [link for link in links if link not in cves], cves


def _remediation(fixed_in: Any) -> str:
    """A neutral remediation note from ``fixed_in``; empty when WPScan has none."""
    fixed = _line(fixed_in, 40)
    return clip(f"WPScan lists a fixed version: {fixed}.", MAX_SOLUTION_CHARS) if fixed else ""


# --------------------------------------------------------------------------- #
# One advisory / finding -> one candidate
# --------------------------------------------------------------------------- #

def _advisories(c: _Collector, target: str, kind: str, slug: str,
                component: dict, number: Optional[str] = None) -> None:
    """Turn a component's ``vulnerabilities`` array into candidates."""
    location = _canon(component.get("location")) or target
    if number is None:
        number = _component_version(component)
    vulns = _items(component.get("vulnerabilities"), MAX_VULNS_PER_COMPONENT)
    for vuln in vulns:
        if c.full:
            return
        if not isinstance(vuln, dict):
            c.skip(f"{kind} {slug}", "advisory is not an object")
            continue
        title = _safe_title(vuln.get("title"), 180)
        if not title:
            c.skip(f"{kind} {slug}", "advisory without a title")
            continue
        references, cves = _references(vuln.get("references"))
        remediation = _remediation(vuln.get("fixed_in"))
        known = f"installed version {number}" if number else "installed version not identified"
        issue = _candidate(
            TOOL, title=title, severity=VULN_PRIORITY,
            confidence=VERSION_MATCH_CONFIDENCE if number else VERSION_UNKNOWN_CONFIDENCE,
            tool_confidence="version match" if number else "version unknown",
            url=_show_url(location),
            description=clip(f"WPScan listed an advisory for {kind} {slug} ({known}).", 500),
            solution=remediation,
            references=references, rule_id=clip(f"{kind}:{slug}", 120),
            extra={
                "component": slug, "component_type": kind,
                "installed_version": number, "fixed_in": _line(vuln.get("fixed_in"), 40),
                "cve": cves,
            },
        )
        c.add(f"{kind} {slug}: {title}", issue, url=location)


def _interesting(c: _Collector, target: str, finding: Any) -> None:
    """Turn one ``interesting_findings`` entry into an info candidate."""
    if not isinstance(finding, dict):
        c.skip("interesting finding", "finding is not an object")
        return
    url = _canon(finding.get("url")) or target
    kind = _line(finding.get("type"), 60)
    confidence, tool_confidence = _confidence(finding.get("confidence"))
    entries = [_scalar(item, 300) for item in _items(finding.get("interesting_entries"),
                                                     MAX_ENTRIES_PER_FINDING)]
    references, cves = _references(finding.get("references"))
    issue = _candidate(
        TOOL, title=_safe_title(finding.get("to_s"), 180), fallback=kind,
        severity=FINDING_PRIORITY, confidence=confidence, tool_confidence=tool_confidence,
        url=_show_url(url),
        evidence=_line("; ".join(part for part in entries if part), MAX_EVIDENCE_CHARS),
        references=references, rule_id=kind or "interesting-finding",
        extra={"found_by": _line(finding.get("found_by"), 120), "cve": cves},
    )
    c.add(f"interesting finding {kind} {url}", issue, url=url)


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def import_wpscan(text_or_obj: Any, *, scope: Any = None) -> ScannerImport:
    """Import WPScan ``--format json`` output as verify-by-hand WordPress leads.

    Each advisory under ``version``, ``main_theme``, ``plugins`` and ``themes``
    becomes one candidate at a neutral ``medium`` review priority, carrying the
    component slug, its installed version, the ``references`` (CVE ids and links)
    and ``fixed_in`` as a neutral remediation note. Each ``interesting_findings``
    entry becomes one candidate at ``info``. WPScan rates nothing numerically, so
    the priority is a fixed, neutral value; every candidate is an unverified
    lead, never a finding.

    ``scope`` filters URL-bearing items by ``target_url`` (or a component's own
    ``location``) through :func:`raven.importers.base.in_scope`. A malformed,
    empty or non-WPScan document raises
    :class:`~raven.importers.base.ImportError_`; a malformed record inside a
    valid document is skipped with a reason.
    """
    doc = _json_of(text_or_obj)
    if not isinstance(doc, dict) or not any(key in doc for key in _WPSCAN_KEYS):
        raise ImportError_("not a WPScan JSON report")
    c = _Collector(TOOL, FORMATS[0], scope)
    target = _canon(doc.get("effective_url")) or _canon(doc.get("target_url"))
    if "scan_aborted" in doc and doc.get("scan_aborted"):
        c.warn(f"WPScan aborted the scan: {_line(doc.get('scan_aborted'), 200)}")

    for finding in _items(doc.get("interesting_findings"), MAX_FINDINGS):
        if c.full:
            break
        _interesting(c, target, finding)

    version = doc.get("version")
    if isinstance(version, dict) and not c.full:
        # The top-level version section carries its number directly, not nested.
        _advisories(c, target, "wordpress", "core", version,
                    _line(version.get("number"), 40))

    main_theme = doc.get("main_theme")
    if isinstance(main_theme, dict) and not c.full:
        slug = _line(main_theme.get("slug"), 80) or "main theme"
        _advisories(c, target, "theme", slug, main_theme)

    for kind, key in (("plugin", "plugins"), ("theme", "themes")):
        for slug, component in list(_dict(doc.get(key)).items())[:MAX_COMPONENTS]:
            if c.full:
                break
            if isinstance(component, dict):
                _advisories(c, target, kind, _line(slug, 80) or kind, component)

    left = [key for key in _WPSCAN_NOT_IMPORTED if doc.get(key)]
    if left:
        c.warn("WPScan sections not imported: " + ", ".join(left))
    return c.finish(target=_show_url(target))
