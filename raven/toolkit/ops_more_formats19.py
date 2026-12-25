"""Toolkit operations for three round-24 scanner-report importers (group ``importers``).

One module, three thin wrappers that put more offline importers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way. Every one parses the saved native output of a
dependency- or source-scanner the researcher ran over a module, a lockfile or a
source tree they were authorised to review, and turns each entry into the
shared, redacted import shape:

* ``importers.govulncheck_import`` parses Go ``govulncheck -json`` output (the
  streaming ``{"osv": ...}`` / ``{"finding": ...}`` message protocol, concatenated
  JSON objects or JSONL) the researcher saved over a Go module they were
  authorised to analyse (:func:`raven.importers.govulncheck.import_govulncheck`).
  The importer returns a
  :class:`~raven.importers.scanner_reports.ScannerImport`, whose
  ``as_import_result()`` gives the package ``ImportResult`` the shared payload
  helper renders, serialized exactly as ``importers.tfsec_import`` does in
  :mod:`~raven.toolkit.ops_more_formats18` (the same paging and payload helpers).
  A malformed stream, or a document that is not govulncheck output, raises
  :class:`~raven.importers.base.ImportError_` (a ``ValueError`` subclass), which
  the shared ``_call`` funnels to a short ``invalid_input`` message. govulncheck
  is never run; Go module/package coordinates are code positions, not scoped web
  requests, so ``scope`` cannot filter them. Each advisory is an unverified lead
  to confirm by hand, never a finding. Like the other importer operations it
  carries no ``sent`` key.
* ``importers.cargo_audit_import`` parses cargo-audit's native JSON output
  (``cargo audit --json``) the researcher saved over a Rust ``Cargo.lock`` they
  were authorised to scan
  (:func:`raven.importers.cargo_audit.import_cargo_audit`) into the shared,
  redacted import shape, serialized exactly as the govulncheck importer above
  (``as_import_result()`` then the shared payload helper). A malformed document,
  or one that is not cargo-audit output, raises
  :class:`~raven.importers.base.ImportError_`, funnelled to a short
  ``invalid_input`` message. cargo-audit is never run; crate ``name@version``
  coordinates are not URLs, so ``scope`` cannot filter them. Each entry is an
  unverified lead, never a finding. Like the other importer operations it carries
  no ``sent`` key.
* ``importers.sonarqube_import`` parses a saved SonarQube / SonarCloud
  ``api/issues/search`` JSON response the researcher captured over source they
  were authorised to review
  (:func:`raven.importers.sonarqube.import_sonarqube`) into the shared, redacted
  import shape, serialized exactly as the govulncheck importer above. A malformed
  document, or one that is not an issues-search response, raises
  :class:`~raven.importers.base.ImportError_`, funnelled to a short
  ``invalid_input`` message. Sonar is never called; ``file:line`` source
  locations are not URLs, so ``scope`` cannot filter them. Only
  ``VULNERABILITY`` / ``SECURITY_HOTSPOT`` issues are imported (``BUG`` /
  ``CODE_SMELL`` are counted only); each imported issue is an unverified lead,
  never a finding. Like the other importer operations it carries no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a govulncheck stream, a cargo-audit report and a SonarQube response
  are all data, never paths. govulncheck, cargo-audit and Sonar are never
  invoked, no reference in any document is followed and no clock is read.
* **Signals are review priorities for a human, never verdicts.** A govulncheck,
  a cargo-audit and a SonarQube entry are each unverified leads to confirm by
  hand, never findings. No attack string is ever invented; every value handled
  is the researcher's own captured input, echoed clipped and redacted. The
  wording stays neutral; a fact the input does not establish is left to be
  confirmed by hand.
* ``ctx.scope`` is passed to each importer so that, for these module-, crate- and
  source-location scanners, it is noted as not scope-checked exactly as the
  importers already do; it is read only and is never built or widened by any
  operation here.
* ``text``-typed parameters are re-capped locally through their ``max_chars``
  cap, set to the shared importer input limit, so oversize input is refused with
  ``too_large`` by the registry rather than silently coerced; the three importer
  payloads are then paged and bounded, as the other importer operations are.
* Redaction is the job of each wrapped module (the three importers keep code and
  package locations but redact credential-shaped evidence, and the shared import
  payload masks sensitive headers, URL userinfo and JWT-shaped values); this
  module does not weaken it and adds no raw value of its own. No ``sent`` key is
  set: every operation follows its group's no-``sent`` convention.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); an empty or unrecognised
  document (``ImportError_``, a ``ValueError`` subclass) is funnelled to a short
  ``invalid_input`` message.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from raven.importers import cargo_audit as _cargo_audit
from raven.importers import govulncheck as _govulncheck
from raven.importers import sonarqube as _sonarqube

from . import OpContext, Operation
from .ops_importers import (
    _DEFAULT_BODY_CHARS,
    _LIMIT,
    _OFFSET,
    _call,
    _import_payload,
    _paging,
    _text_param,
)

__all__ = ["operations"]

_IMPORTERS = "importers"


# --------------------------------------------------------------------------- importers.govulncheck_import

def _run_govulncheck_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved govulncheck -json stream into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_govulncheck returns a ScannerImport; its as_import_result() gives the
    # package ImportResult the shared payload helper renders, exactly as the
    # importers.tfsec_import operation serializes its result. A non-govulncheck,
    # empty, oversized or malformed stream raises ImportError_ (a ValueError
    # subclass), which _call funnels to a short invalid_input message. govulncheck
    # is never run; Go module/package coordinates are not URLs. No "sent" key.
    scanner = _call(_govulncheck.import_govulncheck, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.cargo_audit_import

def _run_cargo_audit_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved cargo-audit JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_cargo_audit returns a ScannerImport serialized exactly as the
    # govulncheck importer above (as_import_result() then the shared payload
    # helper). A non-cargo-audit, empty, oversized or malformed document raises
    # ImportError_ (a ValueError subclass), which _call funnels to a short
    # invalid_input message. cargo-audit is never run; crate name@version
    # coordinates are not URLs. No "sent" key.
    scanner = _call(_cargo_audit.import_cargo_audit, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.sonarqube_import

def _run_sonarqube_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved SonarQube issues-search response into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_sonarqube returns a ScannerImport serialized exactly as the
    # govulncheck importer above. A non-SonarQube, empty, oversized or malformed
    # document raises ImportError_ (a ValueError subclass), which _call funnels to
    # a short invalid_input message. Sonar is never called; file:line source
    # locations are not URLs. No "sent" key.
    scanner = _call(_sonarqube.import_sonarqube, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- examples

# A minimal govulncheck -json stream the researcher saved: one {"osv": ...}
# advisory-record message (govulncheck emits a stream of single-key message
# wrappers). The record's id is a GO- id, the summary a neutral title, the
# affected package its code location and database_specific.url a neutral
# reference. Every value is a captured fact; nothing here is a payload.
_EX_GOVULNCHECK = {"text": json.dumps({
    "osv": {
        "id": "GO-2024-0001",
        "aliases": ["CVE-2024-0001"],
        "summary": "Review this module against the Go advisory guidance.",
        "details": "Review this module version against the referenced advisory.",
        "affected": [{"package": {"name": "example.com/mod/pkg", "ecosystem": "Go"}}],
        "database_specific": {"url": "https://pkg.go.dev/vuln/GO-2024-0001"},
    },
})}

# A minimal 'cargo audit --json' object the researcher saved: a top-level
# vulnerabilities object with one list entry, located at package name@version.
# The advisory url and aliases are neutral references and versions.patched a
# neutral remediation note. Every value is a captured fact; nothing is a payload.
_EX_CARGO_AUDIT = {"text": json.dumps({
    "vulnerabilities": {
        "count": 1,
        "list": [{
            "advisory": {
                "id": "RUSTSEC-2024-0001",
                "title": "Review this crate against the RustSec advisory.",
                "description": "Review this crate version against the referenced advisory.",
                "url": "https://rustsec.org/advisories/RUSTSEC-2024-0001.html",
                "aliases": ["CVE-2024-0001"],
                "categories": ["memory-exposure"],
                "cvss": "5.0",
            },
            "versions": {"patched": [">=1.0.1"], "unaffected": []},
            "package": {"name": "libexample", "version": "1.0.0"},
        }],
    },
    "warnings": {},
})}

# A minimal SonarQube 'api/issues/search' response the researcher saved: one
# issues[] entry whose type is VULNERABILITY (so it is imported), located at the
# file:line taken from component (projectKey stripped) and line. The message is
# the researcher's OWN captured text, carried redacted; the rule is the rule id.
# Every value is a captured fact; nothing here is a payload.
_EX_SONARQUBE = {"text": json.dumps({
    "total": 1,
    "paging": {"pageIndex": 1, "pageSize": 100, "total": 1},
    "issues": [{
        "key": "AX9f00000000000000000001",
        "rule": "java:S2076",
        "severity": "CRITICAL",
        "component": "proj:src/main/java/com/example/File.java",
        "project": "proj",
        "line": 42,
        "message": "Review this call against the rule guidance.",
        "type": "VULNERABILITY",
        "effort": "30min",
        "tags": ["cwe", "owasp-a1"],
    }],
})}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The three operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.govulncheck_import",
            title="Import govulncheck report",
            summary=("Parses Go 'govulncheck -json' output the researcher saved over a Go module they "
                     "were authorised to analyse offline into the shared, redacted import shape: the "
                     "output is a stream of single-key JSON message wrappers (concatenated objects or "
                     "JSONL), and every '{\"osv\": ...}' advisory record with a GO- id becomes an "
                     "unverified candidate, located at the concrete package.function from a matching "
                     "'{\"finding\": ...}' trace when present or the record's own affected package "
                     "name otherwise, with the summary as title, the GO- id as the rule, aliases "
                     "(CVE/GHSA) as cross-references and database_specific.url / references[].url as "
                     "references. govulncheck states no severity, so the review priority is a single "
                     "neutral value recorded as 'unrated'. Module/package coordinates are not URLs, so "
                     "scope cannot filter them; govulncheck is never run and nothing is sent. Each "
                     "advisory is a lead to confirm by hand, never a finding."),
            run=_run_govulncheck_import,
            params=(
                _text_param("Saved Go 'govulncheck -json' output (a stream of single-key JSON message "
                            "wrappers: concatenated objects or JSONL)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("govulncheck", "go", "dependencies", "osv", "import"),
            example=_EX_GOVULNCHECK,
        ),
        Operation(
            id=f"{_IMPORTERS}.cargo_audit_import",
            title="Import cargo-audit report",
            summary=("Parses cargo-audit's native JSON output ('cargo audit --json') the researcher "
                     "saved over a Rust Cargo.lock they were authorised to scan offline into the "
                     "shared, redacted import shape: the top level is an object carrying a "
                     "'vulnerabilities' object with a 'list' of advisory matches and a 'warnings' "
                     "object keyed by kind, each list entry becoming an unverified candidate located "
                     "at package name@version, with the advisory title as title, the RUSTSEC- id as "
                     "the rule, versions.patched as a neutral remediation note and aliases / the "
                     "advisory url as references. A cvss score maps to a review priority (>=7 high, "
                     ">=4 medium, else low) or a neutral medium placeholder when absent; each warning "
                     "becomes one lower-priority candidate (yanked/unsound low, else info). Crate "
                     "coordinates are not URLs, so scope cannot filter them; cargo-audit is never run "
                     "and nothing is sent. Each entry is a lead to confirm by hand, never a finding."),
            run=_run_cargo_audit_import,
            params=(
                _text_param("Saved cargo-audit 'cargo audit --json' output (an object with a "
                            "'vulnerabilities' object and/or a 'warnings' object)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("cargo-audit", "rust", "crates.io", "dependencies", "import"),
            example=_EX_CARGO_AUDIT,
        ),
        Operation(
            id=f"{_IMPORTERS}.sonarqube_import",
            title="Import SonarQube issues",
            summary=("Parses a saved SonarQube / SonarCloud 'api/issues/search' JSON response the "
                     "researcher captured over source they were authorised to review offline into the "
                     "shared, redacted import shape: the top level is an object with an 'issues' array "
                     "(paging/components and other keys are ignored), and each issue whose 'type' is "
                     "VULNERABILITY or SECURITY_HOTSPOT becomes an unverified candidate located at "
                     "file:line (the projectKey: prefix stripped from 'component' to a file path), "
                     "with 'rule: message' as title, the rule as the rule id and the tags as neutral "
                     "notes. BLOCKER/CRITICAL map to high, MAJOR to medium, MINOR to low and INFO to "
                     "info (unknown falls back to info); BUG and CODE_SMELL issues are ignored and "
                     "counted in meta['ignored_types']. Source locations are files, not URLs, so scope "
                     "cannot filter them; Sonar is never called and nothing is sent. Each imported "
                     "issue is a lead to confirm by hand, never a finding."),
            run=_run_sonarqube_import,
            params=(
                _text_param("Saved SonarQube / SonarCloud 'api/issues/search' JSON response (an object "
                            "with an 'issues' array)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("sonarqube", "sonarcloud", "sast", "source-code", "import"),
            example=_EX_SONARQUBE,
        ),
    ]
