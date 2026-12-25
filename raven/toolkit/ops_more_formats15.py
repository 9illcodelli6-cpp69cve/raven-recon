"""Toolkit operations for four round-20 scanner-report importers (group ``importers``).

One module, four thin wrappers that put more offline importers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way. Every one parses the saved native output of a scanner
the researcher ran over a project, image or bundle they were authorised to
review, and turns each entry into the shared, redacted import shape:

* ``importers.checkmarx_import`` parses Checkmarx SAST JSON results the
  researcher saved over source code they were authorised to review
  (:func:`raven.importers.checkmarx.import_checkmarx`). The importer returns a
  :class:`~raven.importers.scanner_reports.ScannerImport`, whose
  ``as_import_result()`` gives the package ``ImportResult`` the shared payload
  helper renders, serialized exactly as ``importers.snyk_import`` does in
  :mod:`~raven.toolkit.ops_more_formats14` (the same paging and payload
  helpers). A malformed JSON document, or one that is not Checkmarx output,
  raises :class:`~raven.importers.base.ImportError_` (a ``ValueError`` subclass),
  which the shared ``_call`` funnels to a short ``invalid_input`` message.
  Checkmarx is never run; source locations are ``file:line`` positions, not
  URLs, so ``scope`` cannot filter them. Each result is an unverified lead to
  confirm by hand, never a finding. Like the other importer operations it
  carries no ``sent`` key.
* ``importers.bandit_import`` parses Bandit's native ``bandit -f json`` output
  (Python SAST) the researcher saved over Python source they were authorised to
  review (:func:`raven.importers.bandit.import_bandit`) into the shared,
  redacted import shape, serialized exactly as the Checkmarx importer above
  (``as_import_result()`` then the shared payload helper). A malformed, or
  non-Bandit, document raises :class:`~raven.importers.base.ImportError_`,
  funnelled to a short ``invalid_input`` message. Bandit is never run; source
  locations are ``file:line`` positions, not URLs, so ``scope`` cannot filter
  them. Each result is an unverified lead, never a finding. Like the other
  importer operations it carries no ``sent`` key.
* ``importers.retirejs_import`` parses Retire.js JSON output
  (``retire --outputformat json``) the researcher saved over JavaScript they
  were authorised to review (:func:`raven.importers.retirejs.import_retirejs`)
  into the shared, redacted import shape, serialized exactly as the Checkmarx
  importer above. A malformed, or non-Retire.js, document raises
  :class:`~raven.importers.base.ImportError_`, funnelled to a short
  ``invalid_input`` message. Retire.js is never run; a JavaScript file location
  is a code location, not a URL, so ``scope`` cannot filter it. Each advisory
  entry is an unverified lead, never a finding. Like the other importer
  operations it carries no ``sent`` key.
* ``importers.npm_audit_import`` parses ``npm audit --json`` output (npm v6
  schema 1 or npm v7+ schema 2) the researcher saved over a project they were
  authorised to review (:func:`raven.importers.npm_audit.import_npm_audit`) into
  the shared, redacted import shape, serialized exactly as the Checkmarx
  importer above. A malformed, or non-npm-audit, document raises
  :class:`~raven.importers.base.ImportError_`, funnelled to a short
  ``invalid_input`` message. npm is never run; package coordinates and
  dependency paths are not URLs, so ``scope`` cannot filter them. Each package
  or advisory is an unverified lead, never a finding. Like the other importer
  operations it carries no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a Checkmarx report, a Bandit report, a Retire.js report and an npm
  audit report are all data, never paths. Checkmarx, Bandit, Retire.js and npm
  are never invoked, no reference in any document is followed and no clock is
  read.
* **Signals are review priorities for a human, never verdicts.** A Checkmarx, a
  Bandit, a Retire.js and an npm audit entry are each unverified leads to confirm
  by hand, never findings. No attack string is ever invented; every value
  handled is the researcher's own captured input, echoed clipped and redacted.
  The wording stays neutral; a fact the input does not establish is left to be
  confirmed by hand.
* ``ctx.scope`` is passed to each importer so that, for these file- and
  package-location scanners, it is noted as not scope-checked exactly as the
  importers already do; it is read only and is never built or widened by any
  operation here.
* ``text``-typed parameters are re-capped locally through their ``max_chars``
  cap, set to the shared importer input limit, so oversize input is refused with
  ``too_large`` by the registry rather than silently coerced; the four importer
  payloads are then paged and bounded, as the other importer operations are.
* Redaction is the job of each wrapped module (the four importers keep file and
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

from raven.importers import bandit as _bandit
from raven.importers import checkmarx as _checkmarx
from raven.importers import npm_audit as _npm_audit
from raven.importers import retirejs as _retirejs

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


# --------------------------------------------------------------------------- importers.checkmarx_import

def _run_checkmarx_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved Checkmarx SAST JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_checkmarx returns a ScannerImport; its as_import_result() gives the
    # package ImportResult the shared payload helper renders, exactly as the
    # importers.snyk_import operation serializes its result. A non-Checkmarx,
    # empty, oversized or malformed document raises ImportError_ (a ValueError
    # subclass), which _call funnels to a short invalid_input message. Checkmarx
    # is never run; source locations are file:line positions, not URLs. No "sent" key.
    scanner = _call(_checkmarx.import_checkmarx, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.bandit_import

def _run_bandit_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved Bandit JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_bandit returns a ScannerImport serialized exactly as the Checkmarx
    # importer above (as_import_result() then the shared payload helper). A
    # non-Bandit, empty, oversized or malformed document raises ImportError_ (a
    # ValueError subclass), which _call funnels to a short invalid_input message.
    # Bandit is never run; source locations are files, not URLs. No "sent" key.
    scanner = _call(_bandit.import_bandit, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.retirejs_import

def _run_retirejs_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved Retire.js JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_retirejs returns a ScannerImport serialized exactly as the Checkmarx
    # importer above. A non-Retire.js, empty, oversized or malformed document
    # raises ImportError_ (a ValueError subclass), which _call funnels to a short
    # invalid_input message. Retire.js is never run; a JS file location is a code
    # location, not a URL. No "sent" key.
    scanner = _call(_retirejs.import_retirejs, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.npm_audit_import

def _run_npm_audit_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved npm audit JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_npm_audit returns a ScannerImport serialized exactly as the Checkmarx
    # importer above. A non-npm-audit, empty, oversized or malformed document
    # raises ImportError_ (a ValueError subclass), which _call funnels to a short
    # invalid_input message. npm is never run; package coordinates and dependency
    # paths are not URLs. No "sent" key.
    scanner = _call(_npm_audit.import_npm_audit, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- examples

# A minimal Checkmarx SAST JSON object the researcher saved: one results entry at
# a low review priority, located at fileName:line. Every value is a captured fact.
_EX_CHECKMARX = {"text": json.dumps({
    "scanId": "scan-0001",
    "results": [{
        "queryName": "Stored Data Flow",
        "severity": "Low",
        "fileName": "src/handlers/account.js",
        "line": 42,
        "column": 7,
        "description": "Review this data flow against the query guidance.",
        "cweId": 79,
        "group": "JavaScript",
        "state": "To Verify",
    }],
})}

# A minimal Bandit 'bandit -f json' object the researcher saved: one results entry
# at a low review priority, located at filename:line_number. Every value is captured.
_EX_BANDIT = {"text": json.dumps({
    "results": [{
        "test_id": "B110",
        "test_name": "try_except_pass",
        "filename": "app/worker.py",
        "line_number": 12,
        "col_offset": 0,
        "issue_severity": "LOW",
        "issue_confidence": "HIGH",
        "issue_text": "Review this try/except block against the plugin guidance.",
        "more_info": "https://bandit.readthedocs.io/en/latest/plugins/b110_try_except_pass.html",
        "issue_cwe": {"id": 703, "link": "https://cwe.mitre.org/data/definitions/703.html"},
    }],
    "metrics": {"_totals": {"loc": 120}},
})}

# A minimal Retire.js 'retire --outputformat json' object the researcher saved:
# one data entry naming a scanned JS file, with one advisory entry located at the
# file. Every value is a captured fact.
_EX_RETIREJS = {"text": json.dumps({
    "version": "4.0.0",
    "data": [{
        "file": "js/vendor/libexample-1.0.0.min.js",
        "results": [{
            "component": "libexample",
            "version": "1.0.0",
            "detection": "filecontent",
            "vulnerabilities": [{
                "severity": "low",
                "identifiers": {
                    "CVE": ["CVE-2024-0001"],
                    "summary": "Review this library version against the advisory.",
                },
                "info": ["https://example.com/advisory"],
                "below": "1.0.1",
            }],
        }],
    }],
})}

# A minimal npm v7 'npm audit --json' object the researcher saved (schema 2): one
# package in the vulnerabilities object at a low review priority, located at
# package@range. Every value is a captured fact.
_EX_NPM_AUDIT = {"text": json.dumps({
    "auditReportVersion": 2,
    "vulnerabilities": {
        "libexample": {
            "name": "libexample",
            "severity": "low",
            "isDirect": True,
            "range": "<1.0.1",
            "via": [{
                "title": "libexample advisory",
                "url": "https://example.com/advisory",
                "cwe": ["CWE-79"],
                "source": 1001,
                "range": "<1.0.1",
            }],
            "fixAvailable": {"name": "libexample", "version": "1.0.1", "isSemVerMajor": False},
        },
    },
    "metadata": {"dependencies": {"total": 1}},
})}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The four operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.checkmarx_import",
            title="Import Checkmarx report",
            summary=("Parses Checkmarx SAST JSON results the researcher saved over source code they "
                     "were authorised to review offline into the shared, redacted import shape: each "
                     "result (in a 'results', 'scanResults' or 'vulnerabilities' array) becomes an "
                     "unverified candidate located at file:line from the result's fileName/line (or "
                     "the first 'nodes' entry that carries them), with the query/rule name as the "
                     "rule, High/Medium/Low/Info (or the numeric CxSAST code) mapped to a high/medium/"
                     "low/info review priority and an unknown value to info, the description carried "
                     "as clipped text and cweId as a neutral CWE id. Source locations are files, not "
                     "URLs, so scope cannot filter them; Checkmarx is never run and nothing is sent. "
                     "Each entry is a lead to confirm by hand, never a finding."),
            run=_run_checkmarx_import,
            params=(
                _text_param("Saved Checkmarx SAST JSON output (an object with a 'results', "
                            "'scanResults' or 'vulnerabilities' array of result objects)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("checkmarx", "sast", "scanner", "import"),
            example=_EX_CHECKMARX,
        ),
        Operation(
            id=f"{_IMPORTERS}.bandit_import",
            title="Import Bandit report",
            summary=("Parses Bandit's native 'bandit -f json' output (Python SAST) the researcher "
                     "saved over Python source they were authorised to review offline into the "
                     "shared, redacted import shape: each 'results' entry becomes an unverified "
                     "candidate located at filename:line_number with 'test_id + test_name' as the "
                     "rule, HIGH/MEDIUM/LOW mapped to a high/medium/low review priority and an "
                     "unknown value to info, issue_confidence setting a bounded neutral confidence, "
                     "issue_text carried as clipped text, issue_cwe.id as a CWE id and more_info / "
                     "issue_cwe.link as references. Source locations are files, not URLs, so scope "
                     "cannot filter them; Bandit is never run and nothing is sent. Each entry is a "
                     "lead to confirm by hand, never a finding."),
            run=_run_bandit_import,
            params=(
                _text_param("Saved Bandit native 'bandit -f json' output (an object with a 'results' "
                            "array of finding objects)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("bandit", "python", "sast", "import"),
            example=_EX_BANDIT,
        ),
        Operation(
            id=f"{_IMPORTERS}.retirejs_import",
            title="Import Retire.js report",
            summary=("Parses Retire.js JSON output ('retire --outputformat json') the researcher "
                     "saved over JavaScript they were authorised to review offline into the shared, "
                     "redacted import shape: each 'data' entry names a scanned JS file and a "
                     "'results' array, each result names a component and version, and each advisory "
                     "entry under 'vulnerabilities' becomes an unverified candidate located at the "
                     "file, with component@version and the first identifier in its rule, the summary "
                     "as description, and identifiers.CVE plus the 'info' URLs carried as references. "
                     "critical/high map to a high review priority, medium to medium, low to low and "
                     "an unknown value to info. A JS file location is a code location, not a URL, so "
                     "scope cannot filter it; Retire.js is never run and nothing is sent. Each entry "
                     "is a lead to confirm by hand, never a finding."),
            run=_run_retirejs_import,
            params=(
                _text_param("Saved Retire.js 'retire --outputformat json' output (an object with a "
                            "'data' array, or a bare array of the same file entries)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("retirejs", "javascript", "scanner", "import"),
            example=_EX_RETIREJS,
        ),
        Operation(
            id=f"{_IMPORTERS}.npm_audit_import",
            title="Import npm audit report",
            summary=("Parses 'npm audit --json' output (npm v6 schema 1 or npm v7+ schema 2) the "
                     "researcher saved over a project they were authorised to review offline into "
                     "the shared, redacted import shape: the schema is detected from which object is "
                     "present (a 'vulnerabilities' object keyed by package name, or an 'advisories' "
                     "object keyed by id), and each package or advisory becomes an unverified "
                     "candidate located at package@range, with critical/high mapped to a high review "
                     "priority, moderate to medium, low to low and info or an unknown value to info, "
                     "fixAvailable / patched_versions kept as a neutral remediation note, and CWE ids "
                     "and advisory url(s) as references. Entries describing the same package/module "
                     "and title are collapsed, recording the count in 'instances'. Package and "
                     "dependency-path locations are not URLs, so scope cannot filter them; npm is "
                     "never run and nothing is sent. Each entry is a lead to confirm by hand, never a "
                     "finding."),
            run=_run_npm_audit_import,
            params=(
                _text_param("Saved 'npm audit --json' output (an object with a 'vulnerabilities' "
                            "object for npm v7+ or an 'advisories' object for npm v6)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("npm", "npm-audit", "dependencies", "import"),
            example=_EX_NPM_AUDIT,
        ),
    ]
