"""Toolkit operations for three round-21 scanner-report importers (group ``importers``).

One module, three thin wrappers that put more offline importers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way. Every one parses the saved native output of a
dependency / software-composition scanner the researcher ran over a project,
lockfile, image or environment they were authorised to review, and turns each
entry into the shared, redacted import shape:

* ``importers.osv_import`` parses OSV-Scanner's native JSON output
  (``osv-scanner --format json``) the researcher saved over a project, lockfile,
  SBOM or image they were authorised to review
  (:func:`raven.importers.osv.import_osv`). The importer returns a
  :class:`~raven.importers.scanner_reports.ScannerImport`, whose
  ``as_import_result()`` gives the package ``ImportResult`` the shared payload
  helper renders, serialized exactly as ``importers.checkmarx_import`` does in
  :mod:`~raven.toolkit.ops_more_formats15` (the same paging and payload
  helpers). A malformed JSON document, or one that is not OSV-Scanner output,
  raises :class:`~raven.importers.base.ImportError_` (a ``ValueError`` subclass),
  which the shared ``_call`` funnels to a short ``invalid_input`` message.
  OSV-Scanner is never run; package coordinates and lockfile paths are not URLs,
  so ``scope`` cannot filter them. Each record is an unverified lead to confirm
  by hand, never a finding. Like the other importer operations it carries no
  ``sent`` key.
* ``importers.grype_import`` parses Grype's native JSON output (``grype -o
  json``) the researcher saved over a container image, filesystem or SBOM they
  were authorised to review (:func:`raven.importers.grype.import_grype`) into the
  shared, redacted import shape, serialized exactly as the OSV importer above
  (``as_import_result()`` then the shared payload helper). A malformed, or
  non-Grype, document raises :class:`~raven.importers.base.ImportError_`,
  funnelled to a short ``invalid_input`` message. Grype is never run; package
  coordinates and on-disk paths are not URLs, so ``scope`` cannot filter them.
  Each match is an unverified lead, never a finding. Like the other importer
  operations it carries no ``sent`` key.
* ``importers.pip_audit_import`` parses pip-audit's native JSON output
  (``pip-audit -f json``) the researcher saved over a Python environment or
  requirements file they were authorised to review
  (:func:`raven.importers.pip_audit.import_pip_audit`) into the shared, redacted
  import shape, serialized exactly as the OSV importer above. A malformed, or
  non-pip-audit, document raises :class:`~raven.importers.base.ImportError_`,
  funnelled to a short ``invalid_input`` message. pip-audit is never run; package
  coordinates are not URLs, so ``scope`` cannot filter them. Each entry is an
  unverified lead, never a finding. Like the other importer operations it carries
  no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; an OSV-Scanner report, a Grype report and a pip-audit report are
  all data, never paths. OSV-Scanner, Grype and pip-audit are never invoked, no
  reference in any document is followed and no clock is read.
* **Signals are review priorities for a human, never verdicts.** An OSV-Scanner,
  a Grype and a pip-audit entry are each unverified leads to confirm by hand,
  never findings. No attack string is ever invented; every value handled is the
  researcher's own captured input, echoed clipped and redacted. The wording
  stays neutral; a fact the input does not establish is left to be confirmed by
  hand.
* ``ctx.scope`` is passed to each importer so that, for these file- and
  package-location scanners, it is noted as not scope-checked exactly as the
  importers already do; it is read only and is never built or widened by any
  operation here.
* ``text``-typed parameters are re-capped locally through their ``max_chars``
  cap, set to the shared importer input limit, so oversize input is refused with
  ``too_large`` by the registry rather than silently coerced; the three importer
  payloads are then paged and bounded, as the other importer operations are.
* Redaction is the job of each wrapped module (the three importers keep file and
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

from raven.importers import grype as _grype
from raven.importers import osv as _osv
from raven.importers import pip_audit as _pip_audit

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


# --------------------------------------------------------------------------- importers.osv_import

def _run_osv_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved OSV-Scanner JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_osv returns a ScannerImport; its as_import_result() gives the package
    # ImportResult the shared payload helper renders, exactly as the
    # importers.checkmarx_import operation serializes its result. A non-OSV, empty,
    # oversized or malformed document raises ImportError_ (a ValueError subclass),
    # which _call funnels to a short invalid_input message. OSV-Scanner is never
    # run; package coordinates and lockfile paths are not URLs. No "sent" key.
    scanner = _call(_osv.import_osv, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.grype_import

def _run_grype_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved Grype JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_grype returns a ScannerImport serialized exactly as the OSV importer
    # above (as_import_result() then the shared payload helper). A non-Grype,
    # empty, oversized or malformed document raises ImportError_ (a ValueError
    # subclass), which _call funnels to a short invalid_input message. Grype is
    # never run; package coordinates and on-disk paths are not URLs. No "sent" key.
    scanner = _call(_grype.import_grype, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.pip_audit_import

def _run_pip_audit_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved pip-audit JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_pip_audit returns a ScannerImport serialized exactly as the OSV
    # importer above. A non-pip-audit, empty, oversized or malformed document
    # raises ImportError_ (a ValueError subclass), which _call funnels to a short
    # invalid_input message. pip-audit is never run; package coordinates are not
    # URLs. No "sent" key.
    scanner = _call(_pip_audit.import_pip_audit, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- examples

# A minimal OSV-Scanner 'osv-scanner --format json' object the researcher saved:
# one results entry naming a scanned lockfile, one package and one OSV record at a
# low review priority, located at source.path: name@version (ecosystem). Every
# value is a captured fact; the CVSS vector is a severity score, not a payload.
_EX_OSV = {"text": json.dumps({
    "results": [{
        "source": {"path": "requirements.txt", "type": "lockfile"},
        "packages": [{
            "package": {"name": "libexample", "version": "1.0.0", "ecosystem": "PyPI"},
            "vulnerabilities": [{
                "id": "OSV-2024-0001",
                "summary": "libexample advisory",
                "details": "Review this package version against the advisory.",
                "aliases": ["CVE-2024-0001"],
                "severity": [{"type": "CVSS_V3",
                              "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}],
                "references": [{"type": "ADVISORY", "url": "https://example.com/advisory"}],
            }],
            "groups": [{"ids": ["OSV-2024-0001"], "max_severity": "5.3"}],
        }],
    }],
})}

# A minimal Grype 'grype -o json' object the researcher saved: one matches entry
# at a low review priority, located at name@version (type) with the artifact
# location path appended. Every value is a captured fact.
_EX_GRYPE = {"text": json.dumps({
    "matches": [{
        "vulnerability": {
            "id": "CVE-2024-0001",
            "severity": "Low",
            "dataSource": "https://example.com/advisory",
            "urls": ["https://example.com/advisory"],
            "description": "Review this package against the advisory.",
        },
        "artifact": {
            "name": "libexample",
            "version": "1.0.0",
            "type": "python",
            "locations": [{"path": "/app/requirements.txt"}],
        },
        "relatedVulnerabilities": [{"id": "GHSA-0000-0000-0000"}],
    }],
    "source": {"type": "dir", "target": {"userInput": "dir:/app"}},
})}

# A minimal pip-audit 'pip-audit -f json' object the researcher saved: one
# dependency with one vulns entry, which yields exactly one candidate located at
# name@version at the neutral medium review priority. Every value is captured.
_EX_PIP_AUDIT = {"text": json.dumps({
    "dependencies": [{
        "name": "libexample",
        "version": "1.0.0",
        "vulns": [{
            "id": "PYSEC-2024-0001",
            "fix_versions": ["1.0.1"],
            "description": "Review this package version against the advisory.",
            "aliases": ["CVE-2024-0001"],
        }],
    }],
})}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The three operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.osv_import",
            title="Import OSV-Scanner report",
            summary=("Parses OSV-Scanner's native JSON output ('osv-scanner --format json') the "
                     "researcher saved over a project, lockfile, SBOM or image they were authorised "
                     "to review offline into the shared, redacted import shape: each result names a "
                     "scanned source (path/type) and a 'packages' array, and each OSV record under a "
                     "package's 'vulnerabilities' becomes an unverified candidate located at "
                     "source.path: name@version (ecosystem), with the record summary as title, the "
                     "details as description, aliases (CVE/GHSA ids) as neutral cross-references and "
                     "the references url(s) as references. The review priority is derived from the "
                     "record's CVSS score (a CVSS:3.0/3.1 vector's base score, or a numeric "
                     "max_severity from the enclosing groups entry): >=7 maps to a high review "
                     "priority (critical >=9 included), >=4 to medium, a positive lower score to low "
                     "and an absent/unparseable score to info. Package and lockfile-path locations "
                     "are not URLs, so scope cannot filter them; OSV-Scanner is never run and nothing "
                     "is sent. Each record is a lead to confirm by hand, never a finding."),
            run=_run_osv_import,
            params=(
                _text_param("Saved OSV-Scanner 'osv-scanner --format json' output (an object with a "
                            "'results' array, each result carrying a 'packages' array)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("osv", "osv-scanner", "dependencies", "import"),
            example=_EX_OSV,
        ),
        Operation(
            id=f"{_IMPORTERS}.grype_import",
            title="Import Grype report",
            summary=("Parses Grype's native JSON output ('grype -o json') the researcher saved over a "
                     "container image, filesystem or SBOM they were authorised to review offline into "
                     "the shared, redacted import shape: each 'matches' entry becomes an unverified "
                     "candidate located at name@version (type) with the first artifact location path "
                     "appended, with Critical/High mapped to a high review priority, Medium to medium, "
                     "Low to low and Negligible/Unknown (or an unknown value) to info, the "
                     "vulnerability description carried as clipped text, dataSource / urls as "
                     "references and the ids of relatedVulnerabilities as neutral cross-references. "
                     "Repeated matches with the same vulnerability id and artifact name@version are "
                     "collapsed, recording the count in 'instances'. Package and path locations are "
                     "not URLs, so scope cannot filter them; Grype is never run and nothing is sent. "
                     "Each match is a lead to confirm by hand, never a finding."),
            run=_run_grype_import,
            params=(
                _text_param("Saved Grype 'grype -o json' output (an object with a 'matches' array of "
                            "match objects)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("grype", "container", "dependencies", "import"),
            example=_EX_GRYPE,
        ),
        Operation(
            id=f"{_IMPORTERS}.pip_audit_import",
            title="Import pip-audit report",
            summary=("Parses pip-audit's native JSON output ('pip-audit -f json') the researcher "
                     "saved over a Python environment or requirements file they were authorised to "
                     "review offline into the shared, redacted import shape: each dependency names a "
                     "package and version and a 'vulns' array, and each vulns entry becomes an "
                     "unverified candidate located at name@version. pip-audit states no severity, so "
                     "every candidate sits at a single neutral medium review priority with a note "
                     "that it is unrated; fix_versions is kept as a neutral remediation note, aliases "
                     "as cross-references and the CVE ids among them (and the id itself) extracted "
                     "into extra.cve. Entries with the same id and name/version are collapsed, "
                     "recording the count in 'instances'. Package locations are not URLs, so scope "
                     "cannot filter them; pip-audit is never run and nothing is sent. Each entry is a "
                     "lead to confirm by hand, never a finding."),
            run=_run_pip_audit_import,
            params=(
                _text_param("Saved pip-audit 'pip-audit -f json' output (an object with a "
                            "'dependencies' array, or a bare array of the same dependency objects)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("pip-audit", "python", "dependencies", "import"),
            example=_EX_PIP_AUDIT,
        ),
    ]
