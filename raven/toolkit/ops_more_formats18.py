"""Toolkit operations for three round-23 scanner-report importers (group ``importers``).

One module, three thin wrappers that put more offline importers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way. Every one parses the saved native output of an IaC-,
CIS-benchmark- or container-scanner the researcher ran over infrastructure code,
a cluster or a container image they were authorised to review, and turns each
entry into the shared, redacted import shape:

* ``importers.tfsec_import`` parses tfsec's native JSON output
  (``tfsec --format json``) the researcher saved over a Terraform
  infrastructure-as-code tree they were authorised to review
  (:func:`raven.importers.tfsec.import_tfsec`). The importer returns a
  :class:`~raven.importers.scanner_reports.ScannerImport`, whose
  ``as_import_result()`` gives the package ``ImportResult`` the shared payload
  helper renders, serialized exactly as ``importers.checkov_import`` does in
  :mod:`~raven.toolkit.ops_more_formats17` (the same paging and payload
  helpers). A malformed document, or one that is not tfsec JSON, raises
  :class:`~raven.importers.base.ImportError_` (a ``ValueError`` subclass), which
  the shared ``_call`` funnels to a short ``invalid_input`` message. tfsec is
  never run; file and resource locations (``filename:line (resource)``) are code
  positions, not scoped web requests, so ``scope`` cannot filter them. Each
  result is an unverified lead to confirm by hand, never a finding. Like the
  other importer operations it carries no ``sent`` key.
* ``importers.kube_bench_import`` parses kube-bench's native JSON output
  (``kube-bench --json``) the researcher saved over a Kubernetes cluster they
  were authorised to review
  (:func:`raven.importers.kube_bench.import_kube_bench`) into the shared,
  redacted import shape, serialized exactly as the tfsec importer above
  (``as_import_result()`` then the shared payload helper). A malformed, or
  non-kube-bench, document raises :class:`~raven.importers.base.ImportError_`,
  funnelled to a short ``invalid_input`` message. kube-bench is never run; a
  check is located at a control and a section, not a URL, so ``scope`` cannot
  filter it. Only ``FAIL`` / ``WARN`` results are imported (``PASS`` / ``INFO``
  are counted only); each is an unverified lead, never a finding. Like the other
  importer operations it carries no ``sent`` key.
* ``importers.clair_import`` parses Clair's v4 vulnerability report JSON
  (clairctl / the Clair v4 API) the researcher saved over a container image they
  were authorised to scan (:func:`raven.importers.clair.import_clair`) into the
  shared, redacted import shape, serialized exactly as the tfsec importer above.
  A malformed, or non-Clair, document raises
  :class:`~raven.importers.base.ImportError_`, funnelled to a short
  ``invalid_input`` message. Clair is never run; package coordinates are not
  URLs, so ``scope`` cannot filter them. Each entry is an unverified lead, never
  a finding. Like the other importer operations it carries no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a tfsec report, a kube-bench report and a Clair report are all
  data, never paths. tfsec, kube-bench and Clair are never invoked, no reference
  in any document is followed and no clock is read.
* **Signals are review priorities for a human, never verdicts.** A tfsec, a
  kube-bench and a Clair entry are each unverified leads to confirm by hand,
  never findings. No attack string is ever invented; every value handled is the
  researcher's own captured input, echoed clipped and redacted. The wording
  stays neutral; a fact the input does not establish is left to be confirmed by
  hand.
* ``ctx.scope`` is passed to each importer so that, for these code-,
  cluster- and package-location scanners, it is noted as not scope-checked
  exactly as the importers already do; it is read only and is never built or
  widened by any operation here.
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

from raven.importers import clair as _clair
from raven.importers import kube_bench as _kube_bench
from raven.importers import tfsec as _tfsec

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


# --------------------------------------------------------------------------- importers.tfsec_import

def _run_tfsec_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved tfsec JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_tfsec returns a ScannerImport; its as_import_result() gives the
    # package ImportResult the shared payload helper renders, exactly as the
    # importers.checkov_import operation serializes its result. A non-tfsec,
    # empty, oversized or malformed document raises ImportError_ (a ValueError
    # subclass), which _call funnels to a short invalid_input message. tfsec is
    # never run; file and resource locations are not URLs. No "sent" key.
    scanner = _call(_tfsec.import_tfsec, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.kube_bench_import

def _run_kube_bench_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved kube-bench JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_kube_bench returns a ScannerImport serialized exactly as the tfsec
    # importer above (as_import_result() then the shared payload helper). A
    # non-kube-bench, empty, oversized or malformed document raises ImportError_
    # (a ValueError subclass), which _call funnels to a short invalid_input
    # message. kube-bench is never run; control/section locations are not URLs.
    # No "sent" key.
    scanner = _call(_kube_bench.import_kube_bench, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.clair_import

def _run_clair_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved Clair v4 JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_clair returns a ScannerImport serialized exactly as the tfsec
    # importer above. A non-Clair, empty, oversized or malformed document raises
    # ImportError_ (a ValueError subclass), which _call funnels to a short
    # invalid_input message. Clair is never run; package coordinates are not
    # URLs. No "sent" key.
    scanner = _call(_clair.import_clair, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- examples

# A minimal tfsec 'tfsec --format json' object the researcher saved: one result at
# a high review priority, located at filename:start_line (resource). The links
# entry is a documentation URL (a neutral reference) and resolution a neutral
# remediation note. Every value is a captured fact; nothing here is a payload.
_EX_TFSEC = {"text": json.dumps({
    "results": [{
        "rule_id": "aws-s3-enable-bucket-encryption",
        "long_id": "aws-s3-enable-bucket-encryption",
        "rule_description": "Review this bucket against the encryption rule guidance.",
        "rule_provider": "aws",
        "severity": "HIGH",
        "location": {"filename": "main.tf", "start_line": 10, "end_line": 14},
        "resource": "aws_s3_bucket.example",
        "links": ["https://example.com/guideline"],
        "resolution": "Review this resource against the rule guidance.",
    }],
})}

# A minimal kube-bench 'kube-bench --json' object the researcher saved: one
# control with one test holding one FAIL result (FAIL maps to the medium review
# priority), located at control <id> / section <section>. actual_value is the
# researcher's OWN captured value (a plain config flag), carried redacted; the
# remediation line is a neutral fix note. Every value is a captured fact.
_EX_KUBE_BENCH = {"text": json.dumps({
    "Controls": [{
        "id": "1",
        "text": "Control Plane Security Configuration",
        "node_type": "master",
        "version": "cis-1.20",
        "tests": [{
            "section": "1.2",
            "desc": "API Server",
            "results": [{
                "test_number": "1.2.1",
                "test_desc": "Review that anonymous requests are not authorised",
                "status": "FAIL",
                "scored": True,
                "remediation": "Review this control against the benchmark guidance.",
                "expected_result": "flag set to false",
                "actual_value": "flag set to true",
            }],
        }],
    }],
    "Totals": {"total_fail": 1, "total_pass": 0, "total_warn": 0, "total_info": 0},
})}

# A minimal Clair v4 VulnerabilityReport the researcher saved: a 'vulnerabilities'
# object keyed by id, one entry at a low review priority, located at
# package.name@package.version (repository). fixed_in_version becomes a neutral
# remediation note and links a reference. Every value is a captured fact.
_EX_CLAIR = {"text": json.dumps({
    "vulnerabilities": {
        "CVE-2024-0001": {
            "name": "CVE-2024-0001",
            "description": "Review this package version against the advisory.",
            "links": "https://example.com/advisory",
            "normalized_severity": "Low",
            "package": {"name": "libexample", "version": "1.0.0"},
            "fixed_in_version": "1.0.1",
            "repository": {"name": "pypi"},
        },
    },
})}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The three operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.tfsec_import",
            title="Import tfsec report",
            summary=("Parses tfsec's native JSON output ('tfsec --format json') the researcher saved "
                     "over a Terraform infrastructure-as-code tree they were authorised to review "
                     "offline into the shared, redacted import shape: the top level is an object with "
                     "a 'results' array (null means no results), and each results[] entry becomes an "
                     "unverified candidate located at filename:start_line (resource), with the "
                     "rule_description as title, the rule_id as the rule, the 'links' URLs as "
                     "references and 'resolution' as a neutral remediation note. CRITICAL/HIGH map to "
                     "a high review priority, MEDIUM to medium, LOW to low and a missing or unknown "
                     "severity to info. File and resource locations are not URLs, so scope cannot "
                     "filter them; tfsec is never run and nothing is sent. Each result is a lead to "
                     "confirm by hand, never a finding."),
            run=_run_tfsec_import,
            params=(
                _text_param("Saved tfsec 'tfsec --format json' output (an object with a 'results' "
                            "array of result objects)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("tfsec", "terraform", "iac", "misconfiguration", "import"),
            example=_EX_TFSEC,
        ),
        Operation(
            id=f"{_IMPORTERS}.kube_bench_import",
            title="Import kube-bench report",
            summary=("Parses kube-bench's native JSON output ('kube-bench --json') the researcher "
                     "saved over a Kubernetes cluster they were authorised to review offline into the "
                     "shared, redacted import shape: the top level is an object with a 'Controls' "
                     "array (or a list of such control objects, or a single control object), each "
                     "control's tests[].results[] entry whose status is FAIL or WARN becoming an "
                     "unverified candidate located at control <id> / section <section>, with the "
                     "test_desc as title, the test_number as the rule, the remediation line as a "
                     "neutral fix note and the researcher's own actual_value as redacted evidence. "
                     "FAIL maps to a medium review priority and WARN to low; PASS/INFO results are "
                     "counted only, never imported. Control and section locations are not URLs, so "
                     "scope cannot filter them; kube-bench is never run and nothing is sent. Each "
                     "imported result is a lead to confirm by hand, never a finding."),
            run=_run_kube_bench_import,
            params=(
                _text_param("Saved kube-bench 'kube-bench --json' output (an object with a 'Controls' "
                            "array, a list of control objects, or a single control object)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("kube-bench", "kubernetes", "cis-benchmark", "import"),
            example=_EX_KUBE_BENCH,
        ),
        Operation(
            id=f"{_IMPORTERS}.clair_import",
            title="Import Clair report",
            summary=("Parses Clair's v4 vulnerability report JSON (clairctl or the Clair v4 API) the "
                     "researcher saved over a container image they were authorised to scan offline "
                     "into the shared, redacted import shape: the top level is an object whose "
                     "'vulnerabilities' is an object keyed by vulnerability id, each value becoming an "
                     "unverified candidate located at package.name@package.version (with the "
                     "repository name appended when present), with the vulnerability name as title, "
                     "the description as clipped text, fixed_in_version as a neutral remediation note "
                     "and the 'links' URLs as references. Critical/High map to a high review "
                     "priority, Medium to medium, Low to low and Negligible/Unknown (or a "
                     "missing/unknown value) to info. The object is walked in sorted key order, so "
                     "the output order is stable. Package coordinates are not URLs, so scope cannot "
                     "filter them; Clair is never run and nothing is sent. Each entry is a lead to "
                     "confirm by hand, never a finding."),
            run=_run_clair_import,
            params=(
                _text_param("Saved Clair v4 vulnerability report JSON (an object whose "
                            "'vulnerabilities' is an object keyed by vulnerability id)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("clair", "container", "image", "dependencies", "import"),
            example=_EX_CLAIR,
        ),
    ]
