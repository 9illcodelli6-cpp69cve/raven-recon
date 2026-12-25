"""Toolkit operations for three round-22 scanner-report importers (group ``importers``).

One module, three thin wrappers that put more offline importers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way. Every one parses the saved native output of a secret-,
IaC- or dependency-scanner the researcher ran over source, a configuration tree
or a Python environment they were authorised to review, and turns each entry into
the shared, redacted import shape:

* ``importers.trufflehog_import`` parses TruffleHog (v3) secret-scan JSON / JSONL
  output (``trufflehog ... --json``) the researcher saved over a repository,
  filesystem tree or other source they were authorised to review
  (:func:`raven.importers.trufflehog.import_trufflehog`). The importer returns a
  :class:`~raven.importers.scanner_reports.ScannerImport`, whose
  ``as_import_result()`` gives the package ``ImportResult`` the shared payload
  helper renders, serialized exactly as ``importers.osv_import`` does in
  :mod:`~raven.toolkit.ops_more_formats16` (the same paging and payload
  helpers). A malformed document, or one that is not TruffleHog JSON/JSONL,
  raises :class:`~raven.importers.base.ImportError_` (a ``ValueError`` subclass),
  which the shared ``_call`` funnels to a short ``invalid_input`` message.
  TruffleHog is never run; source positions (``file:line`` / repository / url)
  are code locations, not scoped web requests, so ``scope`` cannot filter them.
  The captured secret (``Raw`` / ``RawV2``) is never emitted by the importer: a
  candidate records only that a secret-shaped match was found at the location, a
  length-only masked preview and the detector. Each match is an unverified lead
  to confirm by hand, never a finding, and never proof that a live credential is
  exposed. Like the other importer operations it carries no ``sent`` key.
* ``importers.checkov_import`` parses Checkov's native JSON output
  (``checkov -o json``) the researcher saved over an infrastructure-as-code tree
  they were authorised to review
  (:func:`raven.importers.checkov.import_checkov`) into the shared, redacted
  import shape, serialized exactly as the TruffleHog importer above
  (``as_import_result()`` then the shared payload helper). A malformed, or
  non-Checkov, document raises :class:`~raven.importers.base.ImportError_`,
  funnelled to a short ``invalid_input`` message. Checkov is never run; file and
  resource locations are ``file_path:line (resource)`` positions, not URLs, so
  ``scope`` cannot filter them. Each failed check is an unverified lead, never a
  finding. Like the other importer operations it carries no ``sent`` key.
* ``importers.safety_import`` parses the ``safety`` tool's native JSON output
  the researcher saved over a Python environment or requirements file they were
  authorised to review (:func:`raven.importers.safety.import_safety`) into the
  shared, redacted import shape, serialized exactly as the TruffleHog importer
  above. A malformed, or non-safety, document raises
  :class:`~raven.importers.base.ImportError_`, funnelled to a short
  ``invalid_input`` message. safety is never run; package coordinates are not
  URLs, so ``scope`` cannot filter them. Each entry is an unverified lead, never
  a finding. Like the other importer operations it carries no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a TruffleHog report, a Checkov report and a safety report are all
  data, never paths. TruffleHog, Checkov and safety are never invoked, no
  reference in any document is followed and no clock is read.
* **Signals are review priorities for a human, never verdicts.** A TruffleHog, a
  Checkov and a safety entry are each unverified leads to confirm by hand, never
  findings. No attack string is ever invented; every value handled is the
  researcher's own captured input, echoed clipped and redacted — and the
  captured secret behind a TruffleHog match is never emitted at all. The wording
  stays neutral; a fact the input does not establish is left to be confirmed by
  hand.
* ``ctx.scope`` is passed to each importer so that, for these code- and
  package-location scanners, it is noted as not scope-checked exactly as the
  importers already do; it is read only and is never built or widened by any
  operation here.
* ``text``-typed parameters are re-capped locally through their ``max_chars``
  cap, set to the shared importer input limit, so oversize input is refused with
  ``too_large`` by the registry rather than silently coerced; the three importer
  payloads are then paged and bounded, as the other importer operations are.
* Redaction is the job of each wrapped module (the three importers keep code and
  package locations but redact credential-shaped evidence — TruffleHog never
  emits the captured secret at all — and the shared import payload masks
  sensitive headers, URL userinfo and JWT-shaped values); this module does not
  weaken it and adds no raw value of its own. No ``sent`` key is set: every
  operation follows its group's no-``sent`` convention.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); an empty or unrecognised
  document (``ImportError_``, a ``ValueError`` subclass) is funnelled to a short
  ``invalid_input`` message.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from raven.importers import checkov as _checkov
from raven.importers import safety as _safety
from raven.importers import trufflehog as _trufflehog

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


# --------------------------------------------------------------------------- importers.trufflehog_import

def _run_trufflehog_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved TruffleHog JSON / JSONL report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_trufflehog returns a ScannerImport; its as_import_result() gives the
    # package ImportResult the shared payload helper renders, exactly as the
    # importers.osv_import operation serializes its result. A non-TruffleHog,
    # empty, oversized or malformed document raises ImportError_ (a ValueError
    # subclass), which _call funnels to a short invalid_input message. TruffleHog
    # is never run; source positions are code locations, not URLs, and the
    # captured secret is never emitted by the importer. No "sent" key.
    scanner = _call(_trufflehog.import_trufflehog, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.checkov_import

def _run_checkov_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved Checkov JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_checkov returns a ScannerImport serialized exactly as the TruffleHog
    # importer above (as_import_result() then the shared payload helper). A
    # non-Checkov, empty, oversized or malformed document raises ImportError_ (a
    # ValueError subclass), which _call funnels to a short invalid_input message.
    # Checkov is never run; file and resource locations are not URLs. No "sent" key.
    scanner = _call(_checkov.import_checkov, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.safety_import

def _run_safety_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved safety JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_safety returns a ScannerImport serialized exactly as the TruffleHog
    # importer above. A non-safety, empty, oversized or malformed document raises
    # ImportError_ (a ValueError subclass), which _call funnels to a short
    # invalid_input message. safety is never run; package coordinates are not
    # URLs. No "sent" key.
    scanner = _call(_safety.import_safety, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- examples

# A minimal TruffleHog v3 JSON-array document the researcher saved: one finding at
# a Filesystem source location (file:line), with a detector and a decoder. The
# 'Raw' value is a clearly-fake placeholder, not a real credential; the importer
# never emits it in any case (it reveals only a length-only masked preview). Every
# value is a captured fact.
_EX_TRUFFLEHOG = {"text": json.dumps([{
    "DetectorName": "AWS",
    "DecoderName": "PLAIN",
    "Verified": False,
    "SourceMetadata": {"Data": {"Filesystem": {"file": "config/settings.py", "line": 12}}},
    "DetectorDescription": "Review this location against the detector guidance.",
    "Raw": "EXAMPLE-FAKE-SECRET-DO-NOT-USE-000000",
}])}

# A minimal Checkov 'checkov -o json' object the researcher saved: one framework
# with one failed_checks entry at a low review priority, located at
# file_path:line (resource). passed_checks is only counted. Every value is a
# captured fact; the guideline is a documentation URL, not a payload.
_EX_CHECKOV = {"text": json.dumps({
    "check_type": "terraform",
    "results": {
        "passed_checks": [],
        "failed_checks": [{
            "check_id": "CKV_AWS_0001",
            "bc_check_id": "BC_AWS_0001",
            "check_name": "Ensure the storage bucket blocks public access",
            "file_path": "/main.tf",
            "file_line_range": [10, 14],
            "resource": "aws_s3_bucket.example",
            "severity": "LOW",
            "guideline": "https://example.com/guideline",
        }],
    },
    "summary": {"passed": 0, "failed": 1, "resource_count": 1},
})}

# A minimal safety JSON object the researcher saved (modern object shape): one
# vulnerabilities entry located at package_name@analyzed_version. safety states no
# severity here, so the candidate sits at the neutral medium review priority with
# a note that it is unrated. Every value is a captured fact.
_EX_SAFETY = {"text": json.dumps({
    "vulnerabilities": [{
        "package_name": "libexample",
        "analyzed_version": "1.0.0",
        "vulnerability_id": "SAFETY-2024-0001",
        "advisory": "Review this package version against the advisory.",
        "vulnerable_spec": "<1.0.1",
        "CVE": "CVE-2024-0001",
        "severity": None,
        "more_info_url": "https://example.com/advisory",
    }],
})}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The three operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.trufflehog_import",
            title="Import TruffleHog report",
            summary=("Parses TruffleHog (v3) secret-scan output ('trufflehog ... --json', a JSON array "
                     "of findings or JSONL) the researcher saved over a repository, filesystem tree or "
                     "other source they were authorised to review offline into the shared, redacted "
                     "import shape: each finding becomes an unverified candidate located at the source "
                     "position (file:line, repository or url) from SourceMetadata.Data, with "
                     "DetectorName as the rule, DecoderName as a neutral detail and the Verified flag "
                     "carried only as a neutral note. TruffleHog rates nothing, so every candidate "
                     "sits at a single neutral medium review priority with a single neutral "
                     "confidence. The captured secret (Raw / RawV2) is never emitted: the candidate "
                     "records only that a secret-shaped match was found, a length-only masked preview "
                     "and the detector. Source positions are code locations, not URLs, so scope cannot "
                     "filter them; TruffleHog is never run and nothing is sent. Each match is a lead to "
                     "confirm by hand, never a finding and never proof that a live credential is "
                     "exposed."),
            run=_run_trufflehog_import,
            params=(
                _text_param("Saved TruffleHog v3 'trufflehog ... --json' output (a JSON array of "
                            "findings, a single finding object, or JSONL with one object per line)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("trufflehog", "secrets", "secret-scan", "import"),
            example=_EX_TRUFFLEHOG,
        ),
        Operation(
            id=f"{_IMPORTERS}.checkov_import",
            title="Import Checkov report",
            summary=("Parses Checkov's native JSON output ('checkov -o json') the researcher saved "
                     "over an infrastructure-as-code tree they were authorised to review offline into "
                     "the shared, redacted import shape: the top level is an object with a check_type "
                     "and results, or a list of such framework objects, and each results.failed_checks "
                     "entry becomes an unverified candidate located at file_path:line (resource), with "
                     "the check name as title, the check_id as the rule and the guideline URL as a "
                     "reference; passed_checks are only counted, never imported. CRITICAL/HIGH map to "
                     "a high review priority, MEDIUM to medium, LOW to low and a missing or unknown "
                     "severity to info. File and resource locations are not URLs, so scope cannot "
                     "filter them; Checkov is never run and nothing is sent. Each failed check is a "
                     "lead to confirm by hand, never a finding."),
            run=_run_checkov_import,
            params=(
                _text_param("Saved Checkov 'checkov -o json' output (an object with a 'check_type' and "
                            "a 'results' object, or a list of such framework objects)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("checkov", "iac", "misconfiguration", "import"),
            example=_EX_CHECKOV,
        ),
        Operation(
            id=f"{_IMPORTERS}.safety_import",
            title="Import safety report",
            summary=("Parses the 'safety' tool's native JSON output the researcher saved over a Python "
                     "environment or requirements file they were authorised to review offline into the "
                     "shared, redacted import shape: the modern object shape (a top-level object with a "
                     "'vulnerabilities' array carrying package_name, analyzed_version, "
                     "vulnerability_id, advisory, vulnerable_spec, CVE, severity and more_info_url) or "
                     "the very old bare-array shape, each entry becoming an unverified candidate "
                     "located at package_name@analyzed_version. When safety states a severity, "
                     "critical/high map to a high review priority, medium/moderate to medium and low "
                     "to low; otherwise every candidate sits at a single neutral medium review "
                     "priority with a note that it is unrated. vulnerable_spec becomes a neutral "
                     "affected-range note, the CVE id a cross-reference and more_info_url a reference. "
                     "Entries with the same identifier and package/version are collapsed, recording "
                     "the count in 'instances'. Package coordinates are not URLs, so scope cannot "
                     "filter them; safety is never run and nothing is sent. Each entry is a lead to "
                     "confirm by hand, never a finding."),
            run=_run_safety_import,
            params=(
                _text_param("Saved 'safety' JSON output (an object with a 'vulnerabilities' array, or "
                            "the very old bare array of five-element entries)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("safety", "python", "dependencies", "import"),
            example=_EX_SAFETY,
        ),
    ]
