"""Toolkit operations for four round-19 modules, across two groups.

One module, four thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``importers.snyk_import`` (group ``importers``) parses Snyk's native
  ``snyk test --json`` / ``snyk container test --json`` output the researcher
  saved over a project or image they were authorised to scan
  (:func:`raven.importers.snyk.import_snyk`) into the shared, redacted import
  shape. The importer returns a
  :class:`~raven.importers.scanner_reports.ScannerImport`, whose
  ``as_import_result()`` gives the package ``ImportResult`` the shared payload
  helper renders, serialized exactly as ``importers.trivy_import`` does in
  :mod:`~raven.toolkit.ops_more_formats13` (the same paging and payload
  helpers). A malformed JSON document, or one that is not Snyk output, raises
  :class:`~raven.importers.base.ImportError_` (a ``ValueError`` subclass), which
  the shared ``_call`` funnels to a short ``invalid_input`` message. Snyk is
  never run; package coordinates and dependency paths are not URLs, so ``scope``
  cannot filter them. Each entry is an unverified lead to confirm by hand, never
  a finding. Like the other importer operations it carries no ``sent`` key.
* ``importers.dependency_check_import`` (group ``importers``) parses OWASP
  Dependency-Check's ``dependency-check.json`` report the researcher saved over
  a project they were authorised to scan
  (:func:`raven.importers.dependency_check.import_dependency_check`) into the
  shared, redacted import shape, serialized exactly as the Snyk importer above
  (``as_import_result()`` then the shared payload helper). A malformed, or
  non-Dependency-Check, document raises
  :class:`~raven.importers.base.ImportError_`, funnelled to a short
  ``invalid_input`` message. Dependency-Check is never run; dependency file
  locations are not URLs, so ``scope`` cannot filter them. Each entry is an
  unverified lead, never a finding. Like the other importer operations it
  carries no ``sent`` key.
* ``importers.iis_log_import`` (group ``importers``) parses an IIS / W3C
  extended-format access log the researcher already captured against an
  authorised, in-scope target (:func:`raven.importers.iis_log.import_iis_log`)
  into redacted request records. The importer returns a plain
  :class:`~raven.importers.base.ImportResult`, serialized through the same
  :mod:`~raven.toolkit.ops_importers` paging and payload helpers that
  ``importers.access_log_import`` uses in
  :mod:`~raven.toolkit.ops_more_formats12` (no ``as_import_result()`` step). No
  path in a log line is ever opened and no ``Referer`` is ever followed; it is
  fully defensive and does not raise on malformed input. Each recovered request
  is a place a human looks first, never a verdict. Like the other importer
  operations it carries no ``sent`` key.
* ``reqlab.idn_inspect`` (group ``reqlab``) splits one host name value the
  researcher already captured (in a URL, a header, a link or a parameter) into
  its dot-separated labels and reports the neutral, structural facts the
  standard-library idna/punycode codec derives per label -- the ``xn--`` ACE
  form decoded to Unicode, the Unicode form encoded back to ASCII/Punycode,
  whether the label holds a non-ASCII character, and which Unicode scripts its
  letters belong to -- with a short review note where a label mixes scripts (the
  classic homograph trick) (:func:`raven.reqlab.idn_tool.inspect`). It resolves
  nothing, performs no DNS lookup, opens no socket and reads no system state; the
  note is a prompt for a human weighing a phishing / typosquat / homograph
  review, never a verdict. Like the other ``reqlab`` bench operations it carries
  no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a Snyk report, a Dependency-Check report, an IIS log and a host
  name are all data, never paths. Snyk and Dependency-Check are never invoked,
  no reference in any document is followed, no path in a log line is opened, no
  ``Referer`` is followed, no DNS lookup is performed and no clock is read.
* **Signals are review priorities for a human, never verdicts.** A Snyk entry, a
  Dependency-Check entry and a recovered log request are unverified leads to
  confirm by hand, never findings; the host-name breakdown reports only the
  structural facts the characters give and judges nothing. No attack string is
  ever invented; every value handled is the researcher's own captured input,
  echoed clipped and redacted. The wording stays neutral; a fact the input does
  not establish is left to be confirmed by hand.
* ``ctx.scope`` is passed to the three importers so instances outside it are
  reported as skipped (or, for the file-location scanners Snyk and
  Dependency-Check, noted as not scope-checked) exactly as the importers already
  do; it is read only and is never built or widened by any operation here.
  ``reqlab.idn_inspect`` reads no scope.
* ``text``- and ``string``-typed parameters are re-capped locally through their
  ``max_chars`` cap, set to each wrapped module's own input limit, so oversize
  input is refused with ``too_large`` by the registry rather than silently
  coerced. ``reqlab.idn_inspect`` refuses a result that would not fit the result
  budget as a whole (``_RESULT_BUDGET``) rather than returning it cut; the three
  importer payloads are instead paged and bounded, as the other importer
  operations are.
* Redaction is the job of each wrapped module (the Snyk and Dependency-Check
  importers keep file/package locations but redact credential-shaped evidence,
  and the shared import payload masks sensitive headers, URL userinfo and
  JWT-shaped values; the IIS-log importer strips URL userinfo and secret-named
  query values; the host-name inspector echoes only a bounded structural
  breakdown of one value); this module does not weaken it and adds no raw value
  of its own. No ``sent`` key is set: every operation follows its group's
  no-``sent`` convention.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); an empty required string is
  refused with a clear ``ToolkitError``; and an input the Snyk or
  Dependency-Check importer does not recognise (``ImportError_``, a
  ``ValueError`` subclass) is funnelled to a short ``invalid_input`` message. The
  IIS-log importer and the host-name inspector are fully defensive and never
  raise on malformed input.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from raven.importers import dependency_check as _dependency_check
from raven.importers import iis_log as _iis_log
from raven.importers import snyk as _snyk
from raven.reqlab import idn_tool as _idn_tool

from . import OpContext, Operation, Param, ToolkitError, to_jsonable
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
_REQLAB = "reqlab"

_RESULT_BUDGET = 1_500_000          # serialized characters of a refused-whole result


# --------------------------------------------------------------------------- shared helpers

def _fit(result: Any, what: str) -> Any:
    """Refuse a result the registry would have to cut; a cut document is worse than an error."""
    plain = to_jsonable(result)
    try:
        size = len(json.dumps(plain, ensure_ascii=False))
    except (TypeError, ValueError):
        return result        # the registry reports a value that is not JSON-safe
    if size > _RESULT_BUDGET:
        raise ToolkitError(
            f"{what} is too large to return in one result (limit {_RESULT_BUDGET} characters); "
            "shorten the input and try again", "too_large")
    return plain


def _require(value: Any, name: str) -> str:
    """A required string parameter as non-empty text; empty is a clear ``ToolkitError``.

    The registry has already coerced the value to ``str`` and enforced the
    ``max_chars`` cap; this guards the empty case the registry lets through.
    """
    text = value if isinstance(value, str) else str(value)
    if not text.strip():
        raise ToolkitError(f"parameter '{name}' must not be empty")
    return text


# --------------------------------------------------------------------------- importers.snyk_import

def _run_snyk_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved Snyk JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_snyk returns a ScannerImport; its as_import_result() gives the
    # package ImportResult the shared payload helper renders, exactly as the
    # importers.trivy_import operation serializes its result. A non-Snyk, empty,
    # oversized or malformed document raises ImportError_ (a ValueError subclass),
    # which _call funnels to a short invalid_input message. Snyk is never run;
    # package coordinates and dependency paths are files, not URLs. No "sent" key.
    scanner = _call(_snyk.import_snyk, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.dependency_check_import

def _run_dependency_check_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved OWASP Dependency-Check JSON report into the shared import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_dependency_check returns a ScannerImport serialized exactly as the
    # Snyk importer above (as_import_result() then the shared payload helper). A
    # non-Dependency-Check, empty, oversized or malformed document raises
    # ImportError_ (a ValueError subclass), which _call funnels to a short
    # invalid_input message. Dependency-Check is never run; dependency file
    # locations are not URLs. No "sent" key.
    scanner = _call(_dependency_check.import_dependency_check, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.iis_log_import

def _run_iis_log_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a captured IIS / W3C extended log into redacted request records (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_iis_log returns a plain ImportResult the shared payload helper
    # renders, exactly as the importers.access_log_import operation serializes its
    # result (no as_import_result() step). No path in a log line is opened and no
    # Referer is followed; it is fully defensive and does not raise on malformed
    # input. No "sent" key.
    result = _call(_iis_log.import_iis_log, params["text"], scope=ctx.scope)
    return _import_payload(result, args, ctx)


# --------------------------------------------------------------------------- reqlab.idn_inspect

def _run_idn_inspect(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Report the structural facts of one captured host name (a decoder). Never raises."""
    value = _require(params["value"], "value")
    value = value[:_idn_tool.MAX_INPUT]                  # re-cap at the module's own input limit
    info = _idn_tool.inspect(value)                      # never raises; is_valid=False on bad input
    return _fit(info.to_dict(), "the host-name breakdown")   # reqlab convention: no "sent" key


# --------------------------------------------------------------------------- examples

# A minimal Snyk native 'snyk test --json' object the researcher saved: one
# vulnerabilities entry at a low review priority, which yields exactly one
# candidate located at packageName@version. Every value is a captured fact.
_EX_SNYK = {"text": json.dumps({
    "projectName": "example-app",
    "packageManager": "npm",
    "vulnerabilities": [{
        "id": "SNYK-JS-EXAMPLE-1",
        "title": "libexample advisory",
        "severity": "low",
        "packageName": "libexample",
        "version": "1.0.0",
        "from": ["example-app@1.0.0", "libexample@1.0.0"],
        "identifiers": {"CVE": ["CVE-2024-0001"], "CWE": ["CWE-79"]},
        "fixedIn": ["1.0.1"],
        "references": [{"url": "https://example.com/advisory"}],
        "description": "Review this package against the advisory.",
    }],
})}

# A minimal OWASP Dependency-Check 'dependency-check.json' object the researcher
# saved: one dependency with one vulnerability, which yields exactly one
# candidate located at the dependency's fileName.
_EX_DEPENDENCY_CHECK = {"text": json.dumps({
    "reportSchema": "1.1",
    "scanInfo": {"engineVersion": "9.0.0"},
    "projectInfo": {"name": "example-app"},
    "dependencies": [{
        "fileName": "libexample-1.0.0.jar",
        "filePath": "/app/lib/libexample-1.0.0.jar",
        "vulnerabilities": [{
            "name": "CVE-2024-0001",
            "severity": "LOW",
            "description": "Review this dependency against the advisory.",
            "cvssv3": {"baseScore": 3.1},
            "cwes": ["CWE-79"],
            "references": [{"url": "https://example.com/advisory"}],
        }],
    }],
})}

# A tiny W3C IIS extended-format log the researcher captured for review: a
# #Fields header and one benign GET recovered into one request template (the
# host comes from the Referer origin). Nothing crafted; every value is captured.
_EX_IIS_LOG = {"text": (
    "#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username "
    "c-ip cs(User-Agent) cs(Referer) sc-status\n"
    "2024-01-01 00:00:00 192.0.2.10 GET /account - 443 - 198.51.100.23 "
    "Mozilla/5.0 https://app.example.com/dashboard 200\n"
)}

# A single captured host name to break apart (a Punycode / IDN example).
_EX_IDN = {"value": "xn--mnchen-3ya.de"}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The four operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.snyk_import",
            title="Import Snyk report",
            summary=("Parses Snyk's native 'snyk test --json' / 'snyk container test --json' output "
                     "the researcher saved over a project or image they were authorised to scan "
                     "offline into the shared, redacted import shape: each vulnerabilities entry "
                     "becomes an unverified candidate located at packageName@version with its 'from' "
                     "dependency path appended, with critical/high mapped to a high review priority, "
                     "medium to medium, low to low and an unknown value to info, CWE ids and "
                     "references carried, identifiers.CVE kept as neutral cross-references and "
                     "'fixedIn' as a neutral remediation note. Package and dependency-path locations "
                     "are not URLs, so scope cannot filter them; Snyk is never run and nothing is "
                     "sent. Each entry is a lead to confirm by hand, never a finding."),
            run=_run_snyk_import,
            params=(
                _text_param("Saved Snyk native 'snyk test --json' output (an object with a "
                            "'vulnerabilities' array, or the newer top-level list of such result "
                            "objects, one per project)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("snyk", "scanner", "dependencies", "import"),
            example=_EX_SNYK,
        ),
        Operation(
            id=f"{_IMPORTERS}.dependency_check_import",
            title="Import Dependency-Check report",
            summary=("Parses OWASP Dependency-Check's 'dependency-check.json' report the researcher "
                     "saved over a project they were authorised to scan offline into the shared, "
                     "redacted import shape: each vulnerabilities entry of each dependency becomes an "
                     "unverified candidate located at the dependency's fileName (with filePath), with "
                     "CRITICAL/HIGH mapped to a high review priority, MEDIUM to medium, LOW to low and "
                     "any other value to info, the CVSS base score kept as a neutral note, 'cwes' as "
                     "CWE ids and 'references' url links as references. Dependency file locations are "
                     "not URLs, so scope cannot filter them; Dependency-Check is never run and nothing "
                     "is sent. Each entry is a lead to confirm by hand, never a finding."),
            run=_run_dependency_check_import,
            params=(
                _text_param("Saved OWASP Dependency-Check 'dependency-check.json' output (an object "
                            "with a 'dependencies' array, each dependency carrying a "
                            "'vulnerabilities' array)."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("dependency-check", "owasp", "scanner", "import"),
            example=_EX_DEPENDENCY_CHECK,
        ),
        Operation(
            id=f"{_IMPORTERS}.iis_log_import",
            title="Import IIS log requests",
            summary=("Parses an IIS / W3C extended-format access log the researcher captured against "
                     "an authorised target offline into redacted request records: the '#Fields:' "
                     "directive sets the column layout, then each data row becomes one request with "
                     "the method from cs-method, the path from cs-uri-stem plus cs-uri-query, the "
                     "status from sc-status, and cs(User-Agent) / cs(Referer) kept as headers, with "
                     "the host rebuilt from an absolute Referer origin or the server fields and "
                     "identical method+path rows merged. URL userinfo and secret-named query values "
                     "are masked; no path is opened and no Referer is followed. Each recovered request "
                     "is an unverified review candidate to confirm by hand, never a finding."),
            run=_run_iis_log_import,
            params=(
                _text_param("An IIS / W3C extended-format access log as text (a '#Fields:' directive "
                            "followed by data rows). It is parsed offline line by line; no path in it "
                            "is ever opened and no Referer is ever followed."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("iis", "w3c", "access-log", "import", "requests"),
            example=_EX_IIS_LOG,
        ),
        Operation(
            id=f"{_REQLAB}.idn_inspect",
            title="Inspect a host name (IDN / homograph)",
            summary=("Splits one host name value the researcher already captured (in a URL, a header, "
                     "a link or a parameter) offline with the standard-library idna/punycode codec "
                     "into its dot-separated labels and reports neutral, structural facts: whether it "
                     "is a usable host name, each 'xn--' ACE label decoded to its Unicode form, each "
                     "Unicode label encoded back to its ASCII/Punycode form, whether a label holds a "
                     "non-ASCII character, the Unicode scripts its letters belong to, and a short "
                     "review note where a label mixes scripts (the classic Latin + Cyrillic homograph "
                     "trick). It resolves nothing, performs no DNS lookup and reads no system state; "
                     "the note is a prompt for a human weighing a phishing / typosquat review, never a "
                     "verdict. Nothing is sent."),
            run=_run_idn_inspect,
            params=(
                Param("value", "string", required=True, max_chars=_idn_tool.MAX_INPUT,
                      description="A single captured host name, for example 'xn--mnchen-3ya.de' or "
                                  "'app.example.com'."),
            ),
            returns="json",
            tags=("idn", "punycode", "homograph", "repeater"),
            example=_EX_IDN,
        ),
    ]
