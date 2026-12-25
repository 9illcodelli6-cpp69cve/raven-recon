"""Toolkit operations for four round-17 modules, across three groups.

One module, five thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``importers.access_log_import`` (group ``importers``) parses a web-server
  access log (Apache / Nginx Common or Combined Log Format) the researcher
  already captured against an authorised, in-scope target
  (:func:`raven.importers.access_log.import_access_log`) into redacted request
  records, exactly as the other :mod:`~raven.toolkit.ops_importers` operations
  do. The importer returns a plain :class:`~raven.importers.base.ImportResult`,
  serialized through the same :mod:`~raven.toolkit.ops_importers` paging and
  payload helpers that ``importers.eml_import`` uses in
  :mod:`~raven.toolkit.ops_more_formats11`. No path in a log line is ever opened
  and no ``Referer`` is ever followed; each recovered request is a place a human
  looks first, never a verdict. Like the other importer operations it carries no
  ``sent`` key.
* ``importers.semgrep_import`` (group ``importers``) parses Semgrep's native
  ``semgrep --json`` output the researcher saved over source they were
  authorised to review (:func:`raven.importers.semgrep.import_semgrep`) into the
  shared, redacted import shape. The importer returns a
  :class:`~raven.importers.scanner_reports.ScannerImport`, whose
  ``as_import_result()`` gives the package ``ImportResult`` the shared payload
  helper renders, serialized exactly as ``importers.zap_import`` does in
  :mod:`~raven.toolkit.ops_more_formats8` (the same paging and payload helpers).
  A malformed JSON document, or one that is not Semgrep output, raises
  :class:`~raven.importers.base.ImportError_` (a ``ValueError`` subclass), which
  the shared ``_call`` funnels to a short ``invalid_input`` message. Semgrep is
  never run; each result is an unverified lead to confirm by hand, never a
  finding. Like the other importer operations it carries no ``sent`` key.
* ``importers.gitleaks_import`` (group ``importers``) parses gitleaks'
  ``gitleaks detect --report-format json`` output the researcher saved over a
  repository they were authorised to review
  (:func:`raven.importers.gitleaks.import_gitleaks`) into the shared, redacted
  import shape, with the captured secret itself never emitted. It returns a
  :class:`~raven.importers.scanner_reports.ScannerImport` and is serialized
  exactly as the Semgrep importer above (``as_import_result()`` then the shared
  payload helper); a malformed JSON document, or one that is not a gitleaks
  array, raises :class:`~raven.importers.base.ImportError_`, funnelled to a
  short ``invalid_input`` message. gitleaks is never run; a match is an
  unverified lead, never proof that a live credential is exposed. Like the other
  importer operations it carries no ``sent`` key.
* ``reqlab.mime_parse`` (group ``reqlab``) splits one ``Content-Type`` or other
  media-type header value the researcher already captured into its parts (full
  type, top-level type, subtype, structured-syntax suffix and parameters) with a
  handful of neutral review notes (:func:`raven.reqlab.mime_tool.parse`). It is a
  header parser only: it never inspects response bytes, sniffs a real media type
  or makes a verdict, and the notes are prompts for a reviewer, never a
  statement that anything is right or wrong. Like the other ``reqlab`` bench
  operations it carries no ``sent`` key.
* ``reportkit.findings_summary`` (group ``reportkit``) tallies a concrete list
  of findings the researcher already produced -- each a :meth:`Signal.to_dict`
  mapping or a Signal-like object -- into neutral counts by severity, analyzer
  and kind, the most frequent kinds and the distinct analyzers seen, plus a
  small Markdown overview (:func:`raven.reportkit.findings_summary.findings_summary`).
  It is a counter/formatter: it reads only each finding's ``analyzer``, ``kind``
  and ``severity``, invents no finding, re-ranks nothing and makes no
  assessment. Like the other ``reportkit`` operations it carries no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; an access log, a Semgrep report, a gitleaks report, a media-type
  header and a list of findings are all data, never paths. No path in a log
  line, and no reference in any document, is followed; Semgrep and gitleaks are
  never invoked and no clock is read.
* **Signals are review priorities for a human, never verdicts.** A recovered log
  request, a Semgrep result and a gitleaks match are unverified leads to confirm
  by hand, never findings; the media-type breakdown describes one header only
  and judges neither request nor response; the findings roll-up only counts the
  findings the researcher supplied and makes no judgement of its own. No attack
  string is ever invented; every value handled is the researcher's own captured
  input, echoed clipped and redacted. The wording stays neutral; a fact the
  input does not establish is left to be confirmed by hand.
* ``ctx.scope`` is passed to the three importers so instances outside it are
  reported as skipped (or, for the file-location scanners, noted as not
  scope-checked) exactly as the importers already do; it is read only and is
  never built or widened by any operation here. ``reqlab.mime_parse`` and
  ``reportkit.findings_summary`` read no scope.
* ``text``- and ``string``-typed parameters are re-capped locally through their
  ``max_chars`` cap, set to each wrapped module's own input limit, so oversize
  input is refused with ``too_large`` by the registry rather than silently
  coerced. ``reqlab.mime_parse`` and ``reportkit.findings_summary`` refuse a
  result that would not fit the result budget as a whole (``_RESULT_BUDGET``)
  rather than returning it cut; the three importer payloads are instead paged
  and bounded, as the other importer operations are.
* Redaction is the job of each wrapped module (the access-log importer strips
  URL userinfo and secret-named query values and the shared import payload masks
  sensitive headers, URL userinfo and JWT-shaped values; the Semgrep and
  gitleaks importers keep file locations and redact credential-shaped evidence,
  and gitleaks never emits the captured secret or a raw author name; the
  media-type parser echoes only a bounded structural breakdown of one header;
  the findings roll-up reads only analyzer/kind/severity and never a finding's
  evidence or detail); this module does not weaken it and adds no raw value of
  its own. No ``sent`` key is set: every operation follows its group's
  no-``sent`` convention.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); an empty required string is
  refused with a clear ``ToolkitError``; and an input the Semgrep or gitleaks
  importer does not recognise (``ImportError_``, a ``ValueError`` subclass) is
  funnelled to a short ``invalid_input`` message. The access-log importer, the
  media-type parser and the findings roll-up are fully defensive and never raise
  on malformed input.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from raven.importers import access_log as _access_log
from raven.importers import gitleaks as _gitleaks
from raven.importers import semgrep as _semgrep
from raven.reportkit import findings_summary as _findings_summary
from raven.reqlab import mime_tool as _mime_tool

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
_REPORTKIT = "reportkit"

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


# --------------------------------------------------------------------------- importers.access_log_import

def _run_access_log_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a captured access log into redacted request records (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_access_log returns a plain ImportResult the shared payload helper
    # renders, exactly as the importers.eml_import operation serializes its
    # result. No path in a log line is opened and no Referer is followed; it is
    # fully defensive and does not raise on malformed input. No "sent" key.
    result = _call(_access_log.import_access_log, params["text"], scope=ctx.scope)
    return _import_payload(result, args, ctx)


# --------------------------------------------------------------------------- importers.semgrep_import

def _run_semgrep_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved Semgrep JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_semgrep returns a ScannerImport; its as_import_result() gives the
    # package ImportResult the shared payload helper renders, exactly as the
    # importers.zap_import operation serializes its result. A non-Semgrep, empty,
    # oversized or malformed document raises ImportError_ (a ValueError subclass),
    # which _call funnels to a short invalid_input message. Semgrep is never run;
    # source locations are files, not URLs. No "sent" key.
    scanner = _call(_semgrep.import_semgrep, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- importers.gitleaks_import

def _run_gitleaks_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved gitleaks JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_gitleaks returns a ScannerImport serialized exactly as the Semgrep
    # importer above (as_import_result() then the shared payload helper). The
    # captured secret is never emitted. A non-gitleaks, empty, oversized or
    # malformed document raises ImportError_ (a ValueError subclass), which _call
    # funnels to a short invalid_input message. gitleaks is never run. No "sent" key.
    scanner = _call(_gitleaks.import_gitleaks, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- reqlab.mime_parse

def _run_mime_parse(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Split one captured media-type header into its parts and neutral notes. Never raises."""
    value = _require(params["value"], "value")
    media = _mime_tool.parse(value)                      # never raises; valid=False on bad input
    return _fit(media.to_dict(), "the media-type breakdown")   # reqlab convention: no "sent" key


# --------------------------------------------------------------------------- reportkit.findings_summary

def _run_findings_summary(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Tally a concrete list of captured findings into neutral counts (a counter). Never raises."""
    findings = params["findings"]                        # any shape; the module is fully defensive
    top_n = params["top_n"]                              # defaulted by the registry
    summary = _findings_summary.findings_summary(findings, top_n=top_n)
    return _fit(summary.to_dict(), "the findings summary")     # reportkit convention: no "sent" key


# --------------------------------------------------------------------------- examples

# A tiny combined-format access log the researcher captured for review: two
# lines, each a benign GET recovered into one request template (the host comes
# from the Referer origin). Nothing crafted; every value is the captured line.
_EX_ACCESS_LOG = {"text": (
    '198.51.100.23 - - [10/Oct/2024:13:55:36 +0000] "GET /account HTTP/1.1" 200 2326 '
    '"https://app.example.com/dashboard" "Mozilla/5.0"\n'
    '198.51.100.23 - - [10/Oct/2024:13:55:40 +0000] "GET /settings HTTP/1.1" 200 1187 '
    '"https://app.example.com/account" "Mozilla/5.0"\n'
)}

# A minimal Semgrep native --json object the researcher saved: one result with a
# file location and a neutral message, which yields exactly one candidate.
_EX_SEMGREP = {"text": json.dumps({
    "version": "1.50.0",
    "results": [{
        "check_id": "python.lang.security.audit.example-rule",
        "path": "app/main.py",
        "start": {"line": 10, "col": 1},
        "end": {"line": 10, "col": 24},
        "extra": {
            "message": "Review this call against the rule's guidance.",
            "severity": "WARNING",
            "metadata": {"cwe": ["CWE-79"], "owasp": ["A03:2021"], "confidence": "MEDIUM"},
        },
    }],
    "errors": [],
})}

# A minimal gitleaks --report-format json array the researcher saved: one
# finding with a file location. No Secret/Match field is present, so nothing
# secret-shaped is in the example at all.
_EX_GITLEAKS = {"text": json.dumps([{
    "RuleID": "generic-api-key",
    "Description": "Detected a generic API key.",
    "File": "config/settings.py",
    "StartLine": 12,
    "EndLine": 12,
    "Commit": "0000000000000000000000000000000000000000",
    "Date": "2024-01-01T00:00:00Z",
    "Tags": ["key"],
    "Entropy": 4.2,
}])}

# A single captured Content-Type value to break apart.
_EX_MIME = {"value": "application/json"}

# One captured finding (a Signal.to_dict-shaped mapping) to tally.
_EX_FINDINGS = {"findings": [{
    "analyzer": "headers",
    "kind": "headers.csp",
    "severity": "low",
}]}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The five operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.access_log_import",
            title="Import access-log requests",
            summary=("Parses a web-server access log (Apache / Nginx Common or Combined Log "
                     "Format) the researcher captured against an authorised target offline into "
                     "redacted request records: method and path recovered per line, the host "
                     "rebuilt from an absolute target or the Referer origin, with status, size, "
                     "protocol, Referer and User-Agent kept as tags and headers and identical "
                     "method+path lines merged. URL userinfo and secret-named query values are "
                     "masked; no path is opened and no Referer is followed. Each recovered request "
                     "is an unverified review candidate to confirm by hand, never a finding."),
            run=_run_access_log_import,
            params=(
                _text_param("A web-server access log (Apache / Nginx Common or Combined Log "
                            "Format) as text. It is parsed offline line by line; no path in it is "
                            "ever opened and no Referer is ever followed."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("access-log", "apache", "nginx", "import", "requests"),
            example=_EX_ACCESS_LOG,
        ),
        Operation(
            id=f"{_IMPORTERS}.semgrep_import",
            title="Import Semgrep report",
            summary=("Parses Semgrep's native 'semgrep --json' output the researcher saved over "
                     "source they were authorised to review offline into the shared, redacted "
                     "import shape: each result becomes an unverified candidate located at "
                     "path:line:column, with ERROR/WARNING/INFO mapped to a high/medium/low review "
                     "priority, metadata CWE ids and OWASP labels carried and credential-shaped "
                     "evidence redacted. Source locations are files, not URLs, so scope cannot "
                     "filter them; Semgrep is never run and nothing is sent. Each result is a lead "
                     "to confirm by hand, never a finding."),
            run=_run_semgrep_import,
            params=(
                _text_param("Saved Semgrep native 'semgrep --json' output (a JSON object with a "
                            "'results' array); Semgrep's SARIF export is not this format."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("semgrep", "sast", "scanner", "import"),
            example=_EX_SEMGREP,
        ),
        Operation(
            id=f"{_IMPORTERS}.gitleaks_import",
            title="Import gitleaks report",
            summary=("Parses gitleaks' 'gitleaks detect --report-format json' output the researcher "
                     "saved over a repository they were authorised to review offline into the "
                     "shared, redacted import shape: each finding becomes an unverified candidate "
                     "located at File:StartLine with its rule, a neutral review priority and the "
                     "entropy as a number. The captured secret and match are NEVER emitted (only a "
                     "length-only masked preview) and an author name or email is reduced to a "
                     "presence flag. gitleaks is never run and nothing is sent. A match is a lead "
                     "to confirm by hand, never proof that a live credential is exposed."),
            run=_run_gitleaks_import,
            params=(
                _text_param("Saved gitleaks 'gitleaks detect --report-format json' output (a JSON "
                            "array of findings). The captured secret values are never emitted."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("gitleaks", "secrets", "scanner", "import"),
            example=_EX_GITLEAKS,
        ),
        Operation(
            id=f"{_REQLAB}.mime_parse",
            title="Parse a media-type header",
            summary=("Splits one Content-Type or other media-type header value the researcher "
                     "already captured offline into its parts: the full type, the top-level type, "
                     "the subtype, any structured-syntax suffix (+json / +xml) and the parameters "
                     "as an ordered mapping (charset, boundary and friends), with a few neutral "
                     "review notes (a missing charset on a text/* type, a boundary present or "
                     "absent on a multipart/* type, a structured-syntax suffix). It is a header "
                     "parser only: it never inspects response bytes, sniffs a real media type or "
                     "makes a verdict, and nothing is sent."),
            run=_run_mime_parse,
            params=(
                Param("value", "string", required=True, max_chars=_mime_tool.MAX_INPUT,
                      description="A single captured media-type / Content-Type header value, for "
                                  "example 'text/html; charset=utf-8'."),
            ),
            returns="json",
            tags=("mime", "content-type", "media-type", "repeater"),
            example=_EX_MIME,
        ),
        Operation(
            id=f"{_REPORTKIT}.findings_summary",
            title="Summarise findings for a report",
            summary=("Tallies a concrete list of findings the researcher already produced -- each "
                     "a Signal.to_dict mapping or a Signal-like object -- offline into neutral "
                     "counts by severity bucket (high/medium/low/info/unknown), by analyzer and by "
                     "kind, the most frequent kinds and the distinct analyzers seen, plus a small "
                     "Markdown overview for a report. It reads only each finding's analyzer, kind "
                     "and severity (never its evidence or detail), counts each severity exactly as "
                     "the finding declared it, invents no finding and re-ranks nothing. Nothing is "
                     "sent."),
            run=_run_findings_summary,
            params=(
                Param("findings", "json", required=True,
                      description="A JSON array of findings to tally; each is a Signal.to_dict "
                                  "mapping (analyzer, kind, severity) or a close finding dict. A "
                                  "single finding or an empty array is tolerated."),
                Param("top_n", "integer", default=_findings_summary.DEFAULT_TOP_KINDS,
                      description="How many of the most frequent kinds to list (default "
                                  f"{_findings_summary.DEFAULT_TOP_KINDS}, capped at "
                                  f"{_findings_summary.MAX_TOP_KINDS})."),
            ),
            returns="json",
            tags=("findings", "summary", "report", "overview"),
            example=_EX_FINDINGS,
        ),
    ]
