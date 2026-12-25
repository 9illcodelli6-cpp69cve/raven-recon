"""Toolkit operations for three round-13 modules, across three groups.

One module, five thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``importers.zap_import`` (group ``importers``) parses an OWASP ZAP native JSON
  report the researcher saved against an authorised, in-scope target
  (:func:`raven.importers.zap_report.import_zap_report`) and returns it in the
  shared import shape, exactly as the other :mod:`~raven.toolkit.ops_importers`
  operations do. The importer returns a
  :class:`~raven.importers.scanner_reports.ScannerImport`, whose
  ``as_import_result()`` gives the package ``ImportResult`` the shared payload
  helper renders, serialized exactly as ``importers.nuclei_import`` does (the
  same :mod:`~raven.toolkit.ops_importers` paging and payload helpers). Like the
  other importer operations it carries no ``sent`` key. ZAP is never run.
* ``reportkit.cwe_map`` (group ``reportkit``) maps a weakness name or RAVEN
  analyzer kind to the canonical CWE id(s), OWASP Top-10 (2021) category and the
  standards reference URLs for a report's references section
  (:func:`raven.reportkit.cwe_map.cwe_map`). Like the other ``reportkit``
  operations it carries no ``sent`` key.
* Three ``reqlab`` JSON operations wrap :mod:`raven.reqlab.json_tool`, a pure
  offline JSON bench over bodies the researcher ALREADY captured:
  ``reqlab.json_pretty`` re-emits one supplied JSON document indented, optionally
  with sorted keys (:func:`raven.reqlab.json_tool.pretty`);
  ``reqlab.json_flatten`` lists every leaf as a dotted/bracketed path and its
  value (:func:`raven.reqlab.json_tool.flatten`); and ``reqlab.json_get`` reads
  the value at one simple dotted/bracketed path
  (:func:`raven.reqlab.json_tool.get`). The bench is a formatter and inspector
  only and never raises (a malformed document reports ``valid=False``; a missing
  path reports ``found=False``), so no error funnel is needed. Like the other
  ``reqlab`` parse/read bench operations they carry no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a saved ZAP report, a weakness label, a JSON document and a JSON
  path are all data, never paths. ZAP is never invoked and no clock is read.
* **Signals are review priorities for a human, never verdicts.** A ZAP alert is
  an unverified lead to confirm by hand, never a finding; a CWE/OWASP citation
  tells a reader which standard the class is usually filed under, never that a
  finding is confirmed or that the class is certainly correct; the JSON bench
  only re-emits, lists and reads the researcher's OWN captured input. No attack
  string is ever invented; every value handled is the researcher's own captured
  input, echoed clipped and redacted. The wording stays neutral; a fact the
  input does not establish is left to be confirmed by hand.
* ``ctx.scope`` is passed to the ZAP importer so instances outside it are
  reported as skipped exactly as the importer already does; it is read only and
  is never built or widened by any operation here. The other operations read no
  scope.
* ``text``- and ``string``-typed parameters are re-capped locally through their
  ``max_chars`` cap, set to each wrapped module's own input limit, so oversize
  input is refused with ``too_large`` by the registry rather than silently
  coerced. A result that would not fit the result budget is refused as a whole
  (``_RESULT_BUDGET``) rather than returned cut; the ZAP importer payload is
  instead paged and bounded, as the other importer operations are.
* Redaction is the job of each wrapped module (the ZAP importer masks
  credential-bearing header previews and leaves the request line and bodies out,
  and the shared import payload masks sensitive headers, URL userinfo and
  JWT-shaped values; ``cwe_map`` echoes only a bounded, oversized-token-masked
  label and emits only well-known public standards URLs; ``json_tool`` masks any
  value under a credential-shaped key and never echoes the body in an error);
  this module does not weaken it and adds no raw value of its own. No ``sent``
  key is set: the import, map, pretty, flatten and get operations all follow
  their group's no-``sent`` convention.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); an empty required string is
  refused with a clear ``ToolkitError``; and an input the ZAP importer does not
  recognise (``ImportError_``, a ``ValueError`` subclass) is funnelled to a
  short ``invalid_input`` message. ``cwe_map`` and the JSON bench never raise.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from raven.importers import zap_report as _zap_report
from raven.reportkit import cwe_map as _cwe_map
from raven.reqlab import json_tool as _json_tool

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
_REPORTKIT = "reportkit"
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


# --------------------------------------------------------------------------- importers.zap_import

def _run_zap_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved OWASP ZAP JSON report into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_zap_report returns a ScannerImport; its as_import_result() gives the
    # package ImportResult the shared payload helper renders, exactly as the
    # importers.nuclei_import operation serializes its result. A non-ZAP, empty,
    # oversized or malformed document raises ImportError_ (a ValueError subclass),
    # which _call funnels to a short invalid_input message. No "sent" key.
    scanner = _call(_zap_report.import_zap_report, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- reportkit.cwe_map

def _run_cwe_map(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Look up the CWE id(s)/OWASP category for a weakness class (a citation aid, not a verdict)."""
    weakness = _require(params["weakness"], "weakness")
    mapping = _cwe_map.cwe_map(weakness)                 # never raises; echoes a redacted label
    return _fit(mapping.to_dict(), "the CWE mapping")    # reportkit convention: no "sent" key


# --------------------------------------------------------------------------- reqlab JSON bench

def _run_json_pretty(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Re-emit one supplied JSON document indented (optionally sorted); never raises."""
    text = _require(params["text"], "text")
    out = _json_tool.pretty(text, sort_keys=bool(params.get("sort_keys"))).to_dict()
    return _fit(out, "the formatted JSON")               # reqlab convention: no "sent" key


def _run_json_flatten(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """List every leaf of one supplied JSON document as a dotted/bracketed path; never raises."""
    text = _require(params["text"], "text")
    out = _json_tool.flatten(text).to_dict()
    return _fit(out, "the flattened JSON")               # reqlab convention: no "sent" key


def _run_json_get(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Read the value at one supplied JSON path (``a.b[0].c``); never raises."""
    text = _require(params["text"], "text")
    path = _require(params["path"], "path")
    out = _json_tool.get(text, path).to_dict()
    return _fit(out, "the JSON value")                   # reqlab convention: no "sent" key


# --------------------------------------------------------------------------- examples

# A tiny captured ZAP traditional JSON report (info/low priority; the researcher's
# own saved output). One alert with one instance yields one candidate and one
# request template (method and URL only). No crafted string is present.
_EX_ZAP = {"text": json.dumps({
    "@version": "2.14.0",
    "@generated": "Mon, 1 Jan 2024 10:00:00",
    "site": [{
        "@name": "https://app.example.com",
        "alerts": [{
            "alert": "Missing Anti-clickjacking Header",
            "pluginid": "10020",
            "riskcode": "1",
            "confidence": "2",
            "desc": "The response does not set a header to review for framing.",
            "solution": "Set an appropriate response header.",
            "reference": "https://owasp.org/www-community/attacks/Clickjacking",
            "cweid": "1021",
            "instances": [{"uri": "https://app.example.com/account", "method": "GET"}],
        }],
    }],
})}

# A free-text weakness name to look up in the static CWE/OWASP table.
_EX_CWE = {"weakness": "sql injection"}

# A small captured JSON object to re-emit, flatten and read (path "a.b").
_EX_JSON = json.dumps({"a": {"b": 1}})
_EX_JSON_PRETTY = {"text": _EX_JSON}
_EX_JSON_FLATTEN = {"text": _EX_JSON}
_EX_JSON_GET = {"text": _EX_JSON, "path": "a.b"}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The five operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.zap_import",
            title="Import OWASP ZAP report",
            summary=("Parses an OWASP ZAP native JSON report (traditional 'site' shape or a flat "
                     "'alerts' list) the researcher saved against an authorised target offline "
                     "into redacted request templates, listing unusable and out-of-scope "
                     "instances as skipped; ZAP is never run and nothing is sent. Each alert is "
                     "an unverified lead to confirm by hand, never a finding."),
            run=_run_zap_import,
            params=(
                _text_param("Saved OWASP ZAP native JSON report (traditional report with a 'site' "
                            "array, or a flat object with an 'alerts' list). XML is not accepted."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("zap", "scanner", "import", "requests"),
            example=_EX_ZAP,
        ),
        Operation(
            id=f"{_REPORTKIT}.cwe_map",
            title="Map a weakness to CWE / OWASP",
            summary=("Maps a weakness name or RAVEN analyzer kind offline, from a static built-in "
                     "table, to the canonical CWE id(s) with neutral CWE titles, the OWASP Top-10 "
                     "(2021) category and the standards reference URLs (cwe.mitre.org and "
                     "owasp.org) for a report's references section. A citation tells a reader "
                     "which standard the class is usually filed under, never that a finding is "
                     "confirmed; an unmatched label is left for manual references. Nothing is sent."),
            run=_run_cwe_map,
            params=(
                Param("weakness", "string", required=True, max_chars=_cwe_map.MAX_INPUT_CHARS,
                      description="A weakness name (for example 'open redirect') or a RAVEN "
                                  "analyzer kind (for example 'ssrf.surface' or 'xss'); synonyms, "
                                  "dots/underscores and an analyzer-kind prefix are normalised."),
            ),
            returns="json",
            tags=("cwe", "owasp", "references", "report"),
            example=_EX_CWE,
        ),
        Operation(
            id=f"{_REQLAB}.json_pretty",
            title="Pretty-print JSON",
            summary=("Parses one supplied JSON document offline and re-emits it indented, "
                     "optionally with sorted object keys. The input is a response or request body "
                     "the researcher already captured; invalid JSON is reported with a neutral "
                     "message and the parser's error position, never by echoing the body. Nothing "
                     "is sent."),
            run=_run_json_pretty,
            params=(
                Param("text", "text", required=True, max_chars=_json_tool.MAX_INPUT,
                      description="A JSON document (object, array or scalar) to re-emit indented."),
                Param("sort_keys", "boolean", default=False,
                      description="Sort object keys in the output (default false)."),
            ),
            returns="json",
            tags=("json", "pretty", "format", "repeater"),
            example=_EX_JSON_PRETTY,
        ),
        Operation(
            id=f"{_REQLAB}.json_flatten",
            title="Flatten JSON to paths",
            summary=("Parses one supplied JSON document offline and lists every leaf as a "
                     "dotted/bracketed path (a.b[0].c) with its value, in written order. A value "
                     "whose key reads like a credential is masked so a captured secret never sits "
                     "in the output; invalid JSON is reported with a neutral message. Nothing is "
                     "sent."),
            run=_run_json_flatten,
            params=(
                Param("text", "text", required=True, max_chars=_json_tool.MAX_INPUT,
                      description="A JSON document whose leaves are listed as paths."),
            ),
            returns="json",
            tags=("json", "flatten", "paths", "inspector"),
            example=_EX_JSON_FLATTEN,
        ),
        Operation(
            id=f"{_REQLAB}.json_get",
            title="Read a JSON path",
            summary=("Reads the value at one simple dotted/bracketed path (a.b[0].c) in a supplied "
                     "JSON document offline. A missing or malformed path reports found=false; "
                     "invalid JSON reports valid=false with a neutral message. A value read "
                     "through a credential-like final key is masked. Nothing is sent."),
            run=_run_json_get,
            params=(
                Param("text", "text", required=True, max_chars=_json_tool.MAX_INPUT,
                      description="A JSON document to read a value from."),
                Param("path", "string", required=True, max_chars=_json_tool.MAX_INPUT,
                      description="A simple path such as a.b[0].c (a leading $ is tolerated)."),
            ),
            returns="json",
            tags=("json", "get", "path", "inspector"),
            example=_EX_JSON_GET,
        ),
    ]
