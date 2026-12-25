"""Toolkit operations for three more round-11 modules, across three groups.

One module, five thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``importers.nuclei_import`` (group ``importers``) parses nuclei's own native
  JSON / JSON array / JSONL output the researcher saved against an authorised,
  in-scope target (:func:`raven.importers.nuclei_output.import_nuclei_output`)
  and returns it in the shared import shape, exactly as the other
  :mod:`~raven.toolkit.ops_importers` operations do. The importer returns a
  :class:`~raven.importers.scanner_reports.ScannerImport`, whose
  ``as_import_result()`` gives the package ``ImportResult`` the shared payload
  helper renders. Like the other importer operations it carries no ``sent`` key.
* ``reportkit.cvss_explain`` (group ``reportkit``) turns a CVSS vector string
  into a neutral, plain-English reading aid for a report's severity section
  (:func:`raven.reportkit.cvss_explain.cvss_explain`). Like the other
  ``reportkit`` operations it carries no ``sent`` key.
* Three ``reqlab`` header-block operations wrap :mod:`raven.reqlab.header_editor`,
  a pure HTTP header-block bench: ``reqlab.header_parse`` splits one captured
  header block into ordered name/value fields with neutral review notes
  (:func:`raven.reqlab.header_editor.parse`), ``reqlab.header_build`` reassembles
  a header block from an ordered list of pairs
  (:func:`raven.reqlab.header_editor.build`), and ``reqlab.header_diff`` reports
  which headers were added, removed or changed between two captured blocks
  (:func:`raven.reqlab.header_editor.diff`). Like the other ``reqlab`` bench
  operations, the build operation sets ``sent = False`` to make the never-send
  guarantee explicit; the parse and diff operations follow the group's
  parse/diff convention and carry no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a saved nuclei report, a CVSS vector string, a header block and a
  list of name/value pairs are all data, never paths. nuclei is never invoked.
* **Signals are review priorities for a human, never verdicts.** A nuclei match
  is an unverified lead to confirm by hand, never a finding; a CVSS explanation
  is a communication aid for the severity section, never a statement that a
  finding is confirmed; the header bench only takes apart, rebuilds and compares
  the researcher's OWN captured input. No attack string is ever invented; every
  value handled is the researcher's own captured input, echoed clipped and
  redacted. The wording stays neutral; a fact the input does not establish is
  left to be confirmed by hand.
* ``ctx.scope`` is passed to the nuclei importer so entries outside it are
  reported as skipped exactly as the importer already does; it is read only and
  is never built or widened by any operation here. The other operations read no
  scope. The clock is never read.
* ``text``- and ``string``-typed parameters are bounded by the registry through
  their ``max_chars`` cap (oversize input -> ``too_large``); the ``json`` pairs
  parameter is re-capped here with a local size/depth budget (oversize input ->
  ``too_large``), because the registry bounds only string-like parameters. A
  result that would not fit the result budget is refused as a whole rather than
  returned cut (the importer payload is instead paged and bounded, as the other
  importer operations are).
* Redaction is the job of each wrapped module (the importer masks credential
  headers, URL userinfo and JWT-shaped values through the shared import payload;
  ``cvss_explain`` masks any oversized slash-token in its echoed input;
  ``header_editor`` masks the values of credential-bearing headers in its
  ``to_dict(redact=True)``); this module does not weaken it and adds no raw value
  of its own. A ``sent`` key is set only where its group's existing operations set
  one: the header build operation sets ``sent = False``, while the import,
  explain, parse and diff operations do not use a ``sent`` key.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); a malformed JSON pairs shape
  is refused with a clear ``ToolkitError``; and an input the nuclei importer does
  not recognise becomes a short ``invalid_input`` message.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Tuple

from raven.importers import nuclei_output as _nuclei_output
from raven.reportkit import cvss_explain as _cvss_explain
from raven.reqlab import header_editor as _header_editor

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
_MAX_JSON_DEPTH = 24

# Local budget for the JSON pairs parameter (the registry bounds only string-like
# parameters). It stays below the registry's whole-call input cap so an oversize
# value is refused here with a clear reason rather than silently coerced.
_MAX_PAIRS_CHARS = 2_000_000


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


def _check_json(value: Any, name: str, max_chars: int) -> None:
    """Bound the size and nesting of a parsed JSON parameter without recursion."""
    budget = max_chars
    stack: List[Tuple[Any, int]] = [(value, 0)]
    while stack:
        item, depth = stack.pop()
        if depth > _MAX_JSON_DEPTH:
            raise ToolkitError(f"parameter '{name}' is nested too deeply", "too_large")
        if isinstance(item, str):
            budget -= len(item) + 2
        elif isinstance(item, Mapping):
            budget -= 2
            for key, child in item.items():
                budget -= len(str(key)) + 4
                stack.append((child, depth + 1))
        elif isinstance(item, (list, tuple)):
            budget -= 2 + len(item)
            if budget >= 0:
                stack.extend((child, depth + 1) for child in item)
        else:
            budget -= 8
        if budget < 0:
            raise ToolkitError(f"parameter '{name}' is too large (limit {max_chars} characters)",
                               "too_large")


def _array(value: Any, name: str) -> list:
    """A JSON array parameter as a list; any other shape is a clear ``ToolkitError``."""
    if not isinstance(value, (list, tuple)):
        raise ToolkitError(f"parameter '{name}' must be a JSON array")
    return list(value)


# --------------------------------------------------------------------------- importers.nuclei_import

def _run_nuclei_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse saved nuclei output into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_nuclei_output returns a ScannerImport; its as_import_result() gives the
    # package ImportResult the shared payload helper renders, exactly as the other
    # importer operations serialize their results.  No "sent" key (importer convention).
    scanner = _call(_nuclei_output.import_nuclei_output, params["text"], scope=ctx.scope)
    return _import_payload(scanner.as_import_result(), args, ctx)


# --------------------------------------------------------------------------- reportkit.cvss_explain

def _run_cvss_explain(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Explain one CVSS vector in neutral plain English (a reading aid, not a verdict)."""
    explanation = _cvss_explain.cvss_explain(params["vector"])
    return _fit(explanation.to_dict(), "the CVSS explanation")   # reportkit convention: no "sent" key


# --------------------------------------------------------------------------- reqlab header bench

def _run_header_parse(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Split one captured header block into ordered fields with neutral review notes."""
    out = _header_editor.parse(params["block"]).to_dict()          # redact=True default
    return _fit(out, "the parsed header block")                    # reqlab parse convention: no "sent" key


def _run_header_build(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Rebuild a header block from ordered name/value pairs; nothing can carry a line break."""
    pairs = _array(params["pairs"], "pairs")
    _check_json(pairs, "pairs", _MAX_PAIRS_CHARS)
    out = _header_editor.build(pairs).to_dict()
    out["sent"] = False                                            # a rebuilt block, returned as data
    return _fit(out, "the rebuilt header block")


def _run_header_diff(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Report which headers were added, removed or changed between two captured blocks."""
    out = _header_editor.diff(params["a"], params["b"]).to_dict()  # redact=True default
    return _fit(out, "the header diff")                            # reqlab diff convention: no "sent" key


# --------------------------------------------------------------------------- examples

# A tiny captured nuclei JSONL record (info priority; the researcher's own output).
_EX_NUCLEI = {"text": json.dumps({
    "template-id": "http-missing-header",
    "info": {"name": "Security header to review", "severity": "info"},
    "type": "http",
    "host": "app.example.com",
    "matched-at": "https://app.example.com/",
    "request": "GET / HTTP/1.1\r\nHost: app.example.com\r\nAccept: */*\r\n\r\n",
})}

# A CVSS v3.1 vector to read out in plain English.
_EX_CVSS = {"vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"}

# A short captured header block to take apart.
_EX_HEADER_PARSE = {"block": "Host: example.com\nAccept: */*"}

# Two ordered pairs to reassemble into a header block.
_EX_HEADER_BUILD = {"pairs": [{"name": "Host", "value": "example.com"},
                              {"name": "Accept", "value": "*/*"}]}

# Two captured header blocks to compare.
_EX_HEADER_DIFF = {"a": "Host: example.com\nAccept: */*",
                   "b": "Host: example.com\nAccept: application/json"}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The five operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.nuclei_import",
            title="Import nuclei output",
            summary=("Parses nuclei's own native output (a JSON array, a single JSON object or "
                     "JSONL) the researcher saved against an authorised target offline into "
                     "redacted request templates, listing out-of-scope and malformed entries as "
                     "skipped; nuclei is never run and nothing is sent. A match is an unverified "
                     "lead to confirm by hand, never a finding."),
            run=_run_nuclei_import,
            params=(
                _text_param("Saved nuclei output: a JSON array (-json), a single JSON object, or "
                            "JSONL (-jsonl), one record per line."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("nuclei", "scanner", "import", "requests"),
            example=_EX_NUCLEI,
        ),
        Operation(
            id=f"{_REPORTKIT}.cvss_explain",
            title="Explain a CVSS vector",
            summary=("Reads a CVSS v2.0/v3.x/v4.0 vector offline into a neutral, plain-English "
                     "reading aid for a report's severity section: each metric spelled out, the "
                     "base score and its severity band (v4.0 is explained but not scored), and a "
                     "one-paragraph summary. It is a communication aid, never a statement that a "
                     "finding is confirmed; nothing is sent."),
            run=_run_cvss_explain,
            params=(
                Param("vector", "string", required=True, max_chars=_cvss_explain.MAX_VECTOR_CHARS,
                      description="CVSS vector, for example CVSS:3.1/AV:N/AC:L/...; a v2.0 vector "
                                  "has no prefix. A partial or invalid vector is read as far as it "
                                  "can be, with a note."),
            ),
            returns="json",
            tags=("cvss", "severity", "explain", "report"),
            example=_EX_CVSS,
        ),
        Operation(
            id=f"{_REQLAB}.header_parse",
            title="Parse an HTTP header block",
            summary=("Splits one captured HTTP header block offline into ordered name/value "
                     "fields, keeping the written name case and the value as captured, and adds "
                     "neutral review notes (a repeated header, an unsafe-to-repeat singleton, an "
                     "obsolete header, a malformed line). Credential-bearing header values are "
                     "masked and nothing is sent; a note is a review priority, never a verdict."),
            run=_run_header_parse,
            params=(
                Param("block", "text", required=True, max_chars=_header_editor.MAX_INPUT,
                      description="A raw HTTP header block (Name: value lines; obsolete line "
                                  "folding is handled)."),
            ),
            returns="json",
            tags=("http", "headers", "parse", "repeater"),
            example=_EX_HEADER_PARSE,
        ),
        Operation(
            id=f"{_REQLAB}.header_build",
            title="Build an HTTP header block",
            summary=("Reassembles an HTTP header block offline from an ordered list of name/value "
                     "pairs, stripping CR, LF and NUL from every field so the rebuilt block can "
                     "carry no injected line break. The rebuilt block is the deliverable the "
                     "researcher pastes, so it is returned verbatim; nothing is sent."),
            run=_run_header_build,
            params=(
                Param("pairs", "json", required=True,
                      description="Array of {\"name\", \"value\"} objects in the order they should "
                                  "appear (duplicate names are kept; a field with an empty name is "
                                  "skipped)."),
            ),
            returns="json",
            tags=("http", "headers", "build", "repeater"),
            example=_EX_HEADER_BUILD,
        ),
        Operation(
            id=f"{_REQLAB}.header_diff",
            title="Diff two HTTP header blocks",
            summary=("Compares two captured HTTP header blocks offline and reports which headers "
                     "were added, removed or changed, matching names case-insensitively and "
                     "carrying each header's ordered values. The output is a neutral structural "
                     "comparison for a human reviewer, never a verdict about either message; "
                     "credential-bearing header values are masked and nothing is sent."),
            run=_run_header_diff,
            params=(
                Param("a", "text", required=True, max_chars=_header_editor.MAX_INPUT,
                      description="First (old) header block."),
                Param("b", "text", required=True, max_chars=_header_editor.MAX_INPUT,
                      description="Second (new) header block."),
            ),
            returns="json",
            tags=("http", "headers", "diff", "comparer"),
            example=_EX_HEADER_DIFF,
        ),
    ]
