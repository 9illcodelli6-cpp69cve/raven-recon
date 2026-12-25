"""Toolkit operations for three round-14 modules, across three groups.

One module, three thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``importers.fetch_import`` (group ``importers``) parses a browser DevTools
  "Copy as fetch" / "Copy as Node.js fetch" snippet the researcher already
  captured against an authorised, in-scope target
  (:func:`raven.importers.copy_as_fetch.import_copy_as_fetch`) and returns it in
  the shared import shape, exactly as the other
  :mod:`~raven.toolkit.ops_importers` operations do. The importer returns a
  plain :class:`~raven.importers.base.ImportResult`, serialized through the same
  :mod:`~raven.toolkit.ops_importers` paging and payload helpers that
  ``importers.postman_import`` and ``importers.har_import`` use. The JavaScript
  is never executed: it is scanned as text only, no reference is followed and
  nothing is sent. Like the other importer operations it carries no ``sent``
  key.
* ``reportkit.exchange_render`` (group ``reportkit``) renders one captured
  request (and optional response) as a clean, redacted HTTP exchange block ready
  to paste into the "steps to reproduce" part of a report
  (:func:`raven.reportkit.exchange_render.exchange_render`). Credential-bearing
  headers and URL userinfo are masked and long bodies clipped by the wrapped
  module. Like the other ``reportkit`` operations it carries no ``sent`` key.
* ``reqlab.extract`` (group ``reqlab``) sweeps one supplied body or JavaScript
  bundle the researcher ALREADY captured and surfaces the review targets buried
  in it -- absolute URLs, relative endpoint shapes, hosts, e-mail addresses,
  credential-shaped tokens (masked), parameter names and code comments
  (:func:`raven.reqlab.extract_tool.extract`). It directly supports a "harvest
  the JS bundles, map every endpoint" workflow. Like the other ``reqlab``
  parse/read bench operations it carries no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a "Copy as fetch" snippet, a captured request/response pair and a
  captured body are all data, never paths. The snippet's JavaScript is scanned
  as text and never executed, and no clock is read.
* **Signals are review priorities for a human, never verdicts.** An imported
  fetch request is an unverified review candidate to confirm by hand, never a
  finding; the exchange render reproduces the researcher's own capture, redacted,
  and makes no claim about it; the extractor surfaces places for a human to look,
  never a statement that anything found is wrong. No attack string is ever
  invented; every value handled is the researcher's own captured input, echoed
  clipped and redacted. The wording stays neutral; a fact the input does not
  establish is left to be confirmed by hand.
* ``ctx.scope`` is passed to the fetch importer so instances outside it are
  reported as skipped exactly as the importer already does; it is read only and
  is never built or widened by any operation here. The other operations read no
  scope.
* ``text``- and ``string``-typed parameters are re-capped locally through their
  ``max_chars`` cap, set to each wrapped module's own input limit, so oversize
  input is refused with ``too_large`` by the registry rather than silently
  coerced. ``reportkit.exchange_render`` and ``reqlab.extract`` refuse a result
  that would not fit the result budget as a whole (``_RESULT_BUDGET``) rather
  than returning it cut; the fetch importer payload is instead paged and
  bounded, as the other importer operations are.
* Redaction is the job of each wrapped module (the fetch importer masks
  credential-bearing headers through the shared :class:`ImportedRequest`
  redaction and the shared import payload masks sensitive headers, URL userinfo
  and JWT-shaped values; ``exchange_render`` masks credential headers and URL
  userinfo; ``extract`` masks every credential-shaped ``secrets`` match so no
  raw token is ever placed in the output); this module does not weaken it and
  adds no raw value of its own. No ``sent`` key is set: the import, render and
  extract operations all follow their group's no-``sent`` convention.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); an empty required string is
  refused with a clear ``ToolkitError``; a ``request``/``response`` argument that
  is not a JSON object is refused with a clear ``ToolkitError``. The three
  wrapped modules are fully defensive and never raise on malformed input.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping

from raven.importers import copy_as_fetch as _copy_as_fetch
from raven.reportkit import exchange_render as _exchange_render
from raven.reqlab import extract_tool as _extract_tool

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


def _object(value: Any, name: str, *, required: bool) -> Any:
    """A JSON object parameter as a plain dict; anything else is a clear ``ToolkitError``.

    The registry parses a JSON string and enforces the call size cap; this turns
    a non-object (an array, a scalar, or a missing required value) into a short,
    clear error rather than passing junk to the wrapped formatter.
    """
    if value is None:
        if required:
            raise ToolkitError(f"parameter '{name}' must be a JSON object")
        return None
    if isinstance(value, Mapping):
        return dict(value)
    raise ToolkitError(f"parameter '{name}' must be a JSON object")


# --------------------------------------------------------------------------- importers.fetch_import

def _run_fetch_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a saved "Copy as fetch" snippet into the shared, redacted import shape (no verdict)."""
    offset, limit = _paging(params)
    args = (offset, limit, _DEFAULT_BODY_CHARS)
    # import_copy_as_fetch returns a plain ImportResult the shared payload helper
    # renders, exactly as the importers.postman_import / har_import operations
    # serialize theirs. The JavaScript is scanned as text, never executed; it is
    # fully defensive and does not raise on malformed input. No "sent" key.
    result = _call(_copy_as_fetch.import_copy_as_fetch, params["text"], scope=ctx.scope)
    return _import_payload(result, args, ctx)


# --------------------------------------------------------------------------- reportkit.exchange_render

def _run_exchange_render(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Render one captured request/response pair as a redacted HTTP exchange (a formatter)."""
    request = _object(params["request"], "request", required=True)
    response = _object(params.get("response"), "response", required=False)
    render = _exchange_render.exchange_render(request, response)  # never raises; masks credentials
    return _fit(render.to_dict(), "the rendered HTTP exchange")   # reportkit convention: no "sent" key


# --------------------------------------------------------------------------- reqlab.extract

def _run_extract(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Sweep one supplied body/JS bundle for review targets; ``secrets`` are masked. Never raises."""
    text = _require(params["text"], "text")
    kinds = params.get("kinds")                                   # None runs every built-in kind
    result = _extract_tool.extract(text, kinds)                   # fully defensive; masks secrets
    return _fit(result.to_dict(), "the extraction result")       # reqlab convention: no "sent" key


# --------------------------------------------------------------------------- examples

# A tiny "Copy as fetch" snippet the researcher pasted from their browser's
# network panel: one GET call to a benign host. Nothing crafted; the first
# string argument is the URL and the options object supplies the method and a
# plain Accept header. Yields exactly one request template.
_EX_FETCH = {"text": (
    'fetch("https://app.example.com/api/orders?page=1", {\n'
    '  "headers": {"accept": "application/json"},\n'
    '  "method": "GET"\n'
    '});\n'
)}

# A tiny captured request dict (method, URL and an empty header map) to render as
# a single redacted HTTP exchange; no response is given.
_EX_EXCHANGE = {"request": {"method": "GET", "url": "https://example.test/", "headers": {}}}

# A short captured body with one URL to sweep for review targets.
_EX_EXTRACT = {"text": "See https://app.example.com/api/health for the current status."}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The three operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.fetch_import",
            title="Import 'Copy as fetch' snippet",
            summary=("Parses a browser DevTools 'Copy as fetch' or 'Copy as Node.js fetch' snippet "
                     "the researcher saved offline into redacted request templates, listing "
                     "unusable and out-of-scope calls as skipped; the JavaScript is scanned as text "
                     "and never executed, and nothing is sent. Each imported request is an "
                     "unverified review candidate to confirm by hand, never a finding."),
            run=_run_fetch_import,
            params=(
                _text_param("A browser 'Copy as fetch' / 'Copy as Node.js fetch' snippet: one or "
                            "more fetch(url, options) calls as JavaScript text. It is never run."),
                _LIMIT,
                _OFFSET,
            ),
            returns="json",
            tags=("fetch", "devtools", "import", "requests"),
            example=_EX_FETCH,
        ),
        Operation(
            id=f"{_REPORTKIT}.exchange_render",
            title="Render an HTTP exchange",
            summary=("Renders one captured request (and optional response) offline as a clean, "
                     "redacted HTTP exchange block for a report's steps to reproduce: a fenced "
                     "request block, and a response block when a response is given, with "
                     "credential-bearing headers and URL userinfo masked and long bodies clipped. "
                     "It reproduces the researcher's own capture, redacted, and makes no finding; "
                     "nothing is sent."),
            run=_run_exchange_render,
            params=(
                Param("request", "json", required=True,
                      description="The captured request as a JSON object: method, url, headers "
                                  "(an object or a list of [name, value] / {name, value} rows) and "
                                  "an optional body. Missing fields are tolerated."),
                Param("response", "json",
                      description="The captured response as a JSON object (status, reason, headers, "
                                  "body); omit it to render the request alone."),
            ),
            returns="json",
            tags=("report", "http", "exchange", "redaction"),
            example=_EX_EXCHANGE,
        ),
        Operation(
            id=f"{_REQLAB}.extract",
            title="Extract review targets",
            summary=("Sweeps one supplied response body or JavaScript bundle offline and surfaces "
                     "the review targets buried in it -- absolute URLs, relative endpoint shapes, "
                     "hosts, e-mail addresses, credential-shaped tokens, parameter names and code "
                     "comments -- deduplicated, sorted and bounded per kind. Each match is a place "
                     "for a human to look, never a judgement; credential-shaped matches are masked "
                     "so no raw token is emitted, and nothing is sent."),
            run=_run_extract,
            params=(
                Param("text", "text", required=True, max_chars=_extract_tool.MAX_INPUT,
                      description="A captured response body, JavaScript bundle or any blob to sweep "
                                  f"for review targets; the first {_extract_tool.MAX_INPUT} "
                                  "characters are scanned."),
                Param("kinds", "json",
                      description="Optional JSON array of kind names to run (for example "
                                  "[\"urls\", \"endpoints\"]); omit it to run every built-in kind. "
                                  f"Known kinds: {', '.join(_extract_tool.KINDS)}."),
            ),
            returns="json",
            tags=("extract", "js-bundle", "endpoints", "inspector"),
            example=_EX_EXTRACT,
        ),
    ]
