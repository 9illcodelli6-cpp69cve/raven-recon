"""Toolkit operations for two more round-10 modules, across two groups.

One module, four thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``reportkit.scope_check`` (group ``reportkit``) classifies each target the
  researcher captured or plans to test against the program's published scope as
  ``in`` / ``out`` / ``uncertain``, naming the rule that decided it
  (:func:`raven.reportkit.scope_check.scope_check`). Like the other ``reportkit``
  operations it carries no ``sent`` key.
* Three ``reqlab`` query-string operations wrap
  :mod:`raven.reqlab.query_builder`, a pure URL/query-string bench:
  ``reqlab.query_parse`` splits one captured URL or query string into ordered
  name/value parameters (:func:`raven.reqlab.query_builder.parse`),
  ``reqlab.query_build`` reassembles a query string (and a full URL when a base
  is given) from an ordered list of pairs
  (:func:`raven.reqlab.query_builder.build`), and ``reqlab.query_diff`` reports
  which parameters were added, removed or changed between two captured query
  strings (:func:`raven.reqlab.query_builder.diff`). Like the other ``reqlab``
  bench operations, the build operation sets ``sent = False`` to make the
  never-send guarantee explicit; the parse and diff operations follow the group's
  parse/diff convention and carry no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a list of targets, a published scope, a URL, a query string and a
  list of name/value pairs are all data, never paths.
* **Signals are review priorities for a human, never verdicts.** None of these
  operations produces a verdict: a scope-check result is a reading aid, not
  permission (``in`` means "matches an in-scope rule, confirm it on the
  program's own scope page", never "testing is authorised"), and the
  query-string operations only take apart, rebuild and compare the researcher's
  OWN captured input. No attack string is ever invented; every value handled is
  the researcher's own captured input, echoed clipped and redacted. The wording
  stays neutral; a fact the input does not establish is left to be confirmed by
  hand.
* The query-string bench never widens scope and ``scope_check`` never widens it
  either: out-of-scope rules win over in-scope rules and a target that matches no
  in-scope rule is treated as out of scope, never widened in. ``ctx.scope`` is
  never read, built or widened by any operation here, and the clock is never
  read.
* ``text``- and ``string``-typed parameters are bounded by the registry through
  their ``max_chars`` cap (oversize input -> ``too_large``); ``json`` parameters
  are re-capped here with a local size/depth budget (oversize input ->
  ``too_large``), because the registry bounds only string-like parameters. A
  result that would not fit the result budget is refused as a whole rather than
  returned cut.
* Redaction is the job of each wrapped module (``scope_check`` redacts the
  echoed targets and rules; ``query_builder`` masks credential-shaped values in
  ``to_dict`` and drops userinfo from a reported host); this module does not
  weaken it and adds no raw value of its own. A ``sent`` key is set only where
  its group's existing operations set one: the build operation sets
  ``sent = False`` to make the never-send guarantee explicit, while the
  scope-check, parse and diff operations do not use a ``sent`` key.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check).
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping, Tuple

from raven.reportkit import scope_check as _scope_check
from raven.reqlab import query_builder as _query_builder

from . import OpContext, Operation, Param, ToolkitError, to_jsonable

__all__ = ["operations"]

_REPORTKIT = "reportkit"
_REQLAB = "reqlab"

_RESULT_BUDGET = 1_500_000          # serialized characters of a refused-whole result
_MAX_JSON_DEPTH = 24

# Local budgets for the JSON parameters (the registry bounds only string-like
# parameters). Each stays below the registry's whole-call input cap so an oversize
# value is refused here with a clear reason rather than silently coerced.
_MAX_TARGETS_CHARS = 2_000_000
_MAX_SCOPE_CHARS = 1_000_000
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


# --------------------------------------------------------------------------- reportkit.scope_check

def _run_scope_check(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Classify each target against the supplied scope as in / out / uncertain (no verdict)."""
    targets = _array(params["targets"], "targets")
    _check_json(targets, "targets", _MAX_TARGETS_CHARS)
    scope = params.get("scope")
    if scope is not None:
        _check_json(scope, "scope", _MAX_SCOPE_CHARS)
    check = _scope_check.scope_check(targets, scope=scope)
    return _fit(check.to_dict(), "the scope check")   # reportkit convention: no "sent" key


# --------------------------------------------------------------------------- reqlab query-string bench

def _run_query_parse(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Split one captured URL or query string into ordered name/value parameters."""
    out = _query_builder.parse(params["input"]).to_dict()
    return _fit(out, "the parsed query")             # reqlab parse convention: no "sent" key


def _run_query_build(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Rebuild a query string (and a full URL when a base is given) from ordered pairs."""
    pairs = _array(params["pairs"], "pairs")
    _check_json(pairs, "pairs", _MAX_PAIRS_CHARS)
    out = _query_builder.build(pairs, base=params.get("base")).to_dict()
    out["sent"] = False                              # a rebuilt string, returned as data
    return _fit(out, "the rebuilt query")


def _run_query_diff(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Report which parameters were added, removed or changed between two query strings."""
    out = _query_builder.diff(params["a"], params["b"]).to_dict()
    return _fit(out, "the query diff")               # reqlab diff convention: no "sent" key


# --------------------------------------------------------------------------- examples

# A benign in-scope target (the researcher's own captured URL) and a scope pattern.
_EX_SCOPE_CHECK = {"targets": ["https://app.example.com/x"], "scope": ["*.example.com"]}

# A short captured query string to take apart.
_EX_QUERY_PARSE = {"input": "a=1&b=2"}

# Two ordered pairs to reassemble, spliced onto a benign captured base URL.
_EX_QUERY_BUILD = {"pairs": [{"name": "a", "value": "1"}, {"name": "b", "value": "2"}],
                   "base": "https://app.example.com/x"}

# Two captured query strings to compare.
_EX_QUERY_DIFF = {"a": "a=1&b=2", "b": "a=1&b=3&c=4"}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The four operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_REPORTKIT}.scope_check",
            title="Check targets against a program's scope",
            summary=("Classifies each target the researcher captured or plans to test against the "
                     "program's published scope offline as in, out or uncertain, naming the rule "
                     "that decided it, so a target outside the program is not tested or reported. "
                     "Out-of-scope rules win over in-scope rules and a target matching no in-scope "
                     "rule is treated as out of scope, never widened in. A result is a reading aid "
                     "to confirm against the program's own scope page, never permission that "
                     "testing is authorised; nothing is resolved or sent."),
            run=_run_scope_check,
            params=(
                Param("targets", "json", required=True,
                      description="Array of target URLs or hostnames to classify (strings), for "
                                  "example [\"https://app.example.com/x\", \"api.example.com\"]."),
                Param("scope", "json",
                      description="The program's published scope: a list of patterns, a mapping "
                                  "with in/out keys (include/exclude), or free text with optional "
                                  "'in:' / 'out:' line prefixes. Omit to leave every target "
                                  "uncertain."),
            ),
            returns="json",
            tags=("scope", "targets", "authorization", "report"),
            example=_EX_SCOPE_CHECK,
        ),
        Operation(
            id=f"{_REQLAB}.query_parse",
            title="Parse a URL query string",
            summary=("Splits one captured URL or raw query string offline into its ordered "
                     "name/value parameters, preserving written order and duplicates, and returns "
                     "the URL's scheme, host and path when a URL is given. Userinfo credentials are "
                     "dropped from the host and credential-shaped values are masked. Nothing is "
                     "sent."),
            run=_run_query_parse,
            params=(
                Param("input", "text", required=True, max_chars=_query_builder.MAX_INPUT,
                      description="A full URL, a relative URL with a query, or a bare query string "
                                  "(for example a=1&b=2 or ?a=1)."),
            ),
            returns="json",
            tags=("query", "url", "parse", "repeater"),
            example=_EX_QUERY_PARSE,
        ),
        Operation(
            id=f"{_REQLAB}.query_build",
            title="Build a URL query string",
            summary=("Reassembles a query string offline from an ordered list of name/value pairs, "
                     "percent-encoding every field so the result can carry no raw line break, and "
                     "splices it onto a base URL when one is given. The rebuilt string and URL are "
                     "the deliverable the researcher pastes, so they are returned verbatim; nothing "
                     "is sent."),
            run=_run_query_build,
            params=(
                Param("pairs", "json", required=True,
                      description="Array of {\"name\", \"value\"} objects in the order they should "
                                  "appear (duplicate names are kept)."),
                Param("base", "string", max_chars=_query_builder.MAX_INPUT,
                      description="Optional base URL; its query is replaced with the rebuilt one and "
                                  "the full URL is returned. Omit to return the query string only."),
            ),
            returns="json",
            tags=("query", "url", "build", "repeater"),
            example=_EX_QUERY_BUILD,
        ),
        Operation(
            id=f"{_REQLAB}.query_diff",
            title="Diff two URL query strings",
            summary=("Compares two captured URLs or query strings offline and reports which "
                     "parameters were added, removed or changed, grouping duplicate names into "
                     "ordered value lists. The output is a neutral structural comparison for a "
                     "human reviewer, never a verdict about either request; credential-shaped "
                     "values are masked and nothing is sent."),
            run=_run_query_diff,
            params=(
                Param("a", "text", required=True, max_chars=_query_builder.MAX_INPUT,
                      description="First (old) URL or query string."),
                Param("b", "text", required=True, max_chars=_query_builder.MAX_INPUT,
                      description="Second (new) URL or query string."),
            ),
            returns="json",
            tags=("query", "url", "diff", "comparer"),
            example=_EX_QUERY_DIFF,
        ),
    ]
