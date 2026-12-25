"""Toolkit operations for two round-12 modules, across two groups.

One module, three thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``reportkit.redaction_check`` (group ``reportkit``) scans a report draft the
  researcher wrote, before they submit it, for values that should be redacted
  first -- secret-shaped tokens, session-cookie material, private IPs and
  internal hostnames, absolute local paths and possible other-user data
  (:func:`raven.reportkit.redaction_check.redaction_check`). It returns the
  frozen :class:`~raven.reportkit.redaction_check.RedactionReport` as data. Like
  the other ``reportkit`` operations it carries no ``sent`` key.
* Two ``reqlab`` timestamp operations wrap :mod:`raven.reqlab.time_tool`, a pure
  offline timestamp bench: ``reqlab.time_parse`` normalises one supplied epoch
  value (Unix seconds or milliseconds) or ISO 8601 string into canonical UTC
  (:func:`raven.reqlab.time_tool.parse`), and ``reqlab.time_delta`` reports the
  signed gap ``a - b`` between two supplied timestamps
  (:func:`raven.reqlab.time_tool.delta`). The bench never reads the system
  clock, so it can never decide whether a token is in date -- that judgement
  stays with the researcher. Like the other ``reqlab`` parse/diff bench
  operations they carry no ``sent`` key.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, resolved, fetched, run, compiled or broadcast. No file
  is opened; a report draft, an epoch value and an ISO 8601 string are all data,
  never paths. No clock is read -- ``reqlab.time_parse``/``time_delta`` convert
  only the values handed in and never consult the current wall time.
* **Signals are review priorities for a human, never verdicts.** A redaction
  item is a prompt to review and redact a shape by hand, never a statement that
  a value is a live credential or that the draft is unsafe; a parsed timestamp
  or a signed gap is plain arithmetic on the supplied value, never a claim that
  a token is expired or still valid. No attack string is ever invented; every
  value handled is the researcher's OWN captured input, and the redaction report
  echoes each match only as a redacted preview. The wording stays neutral; a
  fact the input does not establish is left to be confirmed by hand.
* ``text``- and ``string``-typed parameters are re-capped locally through their
  ``max_chars`` cap, set to each wrapped module's own input limit, so oversize
  input is refused with ``too_large`` by the registry rather than silently
  coerced. A result that would not fit the result budget is refused as a whole
  (``_RESULT_BUDGET``) rather than returned cut, because a cut document is worse
  than a clear error.
* Redaction is the job of each wrapped module (``redaction_check`` redacts every
  matched value before it enters the report, through
  ``raven.analyzers.base.redact``; ``time_tool`` echoes no supplied value, and
  its error messages never echo the input); this module does not weaken it and
  adds no raw value of its own. No ``sent`` key is set: the redaction, parse and
  delta operations all follow their group's no-``sent`` convention.
* A missing required parameter is refused with a clear ``ToolkitError`` (through
  the registry's own ``missing_parameter`` check); an empty required string is
  refused with a clear ``ToolkitError``; and a value the timestamp bench cannot
  read raises ``raven.reqlab.time_tool.TimeParseError`` (a ``ValueError``
  subclass), which is funnelled to a short ``invalid_input`` message. The
  ``TimeParseError`` message never echoes the supplied value, so funnelling it
  leaks nothing.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List

from raven.reportkit import redaction_check as _redaction_check
from raven.reqlab import time_tool as _time_tool

from . import OpContext, Operation, Param, ToolkitError, to_jsonable

__all__ = ["operations"]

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


# --------------------------------------------------------------------------- reportkit.redaction_check

def _run_redaction_check(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Scan a report draft for values to redact before submitting (advice, not a verdict)."""
    text = _require(params["text"], "text")
    report = _redaction_check.redaction_check(text)       # never raises; redacts every preview
    return _fit(report.to_dict(), "the redaction check")  # reportkit convention: no "sent" key


# --------------------------------------------------------------------------- reqlab.time_parse

def _run_time_parse(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Normalise one supplied epoch or ISO 8601 value to canonical UTC (no clock read)."""
    value = _require(params["value"], "value")
    try:
        parsed = _time_tool.parse(value)
    except _time_tool.TimeParseError as exc:
        raise ToolkitError(str(exc), "invalid_input") from None
    return _fit(parsed.to_dict(), "the parsed timestamp")  # reqlab parse convention: no "sent" key


# --------------------------------------------------------------------------- reqlab.time_delta

def _run_time_delta(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Report the signed gap ``a - b`` between two supplied timestamps (arithmetic only)."""
    a = _require(params["a"], "a")
    b = _require(params["b"], "b")
    try:
        gap = _time_tool.delta(a, b)
    except _time_tool.TimeParseError as exc:
        raise ToolkitError(str(exc), "invalid_input") from None
    return _fit(gap.to_dict(), "the time delta")           # reqlab diff convention: no "sent" key


# --------------------------------------------------------------------------- examples

# A short report draft the researcher wrote, carrying one assembled fake token so
# the redaction check has exactly one benign item to flag. The token is built from
# plain parts; it is the researcher's OWN placeholder, not a crafted attack string.
_EX_REDACTION = {"text": (
    "## Summary\n"
    "The staging endpoint returned an access key in its error body during the test.\n\n"
    "## Evidence\n"
    "api_key=" + "AKIA" + "EXAMPLE" + "000000000000AB" + "\n"
)}

# A Unix timestamp (seconds) to normalise to canonical UTC.
_EX_TIME_PARSE = {"value": "1700000000"}

# Two Unix timestamps: a is one hour (3600s) after b.
_EX_TIME_DELTA = {"a": "1700003600", "b": "1700000000"}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The three operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_REPORTKIT}.redaction_check",
            title="Pre-submission redaction check",
            summary=("Scans a report draft the researcher wrote offline for values to redact "
                     "before submitting -- secret-shaped tokens, session-cookie material, private "
                     "IPs and internal hostnames, absolute local paths and possible other-user "
                     "data -- and lists each with a category, a neutral note, a line/offset "
                     "location and a redacted preview. Every item is a prompt to review and "
                     "redact by hand, never a statement that anything is wrong; nothing is sent."),
            run=_run_redaction_check,
            params=(
                Param("text", "text", required=True, max_chars=_redaction_check.MAX_INPUT_CHARS,
                      description="The report draft as plain text or Markdown; the first "
                                  f"{_redaction_check.MAX_INPUT_CHARS} characters are scanned."),
            ),
            returns="json",
            tags=("report", "redaction", "pii", "pre-submission"),
            example=_EX_REDACTION,
        ),
        Operation(
            id=f"{_REQLAB}.time_parse",
            title="Parse a timestamp",
            summary=("Normalises one supplied timestamp offline -- Unix epoch seconds or "
                     "milliseconds, or an ISO 8601 string -- into epoch seconds, epoch "
                     "milliseconds and a canonical UTC ISO 8601 string. A numeric value is read "
                     "as milliseconds at or above roughly thirteen digits, else as seconds; a "
                     "zone-less ISO string is taken as UTC. The system clock is never read, so "
                     "the result says nothing about whether a token is expired; nothing is sent."),
            run=_run_time_parse,
            params=(
                Param("value", "string", required=True, max_chars=_time_tool.MAX_INPUT,
                      description="A timestamp: Unix epoch seconds (for example 1700000000), epoch "
                                  "milliseconds, or an ISO 8601 string such as 2024-01-31T12:00:00Z."),
            ),
            returns="json",
            tags=("time", "timestamp", "epoch", "iso8601"),
            example=_EX_TIME_PARSE,
        ),
        Operation(
            id=f"{_REQLAB}.time_delta",
            title="Difference between two timestamps",
            summary=("Reports the signed gap a - b between two supplied timestamps offline, in "
                     "seconds and milliseconds, with a neutral human phrase such as 'a is 3600s / "
                     "1h after b'. Each value is an epoch number or ISO 8601 string, parsed the "
                     "same way as reqlab.time_parse. The gap is arithmetic on the two inputs; the "
                     "current time is never consulted and nothing is sent."),
            run=_run_time_delta,
            params=(
                Param("a", "string", required=True, max_chars=_time_tool.MAX_INPUT,
                      description="First timestamp (epoch number or ISO 8601 string)."),
                Param("b", "string", required=True, max_chars=_time_tool.MAX_INPUT,
                      description="Second timestamp (epoch number or ISO 8601 string)."),
            ),
            returns="json",
            tags=("time", "timestamp", "delta", "epoch"),
            example=_EX_TIME_DELTA,
        ),
    ]
