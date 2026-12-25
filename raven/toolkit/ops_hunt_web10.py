"""Toolkit operations that wrap two round-17 review analyzers.

These operations put two round-17 review analyzers of ``raven.analyzers`` behind
the one toolkit registry, so the local API, the CLI, the web UI and the agent
tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.directory_listing_review``: the auto-generated directory-index
  (autoindex) page posture review of captured responses, by body shape alone
  (:func:`raven.analyzers.directory_listing.analyze_directory_listing`). It
  points a human at bodies whose structure is an Apache / nginx / IIS / generic
  directory listing — never a verdict.
* ``analyzers.viewstate_review``: the ASP.NET ViewState shape review of captured
  HTML responses (:func:`raven.analyzers.viewstate.analyze_viewstate`). It
  reports presence, size and sibling-field hints for ``__VIEWSTATE`` /
  ``__VIEWSTATEGENERATOR`` / ``__EVENTVALIDATION``; the ``__VIEWSTATE`` value is
  redacted by the wrapped analyzer and only its length is reported, and whether
  ViewState MAC / encryption are enabled is a server-side setting that cannot be
  decided from the client response alone.

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, no response is probed, no
  body is requested over the network and no report is emitted. Each operation
  reads data the researcher ALREADY captured, against an authorised, in-scope
  target, inside a program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no listing, directory path, ViewState value or off-site URL — a
  value shown is the researcher's own captured input, clipped and
  credential-redacted.
* The clock is never read. Neither analyzer reads the system clock, so no
  operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. Neither wrapped analyzer takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``responses``) is
  re-capped here by a serialized size budget (``_INPUT_BUDGET``) and an
  item-count budget (``_MAX_ITEMS``), in the same style as ``ops_hunt_web8`` /
  ``ops_hunt_web9``. A result that would not fit ``_RESULT_BUDGET`` is refused as
  a whole, so a set of signals is never returned cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings — the ``__VIEWSTATE`` value is redacted to its
  length and the directory-listing entry names are credential-masked and
  clipped). This module does not weaken it and adds no raw value of its own;
  every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass; here both share the response
shape ``CapturedResponse(url, status, headers, body)``, so each wrapper builds
that dataclass from the object keys it allows and refuses an unknown key,
exactly as ``ops_hunt_web8`` / ``ops_hunt_web9`` do, so a typo is reported rather
than silently dropped. A captured ``status`` is coerced to an int or ``None``
the same way ``ops_hunt_web8`` coerces it.

Signals are review priorities, never verdicts.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import directory_listing, viewstate

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured responses accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped). Both round-17 analyzers take
# the same CapturedResponse(url, status, headers, body) shape.
_DIRECTORY_LISTING_KEYS = ("url", "status", "headers", "body")
_VIEWSTATE_KEYS = ("url", "status", "headers", "body")

_DIRECTORY_LISTING_NOTE = (
    "Auto-generated directory-index (autoindex) posture review of the captured responses, by body "
    "shape alone; nothing was fetched, resolved, probed or run, and no path, URL or listing to try was "
    "produced. A flagged entry is a clipped sample of your own captured directory-listing entry names, "
    "credential-masked; whether directory listing is actually on for this path and what it discloses is "
    "to be confirmed by hand.")
_VIEWSTATE_NOTE = (
    "ASP.NET ViewState shape review of the captured HTML responses; nothing was fetched, resolved, "
    "decoded, deserialised or run, and no state blob or value to try was produced. The __VIEWSTATE "
    "value is redacted — only its length is reported, never the value — and whether ViewState MAC and "
    "encryption are enabled is a server-side setting that is to be confirmed by hand, as it cannot be "
    "decided from the client response alone.")


# --------------------------------------------------------------------------- shared helpers

def _cap_serialized(value: Any, name: str) -> None:
    """Re-cap a json parameter by serialized size; the registry ignores max_chars on json."""
    size = len(json.dumps(value, ensure_ascii=False, default=str))
    if size > _INPUT_BUDGET:
        raise ToolkitError(
            f"parameter {name!r} is too large to process ({size} characters, limit "
            f"{_INPUT_BUDGET}); trim the captured data and try again", "too_large")


def _objects(value: Any, name: str, allowed: Tuple[str, ...]) -> List[Dict[str, Any]]:
    """A JSON array of objects (one object is accepted); known keys only, bounded."""
    _cap_serialized(value, name)
    if isinstance(value, Mapping):
        items: List[Any] = [value]
    elif isinstance(value, list):
        items = value
    else:
        raise ToolkitError(f"parameter {name!r} must be a JSON array of objects (or one object)")
    if not items:
        raise ToolkitError(f"parameter {name!r} must not be empty", "missing_parameter")
    if len(items) > _MAX_ITEMS:
        raise ToolkitError(
            f"parameter {name!r} holds at most {_MAX_ITEMS} entries", "too_large")
    out: List[Dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ToolkitError(f"{name}[{index}] must be an object")
        unknown = sorted(str(key) for key in item if key not in allowed)
        if unknown:
            raise ToolkitError(f"{name}[{index}] has unknown key(s): " + ", ".join(unknown[:5]))
        out.append(dict(item))
    return out


def _int_or_none(value: Any) -> Any:
    """Coerce a captured status to an int, or None, exactly as ops_hunt_web8 does."""
    return value if isinstance(value, int) else None


def _result(analyzer: str, signals: List[Any], note: str) -> Dict[str, Any]:
    """Package the signals as JSON plus a neutral summary; refuse an oversized result whole."""
    dicts = [signal.to_dict() for signal in signals]
    severity_counts: Dict[str, int] = {}
    for item in dicts:
        severity = item.get("severity", "info")
        severity_counts[severity] = severity_counts.get(severity, 0) + 1
    summary = (
        f"{len(dicts)} review signal(s) from the {analyzer} analyzer over the captured data; "
        "signals are review priorities, never verdicts, and anything the captures do not "
        "establish is left to be confirmed by hand."
    )
    out = {
        "analyzer": analyzer,
        "summary": summary,
        "count": len(dicts),
        "severity_counts": severity_counts,
        "signals": dicts,
        "sent": False,
        "note": note,
    }
    size = len(json.dumps(out, ensure_ascii=False, default=str))
    if size > _RESULT_BUDGET:
        raise ToolkitError(
            f"the result is too large to return through the toolkit ({size} characters, limit "
            f"{_RESULT_BUDGET}); reduce the captured data and try again", "too_large")
    return out


# --------------------------------------------------------------------------- run functions

def _run_directory_listing(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _DIRECTORY_LISTING_KEYS)
    responses = [
        directory_listing.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = directory_listing.analyze_directory_listing(responses)
    return _result(directory_listing.ANALYZER, signals, _DIRECTORY_LISTING_NOTE)


def _run_viewstate(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _VIEWSTATE_KEYS)
    responses = [
        viewstate.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = viewstate.analyze_viewstate(responses)
    return _result(viewstate.ANALYZER, signals, _VIEWSTATE_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (an Apache "Index of /" autoindex
# page; an HTML page that ships a classic ASP.NET __VIEWSTATE hidden input). No
# crafted payload, path, directory listing or ViewState value is invented — the
# listing entry names and the opaque ViewState blob here are representative
# captured data, not attack strings, and the ViewState value is redacted by the
# analyzer to its length.

_EX_DIRECTORY_LISTING: Dict[str, Any] = {
    "responses": [{
        "url": "https://files.example.com/reports/",
        "status": 200,
        "headers": {"Content-Type": "text/html"},
        "body": (
            "<html><head><title>Index of /reports</title></head><body>"
            "<h1>Index of /reports</h1>"
            "<a href=\"../\">Parent Directory</a><br>"
            "<a href=\"q1-summary.pdf\">q1-summary.pdf</a><br>"
            "<a href=\"q2-summary.pdf\">q2-summary.pdf</a><br>"
            "</body></html>")}],
}
_EX_VIEWSTATE: Dict[str, Any] = {
    "responses": [{
        "url": "https://portal.example.com/Default.aspx",
        "status": 200,
        "headers": {"Content-Type": "text/html"},
        "body": (
            "<html><body><form method=\"post\" action=\"Default.aspx\">"
            "<input type=\"hidden\" name=\"__VIEWSTATE\" "
            "value=\"/wEPDwUKLTEyMzQ1Njc4OWRkZA==\" />"
            "</form></body></html>")}],
}


# --------------------------------------------------------------------------- registry entries

def _op(name: str, title: str, summary: str,
        run: Callable[[Dict[str, Any], OpContext], Any], params: Tuple[Param, ...],
        tags: Tuple[str, ...], example: Mapping[str, Any]) -> Operation:
    return Operation(id=f"{_GROUP}.{name}", title=title, summary=summary, run=run, params=params,
                     returns="json", tags=tags, example=example)


def operations() -> List[Operation]:
    """The operations of this module, in a stable order."""
    return [
        _op("directory_listing_review",
            "Auto-generated directory-index (autoindex) page posture review",
            "Reviews offline, by body shape alone, whether a captured response body is an "
            "auto-generated directory-index (autoindex) page — the page a server renders when no index "
            "file exists and directory listing is left on: an Apache mod_autoindex 'Index of' page, an "
            "nginx autoindex <pre> listing, a Microsoft IIS '[To Parent Directory]' listing, and a "
            "bare generic listing of many relative file/dir links with a parent link and none of the "
            "usual page chrome. At most one shape is reported per response (the most specific match "
            "wins), and a 401/403/404 lowers the review priority. The URL path is not read; only the "
            "body structure decides. Nothing is fetched, resolved, probed or run and no path or listing "
            "is produced; a flagged entry is a clipped sample of your own captured entry names, "
            "credential-masked.",
            _run_directory_listing,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url (labels the "
                               "signal; its path is NOT read for detection), status (coerced to int or "
                               "null; a 401/403/404 lowers the review priority as the listing was not "
                               "actually served), headers (a mapping or [name, value] pairs, read only "
                               "to note a declared Content-Type), body (the captured response body as "
                               "text, bytes or parsed JSON; its structure alone decides the autoindex "
                               "shape). One object is also accepted."),),
            ("directory-listing", "autoindex", "apache", "nginx", "iis", "surface"),
            _EX_DIRECTORY_LISTING),
        _op("viewstate_review",
            "ASP.NET ViewState shape review",
            "Reviews offline the ASP.NET ViewState shape of a captured HTML response — which ViewState "
            "hidden <input> fields the page ships, located by name with regex only (nothing decoded or "
            "run): a __VIEWSTATE field is present (confirm server-side that ViewState MAC and "
            "encryption are enabled — this cannot be decided from the client response alone), a "
            "__VIEWSTATE present without a sibling __EVENTVALIDATION field, a __VIEWSTATE value that is "
            "unusually large (a page-weight / state-design review point), and an exposed "
            "__VIEWSTATEGENERATOR (a stable per-page fingerprint). The __VIEWSTATE value is never "
            "decoded, deserialised or shown — only its length is reported. Nothing is fetched, resolved "
            "or run and no state blob is produced; a flagged value is your own captured page, redacted.",
            _run_viewstate,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url (labels the "
                               "signal), status (coerced to int or null, carried into detail for "
                               "context only), headers (a mapping or [name, value] pairs; only "
                               "Content-Type is read, to gate the review to HTML responses), body (the "
                               "captured HTML response body as text or bytes; the __VIEWSTATE value is "
                               "measured and redacted, never decoded or shown). One object is also "
                               "accepted."),),
            ("viewstate", "asp-net", "web-forms", "hidden-field", "fingerprint", "surface"),
            _EX_VIEWSTATE),
    ]
