"""Toolkit operations for three more round-6 modules, across three groups.

One module, six thin wrappers that put more offline helpers behind the single
toolkit registry so the local API, the CLI, the web UI and the agent tools all
reach them the same way:

* ``importers.charles_import`` (group ``importers``) parses the researcher's
  own saved Charles Proxy JSON session export into redacted request drafts
  (:func:`raven.importers.charles_session.import_charles_session`). It is
  serialized exactly like the other importer operations in ``ops_importers``
  (same paging, redaction and bounding), so the output matches theirs, and like
  ``importers.mitmproxy_import`` it carries no ``sent`` key.
* ``reportkit.disclosure_timeline`` (group ``reportkit``) turns the dated events
  the researcher already recorded for one report into a neutral coordinated-
  disclosure timeline (:func:`raven.reportkit.disclosure_timeline.disclosure_timeline`).
* Four ``reqlab`` cookie-bench operations wrap
  :mod:`raven.reqlab.cookie_editor`: ``reqlab.cookie_parse_set_cookie`` and
  ``reqlab.cookie_parse`` take apart the ``Set-Cookie`` / ``Cookie`` headers the
  researcher already captured (cookie values masked for display), while
  ``reqlab.cookie_build`` and ``reqlab.cookie_build_set_cookie`` reassemble such
  a header from the parts the researcher supplies.

Contract of every operation in this module:

* It is OFFLINE and pure: Python standard library plus the ``raven`` package
  only. Nothing is sent, stored, fetched, run, compiled or broadcast. No file is
  opened; a session export, an event list and a cookie header are all data,
  never paths.
* **Signals are review priorities for a human, never verdicts.** None of these
  operations emits a signal or a verdict: the importer returns review
  candidates, the timeline is a plain record of the researcher's own dates, and
  the cookie bench only takes apart and reassembles the researcher's own
  captured headers (its hygiene lines are review priorities, never statements
  that anything is wrong). The wording stays neutral; a fact the input does not
  establish is left to be confirmed by hand.
* ``ctx.scope`` is read only, and only by the importer, which uses it to drop
  out-of-scope transactions exactly as the importer already does. It is never
  built or widened. The clock is never read.
* ``json``- and ``text``-typed parameters are re-capped here by a serialized
  size budget (the registry does not cap a ``json`` parameter), and a result
  that would not fit the result budget is refused as a whole rather than
  returned cut -- except the importer operation, which follows its group's
  convention and bounds its output in place (``output_cuts``), the same way
  ``ops_importers`` does.
* Redaction is the job of each wrapped module (and, for the importer, of the
  shared ``ops_importers`` display pass); this module does not weaken it and
  adds no raw value of its own. A ``sent`` key is set only where its group's
  existing operations set one: the two cookie BUILD operations set
  ``sent = False`` (like ``reqlab.multipart_build`` and
  ``reqlab.variables_render_request``), while the two cookie PARSE operations,
  the importer and the reportkit operation do not use a ``sent`` key. A build or
  parse operation never sends anything.
* A missing required parameter is refused with a clear ``ToolkitError``.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Mapping

from raven.importers import charles_session
from raven.reportkit import disclosure_timeline as _timeline
from raven.reqlab import cookie_editor

from . import OpContext, Operation, Param, ToolkitError, to_jsonable
from . import ops_importers as _imp

__all__ = ["operations"]

_IMPORTERS = "importers"
_REPORTKIT = "reportkit"
_REQLAB = "reqlab"

_INPUT_BUDGET = 2_000_000           # serialized characters of one json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a refused-whole result
_MAX_ITEMS = 5_000                  # events / cookie pairs accepted in one call
_COOKIE_TEXT_CAP = cookie_editor.MAX_INPUT   # characters of one cookie header text accepted

_TIMELINE_NOTE = ("A coordinated-disclosure timeline built offline from the events you supplied; "
                  "nothing was submitted, sent or stored. Every date is your own input, the clock "
                  "was not read and no date was invented.")
_COOKIE_BUILD_NOTE = ("A cookie header assembled offline from the parts you supplied and returned "
                      "as data; nothing was sent. The value is your own captured input and is kept "
                      "verbatim so it can be pasted, so read the header before sharing it.")
_COOKIE_PARSE_NOTE = ("Parsed offline from the header you supplied; nothing was sent. Cookie values "
                      "are masked for display here, while the hygiene lines are review priorities "
                      "for a human, never verdicts.")

# Keys accepted on one cookie pair object; an unknown key is refused so a typo is reported.
_PAIR_KEYS = ("name", "value")


# --------------------------------------------------------------------------- shared helpers

def _cap_serialized(value: Any, name: str) -> None:
    """Re-cap a json parameter by serialized size; the registry ignores max_chars on json."""
    size = len(json.dumps(value, ensure_ascii=False, default=str))
    if size > _INPUT_BUDGET:
        raise ToolkitError(
            f"parameter {name!r} is too large to process ({size} characters, limit "
            f"{_INPUT_BUDGET}); trim the input and try again", "too_large")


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
            "split the input and try again", "too_large")
    return plain


# --------------------------------------------------------------------------- importers.charles_import

def _run_charles_import(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Parse a Charles Proxy session export, serialized like the other importer ops."""
    args = _imp._request_args(params)         # (offset, limit, max_body_chars), validated here
    result = charles_session.import_charles_session(
        params["text"], scope=ctx.scope,
        include_responses=bool(params.get("include_responses")),
        skip_static=bool(params.get("skip_static")))
    # meta['requests'] holds one record per imported request, in order (like the HAR importer).
    return _imp._import_payload(result, args, ctx, per_request_meta="requests")


# --------------------------------------------------------------------------- reportkit.disclosure_timeline

def _events(value: Any) -> List[Any]:
    """A bounded JSON array of event objects ready for ``disclosure_timeline``."""
    _cap_serialized(value, "events")
    if not isinstance(value, list):
        raise ToolkitError("parameter 'events' must be a JSON array of event objects")
    if len(value) > _MAX_ITEMS:
        raise ToolkitError(f"parameter 'events' holds at most {_MAX_ITEMS} entries", "too_large")
    return value


def _run_disclosure_timeline(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Build a coordinated-disclosure timeline from the events the researcher supplies."""
    events = _events(params["events"])
    timeline = _timeline.disclosure_timeline(events, report=params.get("report") or "")
    out = timeline.to_dict()
    out["note"] = _TIMELINE_NOTE
    return _fit(out, "the disclosure timeline")


# --------------------------------------------------------------------------- reqlab cookie bench

def _pairs(value: Any) -> List[Dict[str, str]]:
    """A JSON array of {name, value} objects (known keys only, bounded) for ``build_cookie``."""
    _cap_serialized(value, "pairs")
    if not isinstance(value, list):
        raise ToolkitError("parameter 'pairs' must be a JSON array of {name, value} objects")
    if not value:
        raise ToolkitError("parameter 'pairs' must not be empty", "missing_parameter")
    if len(value) > _MAX_ITEMS:
        raise ToolkitError(f"parameter 'pairs' holds at most {_MAX_ITEMS} entries", "too_large")
    out: List[Dict[str, str]] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise ToolkitError(f"pairs[{index}] must be an object with 'name' and 'value'")
        unknown = sorted(str(key) for key in item if key not in _PAIR_KEYS)
        if unknown:
            raise ToolkitError(f"pairs[{index}] has unknown key(s): " + ", ".join(unknown[:5]))
        name = item.get("name")
        if name is not None and not isinstance(name, str):
            raise ToolkitError(f"pairs[{index}]: 'name' must be text")
        raw_value = item.get("value")
        if raw_value is not None and not isinstance(raw_value, str):
            raise ToolkitError(f"pairs[{index}]: 'value' must be text")
        out.append({"name": name or "", "value": raw_value or ""})
    return out


def _attributes(value: Any) -> Dict[str, Any]:
    """A JSON object of attribute name to value (or ``None`` when not given)."""
    if value is None:
        return {}
    _cap_serialized(value, "attributes")
    if not isinstance(value, Mapping):
        raise ToolkitError("parameter 'attributes' must be a JSON object of attribute names to values")
    if len(value) > _MAX_ITEMS:
        raise ToolkitError(f"parameter 'attributes' holds at most {_MAX_ITEMS} entries", "too_large")
    return dict(value)


def _run_cookie_parse_set_cookie(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Split one or more Set-Cookie lines into structured cookies (values masked)."""
    result = cookie_editor.parse_set_cookie(params["set_cookie"])
    out = result.to_dict()                    # redact=True by default: cookie values masked
    out["note"] = _COOKIE_PARSE_NOTE
    return _fit(out, "the parsed Set-Cookie headers")


def _run_cookie_parse(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Split a request Cookie header into name/value pairs (values masked)."""
    result = cookie_editor.parse_cookie(params["cookie"])
    out = result.to_dict()                    # redact=True by default: cookie values masked
    out["note"] = _COOKIE_PARSE_NOTE
    return _fit(out, "the parsed Cookie header")


def _run_cookie_build(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Rebuild a request Cookie header from name/value pairs; nothing is ever sent."""
    result = cookie_editor.build_cookie(_pairs(params["pairs"]))
    out = result.to_dict()                    # BuildResult keeps the header verbatim (deliverable)
    out["sent"] = False                       # an assembled header, returned as data, never sent
    out["note"] = _COOKIE_BUILD_NOTE
    return _fit(out, "the cookie header")


def _run_cookie_build_set_cookie(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    """Rebuild a Set-Cookie line from a name/value plus attributes; nothing is ever sent."""
    result = cookie_editor.build_set_cookie(
        params["name"], params.get("value") or "", _attributes(params.get("attributes")))
    out = result.to_dict()                    # BuildResult keeps the header verbatim (deliverable)
    out["sent"] = False                       # an assembled header, returned as data, never sent
    out["note"] = _COOKIE_BUILD_NOTE
    return _fit(out, "the Set-Cookie header")


# --------------------------------------------------------------------------- examples

_EX_CHARLES = json.dumps([
    {"method": "GET", "scheme": "https", "host": "app.example.com", "port": 443,
     "path": "/api/orders", "query": "page=1",
     "request": {"header": {"headers": [{"name": "Accept", "value": "application/json"}]}},
     "response": {"status": 200,
                  "header": {"headers": [{"name": "Content-Type", "value": "application/json"}]},
                  "body": {"text": "{\"orders\":[]}"}}},
    {"method": "POST", "scheme": "https", "host": "app.example.com", "port": 443,
     "path": "/api/orders", "query": "",
     "request": {"header": {"headers": [{"name": "Content-Type", "value": "application/json"}]},
                 "body": {"text": "{\"sku\":\"A-100\",\"quantity\":2}"}},
     "response": {"status": 201,
                  "header": {"headers": [{"name": "Content-Type", "value": "application/json"}]},
                  "body": {"text": "{\"id\":4711}"}}},
])

_EX_TIMELINE: Dict[str, Any] = {
    "report": "R-1001 IDOR in invoice download",
    "events": [
        {"date": "2026-01-05", "label": "reported", "note": "Reported to the program."},
        {"date": "2026-01-07", "label": "triaged"},
        {"date": "2026-01-09", "label": "accepted", "note": "Rated medium; an account is required."},
        {"date": "2026-01-20", "label": "fixed", "note": "An ownership check was added."},
        {"date": "2026-01-22", "label": "retested", "note": "Confirmed the fix holds."},
    ],
}

_EX_SET_COOKIE: Dict[str, Any] = {
    "set_cookie": "sid=abc123; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax",
}

_EX_COOKIE: Dict[str, Any] = {"cookie": "sid=abc123; theme=dark; lang=en"}

_EX_BUILD_COOKIE: Dict[str, Any] = {
    "pairs": [{"name": "sid", "value": "abc123"}, {"name": "theme", "value": "dark"}],
}

_EX_BUILD_SET_COOKIE: Dict[str, Any] = {
    "name": "sid", "value": "abc123",
    "attributes": {"Domain": "example.com", "Path": "/", "Secure": True, "HttpOnly": True,
                   "SameSite": "Lax"},
}


# --------------------------------------------------------------------------- catalogue

def operations() -> List[Operation]:
    """The six operations of this module, in a stable order."""
    return [
        Operation(
            id=f"{_IMPORTERS}.charles_import",
            title="Import Charles session",
            summary=("Parses the researcher's own Charles Proxy JSON session export (.chlsj / "
                     "exported JSON: a JSON array of transaction objects) offline into redacted "
                     "request drafts, listing static, duplicate and out-of-scope transactions as "
                     "skipped; credential-bearing headers are masked and nothing is replayed."),
            run=_run_charles_import,
            params=(
                _imp._text_param("Charles Proxy JSON session export (.chlsj / exported JSON): a "
                                 "JSON array of transaction objects, or a wrapper object carrying "
                                 "them under 'transactions' / 'entries' / 'data'."),
                Param("include_responses", "boolean", default=True,
                      description="Keep response headers and bodies (the status code is kept "
                                  "either way)."),
                Param("skip_static", "boolean", default=True,
                      description="Skip GET / HEAD transactions for images, fonts, stylesheets "
                                  "and media."),
                _imp._LIMIT, _imp._OFFSET, _imp._BODY_CHARS,
            ),
            returns="json",
            tags=("charles", "chlsj", "import", "requests"),
            example={"text": _EX_CHARLES},
        ),
        Operation(
            id=f"{_REPORTKIT}.disclosure_timeline",
            title="Build a coordinated-disclosure timeline",
            summary=("Turns the dated events the researcher already recorded for one report "
                     "(reported, triaged, accepted, fixed, retested, disclosed, bounty-paid ...) "
                     "into a neutral timeline offline: events in date order with elapsed days, "
                     "milestone day counts and a Markdown table. It is a record, not a verdict, "
                     "and nothing is submitted."),
            run=_run_disclosure_timeline,
            params=(
                Param("events", "json", required=True,
                      description="A JSON array of event objects, each with 'date' (ISO, e.g. "
                                  "2026-01-05), 'label' (the event name) and an optional 'note'."),
                Param("report", "string", max_chars=_timeline.MAX_REPORT_CHARS,
                      description="Optional report identifier or title for the timeline header."),
            ),
            returns="json",
            tags=("report", "disclosure", "timeline", "coordination"),
            example=_EX_TIMELINE,
        ),
        Operation(
            id=f"{_REQLAB}.cookie_parse_set_cookie",
            title="Parse Set-Cookie headers",
            summary=("Splits one or more captured Set-Cookie header lines offline into structured "
                     "cookies (name, value and ordered attributes) with neutral attribute-hygiene "
                     "review notes; cookie values are masked for display and nothing is sent."),
            run=_run_cookie_parse_set_cookie,
            params=(
                Param("set_cookie", "text", required=True, max_chars=_COOKIE_TEXT_CAP,
                      description="One or more captured Set-Cookie header lines (one per line); an "
                                  "optional 'Set-Cookie:' prefix is stripped."),
            ),
            returns="json",
            tags=("cookie", "set-cookie", "parse", "repeater"),
            example=_EX_SET_COOKIE,
        ),
        Operation(
            id=f"{_REQLAB}.cookie_parse",
            title="Parse a Cookie header",
            summary=("Splits a captured request Cookie header offline into its name/value pairs in "
                     "written order, cookie values masked for display; nothing is sent."),
            run=_run_cookie_parse,
            params=(
                Param("cookie", "text", required=True, max_chars=_COOKIE_TEXT_CAP,
                      description="A captured request Cookie header; an optional 'Cookie:' prefix "
                                  "is stripped."),
            ),
            returns="json",
            tags=("cookie", "parse", "repeater"),
            example=_EX_COOKIE,
        ),
        Operation(
            id=f"{_REQLAB}.cookie_build",
            title="Build a Cookie header",
            summary=("Rebuilds a request Cookie header offline from the name/value pairs you "
                     "supply; CR, LF and NUL are removed so the header carries no line break, the "
                     "value is kept verbatim and nothing is sent."),
            run=_run_cookie_build,
            params=(
                Param("pairs", "json", required=True,
                      description="A JSON array of {\"name\", \"value\"} objects, in order."),
            ),
            returns="json",
            tags=("cookie", "build", "repeater"),
            example=_EX_BUILD_COOKIE,
        ),
        Operation(
            id=f"{_REQLAB}.cookie_build_set_cookie",
            title="Build a Set-Cookie header",
            summary=("Rebuilds a Set-Cookie line offline from a name, a value and the attributes "
                     "you supply (Domain, Path, Secure, HttpOnly, SameSite and others); CR, LF and "
                     "NUL are removed, the value is kept verbatim and nothing is sent."),
            run=_run_cookie_build_set_cookie,
            params=(
                Param("name", "string", required=True, max_chars=cookie_editor.MAX_NAME_CHARS,
                      description="The cookie name."),
                Param("value", "text", max_chars=cookie_editor.MAX_VALUE_CHARS,
                      description="The cookie value (kept verbatim)."),
                Param("attributes", "json",
                      description="A JSON object of attribute name to value: a value of true (or "
                                  "null) writes a bare flag such as Secure, false omits the "
                                  "attribute, any other value writes name=value."),
            ),
            returns="json",
            tags=("cookie", "set-cookie", "build", "repeater"),
            example=_EX_BUILD_SET_COOKIE,
        ),
    ]
