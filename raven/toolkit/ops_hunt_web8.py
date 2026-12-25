"""Toolkit operations that wrap three round-15 review analyzers.

These operations put three round-15 review analyzers of ``raven.analyzers``
behind the one toolkit registry, so the local API, the CLI, the web UI and the
agent tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.cross_origin_isolation_review``: the cross-origin isolation header
  posture review (COOP / COEP / CORP) of captured https HTML responses
  (:func:`raven.analyzers.cross_origin_isolation.analyze_cross_origin_isolation`).
* ``analyzers.reporting_endpoints_review``: the browser reporting-configuration
  review (``Report-To`` / ``Reporting-Endpoints`` / ``NEL`` / CSP report
  directives) of captured responses
  (:func:`raven.analyzers.reporting_endpoints.analyze_reporting_endpoints`).
* ``analyzers.etag_tracking_review``: the ETag-based tracking ("ETag
  supercookie") posture review of captured responses
  (:func:`raven.analyzers.etag_tracking.analyze_etag_tracking`). The captured
  ETag value is redacted by the wrapped analyzer; only its length and a coarse
  shape note are reported.

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, no response is probed, no
  header is requested over the network and no report is emitted. Each operation
  reads data the researcher ALREADY captured, against an authorised, in-scope
  target, inside a program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no header, directive, collector, endpoint, ETag or off-site URL
  — a value shown is the researcher's own captured input, redacted.
* The clock is never read. None of these analyzers reads the system clock, so no
  operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. None of the wrapped analyzers takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``responses``) is
  re-capped here by a serialized size budget (``_INPUT_BUDGET``) and an
  item-count budget (``_MAX_ITEMS``), in the same style as ``ops_hunt_web7`` /
  ``ops_hunt_web6``. A result that would not fit ``_RESULT_BUDGET`` is refused as
  a whole, so a set of signals is never returned cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings — the ETag value is redacted to its length and a
  shape note). This module does not weaken it and adds no raw value of its own;
  every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass; here all three share the response
shape ``CapturedResponse(url, status, headers, body)``, so each wrapper builds
that dataclass from the object keys it allows and refuses an unknown key,
exactly as ``ops_hunt_web7`` / ``ops_hunt_web6`` do, so a typo is reported rather
than silently dropped. A captured ``status`` is coerced to an int or ``None``
the same way ``ops_hunt_web7`` coerces it.

Signals are review priorities, never verdicts.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    cross_origin_isolation,
    etag_tracking,
    reporting_endpoints,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured responses accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped). All three round-15 analyzers
# take the same CapturedResponse(url, status, headers, body) shape.
_CROSS_ORIGIN_ISOLATION_KEYS = ("url", "status", "headers", "body")
_REPORTING_ENDPOINTS_KEYS = ("url", "status", "headers", "body")
_ETAG_TRACKING_KEYS = ("url", "status", "headers", "body")

_CROSS_ORIGIN_ISOLATION_NOTE = (
    "Cross-origin isolation header posture review (COOP / COEP / CORP) of the captured responses; "
    "nothing was fetched, sent, resolved or run, and no header or directive to try was produced. Only "
    "an https HTML document is in scope; any other response yields no signal. A flagged value is your "
    "own captured Cross-Origin-Opener-Policy / Embedder-Policy / Resource-Policy header, clipped and "
    "credential-redacted; whether the live isolation posture is weak is to be confirmed by hand.")
_REPORTING_ENDPOINTS_NOTE = (
    "Browser reporting-configuration review (Report-To / Reporting-Endpoints / NEL / CSP report "
    "directives) of the captured responses; nothing was fetched, sent, resolved or run, and no "
    "collector endpoint or report to try was produced. A flagged collector is your own captured "
    "header, clipped with userinfo and token-shaped query values redacted; whether a report is "
    "actually emitted and whether an off-origin collector is third-party is to be confirmed by hand.")
_ETAG_TRACKING_NOTE = (
    "ETag-based tracking ('ETag supercookie') posture review of the captured responses; nothing was "
    "fetched, sent, resolved or run, and no tag or identifier to try was produced. The ETag value "
    "itself is redacted — only its length and a coarse shape note are reported — and whether a long "
    "opaque ETag is a per-user tracking value or a legitimate content hash is to be confirmed by hand.")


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
    """Coerce a captured status to an int, or None, exactly as ops_hunt_web7 does."""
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

def _run_cross_origin_isolation(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _CROSS_ORIGIN_ISOLATION_KEYS)
    responses = [
        cross_origin_isolation.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = cross_origin_isolation.analyze_cross_origin_isolation(responses)
    return _result(cross_origin_isolation.ANALYZER, signals, _CROSS_ORIGIN_ISOLATION_NOTE)


def _run_reporting_endpoints(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _REPORTING_ENDPOINTS_KEYS)
    responses = [
        reporting_endpoints.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = reporting_endpoints.analyze_reporting_endpoints(responses)
    return _result(reporting_endpoints.ANALYZER, signals, _REPORTING_ENDPOINTS_NOTE)


def _run_etag_tracking(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _ETAG_TRACKING_KEYS)
    responses = [
        etag_tracking.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = etag_tracking.analyze_etag_tracking(responses)
    return _result(etag_tracking.ANALYZER, signals, _ETAG_TRACKING_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (an https HTML page that serves
# none of the cross-origin isolation headers; a response whose Reporting-Endpoints
# collector sits on another host; a response with a long opaque ETag alongside
# Cache-Control: no-store). No crafted payload, header, directive, collector,
# endpoint or ETag is invented — an off-origin collector host or an opaque ETag
# here is representative captured data, not an attack string, and the ETag value
# is redacted by the analyzer to its length and shape.

_EX_CROSS_ORIGIN_ISOLATION: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html"}}],
}
_EX_REPORTING_ENDPOINTS: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {
            "Content-Type": "text/html",
            "Reporting-Endpoints": "default=\"https://reports.example.net/collect\""}}],
}
_EX_ETAG_TRACKING: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/account",
        "status": 200,
        "headers": {
            "ETag": "\"a1b2c3d4e5f60718293a4b5c6d7e8f90\"",
            "Cache-Control": "no-store"}}],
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
        _op("cross_origin_isolation_review",
            "Cross-origin isolation (COOP/COEP/CORP) posture review",
            "Reviews offline the cross-origin isolation header posture of captured https HTML "
            "responses: a document with no Cross-Origin-Opener-Policy (or unsafe-none) so window "
            "isolation is not enforced, no Cross-Origin-Embedder-Policy (or unsafe-none), a "
            "Cross-Origin-Resource-Policy that is absent or cross-origin, a COOP/COEP pair that is set "
            "with isolation intent but does not grant crossOriginIsolated, and a header in this family "
            "carrying an unrecognised value. Only an https HTML document is in scope; any other "
            "response yields no signal. Nothing is fetched, sent or resolved and no header or directive "
            "is produced; a flagged value is your own captured header, clipped and credential-redacted.",
            _run_cross_origin_isolation,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url (its scheme "
                               "must be https and, with the Content-Type or a body sniff, decides "
                               "whether the response is an HTML document in scope, and labels the "
                               "signal), status (coerced to int or null, context only), headers (a "
                               "mapping or [name, value] pairs, read for the Cross-Origin-Opener-Policy, "
                               "Cross-Origin-Embedder-Policy, Cross-Origin-Resource-Policy and "
                               "Content-Type headers), body (used only to help decide whether the "
                               "response is an HTML document). One object is also accepted."),),
            ("cross-origin-isolation", "coop", "coep", "corp", "headers", "surface"),
            _EX_CROSS_ORIGIN_ISOLATION),
        _op("reporting_endpoints_review",
            "Browser reporting-configuration (Report-To / Reporting-Endpoints / NEL / CSP) review",
            "Reviews offline where a captured response tells the browser to SEND error / CSP / network "
            "reports — the Report-To and Reporting-Endpoints headers, the NEL (Network Error Logging) "
            "policy, and the report-uri / report-to directives inside a Content-Security-Policy header: "
            "a collector endpoint on a different (third-party) host than the response url so reports "
            "travel off-origin, a collector over plain http so reports go in cleartext, a NEL policy "
            "with a positive success_fraction so normal successful traffic is reported, and a "
            "Report-To / Reporting-Endpoints / NEL value that cannot be parsed. Nothing is fetched, "
            "resolved or emitted and no collector endpoint is produced; a flagged collector is your own "
            "captured header, clipped with userinfo and token-shaped query values redacted.",
            _run_reporting_endpoints,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url (supplies "
                               "the response host each collector endpoint is compared against for "
                               "off-origin, resolves a relative collector, and labels the signal), "
                               "status (coerced to int or null, context only), headers (a mapping or "
                               "[name, value] pairs, read for the Report-To, Reporting-Endpoints, NEL "
                               "and Content-Security-Policy headers), body (accepted but unused by this "
                               "header review). One object is also accepted."),),
            ("reporting-endpoints", "report-to", "nel", "data-egress", "headers", "surface"),
            _EX_REPORTING_ENDPOINTS),
        _op("etag_tracking_review",
            "ETag-based tracking ('ETag supercookie') posture review",
            "Reviews offline the privacy posture of the ETag response-validator header on captured "
            "responses: an ETag whose value looks like a long, high-diversity opaque token rather than "
            "a short content hash (a per-user tracking-value review hint), an ETag present together "
            "with Cache-Control no-store or private (a client-side identifier kept even though the body "
            "is marked non-cacheable — the supercookie pattern), the SAME ETag value seen across "
            "DIFFERENT url paths in the captured set (a stable cross-resource identifier), and a "
            "weak-validator ETag (W/\"...\"). Nothing is fetched, resolved or run and no tag or "
            "identifier is produced; the ETag value is redacted and only its length and a coarse shape "
            "note are reported.",
            _run_etag_tracking,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url (its path "
                               "is used to spot the same ETag across different paths, and labels the "
                               "signal), status (coerced to int or null, context only), headers (a "
                               "mapping or [name, value] pairs, read for the ETag and Cache-Control "
                               "headers), body (accepted but unused by this header review). One object "
                               "is also accepted."),),
            ("etag", "tracking", "supercookie", "privacy", "headers", "surface"),
            _EX_ETAG_TRACKING),
    ]
