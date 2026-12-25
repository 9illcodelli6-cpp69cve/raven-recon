"""Toolkit operations that wrap the round-7 web / trust review analyzers.

These operations put the seven round-7 review analyzers of ``raven.analyzers``
behind the one toolkit registry, so the local API, the CLI, the web UI and the
agent tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.clickjacking_review``: the framing / clickjacking posture of
  captured responses
  (:func:`raven.analyzers.clickjacking.analyze_clickjacking`).
* ``analyzers.http_methods_review``: the HTTP-method / verb-tampering review
  surface of captured responses
  (:func:`raven.analyzers.http_methods.analyze_http_methods`).
* ``analyzers.graphql_security_review``: the security posture of captured
  GraphQL traffic
  (:func:`raven.analyzers.graphql_security.analyze_graphql_security`).
* ``analyzers.cache_poisoning_review``: the web-cache-poisoning review surface
  of captured request/response pairs
  (:func:`raven.analyzers.cache_poisoning.analyze_cache_poisoning`).
* ``analyzers.unicode_normalization_review``: the Unicode-spoofing /
  normalization review surface of captured requests
  (:func:`raven.analyzers.unicode_normalization.analyze_unicode_normalization`).
* ``analyzers.csv_injection_review``: the CSV / formula-injection review surface
  of captured requests
  (:func:`raven.analyzers.csv_injection.analyze_csv_injection`).
* ``analyzers.referrer_leak_review``: the Referer/referrer-leakage review
  surface of captured responses
  (:func:`raven.analyzers.referrer_leak.analyze_referrer_leak`).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, and no page is framed, no
  method is sent, no GraphQL query is executed, no cache is probed, no host is
  resolved and no spreadsheet is opened. Each operation reads data the
  researcher ALREADY captured, against an authorised, in-scope target, inside a
  program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no framing, method, query, header, identifier, formula or link
  payload — a value shown is the researcher's own captured input, redacted.
* The clock is never read. None of these analyzers takes a timestamp, so no
  operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. None of the wrapped analyzers takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``responses`` or, for the
  request-side maps, ``requests``) is re-capped here by a serialized size budget
  (``_INPUT_BUDGET``) and an item-count budget (``_MAX_ITEMS``), in the same
  style as ``ops_hunt_vulns`` / ``ops_hunt_inject``. A result that would not fit
  ``_RESULT_BUDGET`` is refused as a whole, so a set of signals is never
  returned cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own; every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass with a per-module field set (six a
``CapturedResponse``, two a ``CapturedRequest``), so each wrapper builds that
module's dataclass from the object keys it allows and refuses an unknown key,
exactly as ``ops_hunt_vulns`` / ``ops_hunt_inject`` do, so a typo is reported
rather than silently dropped. A captured ``status`` is coerced to an int or
``None`` the same way ``ops_hunt_vulns`` coerces it.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    cache_poisoning,
    clickjacking,
    csv_injection,
    graphql_security,
    http_methods,
    referrer_leak,
    unicode_normalization,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured responses / requests accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped).
_CLICKJACKING_KEYS = ("url", "status", "headers")
_HTTP_METHODS_KEYS = ("url", "status", "method", "headers")
_GRAPHQL_KEYS = ("url", "method", "request_body", "response_body", "headers", "content_type")
_CACHE_KEYS = ("url", "method", "headers", "response_headers", "body")
_UNICODE_KEYS = ("url", "method", "headers", "body", "content_type")
_CSV_KEYS = ("url", "method", "headers", "body", "content_type")
_REFERRER_KEYS = ("url", "status", "headers", "body")

_CLICKJACKING_NOTE = (
    "Framing / clickjacking posture review of the responses you captured; nothing was framed, "
    "fetched or sent, and no framing payload was produced. Each signal reads the framing controls "
    "a captured response already carries (X-Frame-Options, CSP frame-ancestors); whether a page "
    "can actually be framed is left to be confirmed by hand.")
_HTTP_METHODS_NOTE = (
    "HTTP-method / verb-tampering review surface of the captured responses; no request of any "
    "method was sent, and no method, header or value to try was produced. A flagged method is one "
    "the capture already advertised or observed; what a verb did on the server is to be confirmed.")
_GRAPHQL_NOTE = (
    "Security-posture review of the GraphQL traffic you captured; nothing was queried, executed or "
    "crafted, and JSON was parsed only to recognise a shape. A flagged operation or response is "
    "your own captured data, redacted; whether a posture is a weakness in context is to be "
    "confirmed by hand.")
_CACHE_NOTE = (
    "Web-cache-poisoning review surface of the captured request/response pairs; nothing was fetched "
    "or sent, no cache was probed and no header value to try was produced. Reflection is a match of "
    "your own captured request-header value inside your own captured response; whether a shared "
    "cache keys on that header is to be confirmed by hand.")
_UNICODE_NOTE = (
    "Unicode-spoofing / normalization review surface of the captured requests; no host was resolved "
    "and no punycode was decoded, and no spoofed identifier was produced. A flagged token is your "
    "own captured input, with invisible or combining characters rendered as U+XXXX; whether it "
    "collides with or impersonates another identifier is to be confirmed by hand.")
_CSV_NOTE = (
    "CSV / formula-injection review surface of the captured requests; nothing was exported, opened "
    "or run, and no formula or DDE string to try was produced. A flagged value is your own captured "
    "input, judged by its leading-character shape only; whether the application writes it into an "
    "export unneutralised is to be confirmed by hand.")
_REFERRER_NOTE = (
    "Referer/referrer-leakage review of the captured responses; nothing was fetched, resolved or "
    "sent, and no link or URL to try was produced. A flagged policy, parameter or link is your own "
    "captured input, redacted; whether the browser actually leaks a sensitive URL cross-origin is "
    "to be confirmed by hand.")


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


def _status(obj: Mapping) -> Any:
    """Coerce a captured status to an int, or None, exactly as ops_hunt_vulns does."""
    value = obj.get("status")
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

def _run_clickjacking(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _CLICKJACKING_KEYS)
    responses = [
        clickjacking.CapturedResponse(
            url=obj.get("url") or "", status=_status(obj), headers=obj.get("headers"))
        for obj in objects
    ]
    signals = clickjacking.analyze_clickjacking(responses)
    return _result(clickjacking.ANALYZER, signals, _CLICKJACKING_NOTE)


def _run_http_methods(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _HTTP_METHODS_KEYS)
    responses = [
        http_methods.CapturedResponse(
            url=obj.get("url"), status=_status(obj),
            method=obj.get("method") or "GET", headers=obj.get("headers"))
        for obj in objects
    ]
    signals = http_methods.analyze_http_methods(responses)
    return _result(http_methods.ANALYZER, signals, _HTTP_METHODS_NOTE)


def _run_graphql_security(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _GRAPHQL_KEYS)
    responses = [
        graphql_security.CapturedResponse(
            url=obj.get("url"), method=obj.get("method") or "GET",
            request_body=obj.get("request_body"), response_body=obj.get("response_body"),
            headers=obj.get("headers"), content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = graphql_security.analyze_graphql_security(responses)
    return _result(graphql_security.ANALYZER, signals, _GRAPHQL_NOTE)


def _run_cache_poisoning(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _CACHE_KEYS)
    responses = [
        cache_poisoning.CapturedResponse(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), response_headers=obj.get("response_headers"),
            body=obj.get("body"))
        for obj in objects
    ]
    signals = cache_poisoning.analyze_cache_poisoning(responses)
    return _result(cache_poisoning.ANALYZER, signals, _CACHE_NOTE)


def _run_unicode_normalization(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _UNICODE_KEYS)
    requests = [
        unicode_normalization.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = unicode_normalization.analyze_unicode_normalization(requests)
    return _result(unicode_normalization.ANALYZER, signals, _UNICODE_NOTE)


def _run_csv_injection(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _CSV_KEYS)
    requests = [
        csv_injection.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = csv_injection.analyze_csv_injection(requests)
    return _result(csv_injection.ANALYZER, signals, _CSV_NOTE)


def _run_referrer_leak(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _REFERRER_KEYS)
    responses = [
        referrer_leak.CapturedResponse(
            url=obj.get("url"), status=_status(obj),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = referrer_leak.analyze_referrer_leak(responses)
    return _result(referrer_leak.ANALYZER, signals, _REFERRER_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (a plain URL, a recorded status,
# ordinary response/request headers, a plain body), never a crafted payload.

_EX_CLICKJACKING: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/dashboard", "status": 200,
        "headers": {"Content-Type": "text/html; charset=utf-8"}}],
}
_EX_HTTP_METHODS: Dict[str, Any] = {
    "responses": [{
        "url": "https://api.example.com/items/42", "status": 200, "method": "GET",
        "headers": {"Allow": "GET, HEAD, OPTIONS, PUT, DELETE"}}],
}
_EX_GRAPHQL: Dict[str, Any] = {
    "responses": [{
        "url": "https://api.example.com/graphql", "method": "POST",
        "content_type": "application/json",
        "request_body": "[{\"query\":\"query { viewer { name } }\"},"
                        "{\"query\":\"query { config { version } }\"}]"}],
}
_EX_CACHE: Dict[str, Any] = {
    "responses": [{
        "url": "https://cdn.example.com/app.css", "method": "GET",
        "response_headers": {"Cache-Control": "public, max-age=3600",
                             "X-Cache": "HIT", "Content-Type": "text/css"}}],
}
_EX_UNICODE: Dict[str, Any] = {
    "requests": [{"url": "https://xn--n3h.example.com/", "method": "GET"}],
}
_EX_CSV: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/report?format=csv&name=Jordan+Lee", "method": "GET"}],
}
_EX_REFERRER: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/account", "status": 200,
        "headers": {"Referrer-Policy": "unsafe-url", "Content-Type": "text/html"}}],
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
        _op("clickjacking_review", "Framing / clickjacking posture review",
            "Reviews offline the framing posture of captured responses: whether X-Frame-Options or "
            "CSP frame-ancestors is present, an X-Frame-Options value current browsers ignore, a "
            "frame-ancestors source that allows a broad set of origins, and a disagreement between "
            "the two controls. Nothing is framed, fetched or sent; each signal is a place to confirm "
            "by hand whether the page can actually be framed.",
            _run_clickjacking,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url, status, "
                               "headers. One object (not wrapped in a list) is also accepted."),),
            ("clickjacking", "framing", "x-frame-options", "csp"),
            _EX_CLICKJACKING),
        _op("http_methods_review", "HTTP-method / verb-tampering review surface",
            "Maps offline the HTTP-method review surface of captured responses: an Allow or "
            "Access-Control-Allow-Methods header advertising a state-changing or legacy method, "
            "TRACE/TRACK (cross-site tracing), a method-override header in the capture, an unusually "
            "broad advertised method set, and an observed state-changing method that returned a "
            "non-error status. No request of any method is sent; what a verb did is to be confirmed.",
            _run_http_methods,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url, status, "
                               "method (the request method that produced the response), headers. One "
                               "object is also accepted."),),
            ("http-methods", "verb-tampering", "trace", "surface"),
            _EX_HTTP_METHODS),
        _op("graphql_security_review", "GraphQL security-posture review",
            "Reviews offline the security posture of captured GraphQL traffic: an introspection "
            "result in a captured response, a 'Did you mean' field-suggestion hint (schema leakage), "
            "a JSON-array batched request, a mutation sent over GET, and high query complexity "
            "(selection depth, width or repeated aliases). Nothing is queried or executed; JSON is "
            "parsed only to recognise a shape, and no query or payload is crafted.",
            _run_graphql_security,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured GraphQL request/response pairs: objects with "
                               "any of url, method, request_body, response_body (raw text or parsed "
                               "JSON), headers, content_type. One object is also accepted."),),
            ("graphql", "introspection", "batching", "posture"),
            _EX_GRAPHQL),
        _op("cache_poisoning_review", "Web-cache-poisoning review surface",
            "Maps offline the web-cache-poisoning review surface of captured request/response pairs: "
            "a likely-unkeyed request header (X-Forwarded-Host and the like) reflected into a "
            "response that looks cacheable, a cacheable response that also sets a cookie, a reflected "
            "request header with no matching Vary, and shared-cache hint headers. Nothing is fetched "
            "or sent and no value to try is produced; reflection is a match of your own capture.",
            _run_cache_poisoning,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured pairs: objects with any of url, method, "
                               "headers (the request headers sent), response_headers, body (the "
                               "response body). One object is also accepted."),),
            ("cache-poisoning", "unkeyed", "vary", "surface"),
            _EX_CACHE),
        _op("unicode_normalization_review", "Unicode-spoofing / normalization review surface",
            "Maps offline the Unicode confusable / normalization review surface of captured requests: "
            "identifiers (hosts, usernames, path segments, field names and values) that mix scripts, "
            "impersonate ASCII letters, use xn-- punycode, change under NFKC/casefold, or hide "
            "combining, zero-width or bidi characters. No host is resolved and no punycode is decoded; "
            "a flagged token is your own captured input, invisible characters shown as U+XXXX.",
            _run_unicode_normalization,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url, method, "
                               "headers, body (text or parsed JSON), content_type. One object is also "
                               "accepted."),),
            ("unicode", "homoglyph", "idn", "surface"),
            _EX_UNICODE),
        _op("csv_injection_review", "CSV / formula-injection review surface",
            "Maps offline the CSV / spreadsheet-formula-injection review surface of captured requests: "
            "a captured value whose leading character is a formula trigger (=, +, -, @), those whose "
            "leading character is followed by a command / DDE token shape, and a request whose content "
            "type or endpoint indicates a CSV / spreadsheet export. Nothing is exported, opened or run; "
            "only the leading-character shape is read, and no formula or DDE string to try is produced.",
            _run_csv_injection,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url, method, "
                               "headers, body (text or parsed JSON), content_type. One object is also "
                               "accepted."),),
            ("csv-injection", "formula", "dde", "surface"),
            _EX_CSV),
        _op("referrer_leak_review", "Referer/referrer-leakage review surface",
            "Maps offline the Referer-leakage review surface of captured responses: a missing or weak "
            "Referrer-Policy that lets the full URL or origin travel cross-site, token/session/reset-"
            "style query parameters in the response URL or a linked URL, and cross-origin links that "
            "would receive a Referer carrying the current URL. Nothing is fetched, resolved or sent; "
            "a flagged value is your own captured input, redacted, with secret query values masked.",
            _run_referrer_leak,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url, status, "
                               "headers, body (the response body). One object is also accepted."),),
            ("referrer-policy", "referer", "leakage", "surface"),
            _EX_REFERRER),
    ]
