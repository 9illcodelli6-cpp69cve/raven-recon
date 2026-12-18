"""Toolkit operations that wrap the wave-B passive vulnerability-review analyzers.

These operations put the five request-review analyzers of ``raven.analyzers``
behind the one toolkit registry, so the local API, the CLI, the web UI and the
agent tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's parameters, re-caps the parameters the registry
does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.request_smuggling_review``: framing (HTTP desync) review of one or
  more raw HTTP/1.x requests the researcher already captured
  (:func:`raven.analyzers.request_smuggling.analyze_request_smuggling`).
* ``analyzers.race_conditions_review``: TOCTOU / race-condition review map over
  captured requests (:func:`raven.analyzers.race_conditions.analyze_races`).
* ``analyzers.ssrf_surface_map``: the SSRF review surface of captured requests
  (:func:`raven.analyzers.ssrf_surface.analyze_ssrf_surface`).
* ``analyzers.deserialization_markers``: a detection-only catalogue of
  serialized-object markers in captured data
  (:func:`raven.analyzers.deserialization_sinks.analyze_deserialization_sinks`).
* ``analyzers.auth_token_review``: authentication / reset / verification /
  session token-hygiene review
  (:func:`raven.analyzers.auth_tokens.analyze_auth_tokens`).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast. Each operation reads data the
  researcher ALREADY captured, against an authorised, in-scope target, inside a
  program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own.
* The clock is never read. None of these analyzers takes a timestamp, so no
  operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. None of the wrapped analyzers takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. Each such parameter is re-capped here by a serialized
  size budget (``_INPUT_BUDGET``) and an item-count budget (``_MAX_ITEMS``), in
  the same style as ``ops_hunt_poc`` / ``ops_hunt_report``. A raw-request text
  parameter is capped by its own ``max_chars``. A result that would not fit
  ``_RESULT_BUDGET`` is refused as a whole, so a set of signals is never
  returned cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own; every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    auth_tokens,
    deserialization_sinks,
    race_conditions,
    request_smuggling,
    ssrf_surface,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of one json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captures / observations accepted in one call
_RAW_CHARS = 2_000_000             # characters of one raw request passed as text

# Allowed object keys per analyzer input dataclass (unknown keys are refused so a
# typo is reported rather than silently dropped).
_RACE_KEYS = ("method", "path", "headers", "body", "content_type", "count")
_SSRF_KEYS = ("url", "method", "headers", "body", "content_type")
_DESER_KEYS = ("cookies", "params", "headers", "body", "url", "label")
_AUTH_KEYS = ("url", "method", "request_headers", "request_body",
              "response_headers", "response_body", "status")

_RS_NOTE = ("Framing (HTTP desync) review of raw requests you captured; nothing was sent, "
            "crafted or mutated. Each signal is a place to confirm by hand whether the front "
            "and back ends parse the framing differently, not a confirmed desync.")
_RACE_NOTE = ("TOCTOU / race-condition review map over the captured requests; nothing was sent "
              "or submitted. Replay a flagged request by hand, in parallel, from your own "
              "authorised test account before treating a signal as a finding.")
_SSRF_NOTE = ("SSRF review surface of the captured requests; nothing was resolved, fetched or "
              "sent, and no payload or internal URL to try was produced. A flagged value is your "
              "own captured input, redacted, not a crafted attack string.")
_DESER_NOTE = ("Detection-only catalogue of serialized-object markers in the captured data; "
               "nothing was decoded, deserialized or run. A matching shape is a place to read the "
               "server code by hand, not proof that anything is deserialized.")
_AUTH_NOTE = ("Authentication / reset / verification / session token-hygiene review of captured "
              "request/response data; nothing was sent, and every token value is redacted. Confirm "
              "single use, expiry and validation against the server by hand.")


# --------------------------------------------------------------------------- shared helpers

def _cap_serialized(value: Any, name: str) -> None:
    """Re-cap a json parameter by serialized size; the registry ignores max_chars on json."""
    size = len(json.dumps(value, ensure_ascii=False, default=str))
    if size > _INPUT_BUDGET:
        raise ToolkitError(
            f"parameter {name!r} is too large to process ({size} characters, limit "
            f"{_INPUT_BUDGET}); trim the captured data and try again", "too_large")


def _objects(value: Any, name: str, allowed: Tuple[str, ...],
             required_keys: Tuple[str, ...] = ()) -> List[Dict[str, Any]]:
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
        missing = [key for key in required_keys if item.get(key) in (None, "")]
        if missing:
            raise ToolkitError(
                f"{name}[{index}] is missing required key(s): " + ", ".join(missing),
                "missing_parameter")
        out.append(dict(item))
    return out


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

def _run_request_smuggling(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    requests = params.get("requests")
    single = params.get("request")
    if requests is not None:
        _cap_serialized(requests, "requests")
        if not isinstance(requests, list):
            raise ToolkitError("parameter 'requests' must be a JSON array of raw request strings")
        if not requests:
            raise ToolkitError("parameter 'requests' must not be empty", "missing_parameter")
        if len(requests) > _MAX_ITEMS:
            raise ToolkitError(
                f"parameter 'requests' holds at most {_MAX_ITEMS} entries", "too_large")
        raw: Any = []
        for index, item in enumerate(requests):
            if not isinstance(item, str):
                raise ToolkitError(
                    f"requests[{index}] must be a string (a raw HTTP/1.x request)")
            raw.append(item)
    elif isinstance(single, str) and single != "":
        raw = single
    else:
        raise ToolkitError(
            "provide 'request' (a raw HTTP/1.x request) or 'requests' (a JSON array of them)",
            "missing_parameter")
    signals = request_smuggling.analyze_request_smuggling(raw)
    return _result(request_smuggling.ANALYZER, signals, _RS_NOTE)


def _run_race_conditions(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["captures"], "captures", _RACE_KEYS,
                       required_keys=("method", "path"))
    captures = [
        race_conditions.CapturedRequest(
            method=obj["method"], path=obj["path"], headers=obj.get("headers"),
            body=obj.get("body"), content_type=obj.get("content_type"),
            count=obj["count"] if isinstance(obj.get("count"), int) else 1)
        for obj in objects
    ]
    signals = race_conditions.analyze_races(captures)
    return _result(race_conditions.ANALYZER, signals, _RACE_NOTE)


def _run_ssrf_surface(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _SSRF_KEYS)
    requests = [
        ssrf_surface.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = ssrf_surface.analyze_ssrf_surface(requests)
    return _result(ssrf_surface.ANALYZER, signals, _SSRF_NOTE)


def _run_deserialization(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["captures"], "captures", _DESER_KEYS)
    captures = [
        deserialization_sinks.Capture(
            cookies=obj.get("cookies"), params=obj.get("params"),
            headers=obj.get("headers"), body=obj.get("body"),
            url=obj.get("url"), label=obj.get("label") or "")
        for obj in objects
    ]
    signals = deserialization_sinks.analyze_deserialization_sinks(captures)
    return _result(deserialization_sinks.ANALYZER, signals, _DESER_NOTE)


def _run_auth_tokens(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["observations"], "observations", _AUTH_KEYS,
                       required_keys=("url",))
    observations = [
        auth_tokens.TokenObservation(
            url=obj["url"], method=obj.get("method") or "GET",
            request_headers=obj.get("request_headers"), request_body=obj.get("request_body"),
            response_headers=obj.get("response_headers"), response_body=obj.get("response_body"),
            status=obj.get("status") if isinstance(obj.get("status"), int) else None)
        for obj in objects
    ]
    signals = auth_tokens.analyze_auth_tokens(observations)
    return _result(auth_tokens.ANALYZER, signals, _AUTH_NOTE)


# --------------------------------------------------------------------------- examples

_EX_REQUEST = "GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"
_EX_RACE: Dict[str, Any] = {
    "captures": [{"method": "POST", "path": "/api/wallet/withdraw", "body": {"amount": 5}}],
}
_EX_SSRF: Dict[str, Any] = {
    "requests": [{"url": "https://app.example.com/fetch?url=https://cdn.partner.io/a.png"}],
}
# A Base64 Java object-stream prefix, assembled from pieces (not a full serialized blob).
_EX_DESER: Dict[str, Any] = {
    "captures": [{"cookies": {"SESS": "rO0" + "ABXNy" + "ABBleGFtcGxl"}}],
}
_EX_AUTH: Dict[str, Any] = {
    "observations": [
        {"url": "https://site.test/app?sid=" + "KRUGS4ZANFZSA5DINFZSA3TPON2A" + "WXYZ234567"}],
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
        _op("request_smuggling_review", "Request-smuggling framing review",
            "Reviews offline the HTTP/1.x framing of one or more raw requests you captured and "
            "flags desync (request-smuggling) priorities: conflicting Content-Length and "
            "Transfer-Encoding, obfuscated headers, ambiguous chunked framing and more. Nothing "
            "is sent, crafted or mutated; each signal is a place to confirm by hand.",
            _run_request_smuggling,
            (Param("request", "text", max_chars=_RAW_CHARS,
                   description="One raw HTTP/1.x request you captured, as text. Give this or "
                               "'requests'."),
             Param("requests", "json",
                   description="A JSON array of raw request strings for a batch review; if given, "
                               "it is used instead of 'request'.")),
            ("smuggling", "desync", "framing", "http"),
            {"request": _EX_REQUEST}),
        _op("race_conditions_review", "Race-condition (TOCTOU) review map",
            "Maps offline the TOCTOU / race-condition review priorities of captured requests: "
            "state-changing endpoints with no visible idempotency key or sequencing hint, "
            "single-use-looking operations and repeated submissions. Nothing is sent or submitted.",
            _run_race_conditions,
            (Param("captures", "json", required=True,
                   description="A JSON array of captured requests: objects with method, path (or "
                               "URL), and optionally headers, body, content_type, count. 'method' "
                               "and 'path' are required per object."),),
            ("race", "toctou", "idempotency", "concurrency"),
            _EX_RACE),
        _op("ssrf_surface_map", "SSRF review-surface map",
            "Maps offline the server-side-request-forgery review surface of captured requests: "
            "parameters, body fields and headers whose name or value looks like a URL, host or "
            "internal/metadata target. Nothing is resolved, fetched or sent, and no payload is "
            "produced; a flagged value is your own captured input, redacted.",
            _run_ssrf_surface,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with url and optionally "
                               "method, headers, body, content_type."),),
            ("ssrf", "surface", "url", "metadata"),
            _EX_SSRF),
        _op("deserialization_markers", "Deserialization-marker catalogue",
            "Catalogues offline the serialized-object markers in captured data (cookies, "
            "parameters, headers and bodies): Java, PHP, Python pickle, .NET, Ruby Marshal and "
            "Node/JS shapes, by string and byte pattern only. Nothing is decoded, deserialized or "
            "run; a matching shape is a place to read the server code by hand.",
            _run_deserialization,
            (Param("captures", "json", required=True,
                   description="A JSON array of captures: objects with any of cookies, params, "
                               "headers (name->value mappings or [name, value] pairs), body (text "
                               "or parsed JSON), url, label."),),
            ("deserialization", "markers", "serialization", "sink"),
            _EX_DESER),
        _op("auth_token_review", "Auth-token hygiene review",
            "Reviews offline the hygiene of authentication, password-reset, verification and "
            "session tokens visible in captured request/response data: tokens carried in a URL, a "
            "session id in a URL, short or low-entropy reset tokens (heuristic), token reuse and a "
            "missing expiry indicator. Nothing is sent and every token value is redacted.",
            _run_auth_tokens,
            (Param("observations", "json", required=True,
                   description="A JSON array of captured request/response observations: objects "
                               "with url and optionally method, request_headers, request_body, "
                               "response_headers, response_body, status. 'url' is required per "
                               "object."),),
            ("auth", "tokens", "session", "hygiene"),
            _EX_AUTH),
    ]
