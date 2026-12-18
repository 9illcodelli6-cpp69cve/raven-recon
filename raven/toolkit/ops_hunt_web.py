"""Toolkit operations that wrap the round-5 web request-review analyzers.

These operations put the five round-5 request-review analyzers of
``raven.analyzers`` behind the one toolkit registry, so the local API, the CLI,
the web UI and the agent tools all reach them the same way. Every operation
belongs to the group ``analyzers`` and is a thin wrapper: it builds the
analyzer's own input dataclass from the operation's one json-array parameter,
re-caps the parameter the registry does not cap, calls the real analyzer and
returns plain data.

Group ``analyzers``:

* ``analyzers.path_traversal_review``: the path-traversal / local-file-inclusion
  review surface of captured requests
  (:func:`raven.analyzers.path_traversal.analyze_path_traversal`).
* ``analyzers.xxe_surface_review``: the XML-external-entity review surface of
  captured request/response pairs
  (:func:`raven.analyzers.xxe_surface.analyze_xxe_surface`).
* ``analyzers.csrf_review``: the CSRF-defence review map over captured
  state-changing requests
  (:func:`raven.analyzers.csrf_review.analyze_csrf_review`).
* ``analyzers.host_header_review``: the host-header / routing-trust review map
  over captured request/response pairs
  (:func:`raven.analyzers.host_header.analyze_host_header`).
* ``analyzers.nosql_surface_review``: the NoSQL-operator review surface of
  captured requests
  (:func:`raven.analyzers.nosql_surface.analyze_nosql_surface`).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, and no XML is parsed. Each
  operation reads data the researcher ALREADY captured, against an authorised,
  in-scope target, inside a program's rules.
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
  ``max_chars`` on them. The one json parameter (``requests``) is re-capped here
  by a serialized size budget (``_INPUT_BUDGET``) and an item-count budget
  (``_MAX_ITEMS``), in the same style as ``ops_hunt_vulns`` / ``ops_hunt_poc``.
  A result that would not fit ``_RESULT_BUDGET`` is refused as a whole, so a set
  of signals is never returned cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own; every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN ``CapturedRequest`` dataclass (the same name, a
different field set per module), so each wrapper builds that module's dataclass
from the object keys it allows and refuses an unknown key, exactly as
``ops_hunt_vulns`` does, so a typo is reported rather than silently dropped.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    csrf_review,
    host_header,
    nosql_surface,
    path_traversal,
    xxe_surface,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured requests accepted in one call

# Allowed object keys per analyzer input dataclass (same name, different fields
# per module). An unknown key is refused so a typo is reported, not dropped.
_PATH_KEYS = ("url", "method", "headers", "body", "content_type")
_XXE_KEYS = ("url", "method", "headers", "body", "content_type",
             "response_headers", "response_body", "response_status")
_CSRF_KEYS = ("url", "method", "headers", "body", "content_type", "set_cookie")
_HOST_KEYS = ("url", "method", "headers", "response_headers", "response_body")
_NOSQL_KEYS = ("url", "method", "headers", "body", "content_type")

_PATH_NOTE = ("Path-traversal / local-file-inclusion review surface of the requests you captured; "
              "nothing was read from disk, sent or opened. A flagged value is your own captured "
              "input, redacted, not a crafted traversal string; replay it by hand to confirm "
              "whether a file outside the intended directory is reached.")
_XXE_NOTE = ("XXE review surface of the captured request/response pairs; no XML was parsed and "
             "nothing was sent, resolved or expanded. A marker is a shape already present in your "
             "capture, named neutrally, not a DTD or external identifier to try.")
_CSRF_NOTE = ("CSRF-defence review map over the captured state-changing requests; nothing was sent "
              "or forged, and no cross-site form or token was produced. Confirm by hand whether the "
              "server requires a token, validates Origin/Referer or relies on SameSite.")
_HOST_NOTE = ("Host-header / routing-trust review map over the captured requests; nothing was sent, "
              "resolved or rewritten, and no crafted host was produced. A value shown is your own "
              "captured header, redacted; replay with a benign marker host to confirm any reflection.")
_NOSQL_NOTE = ("NoSQL-operator review surface of the captured requests; nothing was executed, and "
               "no operator string or payload was produced. A shape shown is your own captured input, "
               "redacted; replay it by hand to compare an operator shape against a plain scalar.")


# --------------------------------------------------------------------------- shared helpers

def _cap_serialized(value: Any, name: str) -> None:
    """Re-cap a json parameter by serialized size; the registry ignores max_chars on json."""
    size = len(json.dumps(value, ensure_ascii=False, default=str))
    if size > _INPUT_BUDGET:
        raise ToolkitError(
            f"parameter {name!r} is too large to process ({size} characters, limit "
            f"{_INPUT_BUDGET}); trim the captured data and try again", "too_large")


def _objects(value: Any, name: str, allowed: Tuple[str, ...]) -> List[Dict[str, Any]]:
    """A JSON array of captured-request objects (one object is accepted); known keys only, bounded."""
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

def _run_path_traversal(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _PATH_KEYS)
    requests = [
        path_traversal.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = path_traversal.analyze_path_traversal(requests)
    return _result(path_traversal.ANALYZER, signals, _PATH_NOTE)


def _run_xxe_surface(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _XXE_KEYS)
    requests = [
        xxe_surface.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"),
            response_headers=obj.get("response_headers"),
            response_body=obj.get("response_body"),
            response_status=obj.get("response_status")
            if isinstance(obj.get("response_status"), int) else None)
        for obj in objects
    ]
    signals = xxe_surface.analyze_xxe_surface(requests)
    return _result(xxe_surface.ANALYZER, signals, _XXE_NOTE)


def _run_csrf_review(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _CSRF_KEYS)
    requests = [
        csrf_review.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"), set_cookie=obj.get("set_cookie"))
        for obj in objects
    ]
    signals = csrf_review.analyze_csrf_review(requests)
    return _result(csrf_review.ANALYZER, signals, _CSRF_NOTE)


def _run_host_header(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _HOST_KEYS)
    requests = [
        host_header.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"),
            response_headers=obj.get("response_headers"),
            response_body=obj.get("response_body"))
        for obj in objects
    ]
    signals = host_header.analyze_host_header(requests)
    return _result(host_header.ANALYZER, signals, _HOST_NOTE)


def _run_nosql_surface(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _NOSQL_KEYS)
    requests = [
        nosql_surface.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = nosql_surface.analyze_nosql_surface(requests)
    return _result(nosql_surface.ANALYZER, signals, _NOSQL_NOTE)


# --------------------------------------------------------------------------- examples

_EX_PATH: Dict[str, Any] = {
    "requests": [{"url": "https://app.example.com/download?file=../../../etc/passwd"}],
}
_EX_XXE: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/soap", "method": "POST",
        "content_type": "application/xml",
        "body": "<?xml version=\"1.0\"?>"
                "<!DOCTYPE t SYSTEM \"http://example.invalid/t.dtd\"><t/>"}],
}
_EX_CSRF: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/account/delete", "method": "POST",
        "headers": {"Cookie": "sessionid=example-session-value"}}],
}
_EX_HOST: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/reset", "method": "POST",
        "headers": {"X-Forwarded-Host": "cdn.partner.example"}}],
}
_EX_NOSQL: Dict[str, Any] = {
    "requests": [{"url": "https://app.example.com/login?username[$ne]=&password[$ne]="}],
}


# --------------------------------------------------------------------------- registry entries

def _op(name: str, title: str, summary: str,
        run: Callable[[Dict[str, Any], OpContext], Any], description: str,
        tags: Tuple[str, ...], example: Mapping[str, Any]) -> Operation:
    return Operation(
        id=f"{_GROUP}.{name}", title=title, summary=summary, run=run,
        params=(Param("requests", "json", required=True, description=description),),
        returns="json", tags=tags, example=example)


def operations() -> List[Operation]:
    """The operations of this module, in a stable order."""
    return [
        _op("path_traversal_review", "Path-traversal / LFI review surface",
            "Maps offline the path-traversal / local-file-inclusion review surface of captured "
            "requests: inputs whose name suggests a filesystem path or include target, and values "
            "that already carry a dot-dot, encoded, absolute-path, stream-wrapper or null-byte "
            "shape. Nothing is read from disk, opened or sent; a flagged value is your own capture.",
            _run_path_traversal,
            "A JSON array of captured requests: objects with url and optionally method, headers, "
            "body, content_type. One object (not wrapped in a list) is also accepted.",
            ("traversal", "lfi", "file", "surface"),
            _EX_PATH),
        _op("xxe_surface_review", "XXE review surface",
            "Maps offline the XML-external-entity review surface of captured request/response "
            "pairs: XML-accepting bodies and fields and the structural markers already present "
            "(DOCTYPE, ENTITY, SYSTEM/PUBLIC identifiers, XInclude, external stylesheet), plus "
            "endpoints whose response echoes submitted content. No XML is parsed; nothing is sent.",
            _run_xxe_surface,
            "A JSON array of captured requests: objects with any of url, method, headers, body, "
            "content_type, response_headers, response_body, response_status. One object is "
            "also accepted.",
            ("xxe", "xml", "entity", "surface"),
            _EX_XXE),
        _op("csrf_review", "CSRF-defence review map",
            "Maps offline the CSRF-defence review priorities of captured state-changing requests: "
            "requests (unsafe methods or GET action-verb paths) with no visible anti-CSRF token, "
            "read against the session cookie's SameSite and the presence of Origin / Referer. "
            "Nothing is sent or forged, and no cross-site form or token is produced.",
            _run_csrf_review,
            "A JSON array of captured requests: objects with any of url, method, headers, body, "
            "content_type, set_cookie (the response Set-Cookie value(s), read only for SameSite). "
            "One object is also accepted.",
            ("csrf", "samesite", "token", "state-change"),
            _EX_CSRF),
        _op("host_header_review", "Host-header / routing-trust review map",
            "Maps offline the host-header / routing-trust review priorities of captured requests: "
            "a Host that differs from the connection target, duplicate Host lines, the forwarding "
            "/ rewrite headers (X-Forwarded-Host, X-Forwarded-For/Proto, Forwarded, X-Original-URL "
            "/ X-Rewrite-URL), and a captured host reflected in a response Location or body. "
            "Nothing is sent, resolved or rewritten, and no crafted host is produced.",
            _run_host_header,
            "A JSON array of captured request/response pairs: objects with any of url, method, "
            "headers, response_headers, response_body. One object is also accepted.",
            ("host-header", "routing", "forwarded", "reflection"),
            _EX_HOST),
        _op("nosql_surface_review", "NoSQL-operator review surface",
            "Maps offline the NoSQL (MongoDB-style) operator review surface of captured requests: "
            "parameter names using bracketed operator notation (field[$ne]), values that are an "
            "operator-keyed object where a scalar is expected ({\"$gt\": \"\"}), operator-keyed "
            "query documents and server-side-JavaScript ($where) shapes. Nothing is executed; "
            "JSON is loaded only to recognise a shape.",
            _run_nosql_surface,
            "A JSON array of captured requests: objects with url and optionally method, headers, "
            "body, content_type. One object (not wrapped in a list) is also accepted.",
            ("nosql", "operator", "injection", "surface"),
            _EX_NOSQL),
    ]
