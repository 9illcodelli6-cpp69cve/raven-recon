"""Toolkit operations that wrap the round-8 injection / client review analyzers.

These operations put the seven round-8 review analyzers of ``raven.analyzers``
behind the one toolkit registry, so the local API, the CLI, the web UI and the
agent tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.jsonp_callback_review``: the JSONP / callback review surface of
  captured responses
  (:func:`raven.analyzers.jsonp_callback.analyze_jsonp_callback`).
* ``analyzers.email_injection_review``: the email-header-injection review
  surface of captured requests
  (:func:`raven.analyzers.email_injection.analyze_email_injection`).
* ``analyzers.crlf_injection_review``: the CRLF / HTTP-response-splitting review
  surface of captured request/response pairs
  (:func:`raven.analyzers.crlf_injection.analyze_crlf_injection`).
* ``analyzers.security_txt_review``: an RFC 9116 review of a captured
  ``security.txt`` file
  (:func:`raven.analyzers.security_txt.analyze_security_txt`).
* ``analyzers.content_type_review``: the MIME / content-type handling review of
  captured responses
  (:func:`raven.analyzers.content_type_review.analyze_content_type_review`).
* ``analyzers.path_confusion_review``: the URL-path-confusion / normalization
  review surface of captured requests
  (:func:`raven.analyzers.path_confusion.analyze_path_confusion`).
* ``analyzers.client_storage_review``: the client-side-storage review surface of
  captured browser-storage snapshots
  (:func:`raven.analyzers.client_storage.analyze_client_storage`).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, and no callback is executed, no
  email is composed, no response is split, no security.txt is fetched, no body is
  rendered, no path is resolved and no stored value is decoded beyond a shape.
  Each operation reads data the researcher ALREADY captured, against an
  authorised, in-scope target, inside a program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no callback name, header string, CR/LF shape, bypass string,
  formula, identifier or token — a value shown is the researcher's own captured
  input, redacted.
* The clock is never read. None of these analyzers reads the system clock
  (``security.txt`` freshness is judged only against a researcher-supplied
  ``as_of`` date carried on the captured resource), so no operation reads the
  system clock or ``ctx.now``.
* ``ctx.scope`` is not used. None of the wrapped analyzers takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``responses``,
  ``requests``, ``documents`` or ``items``) is re-capped here by a serialized
  size budget (``_INPUT_BUDGET``) and an item-count budget (``_MAX_ITEMS``), in
  the same style as ``ops_hunt_vulns`` / ``ops_hunt_web2``. A result that would
  not fit ``_RESULT_BUDGET`` is refused as a whole, so a set of signals is never
  returned cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own; every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass with a per-module field set, so
each wrapper builds that module's dataclass from the object keys it allows and
refuses an unknown key, exactly as ``ops_hunt_vulns`` / ``ops_hunt_web2`` do, so
a typo is reported rather than silently dropped. A captured ``status`` /
``response_status`` is coerced to an int or ``None`` the same way
``ops_hunt_vulns`` coerces it.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    client_storage,
    content_type_review,
    crlf_injection,
    email_injection,
    jsonp_callback,
    path_confusion,
    security_txt,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured responses / requests / documents accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped).
_JSONP_KEYS = ("url", "method", "headers", "body", "content_type")
_EMAIL_KEYS = ("url", "method", "headers", "body", "content_type")
_CRLF_KEYS = ("url", "method", "headers", "body", "content_type",
              "response_headers", "response_status")
_SECURITY_TXT_KEYS = ("url", "body", "content_type", "as_of")
_CONTENT_TYPE_KEYS = ("url", "status", "headers", "body")
_PATH_KEYS = ("url", "method", "headers", "content_type")
_CLIENT_STORAGE_KEYS = ("url", "kind", "data")

_JSONP_NOTE = (
    "JSONP / callback review surface of the responses you captured; nothing was fetched, executed "
    "or sent, and no callback name or payload was produced. A flagged wrapper or reflected name is "
    "your own captured response, redacted; whether the endpoint can be read cross-origin is to be "
    "confirmed by hand.")
_EMAIL_NOTE = (
    "Email-header-injection review surface of the captured requests; nothing was composed, mailed "
    "or sent, and no header string or injection payload was produced. A flagged field or captured "
    "line break is your own input, redacted; whether it reaches an email header the application "
    "composes is to be confirmed by hand.")
_CRLF_NOTE = (
    "CRLF / HTTP-response-splitting review surface of the captured requests; nothing was sent or "
    "split, and no header-splitting string was produced. A flagged CR/LF shape or reflection is "
    "your own captured input, redacted, and a response header value is never shown; whether a "
    "CR/LF survives into a response header is to be confirmed by hand.")
_SECURITY_TXT_NOTE = (
    "RFC 9116 review of a security.txt you already captured; this review fetched, resolved or sent "
    "nothing, and crafted no string. Freshness is judged only against a researcher-supplied as_of "
    "date, never the system clock; a missing or expired field is to be confirmed by hand.")
_CONTENT_TYPE_NOTE = (
    "MIME / content-type handling review of the captured responses; nothing was fetched, rendered "
    "or run, and no mislabelled example or payload was produced. A flagged header or body excerpt "
    "is your own captured data, redacted; the real content type and how a browser serves the body "
    "are to be confirmed by hand.")
_PATH_CONFUSION_NOTE = (
    "URL-path-confusion / normalization review surface of the captured requests; nothing was read "
    "from disk, resolved or sent, and no bypass string was produced. A flagged path shape is your "
    "own captured path, redacted; whether two layers normalise it differently is to be confirmed "
    "by hand.")
_CLIENT_STORAGE_NOTE = (
    "Client-side-storage review surface of the snapshots you captured; nothing was fetched, "
    "resolved or sent, and no stored value was decoded beyond a shape. Every value is redacted to "
    "a shape; whether a value is a live credential or belongs to a real account is to be confirmed "
    "by hand.")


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
    """Coerce a captured status to an int, or None, exactly as ops_hunt_vulns does."""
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

def _run_jsonp_callback(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _JSONP_KEYS)
    responses = [
        jsonp_callback.CapturedResponse(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = jsonp_callback.analyze_jsonp_callback(responses)
    return _result(jsonp_callback.ANALYZER, signals, _JSONP_NOTE)


def _run_email_injection(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _EMAIL_KEYS)
    requests = [
        email_injection.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = email_injection.analyze_email_injection(requests)
    return _result(email_injection.ANALYZER, signals, _EMAIL_NOTE)


def _run_crlf_injection(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _CRLF_KEYS)
    requests = [
        crlf_injection.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"),
            response_headers=obj.get("response_headers"),
            response_status=_int_or_none(obj.get("response_status")))
        for obj in objects
    ]
    signals = crlf_injection.analyze_crlf_injection(requests)
    return _result(crlf_injection.ANALYZER, signals, _CRLF_NOTE)


def _run_security_txt(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _SECURITY_TXT_KEYS)
    documents = [
        security_txt.CapturedResource(
            url=obj.get("url"), body=obj.get("body"),
            content_type=obj.get("content_type"), as_of=obj.get("as_of"))
        for obj in objects
    ]
    signals = security_txt.analyze_security_txt(documents)
    return _result(security_txt.ANALYZER, signals, _SECURITY_TXT_NOTE)


def _run_content_type_review(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _CONTENT_TYPE_KEYS)
    responses = [
        content_type_review.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = content_type_review.analyze_content_type_review(responses)
    return _result(content_type_review.ANALYZER, signals, _CONTENT_TYPE_NOTE)


def _run_path_confusion(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _PATH_KEYS)
    requests = [
        path_confusion.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = path_confusion.analyze_path_confusion(requests)
    return _result(path_confusion.ANALYZER, signals, _PATH_CONFUSION_NOTE)


def _run_client_storage(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["items"], "items", _CLIENT_STORAGE_KEYS)
    items = [
        client_storage.CapturedStorage(
            url=obj.get("url"), kind=obj.get("kind") or "localStorage",
            data=obj.get("data"))
        for obj in objects
    ]
    signals = client_storage.analyze_client_storage(items)
    return _result(client_storage.ANALYZER, signals, _CLIENT_STORAGE_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (a plain URL, a recorded JSONP
# response, an ordinary contact form, a real security.txt, a page response, a
# mixed-case path, a storage snapshot with a secret-named key). No crafted
# callback name, header string, CR/LF shape, bypass string or payload appears.

_EX_JSONP: Dict[str, Any] = {
    "responses": [{
        "url": "https://api.example.com/data?callback=renderWidget",
        "content_type": "application/javascript",
        "body": "renderWidget({\"items\": []});"}],
}
_EX_EMAIL: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/contact?name=Jordan+Lee"
               "&email=jordan%40example.com&subject=Hello", "method": "GET"}],
}
_EX_CRLF: Dict[str, Any] = {
    "requests": [{"url": "https://app.example.com/set?lang=en-US", "method": "GET"}],
}
_EX_SECURITY_TXT: Dict[str, Any] = {
    "documents": [{
        "url": "https://example.com/.well-known/security.txt",
        "body": "Contact: mailto:security@example.com\n"
                "Expires: 2030-01-01T00:00:00Z\n"
                "Policy: https://example.com/security-policy"}],
}
_EX_CONTENT_TYPE: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/page", "status": 200,
        "headers": {"Content-Type": "text/html"}}],
}
_EX_PATH_CONFUSION: Dict[str, Any] = {
    "requests": [{"url": "https://app.example.com/api/v1/userProfile", "method": "GET"}],
}
_EX_CLIENT_STORAGE: Dict[str, Any] = {
    "items": [{
        "url": "https://app.example.com", "kind": "localStorage",
        "data": {"authToken": "pending", "theme": "dark"}}],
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
        _op("jsonp_callback_review", "JSONP / callback review surface",
            "Maps offline the JSONP / callback review surface of captured responses: a "
            "callback-style query parameter driving a function-call wrapper, a JavaScript "
            "content type whose body is a function-call wrapper, and a callback value reflected "
            "verbatim into the JavaScript response (XSSI). Nothing is fetched, executed or sent, "
            "and no callback name or payload is produced; a flagged value is your own captured "
            "response, redacted.",
            _run_jsonp_callback,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url, "
                               "method, headers, body, content_type. One object (not wrapped in a "
                               "list) is also accepted."),),
            ("jsonp", "callback", "xssi", "surface"),
            _EX_JSONP),
        _op("email_injection_review", "Email-header-injection review surface",
            "Maps offline the email-header-injection / SMTP-injection review surface of captured "
            "requests: a parameter or JSON field named like an email composition field (to, from, "
            "cc, bcc, subject, reply-to, sender, name), a captured value carrying a CR/LF (raw or "
            "percent-encoded), and a value beginning with an email-header token shape. Nothing is "
            "composed, mailed or sent; a flagged value is your own captured input, redacted.",
            _run_email_injection,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url, method, "
                               "headers, body (text or parsed JSON), content_type. One object is "
                               "also accepted."),),
            ("email-injection", "smtp", "crlf", "surface"),
            _EX_EMAIL),
        _op("crlf_injection_review", "CRLF / response-splitting review surface",
            "Maps offline the CRLF / HTTP-response-splitting review surface of captured "
            "request/response pairs: a captured request value already carrying a CR/LF shape (raw, "
            "percent-encoded, double-encoded, IIS %u, Unicode or overlong), a request input "
            "reflected into a captured response header (Location, Set-Cookie …), and a parameter "
            "named like a response-header sink. Nothing is sent or split, and a response header "
            "value is never shown; a flagged shape is your own captured input, redacted.",
            _run_crlf_injection,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured request/response pairs: objects with any of "
                               "url, method, headers, body (text or parsed JSON), content_type, "
                               "response_headers, response_status (coerced to int or null). One "
                               "object is also accepted."),),
            ("crlf", "response-splitting", "header-injection", "surface"),
            _EX_CRLF),
        _op("security_txt_review", "RFC 9116 security.txt review",
            "Reviews offline a security.txt you already captured, per RFC 9116: which fields are "
            "present, whether the required Contact and Expires fields are there, whether an Expires "
            "date has passed relative to a researcher-supplied as_of date, whether a Contact uses "
            "an insecure http:// URI, and whether the file carries an OpenPGP signature block. "
            "Nothing is fetched, resolved or sent; the system clock is never read.",
            _run_security_txt,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured security.txt resources: objects with any of "
                               "url, body (the captured text), content_type, as_of (a date to judge "
                               "Expires against). One object, or a bare body string, is also "
                               "accepted."),),
            ("security-txt", "rfc9116", "disclosure", "hygiene"),
            _EX_SECURITY_TXT),
        _op("content_type_review", "MIME / content-type handling review",
            "Reviews offline the MIME / content-type handling of captured responses: a response "
            "serving sniffable content without X-Content-Type-Options: nosniff, a declared "
            "Content-Type that disagrees with a lightweight body sniff, an HTML/SVG-sniffable body "
            "served inline (stored-XSS-via-upload priority), and a text/html response with no "
            "declared charset. Nothing is fetched, rendered or run; a flagged header or body "
            "excerpt is your own captured data, redacted.",
            _run_content_type_review,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url, status "
                               "(coerced to int or null), headers, body (text, bytes or parsed "
                               "JSON). One object is also accepted."),),
            ("content-type", "mime", "nosniff", "surface"),
            _EX_CONTENT_TYPE),
        _op("path_confusion_review", "URL-path-confusion / normalization review surface",
            "Maps offline the URL-path-confusion / normalization review surface of captured "
            "requests: an encoded or double-encoded separator / dot (%2f, %252e …), a dot-segment, "
            "an empty path segment (//), a trailing or matrix-parameter variant, and a mixed-case "
            "segment. Only the request path (from the URL and curated path-carrying headers) is "
            "read; nothing is read from disk, resolved or sent, and no bypass string is produced.",
            _run_path_confusion,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url, method, "
                               "headers, content_type. One object is also accepted."),),
            ("path-confusion", "normalization", "routing", "surface"),
            _EX_PATH_CONFUSION),
        _op("client_storage_review", "Client-side-storage review surface",
            "Maps offline the client-side-storage review surface of captured browser-storage "
            "snapshots (localStorage, sessionStorage, cookies, IndexedDB): a stored value shaped "
            "like a JWT, a Bearer/Basic token or an opaque high-entropy token under a token-like "
            "key, a stored value shaped like personal data (email / phone), and a storage key named "
            "like a secret. Nothing is fetched, resolved or sent; every value is redacted to a "
            "shape (kind and length), never its raw contents.",
            _run_client_storage,
            (Param("items", "json", required=True,
                   description="A JSON array of captured storage snapshots: objects with any of url, "
                               "kind (localStorage, sessionStorage, cookie, indexeddb), data (a "
                               "key->value mapping, a list of pairs/records, or a text dump). One "
                               "object is also accepted."),),
            ("client-storage", "localstorage", "token", "surface"),
            _EX_CLIENT_STORAGE),
    ]
