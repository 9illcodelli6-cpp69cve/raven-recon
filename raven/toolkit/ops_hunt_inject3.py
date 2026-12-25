"""Toolkit operations that wrap the round-9 injection / client review analyzers.

These operations put the eight round-9 review analyzers of ``raven.analyzers``
behind the one toolkit registry, so the local API, the CLI, the web UI and the
agent tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.sql_injection_surface``: the classic-SQL-injection review surface
  of captured requests
  (:func:`raven.analyzers.sql_injection_surface.analyze_sql_injection_surface`).
* ``analyzers.webhook_security_review``: the webhook-receiver review surface of
  captured inbound requests
  (:func:`raven.analyzers.webhook_security.analyze_webhook_security`).
* ``analyzers.cache_deception_review``: the web-cache-deception review surface of
  captured request/response pairs
  (:func:`raven.analyzers.cache_deception.analyze_cache_deception`).
* ``analyzers.user_enumeration_review``: the username / account-enumeration
  review surface of captured responses
  (:func:`raven.analyzers.user_enumeration.analyze_user_enumeration`).
* ``analyzers.cleartext_transport_review``: the cleartext-transport review
  surface of captured requests
  (:func:`raven.analyzers.cleartext_transport.analyze_cleartext_transport`).
* ``analyzers.tabnabbing_review``: the reverse-tabnabbing review surface of
  captured HTML documents
  (:func:`raven.analyzers.tabnabbing.analyze_tabnabbing`).
* ``analyzers.autocomplete_review``: the autocomplete / sensitive-field hygiene
  review surface of captured HTML documents
  (:func:`raven.analyzers.autocomplete_review.analyze_autocomplete_review`).
* ``analyzers.password_reset_review``: the password-reset-flow review surface of
  captured requests
  (:func:`raven.analyzers.password_reset.analyze_password_reset`).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, and no SQL is executed, no
  webhook is forged or verified, no cache is poisoned, no account is probed, no
  request is replayed, no HTML is rendered and no reset is triggered. Each
  operation reads data the researcher ALREADY captured, against an authorised,
  in-scope target, inside a program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no SQL metacharacter, signature, path, probe, host, token or
  payload — a value shown is the researcher's own captured input, redacted.
* The clock is never read. None of these analyzers reads the system clock, so no
  operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. None of the wrapped analyzers takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``requests``,
  ``responses`` or ``documents``) is re-capped here by a serialized size budget
  (``_INPUT_BUDGET``) and an item-count budget (``_MAX_ITEMS``), in the same
  style as ``ops_hunt_vulns`` / ``ops_hunt_inject2``. A result that would not fit
  ``_RESULT_BUDGET`` is refused as a whole, so a set of signals is never returned
  cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own; every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass with a per-module field set, so
each wrapper builds that module's dataclass from the object keys it allows and
refuses an unknown key, exactly as ``ops_hunt_vulns`` / ``ops_hunt_inject2`` do,
so a typo is reported rather than silently dropped. A captured ``status`` is
coerced to an int or ``None`` the same way ``ops_hunt_vulns`` coerces it.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    autocomplete_review,
    cache_deception,
    cleartext_transport,
    password_reset,
    sql_injection_surface,
    tabnabbing,
    user_enumeration,
    webhook_security,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured requests / responses / documents accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped).
_SQLI_KEYS = ("url", "method", "headers", "body", "content_type", "response_body")
_WEBHOOK_KEYS = ("url", "method", "headers", "body", "content_type")
_CACHE_DECEPTION_KEYS = ("url", "method", "headers", "response_headers", "body", "status")
_USER_ENUM_KEYS = ("url", "method", "headers", "body", "status", "label")
_CLEARTEXT_KEYS = ("url", "method", "headers", "body", "content_type")
_TABNABBING_KEYS = ("url", "html", "content_type")
_AUTOCOMPLETE_KEYS = ("url", "html", "content_type")
_PASSWORD_RESET_KEYS = ("url", "method", "headers", "body", "content_type", "response_body")

_SQLI_NOTE = (
    "Classic-SQL-injection review surface of the captured requests; nothing was sent, no SQL engine "
    "was run and no database was contacted, and no injection payload or query string was produced. A "
    "flagged value or error excerpt is your own captured data, redacted; whether the input reaches a "
    "SQL statement is to be confirmed by hand.")
_WEBHOOK_NOTE = (
    "Webhook-receiver review surface of the captured inbound requests; nothing was sent, no signature "
    "was verified and no webhook body was forged, and no header value was read. A flagged endpoint or "
    "header name is from your own capture; whether the server verifies a signature and rejects a "
    "replay is to be confirmed by hand.")
_CACHE_DECEPTION_NOTE = (
    "Web-cache-deception review surface of the captured request/response pairs; nothing was fetched or "
    "cached, and no static-looking path was crafted. A flagged path or header is your own captured "
    "data, redacted, and a credential header is noted by presence only; whether a shared cache stores "
    "and replays the response is to be confirmed by hand.")
_USER_ENUM_NOTE = (
    "Account-enumeration review surface of the captured responses; nothing was sent or submitted, and "
    "no username, e-mail or probe was produced. A flagged difference or message excerpt is your own "
    "captured response, redacted; whether it tracks whether an account exists is to be confirmed by "
    "hand.")
_CLEARTEXT_NOTE = (
    "Cleartext-transport review surface of the captured requests; nothing was sent or resolved, no "
    "credential was decoded and no payload was produced. A flagged value is your own captured input, "
    "redacted, and a Basic-auth blob is noted as present, never decoded; how the request actually "
    "travelled is to be confirmed by hand.")
_TABNABBING_NOTE = (
    "Reverse-tabnabbing review surface of the captured HTML; nothing was fetched, rendered or run, and "
    "no JavaScript or window.open call was authored. A flagged tag, URL or snippet is your own captured "
    "markup, redacted; whether the opened context can reach window.opener is to be confirmed by hand.")
_AUTOCOMPLETE_NOTE = (
    "Autocomplete / sensitive-field hygiene review of the captured HTML; nothing was fetched, rendered "
    "or run, and no captured value was read. A flagged field carries only its identifying attributes, "
    "never a value; whether the browser actually caches or autofills it is to be confirmed by hand.")
_PASSWORD_RESET_NOTE = (
    "Password-reset-flow review surface of the captured requests; nothing was sent, no reset was "
    "triggered and no poisoned host, injection string or reset link was crafted. A flagged value is "
    "your own captured input, redacted, and a reset token value is never printed; whether the server "
    "builds the reset link from the value is to be confirmed by hand.")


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

def _run_sql_injection_surface(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _SQLI_KEYS)
    requests = [
        sql_injection_surface.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"),
            response_body=obj.get("response_body"))
        for obj in objects
    ]
    signals = sql_injection_surface.analyze_sql_injection_surface(requests)
    return _result(sql_injection_surface.ANALYZER, signals, _SQLI_NOTE)


def _run_webhook_security(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _WEBHOOK_KEYS)
    requests = [
        webhook_security.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = webhook_security.analyze_webhook_security(requests)
    return _result(webhook_security.ANALYZER, signals, _WEBHOOK_NOTE)


def _run_cache_deception(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _CACHE_DECEPTION_KEYS)
    responses = [
        cache_deception.CapturedResponse(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), response_headers=obj.get("response_headers"),
            body=obj.get("body"), status=_int_or_none(obj.get("status")))
        for obj in objects
    ]
    signals = cache_deception.analyze_cache_deception(responses)
    return _result(cache_deception.ANALYZER, signals, _CACHE_DECEPTION_NOTE)


def _run_user_enumeration(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _USER_ENUM_KEYS)
    responses = [
        user_enumeration.CapturedResponse(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            status=_int_or_none(obj.get("status")), label=obj.get("label"))
        for obj in objects
    ]
    signals = user_enumeration.analyze_user_enumeration(responses)
    return _result(user_enumeration.ANALYZER, signals, _USER_ENUM_NOTE)


def _run_cleartext_transport(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _CLEARTEXT_KEYS)
    requests = [
        cleartext_transport.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = cleartext_transport.analyze_cleartext_transport(requests)
    return _result(cleartext_transport.ANALYZER, signals, _CLEARTEXT_NOTE)


def _run_tabnabbing(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _TABNABBING_KEYS)
    documents = [
        tabnabbing.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = tabnabbing.analyze_tabnabbing(documents)
    return _result(tabnabbing.ANALYZER, signals, _TABNABBING_NOTE)


def _run_autocomplete_review(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _AUTOCOMPLETE_KEYS)
    documents = [
        autocomplete_review.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = autocomplete_review.analyze_autocomplete_review(documents)
    return _result(autocomplete_review.ANALYZER, signals, _AUTOCOMPLETE_NOTE)


def _run_password_reset(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _PASSWORD_RESET_KEYS)
    requests = [
        password_reset.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"),
            response_body=obj.get("response_body"))
        for obj in objects
    ]
    signals = password_reset.analyze_password_reset(requests)
    return _result(password_reset.ANALYZER, signals, _PASSWORD_RESET_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (a plain query-named request, a
# recorded webhook endpoint, an authenticated request to a static-looking path, a
# login response, a plain http request, ordinary captured markup, a password
# field, a reset-initiation request). No crafted SQL metacharacter, signature,
# path, host, token or payload appears.

_EX_SQLI: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/products?category=books&sort=price",
        "method": "GET"}],
}
_EX_WEBHOOK: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/webhooks/github", "method": "POST"}],
}
_EX_CACHE_DECEPTION: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/account/profile.css", "method": "GET",
        "headers": {"Cookie": "session=1"},
        "response_headers": {"Cache-Control": "public, max-age=600"},
        "status": 200}],
}
_EX_USER_ENUM: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/login", "method": "POST", "status": 200}],
}
_EX_CLEARTEXT: Dict[str, Any] = {
    "requests": [{"url": "http://app.example.com/page", "method": "GET"}],
}
_EX_TABNABBING: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/page",
        "html": "<a target=\"_blank\" href=\"https://external.example.net/docs\">Docs</a>"}],
}
_EX_AUTOCOMPLETE: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/login",
        "html": "<input type=\"password\" name=\"password\">"}],
}
_EX_PASSWORD_RESET: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/account/reset?email=user@example.com",
        "method": "POST"}],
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
        _op("sql_injection_surface", "Classic-SQL-injection review surface",
            "Maps offline the classic-SQL-injection review surface of captured requests: a captured "
            "value already carrying a SQL metacharacter or query shape, a value carrying a SQL keyword "
            "in a query-like position, a captured response body holding a relational-database error "
            "signature, and a query/filter/order-by/identifier-named field. Nothing is sent, no SQL "
            "engine is run and no injection payload is produced; a flagged value is your own captured "
            "data, redacted.",
            _run_sql_injection_surface,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url, method, "
                               "headers, body (text or parsed JSON), content_type, response_body (the "
                               "captured response text). One object is also accepted."),),
            ("sql-injection", "sqli", "surface", "error-based"),
            _EX_SQLI),
        _op("webhook_security_review", "Webhook-receiver review surface",
            "Maps offline the webhook-receiver review surface of captured inbound requests: an endpoint "
            "whose path looks like a webhook receiver, which signature / timestamp / nonce headers the "
            "request carries, a webhook-looking request with no recognised signature header, and a "
            "signed webhook with no freshness marker (replay priority). Nothing is sent, no signature is "
            "verified and no header value is read.",
            _run_webhook_security,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured inbound requests: objects with any of url, "
                               "method, headers (read for header names only), body, content_type. One "
                               "object is also accepted."),),
            ("webhook", "signature", "replay", "surface"),
            _EX_WEBHOOK),
        _op("cache_deception_review", "Web-cache-deception review surface",
            "Maps offline the web-cache-deception review surface of captured request/response pairs: an "
            "authenticated request to a static-looking or path-confusion path whose response looks "
            "shared-cacheable, a cacheable response to an authenticated request, and a shared-cache "
            "marker (context). Nothing is fetched or cached; a credential header is noted by presence "
            "only and a flagged path is your own captured data, redacted.",
            _run_cache_deception,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured request/response pairs: objects with any of "
                               "url, method, headers (request headers), response_headers, body "
                               "(response body), status (coerced to int or null). One object is also "
                               "accepted."),),
            ("cache-deception", "cache", "authenticated", "surface"),
            _EX_CACHE_DECEPTION),
        _op("user_enumeration_review", "Account-enumeration review surface",
            "Maps offline the username / account-enumeration review surface of captured responses: two "
            "responses to the same endpoint path that differ in status, body length or an "
            "account-existence message, a single response carrying an account-existence-revealing "
            "message, and an auth-looking endpoint. Nothing is sent or submitted and no username or "
            "probe is produced; a flagged excerpt is your own captured response, redacted.",
            _run_user_enumeration,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured authentication responses: objects with any of "
                               "url, method, headers, body (text or parsed JSON), status (coerced to "
                               "int or null), label (an optional researcher tag such as 'valid-user'). "
                               "One object is also accepted."),),
            ("user-enumeration", "account", "oracle", "surface"),
            _EX_USER_ENUM),
        _op("cleartext_transport_review", "Cleartext-transport review surface",
            "Maps offline the cleartext-transport review surface of captured requests: an http:// "
            "request carrying credentials (header, credential-named/shaped field, or URL user-info), an "
            "HTTP Basic auth request (reversible base64, flagged whatever the scheme), an http:// "
            "request carrying PII- or token-shaped data, and a plain http:// request. Nothing is sent "
            "and no credential is decoded; a flagged value is your own captured input, redacted.",
            _run_cleartext_transport,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url, method, "
                               "headers, body (text or parsed JSON), content_type. One object is also "
                               "accepted."),),
            ("cleartext", "transport", "tls", "surface"),
            _EX_CLEARTEXT),
        _op("tabnabbing_review", "Reverse-tabnabbing review surface",
            "Maps offline the reverse-tabnabbing review surface of captured HTML: an <a target=\"_blank\"> "
            "or form target=\"_blank\" to an off-origin address with no rel=noopener/noreferrer, a "
            "target=\"_blank\" link to a different origin (context), and an inline window.open(...) call "
            "whose captured text shows no noopener feature (by shape only). Nothing is fetched, rendered "
            "or run and no JavaScript is authored; a flagged snippet is your own captured markup, "
            "redacted.",
            _run_tabnabbing,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML documents: objects with any of url (the "
                               "address the page was served from, used only to decide the document "
                               "host), html (the captured markup), content_type. One object, or a bare "
                               "markup string, is also accepted."),),
            ("tabnabbing", "noopener", "target-blank", "surface"),
            _EX_TABNABBING),
        _op("autocomplete_review", "Autocomplete / sensitive-field hygiene review",
            "Reviews offline the browser-autocomplete hygiene of sensitive fields in captured HTML: a "
            "payment-card field (number, expiry or security code) that does not disable autocomplete, "
            "another sensitive field (a password, SSN / national-id or one-time-code field) that does "
            "not disable it, and a password field that sets no autocomplete attribute. Nothing is "
            "fetched or rendered; evidence carries only a field's identifying attributes, never a "
            "value.",
            _run_autocomplete_review,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML documents: objects with any of url (used "
                               "only as a label), html (the captured markup), content_type. One object, "
                               "or a bare markup string, is also accepted."),),
            ("autocomplete", "sensitive-field", "hygiene", "surface"),
            _EX_AUTOCOMPLETE),
        _op("password_reset_review", "Password-reset-flow review surface",
            "Maps offline the password-reset-flow review surface of captured requests: a request to a "
            "reset / forgot endpoint carrying a Host or X-Forwarded-Host / X-Forwarded-Server / X-Host "
            "header whose host differs from the canonical host (reset-link poisoning), a reset token in "
            "a link's query string (value redacted), a reset-looking endpoint, and a reset request "
            "keyed only by a requester-controlled e-mail / user parameter. Nothing is sent and no reset "
            "is triggered; a reset token value is never printed.",
            _run_password_reset,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url, method, "
                               "headers, body (text or parsed form/JSON), content_type, response_body "
                               "(the captured response text). One object is also accepted."),),
            ("password-reset", "host-header", "reset-poisoning", "surface"),
            _EX_PASSWORD_RESET),
    ]
