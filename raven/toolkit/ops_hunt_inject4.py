"""Toolkit operations that wrap the round-10 OAuth / client review analyzers.

These operations put five round-10 review analyzers of ``raven.analyzers``
behind the one toolkit registry, so the local API, the CLI, the web UI and the
agent tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.oauth_flow_review``: the OAuth 2.0 / OIDC request-security review
  surface of captured authorization / token requests
  (:func:`raven.analyzers.oauth_flow.analyze_oauth_flow`).
* ``analyzers.postmessage_review``: the cross-document-messaging
  (``postMessage``) review surface of captured HTML / JS
  (:func:`raven.analyzers.postmessage_review.analyze_postmessage_review`).
* ``analyzers.debug_endpoints_review``: the exposed debug / management / console
  review surface of captured responses
  (:func:`raven.analyzers.debug_endpoints.analyze_debug_endpoints`).
* ``analyzers.client_redirect_review``: the client-side / DOM redirect review
  surface of captured HTML / JS documents
  (:func:`raven.analyzers.client_redirect.analyze_client_redirect`).
* ``analyzers.form_action_review``: the form-action trust review surface of
  captured HTML documents
  (:func:`raven.analyzers.form_action.analyze_form_action`).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, and no OAuth request is built,
  no JavaScript is executed, no debug endpoint is probed, no redirect is
  followed and no form is submitted. Each operation reads data the researcher
  ALREADY captured, against an authorised, in-scope target, inside a program's
  rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no redirect, payload, origin, token, host or off-site URL — a
  value shown is the researcher's own captured input, redacted.
* The clock is never read. None of these analyzers reads the system clock, so no
  operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. None of the wrapped analyzers takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``requests``,
  ``responses`` or ``documents``) is re-capped here by a serialized size budget
  (``_INPUT_BUDGET``) and an item-count budget (``_MAX_ITEMS``), in the same
  style as ``ops_hunt_vulns`` / ``ops_hunt_inject3``. A result that would not fit
  ``_RESULT_BUDGET`` is refused as a whole, so a set of signals is never returned
  cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own; every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass with a per-module field set, so
each wrapper builds that module's dataclass from the object keys it allows and
refuses an unknown key, exactly as ``ops_hunt_inject3`` does, so a typo is
reported rather than silently dropped. A captured ``status`` is coerced to an
int or ``None`` the same way ``ops_hunt_inject3`` coerces it.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    client_redirect,
    debug_endpoints,
    form_action,
    oauth_flow,
    postmessage_review,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured requests / responses / documents accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped).
_OAUTH_KEYS = ("url", "method", "headers", "body", "content_type")
_POSTMESSAGE_KEYS = ("url", "html", "content_type")
_DEBUG_KEYS = ("url", "status", "headers", "body")
_CLIENT_REDIRECT_KEYS = ("url", "html", "content_type")
_FORM_ACTION_KEYS = ("url", "html", "content_type")

_OAUTH_NOTE = (
    "OAuth 2.0 / OIDC request-security review surface of the captured authorization / token "
    "requests; nothing was sent, built, mutated or crafted, and no redirect, secret or token was "
    "produced. A flagged value is your own captured input, redacted, and client_secret / code / "
    "token / state / nonce values are never printed; how the authorization server validates a "
    "parameter is to be confirmed by hand.")
_POSTMESSAGE_NOTE = (
    "Cross-document-messaging (postMessage) review surface of the captured HTML / JS; nothing was "
    "fetched, rendered or run, and no JavaScript, message or origin was produced. A flagged snippet "
    "is your own captured code, redacted; whether a message event reaches a handler with "
    "attacker-controlled data, or a wildcard send carries anything sensitive, is to be confirmed by "
    "hand.")
_DEBUG_NOTE = (
    "Exposed debug / management / console review surface of the captured responses; nothing was "
    "fetched, resolved, probed or run, and no debug URL, path or payload to try was produced. A "
    "flagged path or body excerpt is your own captured data, redacted; whether a surface is "
    "reachable and what it discloses is to be confirmed by hand.")
_CLIENT_REDIRECT_NOTE = (
    "Client-side / DOM redirect review surface of the captured documents; nothing was fetched, "
    "resolved or run, and no redirect payload or off-site URL to try was produced. A flagged snippet "
    "is your own captured markup / script, redacted; whether a source value reaches a navigation "
    "without host validation is to be confirmed by hand.")
_FORM_ACTION_NOTE = (
    "Form-action trust review surface of the captured HTML; nothing was fetched, rendered or "
    "resolved over the network, no field value was read and no crafted string was produced. A "
    "flagged action / formaction URL is your own captured markup, redacted; whether the submission "
    "is received and misused by the target origin is to be confirmed by hand.")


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
    """Coerce a captured status to an int, or None, exactly as ops_hunt_inject3 does."""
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

def _run_oauth_flow(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _OAUTH_KEYS)
    requests = [
        oauth_flow.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = oauth_flow.analyze_oauth_flow(requests)
    return _result(oauth_flow.ANALYZER, signals, _OAUTH_NOTE)


def _run_postmessage_review(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _POSTMESSAGE_KEYS)
    documents = [
        postmessage_review.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = postmessage_review.analyze_postmessage_review(documents)
    return _result(postmessage_review.ANALYZER, signals, _POSTMESSAGE_NOTE)


def _run_debug_endpoints(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _DEBUG_KEYS)
    responses = [
        debug_endpoints.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = debug_endpoints.analyze_debug_endpoints(responses)
    return _result(debug_endpoints.ANALYZER, signals, _DEBUG_NOTE)


def _run_client_redirect(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _CLIENT_REDIRECT_KEYS)
    documents = [
        client_redirect.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = client_redirect.analyze_client_redirect(documents)
    return _result(client_redirect.ANALYZER, signals, _CLIENT_REDIRECT_NOTE)


def _run_form_action(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _FORM_ACTION_KEYS)
    documents = [
        form_action.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = form_action.analyze_form_action(documents)
    return _result(form_action.ANALYZER, signals, _FORM_ACTION_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (a normal OAuth authorization
# request, a page with a message listener, an authenticated hit on a management
# path, a page with a same-site meta refresh, a page whose form posts to another
# origin). No crafted redirect, payload, origin, token or host appears.

_EX_OAUTH: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/authorize?response_type=code&client_id=webapp"
               "&redirect_uri=https://app.example.com/callback&scope=openid",
        "method": "GET"}],
}
_EX_POSTMESSAGE: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/page",
        "html": "<script>window.addEventListener('message', function (e) "
                "{ render(e.data); });</script>"}],
}
_EX_DEBUG: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/actuator/health", "status": 200}],
}
_EX_CLIENT_REDIRECT: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/page",
        "html": "<meta http-equiv=\"refresh\" content=\"0; url=https://app.example.com/home\">"}],
}
_EX_FORM_ACTION: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/pay",
        "html": "<form action=\"https://payments.example.net/charge\" method=\"post\"></form>"}],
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
        _op("oauth_flow_review", "OAuth 2.0 / OIDC request-security review surface",
            "Reviews offline the OAuth 2.0 / OpenID Connect request security of captured "
            "authorization / token requests: an authorization request carrying no state parameter "
            "(CSRF review priority), response_type returning a token in the front channel, an "
            "authorization-code request with no PKCE code_challenge, a client_secret observed in a "
            "front-channel request, and a broad / loose redirect_uri shape. Nothing is sent, built or "
            "mutated and no redirect or secret is produced; every secret value is redacted.",
            _run_oauth_flow,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured OAuth requests: objects with any of url, "
                               "method, headers, body (text or parsed form/JSON), content_type. One "
                               "object is also accepted."),),
            ("oauth", "oidc", "pkce", "redirect-uri"),
            _EX_OAUTH),
        _op("postmessage_review", "Cross-document-messaging (postMessage) review surface",
            "Maps offline the cross-document-messaging review surface of captured HTML / JS: a "
            "'message' event listener whose captured handler body shows no event.origin comparison, a "
            "postMessage send whose captured target origin is the wildcard \"*\", and a 'message' "
            "listener worth a manual read (context). Nothing is fetched, rendered or run and no "
            "JavaScript, message or origin is authored; a flagged snippet is your own captured code, "
            "redacted.",
            _run_postmessage_review,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML / JS documents: objects with any of url "
                               "(a label only), html (the captured markup or script), content_type. "
                               "One object, or a bare markup string, is also accepted."),),
            ("postmessage", "origin-check", "wildcard", "surface"),
            _EX_POSTMESSAGE),
        _op("debug_endpoints_review", "Exposed debug / management / console review surface",
            "Maps offline the exposed debug / management / console review surface of captured "
            "responses: a request URL path matching a known debug / management / console surface "
            "(Actuator, phpinfo, profiler, Werkzeug debugger, H2 console, metrics, .env and more), a "
            "response body with the shape of such a surface, and an interactive GraphQL IDE or API "
            "documentation UI served in the body. Nothing is fetched, resolved or probed; a flagged "
            "path or body excerpt is your own captured data, redacted.",
            _run_debug_endpoints,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url, status "
                               "(coerced to int or null), headers (read only for a declared content "
                               "type), body (response text or parsed JSON). One object is also "
                               "accepted."),),
            ("debug", "management", "actuator", "surface"),
            _EX_DEBUG),
        _op("client_redirect_review", "Client-side / DOM redirect review surface",
            "Maps offline the client-side / DOM redirect review surface of captured documents: a "
            "client-side navigation sink (location assignment, location.assign / replace, "
            "window.open) whose value reads a user-controllable source shape in the same statement, a "
            "<meta http-equiv=refresh> tag carrying a URL target, and a navigation sink driven by a "
            "non-constant value with no recognised source (context). Nothing is fetched, resolved or "
            "run and no redirect payload or off-site URL is produced; a flagged snippet is your own "
            "captured markup / script, redacted.",
            _run_client_redirect,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured documents: objects with any of url (used for "
                               "off-site comparison and as a label), html (the captured markup or "
                               "script), content_type. One object, or a bare string, is also "
                               "accepted."),),
            ("client-redirect", "dom", "open-redirect", "surface"),
            _EX_CLIENT_REDIRECT),
        _op("form_action_review", "Form-action trust review surface",
            "Maps offline the form-action trust review surface of captured HTML: a <form> that posts "
            "to a different origin than the document (raised when it carries a password or payment "
            "field), a form on an HTTPS page with an http:// action (cleartext submission), a submit "
            "control whose formaction overrides the form's action, and an action text that looks "
            "parameter-derived or templated. Nothing is fetched, rendered or resolved over the "
            "network and no field value is read; a flagged action URL is your own captured markup, "
            "redacted.",
            _run_form_action,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML documents: objects with any of url "
                               "(used only to decide the document origin), html (the captured "
                               "markup), content_type. One object, or a bare markup string, is also "
                               "accepted."),),
            ("form-action", "cross-origin", "formaction", "surface"),
            _EX_FORM_ACTION),
    ]
