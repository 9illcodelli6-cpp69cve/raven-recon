"""Toolkit operations that wrap the round-11 browser / client review analyzers.

These operations put four round-11 review analyzers of ``raven.analyzers``
behind the one toolkit registry, so the local API, the CLI, the web UI and the
agent tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.csti_surface_review``: the client-side-template-injection (CSTI)
  review surface of captured HTML
  (:func:`raven.analyzers.csti_surface.analyze_csti_surface`).
* ``analyzers.iframe_embed_review``: the embedded-frame trust review surface of
  captured HTML (:func:`raven.analyzers.iframe_embed.analyze_iframe_embed`).
* ``analyzers.service_worker_review``: the service-worker review surface of
  captured HTML / JS
  (:func:`raven.analyzers.service_worker.analyze_service_worker`).
* ``analyzers.permissions_policy_review``: the Permissions-Policy /
  Feature-Policy posture review of captured responses
  (:func:`raven.analyzers.permissions_policy.analyze_permissions_policy`).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, and no page is rendered, no
  JavaScript is executed, no service worker is registered, no frame is loaded
  and no header is requested over the network. Each operation reads data the
  researcher ALREADY captured, against an authorised, in-scope target, inside a
  program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no payload, template, origin, frame, script or off-site URL — a
  value shown is the researcher's own captured input, redacted.
* The clock is never read. None of these analyzers reads the system clock, so no
  operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. None of the wrapped analyzers takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``documents`` or
  ``responses``) is re-capped here by a serialized size budget
  (``_INPUT_BUDGET``) and an item-count budget (``_MAX_ITEMS``), in the same
  style as ``ops_hunt_vulns`` / ``ops_hunt_inject4``. A result that would not fit
  ``_RESULT_BUDGET`` is refused as a whole, so a set of signals is never returned
  cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own; every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass with a per-module field set, so
each wrapper builds that module's dataclass from the object keys it allows and
refuses an unknown key, exactly as ``ops_hunt_inject4`` does, so a typo is
reported rather than silently dropped. A captured ``status`` is coerced to an
int or ``None`` the same way ``ops_hunt_inject4`` coerces it.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    csti_surface,
    iframe_embed,
    permissions_policy,
    service_worker,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured documents / responses accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped).
_CSTI_KEYS = ("url", "html", "content_type")
_IFRAME_KEYS = ("url", "html", "content_type")
_SERVICE_WORKER_KEYS = ("url", "html", "content_type")
_PERMISSIONS_POLICY_KEYS = ("url", "status", "headers")

_CSTI_NOTE = (
    "Client-side-template-injection (CSTI) review surface of the captured HTML; nothing was "
    "fetched, rendered or run, and no template, delimiter or payload to try was produced. A flagged "
    "snippet is your own captured markup, redacted; whether a framework renders attacker-influenced "
    "content in the browser rather than escaping it is to be confirmed by hand.")
_IFRAME_NOTE = (
    "Embedded-frame trust review surface of the captured HTML; nothing was fetched, rendered or "
    "resolved over the network, and no frame, origin or off-site URL to try was produced. A flagged "
    "iframe attribute is your own captured markup, redacted; whether an embedded frame's isolation "
    "or granted capabilities are safe is to be confirmed by hand.")
_SERVICE_WORKER_NOTE = (
    "Service-worker review surface of the captured HTML / JS; nothing was fetched, registered or "
    "run, and no registration, scope or script URL to try was produced. A flagged snippet is your "
    "own captured code, redacted; whether a registration's scope is broad or its script URL is "
    "attacker-influenced is to be confirmed by hand.")
_PERMISSIONS_POLICY_NOTE = (
    "Permissions-Policy / Feature-Policy posture review of the captured responses; nothing was "
    "fetched, resolved or sent, and no header or directive to try was produced. A flagged directive "
    "is your own captured response header, redacted; whether a powerful feature is actually reachable "
    "and misused is to be confirmed by hand.")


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
    """Coerce a captured status to an int, or None, exactly as ops_hunt_inject4 does."""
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

def _run_csti_surface(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _CSTI_KEYS)
    documents = [
        csti_surface.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = csti_surface.analyze_csti_surface(documents)
    return _result(csti_surface.ANALYZER, signals, _CSTI_NOTE)


def _run_iframe_embed(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _IFRAME_KEYS)
    documents = [
        iframe_embed.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = iframe_embed.analyze_iframe_embed(documents)
    return _result(iframe_embed.ANALYZER, signals, _IFRAME_NOTE)


def _run_service_worker(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _SERVICE_WORKER_KEYS)
    documents = [
        service_worker.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = service_worker.analyze_service_worker(documents)
    return _result(service_worker.ANALYZER, signals, _SERVICE_WORKER_NOTE)


def _run_permissions_policy(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _PERMISSIONS_POLICY_KEYS)
    responses = [
        permissions_policy.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"))
        for obj in objects
    ]
    signals = permissions_policy.analyze_permissions_policy(responses)
    return _result(permissions_policy.ANALYZER, signals, _PERMISSIONS_POLICY_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (a page running a client
# template framework, a page embedding a third-party frame, a page registering a
# service worker from a nested path, a normal HTML response with no permissions
# policy). No crafted payload, template, origin, frame, script or off-site URL
# appears; delimiter characters are assembled from pieces, never a crafted
# literal.

_OB, _CB = "{" + "{", "}" + "}"     # {{ }} interpolation shape, benign

_EX_CSTI: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/p",
        "html": "<html ng-app=\"shop\"><body ng-controller=\"Main\"><p>"
                + _OB + " user.name " + _CB + "</p></body></html>"}],
}
_EX_IFRAME: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/dashboard",
        "html": "<iframe src=\"https://widgets.partner.io/w\"></iframe>"}],
}
_EX_SERVICE_WORKER: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/app.js",
        "html": "navigator.serviceWorker.register('/assets/js/sw.js');"}],
}
_EX_PERMISSIONS_POLICY: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html"}}],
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
        _op("csti_surface_review", "Client-side-template-injection (CSTI) review surface",
            "Maps offline the client-side-template-injection review surface of captured HTML: a page "
            "carrying a client template framework context (AngularJS, Angular, Vue) together with a "
            "double-brace interpolation shape, other client template delimiters in a framework "
            "context, and a directive that renders raw unescaped HTML (v-html, ng-bind-html, "
            "[innerHTML]). Nothing is fetched, rendered or run and no template or payload is produced; "
            "a flagged snippet is your own captured markup, redacted.",
            _run_csti_surface,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML documents: objects with any of url (a "
                               "label only), html (the captured markup), content_type. One object is "
                               "also accepted."),),
            ("csti", "template", "angular", "vue"),
            _EX_CSTI),
        _op("iframe_embed_review", "Embedded-frame trust review surface",
            "Maps offline the embedded-frame trust review surface of captured HTML: an <iframe> "
            "embedding off-origin content with no sandbox, a sandbox whose tokens re-grant an "
            "un-sandboxed combination, a broad allow / legacy capability grant to an off-origin frame, "
            "an off-origin iframe src (context), and a srcdoc iframe whose inline markup carries a "
            "<script>. Nothing is fetched, rendered or resolved and no frame or origin is produced; a "
            "flagged attribute is your own captured markup, redacted.",
            _run_iframe_embed,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML documents: objects with any of url (used "
                               "to decide the document origin and as a label), html (the captured "
                               "markup), content_type. One object is also accepted."),),
            ("iframe", "sandbox", "embed", "surface"),
            _EX_IFRAME),
        _op("service_worker_review", "Service-worker review surface",
            "Maps offline the service-worker review surface of captured HTML / JS: a registration with "
            "a broad (origin-root) scope, a registration whose script URL reads a user-controllable "
            "source shape, an importScripts target on a different host, and a registration worth a "
            "manual read (context). Nothing is fetched, registered or run and no registration or "
            "script URL is produced; a flagged snippet is your own captured code, redacted.",
            _run_service_worker,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML / JS documents: objects with any of url "
                               "(used for off-host comparison and as a label), html (the captured "
                               "markup or script), content_type. One object is also accepted."),),
            ("service-worker", "scope", "importscripts", "surface"),
            _EX_SERVICE_WORKER),
        _op("permissions_policy_review", "Permissions-Policy / Feature-Policy posture review",
            "Reviews offline the Permissions-Policy / Feature-Policy posture of captured responses: a "
            "powerful feature granted broadly (to every origin, '*'), an HTML response with no "
            "permissions policy at all, a legacy Feature-Policy header still in use, and a malformed "
            "directive. Nothing is fetched, resolved or sent and no header or directive is produced; a "
            "flagged directive is your own captured response header, redacted.",
            _run_permissions_policy,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url, status "
                               "(coerced to int or null), headers (a mapping or [name, value] pairs). "
                               "One object is also accepted."),),
            ("permissions-policy", "feature-policy", "headers", "surface"),
            _EX_PERMISSIONS_POLICY),
    ]
