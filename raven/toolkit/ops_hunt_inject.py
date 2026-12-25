"""Toolkit operations that wrap the round-6 injection / trust review analyzers.

These operations put the seven round-6 review analyzers of ``raven.analyzers``
behind the one toolkit registry, so the local API, the CLI, the web UI and the
agent tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.open_redirect_review``: the open-redirect / unvalidated-forward
  review surface of captured requests
  (:func:`raven.analyzers.open_redirect.analyze_open_redirect`).
* ``analyzers.ssti_markers``: a detection-only catalogue of server-side
  template-expression markers in captured data
  (:func:`raven.analyzers.ssti_surface.analyze_ssti_surface`).
* ``analyzers.cmd_injection_surface``: the OS-command-injection review surface
  of captured requests
  (:func:`raven.analyzers.cmd_injection_surface.analyze_cmd_injection_surface`).
* ``analyzers.ldap_injection_surface``: the LDAP-injection review surface of
  captured requests
  (:func:`raven.analyzers.ldap_injection_surface.analyze_ldap_injection_surface`).
* ``analyzers.xpath_injection_surface``: the XPath / XQuery injection review
  surface of captured requests
  (:func:`raven.analyzers.xpath_injection_surface.analyze_xpath_injection_surface`).
* ``analyzers.prototype_pollution_review``: the JavaScript prototype-pollution
  review surface of captured requests
  (:func:`raven.analyzers.prototype_pollution.analyze_prototype_pollution`).
* ``analyzers.resource_integrity_review``: the subresource-trust (SRI) review
  surface of captured HTML documents
  (:func:`raven.analyzers.resource_integrity.analyze_resource_integrity`).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, and no XML or template is
  parsed or evaluated. Each operation reads data the researcher ALREADY
  captured, against an authorised, in-scope target, inside a program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no redirect, template, command, filter or property payload — a
  value shown is the researcher's own captured input, redacted.
* The clock is never read. None of these analyzers takes a timestamp, so no
  operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. None of the wrapped analyzers takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``requests`` or, for the
  resource-integrity map, ``documents``) is re-capped here by a serialized size
  budget (``_INPUT_BUDGET``) and an item-count budget (``_MAX_ITEMS``), in the
  same style as ``ops_hunt_vulns`` / ``ops_hunt_web``. A result that would not
  fit ``_RESULT_BUDGET`` is refused as a whole, so a set of signals is never
  returned cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own; every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass (six a ``CapturedRequest`` with a
per-module field set, one a ``CapturedDocument``), so each wrapper builds that
module's dataclass from the object keys it allows and refuses an unknown key,
exactly as ``ops_hunt_vulns`` does, so a typo is reported rather than silently
dropped.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    cmd_injection_surface,
    ldap_injection_surface,
    open_redirect,
    prototype_pollution,
    resource_integrity,
    ssti_surface,
    xpath_injection_surface,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured requests / documents accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped).
_OPEN_REDIRECT_KEYS = ("url", "method", "headers", "body", "content_type",
                       "response_headers", "response_status")
_SSTI_KEYS = ("url", "method", "headers", "body", "content_type", "response_body")
_CMD_KEYS = ("url", "method", "headers", "body", "content_type")
_LDAP_KEYS = ("url", "method", "headers", "body", "content_type")
_XPATH_KEYS = ("url", "method", "headers", "body", "content_type")
_PROTO_KEYS = ("url", "method", "headers", "body", "content_type")
_RESOURCE_KEYS = ("url", "html", "content_type")

_OPEN_REDIRECT_NOTE = (
    "Open-redirect / unvalidated-forward review surface of the requests you captured; nothing was "
    "resolved, followed or sent, and no redirect payload or off-site URL to try was produced. A "
    "flagged value is your own captured input, redacted; replay it by hand and watch where (if "
    "anywhere) the application finally redirects.")
_SSTI_NOTE = (
    "Detection-only catalogue of server-side template-expression markers in the captured data; "
    "nothing was rendered, evaluated or computed. A matching delimiter shape is a place to read the "
    "server code by hand, not proof that anything is evaluated server-side.")
_CMD_NOTE = (
    "OS-command-injection review surface of the captured requests; nothing was run, and no shell or "
    "command payload was produced. Shell metacharacters in a value are extremely common in ordinary "
    "data; a flagged value is your own capture, redacted, marking a place to read the code by hand.")
_LDAP_NOTE = (
    "LDAP-injection review surface of the captured requests; no directory was contacted and no "
    "filter string was crafted. A flagged value is your own captured input, redacted; replay it by "
    "hand to compare how the application answers a filter metacharacter versus a plain literal.")
_XPATH_NOTE = (
    "XPath / XQuery injection review surface of the captured requests; no XML or XPath was parsed or "
    "evaluated, and no query string was crafted. A flagged value is your own captured input, "
    "redacted, marking a place to read the server code by hand.")
_PROTO_NOTE = (
    "Prototype-pollution review surface of the captured requests; nothing was parsed to act on and "
    "no polluting payload was produced. A flagged key is a property name already present in your "
    "capture, named neutrally, not proof that any object prototype is reached.")
_RESOURCE_NOTE = (
    "Subresource-trust (SRI) review surface of the captured HTML; no document was fetched and no "
    "markup was executed. A flagged subresource is one already present in your captured document; "
    "confirm by hand whether a missing or mismatched integrity attribute matters for that origin.")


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

def _run_open_redirect(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _OPEN_REDIRECT_KEYS)
    requests = [
        open_redirect.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"),
            response_headers=obj.get("response_headers"),
            response_status=obj.get("response_status")
            if isinstance(obj.get("response_status"), int) else None)
        for obj in objects
    ]
    signals = open_redirect.analyze_open_redirect(requests)
    return _result(open_redirect.ANALYZER, signals, _OPEN_REDIRECT_NOTE)


def _run_ssti(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _SSTI_KEYS)
    requests = [
        ssti_surface.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"),
            response_body=obj.get("response_body"))
        for obj in objects
    ]
    signals = ssti_surface.analyze_ssti_surface(requests)
    return _result(ssti_surface.ANALYZER, signals, _SSTI_NOTE)


def _run_cmd_injection(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _CMD_KEYS)
    requests = [
        cmd_injection_surface.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = cmd_injection_surface.analyze_cmd_injection_surface(requests)
    return _result(cmd_injection_surface.ANALYZER, signals, _CMD_NOTE)


def _run_ldap_injection(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _LDAP_KEYS)
    requests = [
        ldap_injection_surface.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = ldap_injection_surface.analyze_ldap_injection_surface(requests)
    return _result(ldap_injection_surface.ANALYZER, signals, _LDAP_NOTE)


def _run_xpath_injection(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _XPATH_KEYS)
    requests = [
        xpath_injection_surface.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = xpath_injection_surface.analyze_xpath_injection_surface(requests)
    return _result(xpath_injection_surface.ANALYZER, signals, _XPATH_NOTE)


def _run_prototype_pollution(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _PROTO_KEYS)
    requests = [
        prototype_pollution.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = prototype_pollution.analyze_prototype_pollution(requests)
    return _result(prototype_pollution.ANALYZER, signals, _PROTO_NOTE)


def _run_resource_integrity(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _RESOURCE_KEYS)
    documents = [
        resource_integrity.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = resource_integrity.analyze_resource_integrity(documents)
    return _result(resource_integrity.ANALYZER, signals, _RESOURCE_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (a plain path, a plain host, a
# recorded content type, an ordinary subresource), never a crafted payload.

_EX_OPEN_REDIRECT: Dict[str, Any] = {
    "requests": [{"url": "https://app.example.com/login?next=/dashboard"}],
}
_EX_SSTI: Dict[str, Any] = {
    "requests": [{"url": "https://app.example.com/render", "content_type": "application/x-tpl"}],
}
_EX_CMD: Dict[str, Any] = {
    "requests": [{"url": "https://app.example.com/diagnostics?host=status.example.com"}],
}
_EX_LDAP: Dict[str, Any] = {
    "requests": [{"url": "https://directory.example.com/people?cn=Jordan+Lee"}],
}
_EX_XPATH: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/search", "method": "POST",
        "content_type": "application/xml",
        "body": "<search><name>umbrella</name></search>"}],
}
_EX_PROTO: Dict[str, Any] = {
    "requests": [{"url": "https://app.example.com/preferences?constructor=1"}],
}
_EX_RESOURCE: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/",
        "html": "<script src=\"https://cdn.example.com/app.js\"></script>"}],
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
        _op("open_redirect_review", "Open-redirect / unvalidated-forward review surface",
            "Maps offline the open-redirect review surface of captured requests: parameters named "
            "like a redirect target whose captured value is a URL, a bare host or a path; response "
            "Location headers that already point off-site; and redirect values whose shape "
            "(protocol-relative prefix, encoded slashes, @/backslash/unicode host tricks) can slip "
            "past a naive allowlist. Nothing is resolved, followed or sent, and no payload is made; "
            "a flagged value is your own captured input, redacted.",
            _run_open_redirect,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url, method, "
                               "headers, body, content_type, response_headers, response_status. One "
                               "object (not wrapped in a list) is also accepted."),),
            ("open-redirect", "forward", "location", "surface"),
            _EX_OPEN_REDIRECT),
        _op("ssti_markers", "Server-side template-injection marker catalogue",
            "Catalogues offline the server-side template-expression markers in captured data: "
            "captured input values already carrying a template-expression delimiter shape, those "
            "same shapes reflected verbatim in a captured response body, and templating-context "
            "markers (a content type naming a template engine, template-comment/directive artifacts "
            "in a response). Nothing is rendered, evaluated or computed; a matching shape is a place "
            "to read the server code by hand.",
            _run_ssti,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url, method, "
                               "headers, body, content_type, response_body. One object is also "
                               "accepted."),),
            ("ssti", "template", "markers", "surface"),
            _EX_SSTI),
        _op("cmd_injection_surface", "OS-command-injection review surface",
            "Maps offline the OS-command-injection review surface of captured requests: fields whose "
            "name reads like a command sink (cmd, exec, ping, host, filename, path), values that "
            "already carry shell metacharacters, and values that look like a filesystem path or a "
            "bare binary name in a command-named field. Nothing is run and no shell or command "
            "payload is produced; a flagged value is your own capture, redacted.",
            _run_cmd_injection,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with url and optionally "
                               "method, headers, body, content_type. One object is also accepted."),),
            ("command-injection", "shell", "rce", "surface"),
            _EX_CMD),
        _op("ldap_injection_surface", "LDAP-injection review surface",
            "Maps offline the LDAP-injection review surface of captured requests: parameters and "
            "JSON fields whose name reads like a directory / search input (login or account name, a "
            "directory attribute, a group or member reference, a generic search box), and captured "
            "values that already contain an LDAP filter metacharacter or filter-grammar token shape. "
            "No directory is contacted and no filter string is crafted; a flagged value is your own "
            "capture, redacted.",
            _run_ldap_injection,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with url and optionally "
                               "method, headers, body, content_type. One object is also accepted."),),
            ("ldap", "directory", "filter", "surface"),
            _EX_LDAP),
        _op("xpath_injection_surface", "XPath / XQuery injection review surface",
            "Maps offline the XPath / XQuery injection review surface of captured requests: fields "
            "whose name reads like an input fed into an XML query (user, id, node, path, query, "
            "search, filter), captured values already carrying an XPath metacharacter or "
            "filter-grammar token shape, and an XML request/response context. No XML or XPath is "
            "parsed or evaluated and no query string is crafted; a flagged value is your own capture.",
            _run_xpath_injection,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with url and optionally "
                               "method, headers, body, content_type. One object is also accepted."),),
            ("xpath", "xquery", "xml", "surface"),
            _EX_XPATH),
        _op("prototype_pollution_review", "Prototype-pollution review surface",
            "Maps offline the JavaScript prototype-pollution review surface of captured requests: "
            "parameter names, bracketed-path segments and JSON keys that reach an object prototype "
            "in common engines (__proto__, constructor, prototype), including encoded forms. Nothing "
            "is parsed to act on and no polluting payload is produced; a flagged key is a property "
            "name already present in your capture, named neutrally.",
            _run_prototype_pollution,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with url and optionally "
                               "method, headers, body, content_type. One object is also accepted."),),
            ("prototype-pollution", "javascript", "proto", "surface"),
            _EX_PROTO),
        _op("resource_integrity_review", "Subresource-integrity (SRI) review surface",
            "Maps offline the subresource-trust review surface of captured HTML documents: "
            "cross-origin script and stylesheet subresources carrying no integrity attribute, "
            "an integrity attribute without crossorigin (or the other way round), and mismatched "
            "forms, read by string parsing only. No document is fetched and no markup is executed; "
            "a flagged subresource is one already present in your captured document.",
            _run_resource_integrity,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML documents: objects with any of url, "
                               "html (the captured markup), content_type. One object is also "
                               "accepted."),),
            ("sri", "subresource", "integrity", "surface"),
            _EX_RESOURCE),
    ]
