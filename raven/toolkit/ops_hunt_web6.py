"""Toolkit operations that wrap three round-13 review analyzers.

These operations put three round-13 review analyzers of ``raven.analyzers``
behind the one toolkit registry, so the local API, the CLI, the web UI and the
agent tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.meta_refresh_review``: the ``<meta http-equiv="refresh">``
  redirect review surface of captured HTML
  (:func:`raven.analyzers.meta_refresh.analyze_meta_refresh`).
* ``analyzers.mixed_content_review``: the mixed-content (``http`` subresource on
  an ``https`` page) review surface of captured HTML
  (:func:`raven.analyzers.mixed_content.analyze_mixed_content`).
* ``analyzers.error_verbosity_review``: the verbose-error / information-
  disclosure review surface of captured responses
  (:func:`raven.analyzers.error_verbosity.analyze_error_verbosity`).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, no refresh is followed, no
  subresource is loaded and no response is probed. Each operation reads data the
  researcher ALREADY captured, against an authorised, in-scope target, inside a
  program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no redirect target, subresource, error, path or off-site URL —
  a value shown is the researcher's own captured input, redacted.
* The clock is never read. None of these analyzers reads the system clock, so no
  operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. None of the wrapped analyzers takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``documents`` or
  ``responses``) is re-capped here by a serialized size budget
  (``_INPUT_BUDGET``) and an item-count budget (``_MAX_ITEMS``), in the same
  style as ``ops_hunt_web5`` / ``ops_hunt_inject5``. A result that would not fit
  ``_RESULT_BUDGET`` is refused as a whole, so a set of signals is never
  returned cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own; every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass with a per-module field set, so
each wrapper builds that module's dataclass from the object keys it allows and
refuses an unknown key, exactly as ``ops_hunt_web5`` / ``ops_hunt_inject5`` do,
so a typo is reported rather than silently dropped. A captured ``status`` is
coerced to an int or ``None`` the same way ``ops_hunt_web5`` coerces it.

Signals are review priorities, never verdicts.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    error_verbosity,
    meta_refresh,
    mixed_content,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured documents / responses accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped).
_META_REFRESH_KEYS = ("url", "html", "content_type")
_MIXED_CONTENT_KEYS = ("url", "html", "content_type")
_ERROR_VERBOSITY_KEYS = ("url", "status", "headers", "body")

_META_REFRESH_NOTE = (
    "Meta-refresh redirect review surface of the captured HTML; nothing was fetched, resolved or "
    "followed, and no redirect target or off-site URL to try was produced. A flagged tag is your own "
    "captured markup, redacted; whether the application serves this refresh and whether its target can "
    "be influenced off an intended allowlist is to be confirmed by hand.")
_MIXED_CONTENT_NOTE = (
    "Mixed-content review surface of the captured HTML; nothing was fetched, loaded, rendered or "
    "resolved, and no subresource or off-site URL to try was produced. A flagged reference is your own "
    "captured markup, redacted; whether the browser actually loads, blocks or upgrades this http "
    "reference on the https page is to be confirmed by hand.")
_ERROR_VERBOSITY_NOTE = (
    "Verbose-error / information-disclosure review surface of the captured responses; nothing was "
    "fetched, probed or run, and no error, path or payload to try was produced. A flagged excerpt is "
    "your own captured body or header, clipped and redacted (a filesystem path is redacted); whether "
    "the disclosure is sensitive or reaches an end user is to be confirmed by hand.")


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
    """Coerce a captured status to an int, or None, exactly as ops_hunt_web5 does."""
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

def _run_meta_refresh(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _META_REFRESH_KEYS)
    documents = [
        meta_refresh.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = meta_refresh.analyze_meta_refresh(documents)
    return _result(meta_refresh.ANALYZER, signals, _META_REFRESH_NOTE)


def _run_mixed_content(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _MIXED_CONTENT_KEYS)
    documents = [
        mixed_content.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = mixed_content.analyze_mixed_content(documents)
    return _result(mixed_content.ANALYZER, signals, _MIXED_CONTENT_NOTE)


def _run_error_verbosity(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _ERROR_VERBOSITY_KEYS)
    responses = [
        error_verbosity.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = error_verbosity.analyze_error_verbosity(responses)
    return _result(error_verbosity.ANALYZER, signals, _ERROR_VERBOSITY_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (a page that bounces to another
# host via a meta refresh, an https page loading an image over plain http, a
# response that declares an ordinary server version banner). No crafted payload,
# redirect, subresource, error or off-site URL to try appears; an off-origin host
# or an http reference here is representative captured data, not an attack string.

_EX_META_REFRESH: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/moved",
        "html": "<html><head><meta http-equiv=\"refresh\" "
                "content=\"0;url=https://status.example.net/\"></head></html>"}],
}
_EX_MIXED_CONTENT: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/",
        "html": "<html><body><img src=\"http://img.example.net/logo.png\"></body></html>"}],
}
_EX_ERROR_VERBOSITY: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Server": "nginx/1.18.0"}}],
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
        _op("meta_refresh_review", "Meta-refresh redirect review surface",
            "Maps offline the <meta http-equiv=refresh> redirect review surface of captured HTML: a "
            "refresh target that resolves off-origin relative to the document, one carrying a query "
            "string or a templating marker (so it may be parameter-derived), one that is protocol-"
            "relative or uses a non-http(s) scheme, and a 0-second refresh that bounces straight to an "
            "off-origin host. Nothing is fetched, resolved or followed and no redirect target is "
            "produced; a flagged tag is your own captured markup, redacted.",
            _run_meta_refresh,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML documents: objects with any of url (used "
                               "to decide the document origin and as a label), html (the captured "
                               "markup), content_type. One object is also accepted."),),
            ("meta-refresh", "redirect", "open-redirect", "surface"),
            _EX_META_REFRESH),
        _op("mixed_content_review", "Mixed-content review surface",
            "Maps offline the mixed-content review surface of captured HTML: an https document that "
            "references an http subresource the browser treats as active content (script, stylesheet, "
            "iframe, form action), one it treats as passive content (img, audio, video, source), and a "
            "protocol-relative (//host) subresource that adopts the page scheme. Only an https document "
            "is in scope. Nothing is fetched, loaded, rendered or resolved and no subresource is "
            "produced; a flagged reference is your own captured markup, redacted.",
            _run_mixed_content,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML documents: objects with any of url (the "
                               "address the document was served from, used only to decide the document "
                               "scheme; only an https document is in scope), html (the captured "
                               "markup), content_type. One object is also accepted."),),
            ("mixed-content", "https", "subresource", "surface"),
            _EX_MIXED_CONTENT),
        _op("error_verbosity_review", "Verbose-error / information-disclosure review surface",
            "Maps offline the verbose-error / information-disclosure review surface of captured "
            "responses: a language / framework stack trace in the body, a database error string, an "
            "absolute server filesystem path (redacted), a server / framework version banner in a "
            "header or body, and a debug-page marker. A 4xx/5xx status raises the review priority. "
            "Nothing is fetched, probed or run and no error, path or payload is produced; a flagged "
            "excerpt is your own captured body or header, clipped and redacted.",
            _run_error_verbosity,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url (a label), "
                               "status (coerced to int or null; a 4xx/5xx raises the review priority), "
                               "headers (a mapping or [name, value] pairs, read only for version "
                               "banners), body (text, bytes or parsed JSON). One object is also "
                               "accepted."),),
            ("error-verbosity", "info-leak", "stack-trace", "surface"),
            _EX_ERROR_VERBOSITY),
    ]
