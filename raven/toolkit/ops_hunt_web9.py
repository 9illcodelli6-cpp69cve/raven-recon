"""Toolkit operation that wraps one round-16 review analyzer.

This module puts one round-16 review analyzer of ``raven.analyzers`` behind the
one toolkit registry, so the local API, the CLI, the web UI and the agent tools
all reach it the same way. The single operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.webmanifest_review``: the PWA Web App Manifest
  (``manifest.json`` / ``.webmanifest``) posture review of a captured response
  (:func:`raven.analyzers.webmanifest.analyze_webmanifest`). It points a human
  at manifest shapes worth a closer look — an off-origin ``start_url`` /
  ``scope`` / ``share_target`` action, a root ``scope``, a ``related_applications``
  entry or an icon ``src`` that leaves the manifest's own origin — never a
  verdict.

Contract of the operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, no manifest is retrieved, no
  URL is resolved over the network and no report is emitted. The operation reads
  data the researcher ALREADY captured, against an authorised, in-scope target,
  inside a program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour in a browser by hand before anything here becomes a
  finding. The wording stays neutral: nothing is labelled "vulnerable" or
  "exploitable", and a fact the captured data does not establish is reported by
  the wrapped module as "to be confirmed", never guessed. This module adds no
  verdict of its own, and it invents no start_url, scope, icon, share target or
  off-site URL — a value shown is the researcher's own captured manifest,
  clipped and credential-redacted.
* The clock is never read. The wrapped analyzer does not read the system clock,
  so this operation reads neither the system clock nor ``ctx.now``.
* ``ctx.scope`` is not used. The wrapped analyzer takes no scope, so this
  operation reads, builds or widens none.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``responses``) is
  re-capped here by a serialized size budget (``_INPUT_BUDGET``) and an
  item-count budget (``_MAX_ITEMS``), in the same style as ``ops_hunt_web8`` /
  ``ops_hunt_web6``. A result that would not fit ``_RESULT_BUDGET`` is refused as
  a whole, so a set of signals is never returned cut.
* Redaction is the job of the wrapped analyzer (pattern/shape based, best
  effort; see its docstring). This module does not weaken it and adds no raw
  value of its own; the operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

The analyzer defines its OWN input dataclass
``CapturedResponse(url, status, headers, body)``, so the wrapper builds that
dataclass from the object keys it allows and refuses an unknown key, exactly as
``ops_hunt_web8`` / ``ops_hunt_web6`` do via ``_objects``, so a typo is reported
rather than silently dropped. A captured ``status`` is coerced to an int or
``None`` the same way ``ops_hunt_web8`` coerces it.

Signals are review priorities, never verdicts.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import webmanifest

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured responses accepted in one call

# Allowed object keys of the analyzer input dataclass (unknown keys are refused
# so a typo is reported rather than silently dropped). The round-16 webmanifest
# analyzer takes the CapturedResponse(url, status, headers, body) shape.
_WEBMANIFEST_KEYS = ("url", "status", "headers", "body")

_WEBMANIFEST_NOTE = (
    "PWA Web App Manifest (manifest.json / .webmanifest) posture review of the captured response; "
    "nothing was fetched, resolved, run or installed, and no start_url, scope, icon, share target or "
    "off-site URL to try was produced. A flagged field is your own captured manifest, clipped and "
    "credential-redacted; whether an off-origin or broad manifest field has a real effect on the live "
    "app is to be confirmed by hand in a browser.")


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
    """Coerce a captured status to an int, or None, exactly as ops_hunt_web8 does."""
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


# --------------------------------------------------------------------------- run function

def _run_webmanifest(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _WEBMANIFEST_KEYS)
    responses = [
        webmanifest.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = webmanifest.analyze_webmanifest(responses)
    return _result(webmanifest.ANALYZER, signals, _WEBMANIFEST_NOTE)


# --------------------------------------------------------------------------- example
# The example is ordinary, benign captured data: a captured manifest.json whose
# start_url resolves to another host than the manifest's own origin. No crafted
# payload, redirect, scope or off-site URL to try is invented — the off-origin
# start_url here is representative captured data, not an attack string.

_EX_WEBMANIFEST: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/manifest.json",
        "status": 200,
        "headers": {"Content-Type": "application/manifest+json"},
        "body": {
            "name": "Example App",
            "short_name": "Example",
            "display": "standalone",
            "start_url": "https://cdn.example.net/app/",
            "icons": [{"src": "/icons/192.png", "sizes": "192x192", "type": "image/png"}]}}],
}


# --------------------------------------------------------------------------- registry entry

def _op(name: str, title: str, summary: str,
        run: Callable[[Dict[str, Any], OpContext], Any], params: Tuple[Param, ...],
        tags: Tuple[str, ...], example: Mapping[str, Any]) -> Operation:
    return Operation(id=f"{_GROUP}.{name}", title=title, summary=summary, run=run, params=params,
                     returns="json", tags=tags, example=example)


def operations() -> List[Operation]:
    """The operations of this module, in a stable order."""
    return [
        _op("webmanifest_review",
            "PWA Web App Manifest (manifest.json / .webmanifest) posture review",
            "Reviews offline the PWA Web App Manifest posture of a captured response — one detected by "
            "its application/manifest+json content type, a url ending .webmanifest / manifest.json, or "
            "manifest-ish JSON keys: a start_url that resolves to a different origin than the manifest's "
            "own, a scope that resolves off-origin, a scope that covers the site root (note), a "
            "related_applications entry that points to a third-party url or carries an app id (note), an "
            "icon src that resolves off-origin or to http on an https manifest (note), and a "
            "share_target action that resolves off-origin. A body that is not actually a manifest yields "
            "no signal. Nothing is fetched, resolved, run or installed and no start_url, scope or url is "
            "produced; a flagged value is your own captured manifest, clipped and credential-redacted.",
            _run_webmanifest,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url (its origin "
                               "is what the manifest's start_url, scope, icon and share_target urls are "
                               "resolved against and compared to, and it labels the signal), status "
                               "(coerced to int or null, context only), headers (a mapping or "
                               "[name, value] pairs, read for the Content-Type used to detect a "
                               "manifest), body (the captured manifest as a JSON object, or as text / "
                               "bytes parsed as JSON by the analyzer). One object is also accepted."),),
            ("webmanifest", "manifest", "pwa", "start-url", "scope", "surface"),
            _EX_WEBMANIFEST),
    ]
