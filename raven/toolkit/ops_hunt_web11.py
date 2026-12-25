"""Toolkit operation that wraps one round-18 review analyzer.

This module puts one round-18 review analyzer of ``raven.analyzers`` behind the
one toolkit registry, so the local API, the CLI, the web UI and the agent tools
all reach it the same way. The single operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.legacy_plugin_review``: the deprecated browser-plugin embed review
  map of captured HTML documents
  (:func:`raven.analyzers.legacy_plugin.analyze_legacy_plugin`). It points a
  human at the ``<object>`` / ``<embed>`` / ``<applet>`` elements in the
  researcher's own captured markup that reference deprecated plugin content —
  Adobe Flash (SWF), Microsoft Silverlight, Java applets and generic ActiveX
  objects — never a verdict.

Contract of the operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, no document is retrieved, no
  plugin content is loaded, decoded or executed, no URL is resolved over the
  network and no report is emitted. The operation reads data the researcher
  ALREADY captured, against an authorised, in-scope target, inside a program's
  rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no markup, embed, source URL or payload — a value shown is the
  researcher's own captured markup, clipped and credential-redacted.
* The clock is never read. The wrapped analyzer does not read the system clock,
  so this operation reads neither the system clock nor ``ctx.now``.
* ``ctx.scope`` is not used. The wrapped analyzer takes no scope, so this
  operation reads, builds or widens none.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``documents``) is
  re-capped here by a serialized size budget (``_INPUT_BUDGET``) and an
  item-count budget (``_MAX_ITEMS``), in the same style as ``ops_hunt_web9`` /
  ``ops_hunt_web8``. A result that would not fit ``_RESULT_BUDGET`` is refused as
  a whole, so a set of signals is never returned cut.
* Redaction is the job of the wrapped analyzer (pattern/shape based, best
  effort; see its docstring — userinfo and token-like parts of a source URL are
  masked). This module does not weaken it and adds no raw value of its own; the
  operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

The analyzer defines its OWN input dataclass
``CapturedDocument(url, html, content_type)``, so the wrapper builds that
dataclass from the object keys it allows and refuses an unknown key, exactly as
``ops_hunt_web9`` / ``ops_hunt_web8`` do via ``_objects``, so a typo is reported
rather than silently dropped.

Signals are review priorities, never verdicts.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import legacy_plugin

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured documents accepted in one call

# Allowed object keys of the analyzer input dataclass (unknown keys are refused
# so a typo is reported rather than silently dropped). The round-18 legacy-plugin
# analyzer takes the CapturedDocument(url, html, content_type) shape.
_LEGACY_PLUGIN_KEYS = ("url", "html", "content_type")

_LEGACY_PLUGIN_NOTE = (
    "Deprecated browser-plugin embed review map of the captured HTML; nothing was fetched, resolved, "
    "rendered, decoded or run, no plugin content was loaded and no markup, embed or source URL to try "
    "was produced. A flagged element is your own captured markup, clipped and credential-redacted; "
    "whether the browser actually loads or runs this legacy plugin content, and whether the embed "
    "reference is attacker-influenced, is to be confirmed by hand.")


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


# --------------------------------------------------------------------------- run function

def _run_legacy_plugin(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _LEGACY_PLUGIN_KEYS)
    documents = [
        legacy_plugin.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = legacy_plugin.analyze_legacy_plugin(documents)
    return _result(legacy_plugin.ANALYZER, signals, _LEGACY_PLUGIN_NOTE)


# --------------------------------------------------------------------------- example
# The example is ordinary, benign captured data: a saved HTML page that still
# carries an <embed> referencing an Adobe Flash (.swf) movie. No crafted payload,
# markup or source URL to try is invented — the Flash embed here is
# representative captured markup, not an attack string.

_EX_LEGACY_PLUGIN: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/media/player",
        "content_type": "text/html",
        "html": (
            "<!doctype html><html><head><title>Player</title></head><body>"
            "<embed src=\"https://media.example.com/intro/player.swf\" "
            "type=\"application/x-shockwave-flash\" width=\"640\" height=\"480\">"
            "</body></html>")}],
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
        _op("legacy_plugin_review",
            "Deprecated browser-plugin embed (Flash / Silverlight / Java / ActiveX) review map",
            "Maps offline the deprecated browser-plugin embeds in captured HTML markup: an <object> / "
            "<embed> referencing Adobe Flash content (an application/x-shockwave-flash type, a .swf "
            "source, or the Flash ActiveX classid), an <object> / <embed> referencing Microsoft "
            "Silverlight content (an application/x-silverlight type or a .xap source), an <applet> "
            "element or an <object> / <embed> referencing a Java archive (a .jar source/archive or an "
            "application/java-archive type), and a generic <object classid=\"clsid:...\"> ActiveX "
            "object. Only an HTML (or text) document is in scope; a document that is plainly not HTML, "
            "or one with no body, yields no signal. Scanning is bounded regex tokenisation, not tree "
            "construction, so script-injected markup is invisible and malformed markup never raises. "
            "Nothing is fetched, rendered, resolved or run and no markup, embed or source URL is "
            "produced; a flagged element is your own captured markup, clipped and credential-redacted.",
            _run_legacy_plugin,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured documents: objects with any of url (the address "
                               "the document was served from; used only to note the document host and to "
                               "label the signal, never fetched), html (the captured markup as a string "
                               "or bytes; scanned with bounded regex for <object> / <embed> / <applet> "
                               "plugin embeds), content_type (the recorded response type; used only to "
                               "skip a saved response that is plainly not HTML). One object is also "
                               "accepted."),),
            ("legacy-plugin", "flash", "silverlight", "java-applet", "activex", "surface"),
            _EX_LEGACY_PLUGIN),
    ]
