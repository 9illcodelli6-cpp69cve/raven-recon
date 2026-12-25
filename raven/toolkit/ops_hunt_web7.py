"""Toolkit operations that wrap two round-14 review analyzers.

These operations put two round-14 review analyzers of ``raven.analyzers`` behind
the one toolkit registry, so the local API, the CLI, the web UI and the agent
tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.hsts_review``: the HTTP Strict-Transport-Security (HSTS) header
  posture review of captured responses
  (:func:`raven.analyzers.hsts.analyze_hsts`). Only an https response is in
  scope; an http response produces no signal (that is
  ``cleartext_transport``'s job, not this one).
* ``analyzers.webauthn_review``: the WebAuthn / FIDO2 credential-options posture
  review of captured responses
  (:func:`raven.analyzers.webauthn.analyze_webauthn`). The captured ``challenge``
  value is redacted by the wrapped analyzer; only its decoded byte length is
  reported.

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, no response is probed, no
  header is requested over the network and no ceremony is performed. Each
  operation reads data the researcher ALREADY captured, against an authorised,
  in-scope target, inside a program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no header, directive, challenge, origin or off-site URL — a
  value shown is the researcher's own captured input, redacted.
* The clock is never read. Neither wrapped analyzer reads the system clock, so
  no operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. Neither wrapped analyzer takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``responses``) is
  re-capped here by a serialized size budget (``_INPUT_BUDGET``) and an
  item-count budget (``_MAX_ITEMS``), in the same style as ``ops_hunt_web6`` /
  ``ops_hunt_web5``. A result that would not fit ``_RESULT_BUDGET`` is refused as
  a whole, so a set of signals is never returned cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings — the WebAuthn ``challenge`` is redacted to a byte
  length). This module does not weaken it and adds no raw value of its own;
  every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass; here both share the response
shape ``CapturedResponse(url, status, headers, body)``, so each wrapper builds
that dataclass from the object keys it allows and refuses an unknown key,
exactly as ``ops_hunt_web6`` / ``ops_hunt_web5`` do, so a typo is reported rather
than silently dropped. A captured ``status`` is coerced to an int or ``None``
the same way ``ops_hunt_web6`` coerces it.

Signals are review priorities, never verdicts.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    hsts,
    webauthn,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured responses accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped). Both round-14 analyzers take
# the same CapturedResponse(url, status, headers, body) shape.
_HSTS_KEYS = ("url", "status", "headers", "body")
_WEBAUTHN_KEYS = ("url", "status", "headers", "body")

_HSTS_NOTE = (
    "HTTP Strict-Transport-Security (HSTS) header posture review of the captured responses; nothing "
    "was fetched, sent, resolved or run, and no header or directive to try was produced. Only an https "
    "response is in scope; an http response is left to cleartext_transport. A flagged value is your own "
    "captured Strict-Transport-Security header, clipped and credential-redacted; whether the live HSTS "
    "posture (and whether the first https visit is protected) is weak is to be confirmed by hand.")
_WEBAUTHN_NOTE = (
    "WebAuthn / FIDO2 credential-options posture review of the captured responses; nothing was "
    "fetched, sent, parsed over the network or run, no ceremony was performed and no option or "
    "challenge to try was produced. A flagged option is derived from your own captured options object; "
    "the challenge value itself is redacted, only its decoded byte length is reported, and whether the "
    "ceremony options are weak against replay or over-broad is to be confirmed by hand.")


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
    """Coerce a captured status to an int, or None, exactly as ops_hunt_web6 does."""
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

def _run_hsts(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _HSTS_KEYS)
    responses = [
        hsts.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = hsts.analyze_hsts(responses)
    return _result(hsts.ANALYZER, signals, _HSTS_NOTE)


def _run_webauthn(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _WEBAUTHN_KEYS)
    responses = [
        webauthn.CapturedResponse(
            url=obj.get("url") or "", status=_int_or_none(obj.get("status")),
            headers=obj.get("headers"), body=obj.get("body"))
        for obj in objects
    ]
    signals = webauthn.analyze_webauthn(responses)
    return _result(webauthn.ANALYZER, signals, _WEBAUTHN_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (an https page that serves no
# Strict-Transport-Security header, and a captured WebAuthn registration-options
# body with ordinary review-worthy posture). No crafted payload, header,
# directive, challenge or off-site URL appears; the challenge is a plain list of
# captured bytes, redacted by the analyzer to a byte length.

_EX_HSTS: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/",
        "status": 200,
        "headers": {"Content-Type": "text/html"}}],
}
_EX_WEBAUTHN: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/webauthn/register",
        "status": 200,
        "body": {
            "challenge": [1, 255, 16, 200, 33, 180, 7, 99, 240, 12, 170, 55,
                          88, 3, 219, 140, 61, 202, 19, 77, 250, 44, 130, 8,
                          166, 211, 29, 95, 248, 6, 122, 193],
            "rp": {"id": "example.com", "name": "Example"},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7}],
            "attestation": "none",
            "authenticatorSelection": {"userVerification": "discouraged"}}}],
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
        _op("hsts_review", "HTTP Strict-Transport-Security (HSTS) posture review",
            "Reviews offline the HSTS (Strict-Transport-Security) header posture of captured https "
            "responses: an https response with no HSTS header at all, a max-age=0 that disables HSTS, a "
            "max-age below the recommended ~6 months, an active policy that omits includeSubDomains, an "
            "active policy that omits preload, and a header with no well-formed max-age. Only an https "
            "response is in scope; an http response yields no signal. Nothing is fetched, sent or "
            "resolved and no header or directive is produced; a flagged value is your own captured "
            "header, clipped and credential-redacted.",
            _run_hsts,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url (its scheme "
                               "decides whether HSTS review applies — https only — and labels the "
                               "signal), status (coerced to int or null, context only), headers (a "
                               "mapping or [name, value] pairs, read for the Strict-Transport-Security "
                               "header), body (accepted but unused by this header review). One object is "
                               "also accepted."),),
            ("hsts", "strict-transport-security", "headers", "surface"),
            _EX_HSTS),
        _op("webauthn_review", "WebAuthn / FIDO2 credential-options posture review",
            "Reviews offline the WebAuthn / FIDO2 ceremony-options posture of a captured "
            "PublicKeyCredentialCreationOptions (registration) or PublicKeyCredentialRequestOptions "
            "(assertion) body: userVerification set to 'discouraged', a challenge that decodes to few "
            "bytes or looks low-entropy or repeated (replay resistance), an rpId broader than the "
            "response origin host, a registration requesting attestation 'none', a very long or absent "
            "timeout, and inconsistent resident-key fields. Nothing is fetched, parsed over the network "
            "or run and no option or challenge is produced; the challenge value is redacted and only its "
            "decoded byte length is reported.",
            _run_webauthn,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured responses: objects with any of url (supplies "
                               "the origin host compared against rpId and labels the signal), status "
                               "(coerced to int or null, context only), headers (a mapping or [name, "
                               "value] pairs, context only), body (the captured response body as text, "
                               "bytes or already-parsed JSON — the WebAuthn options object). One object "
                               "is also accepted."),),
            ("webauthn", "fido2", "authentication", "surface"),
            _EX_WEBAUTHN),
    ]
