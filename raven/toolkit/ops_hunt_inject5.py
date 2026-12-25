"""Toolkit operations that wrap four round-12 review analyzers.

These operations put four round-12 review analyzers of ``raven.analyzers``
behind the one toolkit registry, so the local API, the CLI, the web UI and the
agent tools all reach them the same way. Every operation belongs to the group
``analyzers`` and is a thin wrapper: it builds the analyzer's own input
dataclass from the operation's one json-array parameter, re-caps the parameter
the registry does not cap, calls the real analyzer and returns plain data.

Group ``analyzers``:

* ``analyzers.otp_review``: the one-time-code / 2FA / verification review
  surface of captured responses
  (:func:`raven.analyzers.otp_review.analyze_otp_review`).
* ``analyzers.param_pollution_review``: the HTTP-parameter-pollution (HPP)
  review surface of captured requests
  (:func:`raven.analyzers.param_pollution.analyze_param_pollution`).
* ``analyzers.html_comments_review``: the sensitive-HTML-comment review surface
  of captured HTML documents
  (:func:`raven.analyzers.html_comments.analyze_html_comments`).
* ``analyzers.log_injection_review``: the application / terminal log-forging
  review surface of captured requests
  (:func:`raven.analyzers.log_injection.analyze_log_injection`).

Contract of every operation in this module:

* It is OFFLINE and pure: stdlib plus ``raven`` only. Nothing is stored, sent,
  fetched, run, compiled, deployed or broadcast, no verification code is
  submitted, no parameter is polluted, no comment URL is followed and nothing is
  written to a log. Each operation reads data the researcher ALREADY captured,
  against an authorised, in-scope target, inside a program's rules.
* **The signals it returns are review priorities, never verdicts.** A human
  confirms the behaviour by hand before anything here becomes a finding. The
  wording stays neutral: nothing is labelled "vulnerable" or "exploitable", and
  a fact the captured data does not establish is reported by the wrapped module
  as "to be confirmed", never guessed. This module adds no verdict of its own,
  and it invents no code, polluted parameter, log-forging string or off-site URL
  — a value shown is the researcher's own captured input, redacted.
* The clock is never read. None of these analyzers reads the system clock, so no
  operation reads the system clock or ``ctx.now``.
* ``ctx.scope`` is not used. None of the wrapped analyzers takes a scope, so no
  operation reads, builds or widens one.
* ``json``-typed parameters arrive pre-parsed by the registry, which ignores a
  ``max_chars`` on them. The one json-array parameter (``responses``,
  ``requests`` or ``documents``) is re-capped here by a serialized size budget
  (``_INPUT_BUDGET``) and an item-count budget (``_MAX_ITEMS``), in the same
  style as ``ops_hunt_inject4`` / ``ops_hunt_web5``. A result that would not fit
  ``_RESULT_BUDGET`` is refused as a whole, so a set of signals is never returned
  cut.
* Redaction is the job of each wrapped analyzer (pattern/shape based, best
  effort; see their docstrings). This module does not weaken it and adds no raw
  value of its own; every operation sets ``result["sent"] = False``.
* A missing required parameter is refused with a clear ``ToolkitError``.

Each analyzer defines its OWN input dataclass with a per-module field set, so
each wrapper builds that module's dataclass from the object keys it allows and
refuses an unknown key, exactly as ``ops_hunt_inject4`` / ``ops_hunt_web5`` do,
so a typo is reported rather than silently dropped. A captured ``status`` is
coerced to an int or ``None`` the same way ``ops_hunt_web5`` coerces it.
"""
from __future__ import annotations

import json
from typing import Any, Callable, Dict, List, Mapping, Tuple

from raven.analyzers import (
    html_comments,
    log_injection,
    otp_review,
    param_pollution,
)

from . import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_INPUT_BUDGET = 2_000_000           # serialized characters of the json parameter accepted
_RESULT_BUDGET = 1_500_000          # serialized characters of a returned result
_MAX_ITEMS = 2_000                  # captured responses / requests / documents accepted in one call

# Allowed object keys per analyzer input dataclass (unknown keys are refused so
# a typo is reported rather than silently dropped).
_OTP_KEYS = ("url", "method", "headers", "body", "status", "label")
_PARAM_POLLUTION_KEYS = ("url", "method", "headers", "body", "content_type")
_HTML_COMMENTS_KEYS = ("url", "html", "content_type")
_LOG_INJECTION_KEYS = ("url", "method", "headers", "body", "content_type")

_OTP_NOTE = (
    "One-time-code / 2FA / verification review surface of the captured responses; nothing was sent, "
    "submitted or verified, and no code, link or payload to try was produced. A flagged value is your "
    "own captured input, redacted — a one-time-code value is never printed, only its presence and "
    "length; whether a code is live, reusable or echoed out-of-band is to be confirmed by hand.")
_PARAM_POLLUTION_NOTE = (
    "HTTP-parameter-pollution review surface of the captured requests; nothing was sent, followed or "
    "resolved, and no polluted parameter string was produced. A flagged parameter name and its counts "
    "are your own captured data, with every value redacted; which occurrence the backend honours, and "
    "whether the disagreement has any effect, is to be confirmed by hand.")
_HTML_COMMENTS_NOTE = (
    "Sensitive-HTML-comment review surface of the captured documents; nothing was fetched, rendered "
    "or run, no comment URL was followed and no payload was produced. A flagged snippet is your own "
    "captured comment text, clipped and redacted; whether a host, secret-shaped value, commented-out "
    "path or developer note is still live or reachable is to be confirmed by hand.")
_LOG_INJECTION_NOTE = (
    "Application / terminal log-forging review surface of the captured requests; nothing was sent, "
    "written or logged, and no log-forging string was produced. A flagged value is your own captured "
    "input, redacted and with control characters escaped so it stays printable; whether the server "
    "writes it to a log and treats a newline, ANSI escape or fake-log-line shape as literal text is to "
    "be confirmed by hand.")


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

def _run_otp_review(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["responses"], "responses", _OTP_KEYS)
    responses = [
        otp_review.CapturedResponse(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            status=_int_or_none(obj.get("status")), label=obj.get("label"))
        for obj in objects
    ]
    signals = otp_review.analyze_otp_review(responses)
    return _result(otp_review.ANALYZER, signals, _OTP_NOTE)


def _run_param_pollution(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _PARAM_POLLUTION_KEYS)
    requests = [
        param_pollution.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = param_pollution.analyze_param_pollution(requests)
    return _result(param_pollution.ANALYZER, signals, _PARAM_POLLUTION_NOTE)


def _run_html_comments(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["documents"], "documents", _HTML_COMMENTS_KEYS)
    documents = [
        html_comments.CapturedDocument(
            url=obj.get("url"), html=obj.get("html"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = html_comments.analyze_html_comments(documents)
    return _result(html_comments.ANALYZER, signals, _HTML_COMMENTS_NOTE)


def _run_log_injection(params: Dict[str, Any], ctx: OpContext) -> Dict[str, Any]:
    objects = _objects(params["requests"], "requests", _LOG_INJECTION_KEYS)
    requests = [
        log_injection.CapturedRequest(
            url=obj.get("url"), method=obj.get("method") or "GET",
            headers=obj.get("headers"), body=obj.get("body"),
            content_type=obj.get("content_type"))
        for obj in objects
    ]
    signals = log_injection.analyze_log_injection(requests)
    return _result(log_injection.ANALYZER, signals, _LOG_INJECTION_NOTE)


# --------------------------------------------------------------------------- examples
# Each example is ordinary, benign captured data (a normal verification-endpoint
# response, a request whose query repeats a multi-select filter, a page whose
# comment names an internal host, a normal request with a logged header and a
# log-flavoured parameter). No crafted code, polluted payload, log-forging string
# or off-site URL appears; the log-injection example carries no control character,
# so nothing is flagged for it.

_EX_OTP: Dict[str, Any] = {
    "responses": [{
        "url": "https://app.example.com/account/verify",
        "method": "POST", "status": 200,
        "headers": {"Content-Type": "application/json"}}],
}
_EX_PARAM_POLLUTION: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/items?tag=red&tag=blue",
        "method": "GET"}],
}
_EX_HTML_COMMENTS: Dict[str, Any] = {
    "documents": [{
        "url": "https://app.example.com/",
        "html": "<!-- staging host 10.0.0.5:8080 -->"}],
}
_EX_LOG_INJECTION: Dict[str, Any] = {
    "requests": [{
        "url": "https://app.example.com/search?q=shoes",
        "method": "GET",
        "headers": {"User-Agent": "Mozilla/5.0"}}],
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
        _op("otp_review", "One-time-code / 2FA / verification review surface",
            "Maps offline the one-time-code / 2FA / verification review surface of captured responses: "
            "a path that looks like a verification endpoint, a verification response carrying no "
            "rate-limit header, a code-shaped value echoed in a response body or a redirect Location, a "
            "short numeric code field, and the same code value reused across responses. Nothing is "
            "sent, submitted or verified and no code is produced; a one-time-code value is never "
            "printed, only its presence and length, redacted.",
            _run_otp_review,
            (Param("responses", "json", required=True,
                   description="A JSON array of captured verification responses: objects with any of "
                               "url, method, headers (a mapping or [name, value] pairs), body (text or "
                               "parsed JSON), status (coerced to int or null), label. One object is "
                               "also accepted."),),
            ("otp", "2fa", "verification", "surface"),
            _EX_OTP),
        _op("param_pollution_review", "HTTP parameter pollution (HPP) review surface",
            "Maps offline the HTTP-parameter-pollution review surface of captured requests: the same "
            "parameter name appearing more than once in the query string, more than once in a "
            "urlencoded form body, or in both the query string and the body so the source the "
            "application reads is ambiguous. Nothing is sent, followed or resolved and no polluted "
            "parameter string is produced; the duplicated name and its counts are your own captured "
            "data and every value is redacted.",
            _run_param_pollution,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url (with its "
                               "query string), method, headers, body (a urlencoded form body, read as "
                               "parameters only for a form content type), content_type. One object is "
                               "also accepted."),),
            ("hpp", "parameter-pollution", "duplicate", "surface"),
            _EX_PARAM_POLLUTION),
        _op("html_comments_review", "Sensitive-HTML-comment review surface",
            "Maps offline the sensitive-HTML-comment review surface of captured documents: a comment "
            "holding a secret-shaped value (redacted), a comment naming an internal host or address "
            "shape, commented-out code that still references a URL, endpoint or debug flag, and a "
            "developer note (TODO / FIXME / …) that names a path, endpoint or flag. Only the text "
            "inside <!-- ... --> is examined; nothing is fetched, rendered or run, no URL found is "
            "followed and no payload is produced; a flagged snippet is your own captured comment text, "
            "redacted.",
            _run_html_comments,
            (Param("documents", "json", required=True,
                   description="A JSON array of captured HTML documents: objects with any of url (a "
                               "label only), html (the captured markup), content_type. One object is "
                               "also accepted."),),
            ("html-comments", "info-leak", "comment", "surface"),
            _EX_HTML_COMMENTS),
        _op("log_injection_review", "Application / terminal log-forging review surface",
            "Maps offline the application / terminal log-forging review surface of captured requests: a "
            "commonly-logged header (User-Agent, Referer, X-Forwarded-For and close synonyms) or a "
            "log-flavoured query / body parameter whose captured value already carries a raw newline, "
            "an ANSI escape sequence, or a fake-log-line shape after a newline. Nothing is sent, "
            "written or logged and no log-forging string is produced; a flagged value is your own "
            "captured input, redacted and with control characters escaped so it stays printable.",
            _run_log_injection,
            (Param("requests", "json", required=True,
                   description="A JSON array of captured requests: objects with any of url (with its "
                               "query string), method, headers (read for commonly-logged values and a "
                               "content type), body (text or parsed JSON), content_type. One object is "
                               "also accepted."),),
            ("log-forging", "log-injection", "crlf", "surface"),
            _EX_LOG_INJECTION),
    ]
