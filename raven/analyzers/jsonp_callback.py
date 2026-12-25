"""Passive JSONP / callback review surface from captured responses.

This analyzer reads responses the operator has ALREADY captured (a request URL,
a response body, a content type) and points out the places a reviewer should
look at first when checking for JSONP-style behaviour and the client-side risks
that ride along with it (XSSI / cross-site data inclusion, reflected callback
names). It notices three things in captured data:

* a request URL carries a *callback-style* parameter (``callback``, ``cb``,
  ``jsonp``, ``jsonpcallback``, ``json_callback`` …) and the response body is
  wrapped as a function call (``func(...)``) around the data;
* a response whose *content type* is JavaScript and whose body is a
  function-call wrapper, whether or not a callback parameter was captured;
* the *value* of a callback parameter is reflected verbatim into the JavaScript
  response, so a name the caller chose ends up inside executable script
  (a higher review priority for data-exfiltration / XSSI).

It sends nothing, fetches nothing and executes nothing.
Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can decide, by hand, whether the
endpoint really serves attacker-influenced JavaScript cross-origin. It never
invents a callback name, a payload or an "example" JSONP string — every value
shown in ``evidence`` is one the operator already captured, clipped and redacted.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the endpoint can be read cross-origin or that the
  reflection is reachable in a real browser.
* Wrapper detection is a bounded, heuristic scan of the start of the body; a
  body that is minified, deeply nested or unusual may be missed, and a plain
  data body that merely starts with ``name(`` may be over-reported. Both are
  left for a human to confirm.
* Credential-shaped parameter values and userinfo/token parts of a URL are
  redacted before anything is emitted.
* Input is bounded (responses, body bytes, parameter count); anything past a cap
  is dropped and recorded with a ``jsonp_callback.input-truncated`` signal, and
  an item that cannot be read as a response is recorded with
  ``jsonp_callback.input-ignored``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, unquote_plus, urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedResponse",
    "KINDS",
    "CALLBACK_PARAMS",
    "MAX_RESPONSES",
    "MAX_BODY_CHARS",
    "MAX_PARAMS",
    "MAX_SIGNALS",
    "analyze_jsonp_callback",
]

ANALYZER = "jsonp_callback"

KINDS = (
    "jsonp_callback.callback-param",
    "jsonp_callback.js-content-type-with-callback",
    "jsonp_callback.reflected-callback-name",
    "jsonp_callback.input-truncated",
    "jsonp_callback.input-ignored",
)

# ----------------------------------------------------------------- input caps
MAX_RESPONSES = 2_000
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_WRAPPER_SCAN = 8_192          # only the start of a body can be a wrapper head
MAX_PARAMS = 200
MAX_PARAM_VALUE_CHARS = 256
MAX_SIGNALS = 500
EVIDENCE_CHARS = 120

# Callback-style query parameter names (the brief's core list plus a tight set
# of close, unambiguous synonyms). Matched case-insensitively against the exact
# parameter name — never as a substring, so "feedback" never matches "cb".
CALLBACK_PARAMS = frozenset({
    "callback", "cb", "jsonp", "jsonpcallback", "json_callback",
    "jsoncallback", "jsonpcb", "callbackfn", "callbackfunction",
    "cbfunc", "cbfunction", "jcb", "clbk", "onjsonpload",
})

# Content types that mean the body is served as executable JavaScript.
_JS_CTYPE_PARTS = (
    "javascript", "application/x-javascript", "ecmascript",
    "text/js", "/js", "application/js",
)

# --------------------------------------------------------------- credentials
_SECRET_VALUE_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_", "github_" + "pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "-----" + "BEGIN",
)
_SECRET_QUERY_KEY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|"
    r"apikey|secret|session(?:id)?|sig|signature|password|passwd|pwd|auth|"
    r"code|jwt|key)=[^&#\s]+"
)

# --------------------------------------------------- function-call wrapper scan
_IDENT = r"[A-Za-z_$][\w$]*"
_CHAIN = (
    rf"{_IDENT}(?:\s*\.\s*{_IDENT}"
    rf"|\s*\[\s*'[^'\]]{{0,128}}'\s*\]"
    rf"|\s*\[\s*\"[^\"\]]{{0,128}}\"\s*\]"
    rf"|\s*\[\s*\d{{1,9}}\s*\])*"
)
_LINE_COMMENT = re.compile(r"^//[^\n\r]*")
_BLOCK_COMMENT = re.compile(r"^/\*.*?\*/", re.S)
_TYPEOF_PREFIX = re.compile(
    rf"^typeof\s+{_CHAIN}\s*={{2,3}}\s*(['\"])function\1\s*(?:&&|\?)\s*", re.S)
_CALL_HEAD = re.compile(rf"^({_CHAIN})\s*\(", re.S)
_WS_RUN = re.compile(r"\s+")


def _strip_lead(text: str) -> str:
    """Drop leading BOM, whitespace, JS comments and harmless separators."""
    prev = None
    while text and text != prev:
        prev = text
        text = text.lstrip("\ufeff \t\r\n\f\v;")
        m = _BLOCK_COMMENT.match(text)
        if m:
            text = text[m.end():]
            continue
        m = _LINE_COMMENT.match(text)
        if m:
            text = text[m.end():]
    return text


def _wrapper_name(body: str) -> str:
    """Leading function-call wrapper identifier (``func`` in ``func(...)``) or ''.

    Also looks through a ``typeof name === 'function' && name(`` guard, a common
    JSONP shape. Normalised (inner whitespace removed) for comparison. Nothing is
    crafted: this only reads the start of the operator's captured body.
    """
    head = _strip_lead(body[:MAX_WRAPPER_SCAN])
    guard = _TYPEOF_PREFIX.match(head)
    if guard:
        head = _strip_lead(head[guard.end():])
    m = _CALL_HEAD.match(head)
    if not m:
        return ""
    return _WS_RUN.sub("", m.group(1))


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedResponse:
    """One captured response reduced to what the JSONP review reads.

    ``url`` is the request address the response was served for (absolute, or a
    path with a query string); it is parsed only as a string, never followed.
    ``body`` may be a string or bytes. ``headers`` may be a mapping, an iterable
    of ``(name, value)`` pairs or a pasted header block, and is read only to
    recover a content type when ``content_type`` is not given. Nothing is sent.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


# --------------------------------------------------------------- coercion

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _coerce(item: Any) -> CapturedResponse | None:
    """Best-effort coercion of a loose item into a CapturedResponse; never raises."""
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, Mapping):
        shape = {"url", "method", "headers", "body", "content_type"}
        if shape & set(item):
            return CapturedResponse(
                url=item.get("url"),
                method=str(item.get("method") or "GET"),
                headers=item.get("headers"),
                body=item.get("body"),
                content_type=item.get("content_type"),
            )
        return None
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedResponse(body=item)
    return None


def _method(value: Any) -> str:
    return clip(str(value or "GET"), 16).upper() or "GET"


def _target(url: Any, method: str) -> str:
    if url is None:
        return f"{method} (no url)"
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return f"{method} (no url)"
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        scheme = parts.scheme.lower()
        path = parts.path or ""
    except ValueError:
        host, scheme, path = "", "", text.split("?", 1)[0]
    if host and scheme in ("http", "https"):
        authority = f"[{host}]" if ":" in host else host
        if parts.port is not None and parts.port not in (80, 443):
            authority += f":{parts.port}"
        return clip(f"{method} {scheme}://{authority}{path or '/'}", 200)
    return clip(f"{method} {path or text.split('?', 1)[0] or '/'}", 200)


def _header_content_type(headers: Any) -> str:
    """Recover a content-type from a header mapping / pair list / pasted block."""
    if headers is None:
        return ""
    if isinstance(headers, Mapping):
        for name, value in list(headers.items())[:MAX_PARAMS]:
            if _as_text(name, 64).strip().lower() == "content-type":
                if isinstance(value, (list, tuple)):
                    value = value[0] if value else ""
                return _as_text(value, 256)
        return ""
    if isinstance(headers, (list, tuple)):
        for item in headers[:MAX_PARAMS]:
            if isinstance(item, Mapping) and "name" in item and "value" in item:
                nm, val = item["name"], item["value"]
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                nm, val = item
            else:
                continue
            if _as_text(nm, 64).strip().lower() == "content-type":
                return _as_text(val, 256)
        return ""
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_PARAMS * 512)
        for line in block.split("\n", MAX_PARAMS)[:MAX_PARAMS]:
            nm, sep, val = line.partition(":")
            if sep and nm.strip().lower() == "content-type":
                return val.strip()
    return ""


def _is_js_ctype(ctype: str) -> bool:
    low = ctype.lower()
    return any(part in low for part in _JS_CTYPE_PARTS)


# ------------------------------------------------------------------ redaction

def _looks_credential(value: str) -> bool:
    text = value.strip()
    if text.startswith("eyJ") and text.count(".") >= 2 and len(text) >= 20:
        return True
    return text.startswith(_SECRET_VALUE_PREFIXES)


def _mask_userinfo(text: str) -> str:
    head, sep, rest = text.partition("://")
    if not sep:
        return text
    end = len(rest)
    for mark in "/?#":
        pos = rest.find(mark)
        if pos != -1:
            end = min(end, pos)
    authority = rest[:end]
    if "@" not in authority:
        return text
    userinfo, _, hostpart = authority.rpartition("@")
    return f"{head}://{redact(userinfo, 0)}@{hostpart}{rest[end:]}"


def _safe_value(value: str) -> str:
    v = value.strip()
    if _looks_credential(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        v,
    )
    return v


def _safe_name(name: str) -> str:
    return clip(str(name), 60)


def _safe_wrapper(name: str) -> str:
    """Display form of a wrapper identifier; redacted if it looks credential-ish."""
    return redact(name, 0) if _looks_credential(name) else clip(name, 120)


# --------------------------------------------------------------- query params

def _callback_params(url: Any) -> list[tuple[str, str]]:
    """Captured (name, value) pairs for callback-style query parameters."""
    if url is None:
        return []
    text = _as_text(url, MAX_URL_CHARS)
    try:
        query = urlsplit(text).query
    except ValueError:
        query = text.partition("#")[0].partition("?")[2]
    if not query:
        return []
    hits: list[tuple[str, str]] = []
    try:
        pairs = parse_qsl(query, keep_blank_values=True)[:MAX_PARAMS]
    except ValueError:
        pairs = []
        for part in query.split("&", MAX_PARAMS)[:MAX_PARAMS]:
            key, _, val = part.partition("=")
            pairs.append((unquote_plus(key), unquote_plus(val)))
    for name, value in pairs:
        if str(name).strip().lower() in CALLBACK_PARAMS:
            hits.append((str(name)[:128], _as_text(value, MAX_PARAM_VALUE_CHARS)))
    return hits


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the endpoint can be read cross-origin, whether the callback name is "
    "attacker-influenced in a real browser, and whether the wrapped data is "
    "sensitive; this signal is a review priority only."
)
_NEXT_WRAPPER = (
    "Confirm by hand whether the body is a genuine JSONP wrapper and whether the "
    "response can be included from another origin via a <script> tag; the value "
    "shown is your own captured input, not a verdict."
)
_NEXT_REFLECT = (
    "Replay this captured request by hand, varying only the callback parameter, "
    "and check whether the chosen name is echoed into the JavaScript response."
)
_REFERENCES = (
    "https://cheatsheetseries.owasp.org/cheatsheets/AJAX_Security_Cheat_Sheet.html",
    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
    "https://developer.mozilla.org/en-US/docs/Glossary/JSONP",
)


def _signal(kind: str, severity: str, confidence: float, title: str,
            evidence: str, location: str, detail: dict) -> Signal:
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{kind}",
        title=clip(title, 200),
        severity=severity,
        confidence=confidence,
        evidence=clip(evidence, EVIDENCE_CHARS),
        location=clip(location, 300),
        detail=detail,
        references=_REFERENCES,
    )


def _signals_for(index: int, resp: CapturedResponse) -> list[Signal]:
    method = _method(resp.method)
    target = _target(resp.url, method)
    body = _as_text(resp.body, MAX_BODY_CHARS) if resp.body is not None else ""
    ctype = resp.content_type
    if ctype is None or str(ctype).strip() == "":
        ctype = _header_content_type(resp.headers)
    ctype = _as_text(ctype, 256)
    is_js = _is_js_ctype(ctype)
    wrapper = _wrapper_name(body) if body else ""
    safe_wrapper = _safe_wrapper(wrapper)
    params = _callback_params(resp.url)

    out: list[Signal] = []

    # --- js-content-type-with-callback: body served as JS, shaped as func(...) ---
    if is_js and wrapper:
        out.append(_signal(
            "js-content-type-with-callback", "medium", 0.6,
            f"JSONP review candidate: JavaScript response is a function-call "
            f"wrapper ('{clip(safe_wrapper, 48)}(...)')",
            f"content-type={clip(ctype, 48)} body~ {clip(safe_wrapper, 48)}(…",
            f"{target} [body]",
            {
                "content_type": clip(ctype, 120),
                "wrapper_name": safe_wrapper,
                "has_callback_param": bool(params),
                "observed": [
                    f"The response content type is '{clip(ctype, 80)}', i.e. "
                    "served as executable JavaScript.",
                    f"Its body begins with a function-call wrapper around the "
                    f"data (leading identifier '{clip(safe_wrapper, 48)}').",
                ],
                "inferred": [
                    "A JavaScript function-call wrapper can often be included "
                    "from another origin with a <script> tag; whether this one "
                    "exposes sensitive data cross-origin is a place to review.",
                ],
                "not_established": [_NOT_ESTABLISHED],
                "next_steps": [_NEXT_WRAPPER],
            }))

    for name, value in params:
        safe_name = _safe_name(name)
        trimmed = value.strip()
        norm_val = _WS_RUN.sub("", trimmed)
        wraps = bool(wrapper) and bool(norm_val) and (
            wrapper == norm_val
            or wrapper.startswith(norm_val + ".")
            or wrapper.startswith(norm_val + "[")
        )
        # --- callback-param: URL callback param + body wrapped as func(...) ---
        if wrapper:
            out.append(_signal(
                "callback-param",
                "medium" if wraps else "low",
                0.7 if wraps else 0.5,
                f"JSONP review candidate: callback parameter '{safe_name}' and a "
                f"function-call wrapper in the response body",
                f"param {safe_name}={_safe_value(value)}",
                f"{target} [param:{safe_name}]",
                {
                    "param": safe_name,
                    "wrapper_name": safe_wrapper,
                    "wrapper_matches_param": wraps,
                    "content_type": clip(ctype, 120),
                    "observed": [
                        f"The request URL carries a callback-style parameter "
                        f"'{safe_name}'.",
                        f"The response body is wrapped as a function call "
                        f"(leading identifier '{clip(safe_wrapper, 48)}')."
                        + (" The wrapper name matches the captured parameter "
                           "value." if wraps else ""),
                    ],
                    "inferred": [
                        "A callback parameter that drives a function-call "
                        "wrapper is the JSONP pattern; whether the data can be "
                        "read cross-origin is a place to review.",
                    ],
                    "not_established": [_NOT_ESTABLISHED],
                    "next_steps": [_NEXT_WRAPPER, _NEXT_REFLECT],
                }))
        # --- reflected-callback-name: param value echoed verbatim into JS body ---
        if (wrapper or is_js) and len(norm_val) >= 2 and trimmed in body:
            out.append(_signal(
                "reflected-callback-name", "medium", 0.7,
                f"JSONP review candidate: callback parameter '{safe_name}' value "
                f"is reflected into the JavaScript response",
                f"param {safe_name}={_safe_value(value)}",
                f"{target} [param:{safe_name}]",
                {
                    "param": safe_name,
                    "reflected_in_js": True,
                    "content_type": clip(ctype, 120),
                    "wrapper_name": safe_wrapper,
                    "observed": [
                        f"The callback parameter '{safe_name}' value appears "
                        "verbatim in the response body.",
                        f"The response is served as JavaScript "
                        f"('{clip(ctype, 60)}')." if is_js
                        else "The response body is shaped as a function-call "
                             "wrapper.",
                    ],
                    "inferred": [
                        "A caller-chosen name reflected into executable script "
                        "is the review priority for cross-site script inclusion "
                        "(XSSI) and data exfiltration; this is a place to look, "
                        "not an established finding.",
                    ],
                    "not_established": [_NOT_ESTABLISHED],
                    "next_steps": [_NEXT_REFLECT, _NEXT_WRAPPER],
                }))
    return out


def analyze_jsonp_callback(
    responses: "CapturedResponse | Iterable[CapturedResponse] | None",
) -> list[Signal]:
    """Map the JSONP / callback review surface of captured responses. Sends nothing.

    Accepts one :class:`CapturedResponse`, an iterable of them, or loose
    ``dict`` / ``str`` / ``bytes`` items (coerced defensively). Returns a
    deterministic, review-priority-sorted list of :class:`Signal`. Evidence is
    the operator's own captured input, clipped and redacted; no callback name,
    payload or "example" JSONP string is ever produced. Bad input never raises:
    an item that cannot be read as a response is recorded with an
    ``input-ignored`` signal, and anything past a cap with ``input-truncated``.
    """
    if responses is None:
        return []
    if isinstance(responses, CapturedResponse):
        iterator: Iterable[Any] = [responses]
    elif isinstance(responses, (str, bytes, bytearray, Mapping)):
        iterator = [responses]
    else:
        try:
            iterator = iter(responses)
        except TypeError:
            iterator = [responses]

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    ignored = 0
    capped = False
    for index, raw in enumerate(iterator):
        if index >= MAX_RESPONSES:
            dropped += 1
            continue
        resp = _coerce(raw)
        if resp is None:
            ignored += 1
            continue
        for sig in _signals_for(index, resp):
            key = (sig.kind, sig.location, sig.evidence)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break

    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(
                f"{dropped} response(s) beyond the first {MAX_RESPONSES} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="JSONP review surface is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_responses": dropped, "signal_cap_reached": capped}))
    if ignored:
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-ignored",
            title="Some inputs were not readable as captured responses",
            severity="info", confidence=1.0,
            evidence=f"{ignored} item(s) could not be read as a response",
            location="input", detail={"ignored_items": ignored}))
    return sort_signals(signals)
