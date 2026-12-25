"""Passive HTTP-method / verb-tampering review-surface map.

This analyzer reads responses the operator has ALREADY captured against an
authorized, in-scope target (a URL, a status code, the observed request method,
a header set) and points out the method-handling surface a reviewer should look
at first when checking for verb tampering, method-based authorization bypasses
and cross-site tracing:

* an ``Allow`` or ``Access-Control-Allow-Methods`` header that advertises a
  state-changing or legacy method (``PUT``, ``DELETE``, ``PATCH``, ``TRACE``,
  ``CONNECT``),
* ``TRACE`` / ``TRACK`` appearing allowed or observed (cross-site tracing),
* a method-override header in the captured data (``X-HTTP-Method-Override``,
  ``X-HTTP-Method``, ``X-Method-Override``),
* an unusually broad advertised method set,
* an observed state-changing request method that returned a non-error status.

It sends nothing, requests nothing and never generates a request of any method.
Everything in ``evidence`` is the researcher's OWN captured data, clipped and
redacted; the module never invents a method, header or value to try.

**Signals are review priorities for a human, never vulnerability verdicts.** A
method advertised in ``Allow`` may be the application's normal behaviour; it is
flagged because it is worth a manual look, not because anything is wrong. What a
state-changing verb actually did on the server is "to be confirmed", never
assumed.

Limits
------
* Offline and pure: the function only transforms the data it is given.
* Whether a method truly changes state, or whether ``TRACE`` reflects
  credentials, cannot be seen from one captured response and stays unconfirmed.
* ``severity`` / ``confidence`` rank review effort and observation certainty,
  not exploitability.
* Input is bounded (responses, headers, bytes per field, methods per header);
  anything past a cap is dropped and recorded with an
  ``http_methods.input-truncated`` signal, and inputs that are not recognisable
  as captured responses are recorded with ``http_methods.input-ignored``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from .base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedResponse",
    "KINDS",
    "MAX_HEADERS",
    "MAX_METHODS_PER_HEADER",
    "MAX_RESPONSES",
    "MAX_SIGNALS",
    "analyze_http_methods",
]

ANALYZER = "http_methods"

KINDS = (
    "http_methods.dangerous-method-advertised",
    "http_methods.trace-enabled",
    "http_methods.method-override-header",
    "http_methods.broad-allow",
    "http_methods.dangerous-method-observed",
    "http_methods.input-truncated",
    "http_methods.input-ignored",
)

# ------------------------------------------------------------------ input caps
MAX_RESPONSES = 2_000
MAX_HEADERS = 200
MAX_NAME_CHARS = 128
MAX_VALUE_CHARS = 8_192
MAX_VALUES_PER_HEADER = 20
MAX_METHODS_PER_HEADER = 64
MAX_SIGNALS = 500
MAX_URL_CHARS = 16_384
#: An advertised method count at or above this reads as an unusually broad set.
BROAD_ALLOW_MIN = 7

# ------------------------------------------------------------------ method sets
# State-changing / legacy methods called out by the brief (verb tampering).
DANGEROUS_ADVERTISED = frozenset({"PUT", "DELETE", "PATCH", "TRACE", "CONNECT"})
# Cross-site-tracing methods (TRACK is the legacy IIS equivalent of TRACE).
TRACE_METHODS = frozenset({"TRACE", "TRACK"})
# Observed request methods worth a state-change review (TRACE/TRACK go above).
DANGEROUS_OBSERVED = frozenset({"PUT", "DELETE", "PATCH", "CONNECT"})

# Recognised HTTP + WebDAV methods, used only to count a "broad" advertised set
# so a header full of junk tokens does not trip the broad-allow signal.
KNOWN_METHODS = frozenset({
    "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE",
    "PATCH", "TRACK", "PURGE",
    # WebDAV / RFC 3253 / RFC 5789 extensions
    "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
    "REPORT", "CHECKOUT", "CHECKIN", "UNCHECKOUT", "MKWORKSPACE", "UPDATE",
    "LABEL", "MERGE", "MKACTIVITY", "ORDERPATCH", "ACL", "SEARCH",
    "BIND", "UNBIND", "REBIND", "VERSION-CONTROL", "BASELINE-CONTROL",
})

# lower-case override header name -> display name.
_OVERRIDE_HEADERS: dict[str, str] = {
    "x-http-method-override": "X-HTTP-Method-Override",
    "x-http-method": "X-HTTP-Method",
    "x-method-override": "X-Method-Override",
}

# Allow-style headers whose comma list names methods. display name per key.
_ALLOW_HEADERS: tuple[tuple[str, str], ...] = (
    ("allow", "Allow"),
    ("access-control-allow-methods", "Access-Control-Allow-Methods"),
)

# ------------------------------------------------------------------ references
_MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
_RFC_METHODS = "https://www.rfc-editor.org/rfc/rfc9110#name-methods"
_OWASP_METHODS = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/"
    "02-Configuration_and_Deployment_Management_Testing/06-Test_HTTP_Methods"
)
_OWASP_XST = "https://owasp.org/www-community/attacks/Cross_Site_Tracing"

_DANGEROUS_REFS = (_OWASP_METHODS, _MDN + "Allow", _RFC_METHODS)
_TRACE_REFS = (_OWASP_XST, _OWASP_METHODS, _RFC_METHODS)
_OVERRIDE_REFS = (_OWASP_METHODS, _RFC_METHODS)
_BROAD_REFS = (_OWASP_METHODS, _MDN + "Allow")
_OBSERVED_REFS = (_OWASP_METHODS, _RFC_METHODS)
_INPUT_REFS = (_OWASP_METHODS,)

# Redact a credential-shaped ``name=value`` / ``name:value`` pair in a value.
_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|pwd|"
    r"secret|sig|signature|token)\s{0,2}[=:]\s{0,2})([^\s&;,\"'<>)]+)"
)


# --------------------------------------------------------------------- helpers

def _mask(value: Any) -> str:
    """Redact credential-like pairs inside a captured value."""
    text = bound(value, MAX_VALUE_CHARS)
    return _SECRET_PARAM_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)


def _show(value: Any, limit: int = 120) -> str:
    """Masked, clipped text for evidence / detail fields."""
    return clip(_mask(value), limit)


def _norm_name(name: Any) -> str:
    if isinstance(name, (bytes, bytearray)):
        name = bytes(name[: MAX_NAME_CHARS + 1]).decode("latin-1", "replace")
    if not isinstance(name, str) or len(name) > MAX_NAME_CHARS * 4:
        return ""
    name = name.strip().lower()
    return name if 0 < len(name) <= MAX_NAME_CHARS else ""


def _norm_value(value: Any) -> str | None:
    """One header value as bounded single-line text, or ``None`` for unusable types."""
    if value is None:
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, bytes, bytearray, int, float)):
        return None
    text = bound(value, MAX_VALUE_CHARS)
    return "".join(c if c >= " " and c != "\x7f" else " " for c in text).strip()


def _norm_method(value: Any) -> str:
    text = _norm_value(value) or ""
    token = text.split(",", 1)[0].split()[0] if text.split() else ""
    return token.upper()[:32]


def _norm_status(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 599 else None
    if isinstance(value, float) and value.is_integer():
        return int(value) if 0 <= value <= 599 else None
    if isinstance(value, (str, bytes, bytearray)):
        text = bound(value, 16).strip()
        if text.isdigit() and len(text) <= 3:
            number = int(text)
            return number if 0 <= number <= 599 else None
    return None


def _raw_pairs(headers: Any) -> Iterable[tuple[Any, Any]]:
    """Yield ``(name, value)`` pairs from a mapping, pair-iterable or header block."""
    if headers is None:
        return
    if isinstance(headers, (str, bytes, bytearray)):
        block = bound(headers, MAX_HEADERS * (MAX_VALUE_CHARS + 300))
        for line in block.replace("\r\n", "\n").split("\n"):
            name, sep, value = line.partition(":")
            if sep and name.strip():
                yield name, value
        return
    if isinstance(headers, Mapping):
        for item in headers.items():
            yield item
        return
    try:
        iterator = iter(headers)
    except TypeError:
        return
    for item in iterator:
        if isinstance(item, Mapping) and "name" in item and "value" in item:
            yield item["name"], item["value"]
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            yield item[0], item[1]
        # anything else is not a header pair and is skipped


def _collect_headers(headers: Any) -> tuple[dict[str, list[str]], bool]:
    """Group header values by lower-case name. Returns ``(values, truncated)``."""
    store: dict[str, list[str]] = {}
    truncated = False
    for count, (name, value) in enumerate(_raw_pairs(headers)):
        if count >= MAX_HEADERS:
            truncated = True
            break
        key = _norm_name(name)
        if not key:
            continue
        values = value if isinstance(value, (list, tuple)) else (value,)
        bucket = store.setdefault(key, [])
        for raw in values[:MAX_VALUES_PER_HEADER]:
            if len(bucket) >= MAX_VALUES_PER_HEADER:
                break
            text = _norm_value(raw)
            if text is not None:
                bucket.append(text)
    return {key: vals for key, vals in store.items() if vals}, truncated


def _parse_methods(values: list[str]) -> tuple[list[str], bool]:
    """Ordered, de-duplicated upper-case method tokens from a comma list."""
    tokens: list[str] = []
    truncated = False
    for value in values:
        for raw in value.split(","):
            token = raw.strip().upper()[:32]
            if not token:
                continue
            if len(tokens) >= MAX_METHODS_PER_HEADER:
                return tokens, True
            if token not in tokens:
                tokens.append(token)
    return tokens, truncated


def _target(url: Any) -> str:
    if url is None:
        return "(no url)"
    text = bound(url, MAX_URL_CHARS).strip()
    if not text:
        return "(no url)"
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = parts.port
        scheme = parts.scheme.lower()
    except ValueError:
        parts, host, port, scheme = None, "", None, ""
    if parts is not None and scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{parts.path or '/'}", 200)
    path = text.split("?", 1)[0].split("#", 1)[0]
    return clip(path or "/", 200) or "/"


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response reduced to what the method map reads.

    ``url`` may be an absolute URL or just a path; it only provides a human
    label for the signal. ``status`` is the observed status code (int or numeric
    string). ``method`` is the request method that produced the response (the
    OWN method the researcher sent). ``headers`` may be a mapping, an iterable of
    ``(name, value)`` pairs, or a pasted header block. Nothing here is sent.
    """

    url: str | None = None
    status: Any = None
    method: Any = "GET"
    headers: Any = None


# ----------------------------------------------------------------- coercion

def _coerce_response(item: Any) -> CapturedResponse | None:
    """Best-effort coercion of a single item to a ``CapturedResponse``."""
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, Mapping):
        lowered: dict[str, Any] = {}
        for count, (key, value) in enumerate(item.items()):
            if count >= MAX_HEADERS + 8:
                break
            if isinstance(key, str):
                lowered[key.lower()] = value
        if any(k in lowered for k in ("url", "status", "method", "headers")):
            return CapturedResponse(
                url=lowered.get("url"),
                status=lowered.get("status"),
                method=lowered.get("method") or "GET",
                headers=lowered.get("headers"),
            )
        # A plain mapping with no response keys is treated as a header set.
        return CapturedResponse(headers=item)
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedResponse(headers=item)
    return None


def _iter_items(responses: Any) -> Iterable[Any]:
    if responses is None:
        return
    if isinstance(responses, (CapturedResponse, str, bytes, bytearray, Mapping)):
        yield responses
        return
    try:
        iterator = iter(responses)
    except TypeError:
        yield responses
        return
    yield from iterator


# ----------------------------------------------------------------- analysis

def _analyze_one(
    resp: CapturedResponse,
    signals: list[Signal],
    seen: set,
) -> bool:
    """Emit signals for one response. Returns whether any value was truncated."""
    headers, header_trunc = _collect_headers(resp.headers)
    target = _target(resp.url)
    status = _norm_status(resp.status)
    observed = _norm_method(resp.method)
    base: dict[str, Any] = {"target": target}
    if status is not None:
        base["status"] = status

    def emit(
        slug: str, title: str, severity: str, confidence: float,
        evidence: str, location: str, detail: dict, references: tuple,
    ) -> None:
        key = (slug, location, target, evidence)
        if key in seen:
            return
        seen.add(key)
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.{slug}",
            title=title,
            severity=severity,
            confidence=confidence,
            evidence=evidence,
            location=location,
            detail=detail,
            references=references,
        ))

    # 1. method-override headers present in the captured data
    for key in sorted(_OVERRIDE_HEADERS):
        values = headers.get(key)
        if not values:
            continue
        display = _OVERRIDE_HEADERS[key]
        shown = _show(values[0])
        emit(
            "method-override-header",
            f"{display} method-override header is present in the captured data",
            "low", 0.9,
            evidence=f"{display}: {shown}",
            location=f"header:{display}",
            detail={**base, "header": display, "value": shown},
            references=_OVERRIDE_REFS,
        )

    # 2. advertised method sets (Allow / Access-Control-Allow-Methods)
    for key, display in _ALLOW_HEADERS:
        values = headers.get(key)
        if not values:
            continue
        tokens, m_trunc = _parse_methods(values)
        header_trunc = header_trunc or m_trunc
        shown = _show(", ".join(values), 200)
        star = "*" in tokens
        known = [m for m in tokens if m in KNOWN_METHODS]
        dangerous = [m for m in tokens if m in DANGEROUS_ADVERTISED]
        trace = [m for m in tokens if m in TRACE_METHODS]
        common = {
            **base, "header": display,
            "methods": tokens[:MAX_METHODS_PER_HEADER],
            "method_count": len(tokens),
        }
        if dangerous:
            emit(
                "dangerous-method-advertised",
                f"{display} advertises state-changing method(s): {', '.join(dangerous)}",
                "low", 0.85,
                evidence=f"{display}: {shown}",
                location=f"header:{display}",
                detail={**common, "dangerous_methods": dangerous,
                        "note": "advertised, not confirmed to perform a change"},
                references=_DANGEROUS_REFS,
            )
        if trace:
            emit(
                "trace-enabled",
                f"{display} advertises the {', '.join(trace)} method "
                "(cross-site tracing review priority)",
                "medium", 0.85,
                evidence=f"{display}: {shown}",
                location=f"header:{display}",
                detail={**common, "trace_methods": trace,
                        "note": "whether request data is reflected is to be confirmed"},
                references=_TRACE_REFS,
            )
        if star or len(known) >= BROAD_ALLOW_MIN:
            reason = "a wildcard (*)" if star else f"{len(known)} recognised methods"
            emit(
                "broad-allow",
                f"{display} advertises an unusually broad method set ({reason})",
                "low", 0.8,
                evidence=f"{display}: {shown}",
                location=f"header:{display}",
                detail={**common, "wildcard": star, "known_method_count": len(known)},
                references=_BROAD_REFS,
            )

    # 3. observed request method
    if observed:
        if observed in TRACE_METHODS and status is not None and 200 <= status < 300:
            emit(
                "trace-enabled",
                f"A {observed} request returned a {status} response "
                "(cross-site tracing review priority)",
                "medium", 0.7,
                evidence=f"{observed} -> {status}",
                location=f"method:{observed}",
                detail={**base, "observed_method": observed,
                        "note": "whether request data is reflected is to be confirmed"},
                references=_TRACE_REFS,
            )
        elif observed in DANGEROUS_OBSERVED and status is not None and 200 <= status < 400:
            emit(
                "dangerous-method-observed",
                f"A {observed} request returned a {status} response "
                "(state-changing verb was not rejected)",
                "medium", 0.7,
                evidence=f"{observed} -> {status}",
                location=f"method:{observed}",
                detail={**base, "observed_method": observed,
                        "note": "whether the request changed state is to be confirmed"},
                references=_OBSERVED_REFS,
            )

    return header_trunc


def analyze_http_methods(
    responses: "CapturedResponse | Iterable[CapturedResponse] | Mapping | str | None",
) -> list[Signal]:
    """Map the HTTP-method / verb-tampering review surface of captured responses.

    Accepts one :class:`CapturedResponse` or an iterable of them; a mapping,
    header block or ``(name, value)`` iterable is coerced defensively into a
    single response. Never raises on hostile or malformed input: unrecognised
    items are skipped and recorded with an ``http_methods.input-ignored``
    signal, and input past a cap is recorded with ``http_methods.input-truncated``.

    Returns a deterministic, review-priority-sorted list of :class:`Signal`.
    Evidence is the researcher's own captured data, clipped and redacted; the
    analyzer never produces a method, header or value to try.
    """
    signals: list[Signal] = []
    seen: set = set()
    dropped = 0
    ignored = 0
    capped = False
    header_trunc = False

    for index, item in enumerate(_iter_items(responses)):
        if index >= MAX_RESPONSES:
            dropped += 1
            continue
        resp = _coerce_response(item)
        if resp is None:
            ignored += 1
            continue
        header_trunc = _analyze_one(resp, signals, seen) or header_trunc
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break

    if dropped or capped or header_trunc:
        reasons: list[str] = []
        if dropped:
            reasons.append(f"{dropped} response(s) beyond the first {MAX_RESPONSES} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        if header_trunc:
            reasons.append("some header values were truncated")
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.input-truncated",
            title="HTTP-method surface map is incomplete: an input cap was reached",
            severity="info", confidence=1.0,
            evidence="; ".join(reasons), location="input",
            detail={"dropped_responses": dropped, "signal_cap_reached": capped,
                    "headers_truncated": header_trunc},
            references=_INPUT_REFS,
        ))
    if ignored:
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.input-ignored",
            title="Some inputs were not recognised as captured responses and were skipped",
            severity="info", confidence=1.0,
            evidence=f"{ignored} item(s) skipped", location="input",
            detail={"ignored_items": ignored},
            references=_INPUT_REFS,
        ))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: str(kv[0]))),
    ))
    return sort_signals(signals)
