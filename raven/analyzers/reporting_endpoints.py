"""Browser reporting-configuration (Report-To / Reporting-Endpoints / NEL / CSP) posture review.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads how a captured
response configures the browser's *reporting* collectors — the ``Report-To`` and
``Reporting-Endpoints`` headers, the ``NEL`` (Network Error Logging) policy, and
the ``report-uri`` / ``report-to`` directives inside a ``Content-Security-Policy``
header — and points a human at the collector shapes worth a closer look. It never
claims a site leaks data, is misconfigured or is exploitable, only that the
captured data leaves the question open "to be confirmed".

Scope
-----
This analyzer looks *narrowly* at where browser error / CSP / network reports would
be SENT. It is DISTINCT from the ``csp`` analyzer (which reviews the CSP source
directives themselves) and from ``referrer_leak``: this module reasons only about
the reporting / NEL collector endpoints, and keeps every ``kind`` in its own
``reporting_endpoints.*`` namespace. From a CSP header it reads only the
``report-uri`` (direct collector URLs) and ``report-to`` (a group name) directives.

What is reported
----------------
* ``reporting_endpoints.off-origin-collector`` — a collector endpoint on a
  different (third-party) host than the response url: browser error / CSP reports
  would travel off-origin, a data-egress review hint (medium).
* ``reporting_endpoints.cleartext-collector`` — a collector endpoint over plain
  ``http://``: reports would be sent in cleartext (medium).
* ``reporting_endpoints.nel-success-sampling`` — a NEL policy with a positive
  ``success_fraction``: URLs of *normal* (successful) traffic are reported, not
  only failures (low, or medium when the fraction is high).
* ``reporting_endpoints.malformed`` — a ``Report-To`` / ``Reporting-Endpoints`` /
  ``NEL`` value that cannot be parsed (low).

Limits
------
* Offline and pure: the function only transforms the data it is given; stdlib
  (``json``, ``re``, ``urllib.parse``) plus the ``raven`` package only. Nothing is
  fetched, resolved over the network, or run.
* Detection-only: every ``evidence`` string is the researcher's OWN captured
  header value, clipped, with userinfo and token-shaped query values redacted. No
  payload or crafted header is ever generated.
* Off-origin is decided by comparing the collector host with the response host via
  ``urllib.parse``; a collector reachable only as a relative path is resolved
  against the response url. Whether a report is actually emitted, and whether an
  off-origin collector is actually third-party owned, is "to be confirmed".
* All input is bounded (responses, header pairs, header-value bytes, collectors per
  response); anything past a cap is dropped and recorded with a
  ``reporting_endpoints.input-truncated`` signal.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urljoin, urlsplit

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "MAX_INPUT_CHARS",
    "MAX_RESPONSES",
    "MAX_HEADER_PAIRS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_VALUES_PER_HEADER",
    "MAX_COLLECTORS",
    "NEL_HIGH_SUCCESS_FRACTION",
    "analyze_reporting_endpoints",
]

ANALYZER = "reporting_endpoints"

#: Every ``reporting_endpoints.*`` kind this analyzer can emit (distinct namespace;
#: no overlap with the ``csp`` or ``referrer_leak`` analyzers).
KINDS = (
    "reporting_endpoints.off-origin-collector",
    "reporting_endpoints.cleartext-collector",
    "reporting_endpoints.nel-success-sampling",
    "reporting_endpoints.malformed",
    "reporting_endpoints.input-truncated",
    "reporting_endpoints.input-ignored",
)

# Input bounds. Captured data is target-controlled, so all work is capped.
MAX_RESPONSES = 2000
MAX_HEADER_PAIRS = 20_000
MAX_HEADER_VALUE_CHARS = 8_192
MAX_VALUES_PER_HEADER = 20
MAX_COLLECTORS = 200
MAX_URL_CHARS = 4096
EVIDENCE_CHARS = 160

#: A review threshold only: a NEL ``success_fraction`` at or above this samples a
#: large share of successful requests, so the review priority is raised.
NEL_HIGH_SUCCESS_FRACTION = 0.5

_MDN_REPORTING = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Reporting-Endpoints"
_MDN_REPORT_TO = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Report-To"
_MDN_NEL = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/NEL"
_W3C_REPORTING = "https://www.w3.org/TR/reporting-1/"
_W3C_NEL = "https://www.w3.org/TR/network-error-logging/"
_OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"

_REPORT_TO_HEADER = "report-to"
_REPORTING_ENDPOINTS_HEADER = "reporting-endpoints"
_NEL_HEADER = "nel"
_CSP_HEADERS = ("content-security-policy", "content-security-policy-report-only")
_REPORTING_HEADERS = frozenset(
    (_REPORT_TO_HEADER, _REPORTING_ENDPOINTS_HEADER, _NEL_HEADER) + _CSP_HEADERS
)

_DIGITS = frozenset("0123456789")

# Credential masking: a reporting header should not carry a secret, but a collector
# url or a junk value could echo one back, so mask credential-shaped tokens.
_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|pwd|secret|"
    r"sig|signature|token|session|sid|bearer|nonce|state|code)\s{0,2}[=:]\s{0,2})([^\s&;,\"'<>)]+)"
)
_USERINFO_RE = re.compile(r"(://)([^/@\s]+)@")


# --------------------------------------------------------------------------- input model

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    Same shape as the other response analyzers: ``url`` labels the signal and its
    host decides what counts as an off-origin collector; ``status`` is recorded for
    context; ``headers`` is a mapping or an iterable of ``(name, value)`` pairs
    (names case-insensitive, a repeated header may be a list/tuple value); ``body``
    is unused by this header-posture analyzer but accepted so a full capture can be
    passed unchanged. All fields are optional. Nothing here is sent anywhere.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()
    body: Any = None


# --------------------------------------------------------------------------- masking

def _mask(value: Any) -> str:
    text = bound(value, MAX_HEADER_VALUE_CHARS)
    text = _USERINFO_RE.sub(lambda m: m.group(1) + redact(m.group(2), keep=0) + "@", text)
    return _SECRET_PARAM_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)


def _show(value: Any, limit: int = EVIDENCE_CHARS) -> str:
    return clip(_mask(value), limit)


# --------------------------------------------------------------------------- normalisation

def _norm_name(name: Any) -> str:
    if isinstance(name, (bytes, bytearray)):
        name = bytes(name[:256]).decode("latin-1")
    if not isinstance(name, str):
        return ""
    return name.strip().lower()


def _norm_value(value: Any) -> str | None:
    """One header value as bounded single-line text, or ``None`` for unusable types."""
    if value is None:
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, bytes, bytearray, int, float)):
        return None
    text = bound(value, MAX_HEADER_VALUE_CHARS)
    return "".join(c if c >= " " and c != "\x7f" else " " for c in text).strip()


def _collect_headers(headers: Any) -> tuple[dict[str, list[str]], bool]:
    """Group the reporting-related header values by lower-case name. Returns (map, truncated)."""
    out: dict[str, list[str]] = {}
    truncated = False
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    elif headers is None or isinstance(headers, (str, bytes, bytearray, int, float, bool)):
        return out, False
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            return out, False
    for count, entry in enumerate(pairs):
        if count >= MAX_HEADER_PAIRS:
            truncated = True
            break
        if isinstance(entry, (str, bytes, bytearray)):
            continue
        try:
            name, value = entry
        except (TypeError, ValueError):
            continue
        low = _norm_name(name)
        if low not in _REPORTING_HEADERS:
            continue
        bucket = out.setdefault(low, [])
        raw_values = value if isinstance(value, (list, tuple)) else (value,)
        if len(raw_values) > MAX_VALUES_PER_HEADER:
            truncated = True
        for raw in raw_values[:MAX_VALUES_PER_HEADER]:
            if len(bucket) >= MAX_VALUES_PER_HEADER:
                truncated = True
                break
            if isinstance(raw, (str, bytes, bytearray)) and len(raw) > MAX_HEADER_VALUE_CHARS:
                truncated = True
            text = _norm_value(raw)
            if text is not None:
                bucket.append(text)
    return out, truncated


def _coerce_status(status: Any) -> int | None:
    if isinstance(status, bool):
        return None
    if isinstance(status, int):
        return status
    if isinstance(status, float) and status.is_integer():
        return int(status)
    if isinstance(status, (str, bytes, bytearray)):
        text = bound(status, 16).strip()
        if text and all(c in _DIGITS for c in text):
            return int(text)
    return None


def _origin(url: Any) -> tuple[str, str, int] | None:
    """(scheme, host, port) for an absolute http(s) URL, else ``None``."""
    if isinstance(url, (bytes, bytearray)):
        url = bound(url, MAX_URL_CHARS)
    if not isinstance(url, str):
        return None
    text = url.strip()[:MAX_URL_CHARS]
    if not text:
        return None
    try:
        parts = urlsplit(text)
        scheme = (parts.scheme or "").lower()
        if scheme not in ("http", "https"):
            return None
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            return None
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def _resolve(base_url: str, raw: str) -> str:
    if not base_url:
        return raw
    try:
        return urljoin(base_url, raw)
    except ValueError:
        return raw


# --------------------------------------------------------------------------- reporting parsing

def _parse_json_objects(text: str) -> tuple[list[dict], bool]:
    """Parse one or more comma-separated top-level JSON objects (Report-To shape).

    Returns ``(objects, malformed)``. ``malformed`` is ``True`` when a non-blank
    segment could not be decoded. Uses ``json.JSONDecoder.raw_decode`` so that
    objects whose own content contains commas are parsed correctly.
    """
    objs: list[dict] = []
    stripped = text.strip()
    if not stripped:
        return objs, False
    decoder = json.JSONDecoder()
    idx = 0
    n = len(text)
    malformed = False
    while idx < n:
        while idx < n and text[idx] in " \t\r\n,":
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = decoder.raw_decode(text, idx)
        except (ValueError, TypeError):
            malformed = True
            break
        if isinstance(obj, dict):
            objs.append(obj)
        else:
            malformed = True
        idx = end
        if len(objs) >= MAX_COLLECTORS:
            break
    return objs, malformed


def _parse_nel(text: str) -> tuple[dict | None, bool]:
    """Parse a single NEL JSON object. Returns ``(object_or_None, malformed)``."""
    stripped = text.strip()
    if not stripped:
        return None, False
    try:
        obj = json.loads(stripped)
    except (ValueError, TypeError):
        return None, True
    if not isinstance(obj, dict):
        return None, True
    return obj, False


def _parse_reporting_endpoints(text: str) -> tuple[list[tuple[str, str]], bool]:
    """Parse the structured ``Reporting-Endpoints`` header: ``name="url", name2="url2"``.

    Returns ``(pairs, malformed)`` where each pair is ``(group_name, url)``.
    """
    pairs: list[tuple[str, str]] = []
    stripped = text.strip()
    if not stripped:
        return pairs, False
    malformed = False
    for member in stripped.split(",", MAX_COLLECTORS)[:MAX_COLLECTORS]:
        member = member.strip()
        if not member:
            continue
        key, sep, value = member.partition("=")
        key = key.strip()
        value = value.strip()
        if not sep or not key or not value:
            malformed = True
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if not value:
            malformed = True
            continue
        pairs.append((key, value))
    return pairs, malformed


def _parse_report_to_objects(objs: list[dict]) -> list[tuple[str, str]]:
    """From Report-To objects, yield ``(group_name, endpoint_url)`` pairs (bounded)."""
    pairs: list[tuple[str, str]] = []
    for obj in objs:
        group = obj.get("group")
        group = group if isinstance(group, str) else "default"
        endpoints = obj.get("endpoints")
        if not isinstance(endpoints, (list, tuple)):
            continue
        for ep in endpoints:
            if len(pairs) >= MAX_COLLECTORS:
                return pairs
            if isinstance(ep, dict):
                url = ep.get("url")
                if isinstance(url, str) and url.strip():
                    pairs.append((group, url.strip()))
    return pairs


def _parse_csp_reporting(value: str) -> tuple[list[str], list[str]]:
    """From a CSP value, return ``(report_uri_urls, report_to_group_names)``."""
    uris: list[str] = []
    groups: list[str] = []
    for directive in value.split(";", MAX_COLLECTORS)[:MAX_COLLECTORS]:
        tokens = directive.split()
        if not tokens:
            continue
        name = tokens[0].lower()
        if name == "report-uri":
            for tok in tokens[1:]:
                if len(uris) >= MAX_COLLECTORS:
                    break
                uris.append(tok)
        elif name == "report-to":
            for tok in tokens[1:]:
                if len(groups) >= MAX_COLLECTORS:
                    break
                groups.append(tok)
    return uris, groups


def _coerce_fraction(value: Any) -> float | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.strip())
        except ValueError:
            return None
    return None


# --------------------------------------------------------------------------- per-response

def _loc_base(url: Any, index: int) -> str:
    if isinstance(url, (bytes, bytearray)):
        url = bound(url, MAX_URL_CHARS)
    if isinstance(url, str) and url.strip():
        return _show(url, 160)
    return f"response[{index}]"


def _sig(kind: str, title: str, severity: str, confidence: float, *,
         location: str, evidence: str, detail: dict, refs: tuple) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title, severity=severity, confidence=confidence,
        evidence=evidence, location=location, detail=detail, references=refs,
    )


_NOTE_CONFIRM = (
    "Review priority only. Confirm by hand where the browser actually sends reports, "
    "and who owns the collector, before treating this as a finding."
)


def _review_collector(
    group: str, raw_url: str, source_header: str, base_url: str,
    base_origin: tuple[str, str, int] | None, base_loc: str,
    common: dict, emit, refs: tuple,
) -> None:
    """Flag an off-origin or cleartext collector endpoint (deduped by caller)."""
    resolved = _resolve(base_url, raw_url)
    origin = _origin(resolved)
    shown = _show(resolved, EVIDENCE_CHARS)
    loc = f"{base_loc} header:{source_header}"
    if origin is None:
        # Not an absolute http(s) collector we can classify (e.g. an unresolved
        # relative path or non-http scheme). Nothing asserted; skip quietly.
        return
    scheme, host, _ = origin

    if scheme == "http":
        emit(_sig(
            "reporting_endpoints.cleartext-collector",
            "Browser reporting collector is configured over cleartext http (to be confirmed)",
            "medium", 0.6,
            location=loc,
            evidence=shown,
            detail={**common, "source_header": source_header, "group": group,
                    "collector": shown, "collector_host": host, "scheme": scheme,
                    "note": "reports would be sent to this collector in cleartext, where a "
                            "network observer could read them. " + _NOTE_CONFIRM},
            refs=refs,
        ))

    if base_origin is not None and host != base_origin[1]:
        emit(_sig(
            "reporting_endpoints.off-origin-collector",
            "Browser reporting collector is on a different (third-party) host than the "
            "response (to be confirmed)",
            "medium", 0.6,
            location=loc,
            evidence=shown,
            detail={**common, "source_header": source_header, "group": group,
                    "collector": shown, "collector_host": host,
                    "response_host": base_origin[1], "scheme": scheme,
                    "note": "error / CSP / network reports would travel off-origin to this host; "
                            "a data-egress review point. " + _NOTE_CONFIRM},
            refs=refs,
        ))


def _analyze_one(resp: CapturedResponse, index: int) -> tuple[list[Signal], bool]:
    headers, truncated = _collect_headers(resp.headers)
    if not headers:
        return [], truncated

    base_url = ""
    if isinstance(resp.url, (str, bytes, bytearray)):
        base_url = bound(resp.url, MAX_URL_CHARS).strip()
    base_origin = _origin(base_url) if base_url else None
    base_loc = _loc_base(resp.url if isinstance(resp.url, (str, bytes, bytearray)) else "", index)
    status = _coerce_status(resp.status)
    url_show = _show(resp.url, 200) if base_url else ""
    common = {"url": url_show, "status": status,
              "response_host": base_origin[1] if base_origin else None}

    out: list[Signal] = []
    seen: set[tuple[str, str, str]] = set()

    def emit(signal: Signal) -> None:
        key = (signal.kind, signal.location, signal.evidence)
        if key not in seen:
            seen.add(key)
            out.append(signal)

    # --- Report-To (legacy, JSON object(s)) -------------------------------
    for value in headers.get(_REPORT_TO_HEADER, []):
        objs, malformed = _parse_json_objects(value)
        if malformed:
            emit(_sig(
                "reporting_endpoints.malformed",
                "Report-To header value could not be parsed as JSON (to be confirmed)",
                "low", 0.5,
                location=f"{base_loc} header:Report-To",
                evidence=_show(value, EVIDENCE_CHARS) or "(empty)",
                detail={**common, "source_header": "Report-To",
                        "note": "a malformed Report-To policy may be ignored by the browser. "
                                + _NOTE_CONFIRM},
                refs=(_MDN_REPORT_TO, _W3C_REPORTING, _OWASP_HEADERS),
            ))
            continue
        for group, raw_url in _parse_report_to_objects(objs):
            _review_collector(group, raw_url, "Report-To", base_url, base_origin,
                              base_loc, common, emit,
                              (_MDN_REPORT_TO, _W3C_REPORTING, _OWASP_HEADERS))

    # --- Reporting-Endpoints (structured header) --------------------------
    for value in headers.get(_REPORTING_ENDPOINTS_HEADER, []):
        pairs, malformed = _parse_reporting_endpoints(value)
        if malformed and not pairs:
            emit(_sig(
                "reporting_endpoints.malformed",
                "Reporting-Endpoints header value could not be parsed (to be confirmed)",
                "low", 0.5,
                location=f"{base_loc} header:Reporting-Endpoints",
                evidence=_show(value, EVIDENCE_CHARS) or "(empty)",
                detail={**common, "source_header": "Reporting-Endpoints",
                        "note": "a malformed Reporting-Endpoints value may be ignored. "
                                + _NOTE_CONFIRM},
                refs=(_MDN_REPORTING, _W3C_REPORTING, _OWASP_HEADERS),
            ))
        for group, raw_url in pairs:
            _review_collector(group, raw_url, "Reporting-Endpoints", base_url, base_origin,
                              base_loc, common, emit,
                              (_MDN_REPORTING, _W3C_REPORTING, _OWASP_HEADERS))

    # --- NEL (Network Error Logging, JSON object) -------------------------
    for value in headers.get(_NEL_HEADER, []):
        obj, malformed = _parse_nel(value)
        if malformed:
            emit(_sig(
                "reporting_endpoints.malformed",
                "NEL header value could not be parsed as JSON (to be confirmed)",
                "low", 0.5,
                location=f"{base_loc} header:NEL",
                evidence=_show(value, EVIDENCE_CHARS) or "(empty)",
                detail={**common, "source_header": "NEL",
                        "note": "a malformed NEL policy may be ignored by the browser. "
                                + _NOTE_CONFIRM},
                refs=(_MDN_NEL, _W3C_NEL, _OWASP_HEADERS),
            ))
            continue
        if obj is None:
            continue
        sf = _coerce_fraction(obj.get("success_fraction"))
        if sf is not None and sf > 0.0:
            high = sf >= NEL_HIGH_SUCCESS_FRACTION
            report_to = obj.get("report_to")
            report_to = report_to if isinstance(report_to, str) else None
            emit(_sig(
                "reporting_endpoints.nel-success-sampling",
                "NEL policy samples successful requests via success_fraction, not only "
                "failures (to be confirmed)",
                "medium" if high else "low", 0.6 if high else 0.5,
                location=f"{base_loc} header:NEL",
                evidence=_show(value, EVIDENCE_CHARS),
                detail={**common, "source_header": "NEL",
                        "success_fraction": sf,
                        "high_success_fraction_threshold": NEL_HIGH_SUCCESS_FRACTION,
                        "report_to_group": report_to,
                        "note": "a positive success_fraction means URLs of normal successful "
                                "traffic are reported to the NEL collector, not just errors. "
                                + _NOTE_CONFIRM},
                refs=(_MDN_NEL, _W3C_NEL, _OWASP_HEADERS),
            ))

    # --- CSP report-uri / report-to ---------------------------------------
    for header_name in _CSP_HEADERS:
        for value in headers.get(header_name, []):
            uris, _groups = _parse_csp_reporting(value)
            label = "Content-Security-Policy-Report-Only" if header_name.endswith("report-only") \
                else "Content-Security-Policy"
            for raw_url in uris:
                _review_collector("report-uri", raw_url, label, base_url, base_origin,
                                  base_loc, common, emit,
                                  (_MDN_REPORTING, _W3C_REPORTING, _OWASP_HEADERS))

    return out, truncated


# --------------------------------------------------------------------------- entry point

def _as_items(responses: Any) -> tuple[list[Any], bool]:
    """Normalise the argument to a bounded list of candidate responses."""
    if responses is None:
        return [], False
    if isinstance(responses, (CapturedResponse, Mapping, str, bytes, bytearray)):
        return [responses], False
    try:
        iterator = iter(responses)
    except TypeError:
        return [responses], False
    items: list[Any] = []
    truncated = False
    for count, item in enumerate(iterator):
        if count >= MAX_RESPONSES:
            truncated = True
            break
        items.append(item)
    return items, truncated


def _coerce(item: Any) -> CapturedResponse | None:
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, Mapping):
        low: dict[str, Any] = {}
        for key, value in item.items():
            name = key.lower() if isinstance(key, str) else key
            if name in ("url", "status", "headers", "body"):
                low[name] = value
        if low:
            return CapturedResponse(**low)
        return CapturedResponse(headers=item)
    return None


def analyze_reporting_endpoints(responses: Any) -> list[Signal]:
    """Review the browser-reporting configuration of captured responses. Sends nothing.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or a
    bare headers mapping), or an iterable of those. Reads ``Report-To``,
    ``Reporting-Endpoints``, ``NEL`` and the ``report-uri`` / ``report-to``
    directives of a ``Content-Security-Policy`` header, and flags off-origin or
    cleartext reporting collectors, NEL success-sampling, and malformed values.
    Malformed items are skipped and reported with a
    ``reporting_endpoints.input-ignored`` signal; the function never raises on bad
    input. Returns signals sorted by review priority. Evidence is the researcher's
    own captured value, clipped and redacted — no payload or crafted header is ever
    produced.
    """
    items, truncated = _as_items(responses)
    signals: list[Signal] = []
    ignored = 0
    for index, item in enumerate(items):
        resp = _coerce(item)
        if resp is None:
            ignored += 1
            continue
        try:
            produced, item_truncated = _analyze_one(resp, index)
        except Exception:
            ignored += 1
            continue
        signals.extend(produced)
        truncated = truncated or item_truncated

    if ignored:
        signals.append(Signal(
            analyzer=ANALYZER, kind="reporting_endpoints.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            detail={"ignored_items": ignored},
            references=(_OWASP_HEADERS,),
        ))
    if truncated:
        signals.append(Signal(
            analyzer=ANALYZER, kind="reporting_endpoints.input-truncated",
            title="Some input was dropped because an analysis bound was reached",
            severity="info", confidence=0.9, location="input",
            detail={
                "max_responses": MAX_RESPONSES,
                "max_header_pairs": MAX_HEADER_PAIRS,
                "max_header_value_chars": MAX_HEADER_VALUE_CHARS,
                "max_values_per_header": MAX_VALUES_PER_HEADER,
                "max_collectors": MAX_COLLECTORS,
            },
            references=(_OWASP_HEADERS,),
        ))
    return sort_signals(signals)
