"""Cross-origin isolation header posture review for captured HTTP responses.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads how an https
document declares (or omits) the three cross-origin isolation response headers
— ``Cross-Origin-Opener-Policy`` (COOP), ``Cross-Origin-Embedder-Policy`` (COEP)
and ``Cross-Origin-Resource-Policy`` (CORP) — and points a human at the isolation
decisions worth a closer look; it never claims a document is isolatable, leakable
or exploitable, only that the captured data leaves the question open "to be
confirmed".

Scope
-----
This module looks *narrowly* at the COOP / COEP / CORP family on https responses
that are HTML documents. It is DISTINCT from the sibling header analyzers and does
not repeat their checks:

* ``clickjacking.py`` owns framing control (``X-Frame-Options`` and the CSP
  ``frame-ancestors`` directive) — who may *embed this page in a frame*.
* ``permissions_policy.py`` owns the ``Permissions-Policy`` feature gate.
* ``hsts.py`` owns the ``Strict-Transport-Security`` transport policy.

The headers read here are a different family: they govern the browser's
cross-origin *isolation* state (``window.crossOriginIsolated``), the opener/popup
relationship between browsing contexts, and whether a resource may be loaded into
a cross-origin document. The scheme of the response's document url (compared with
``urllib.parse``) and whether it is an HTML document decide whether this analyzer
runs; a non-https or non-document response is simply out of scope and yields no
signal.

What is reported
----------------
* ``cross_origin_isolation.coop-absent`` — a document carries no
  ``Cross-Origin-Opener-Policy`` header, or sets it to ``unsafe-none``, so window
  isolation from cross-origin openers/popups is not enforced (low).
* ``cross_origin_isolation.coep-absent`` — a document carries no
  ``Cross-Origin-Embedder-Policy`` header, or sets it to ``unsafe-none``, so a
  document that would need ``crossOriginIsolated`` cannot reach it (info).
* ``cross_origin_isolation.corp-permissive`` — a response carries no
  ``Cross-Origin-Resource-Policy`` header, or sets it to ``cross-origin`` where a
  ``same-origin`` / ``same-site`` scope may be intended (info).
* ``cross_origin_isolation.inconsistent-isolation`` — COOP and COEP are both set
  with isolation intent but the pair does not grant ``crossOriginIsolated``
  (``crossOriginIsolated`` needs COOP ``same-origin`` *and* COEP
  ``require-corp`` / ``credentialless``) (info).
* ``cross_origin_isolation.malformed`` — a header in this family carries a value
  that is not a recognised token (low).

Limits
------
* Offline and pure: the function only transforms the data it is given; stdlib
  (``re``, ``json``, ``urllib.parse``) plus the ``raven`` package only. Nothing is
  fetched, resolved or run.
* Detection-only: every ``evidence`` string is the researcher's OWN captured
  header value, clipped and credential-masked. No payload or crafted header is
  ever generated.
* Applies only to https HTML documents; any other response is out of scope and
  yields no signal.
* Header tokens are matched case-insensitively; only the first value / first
  ``;``-delimited token of each header is interpreted (what the browser reads).
* All input is bounded (responses, header pairs, header-value bytes, body bytes);
  anything past a cap is dropped and recorded with a
  ``cross_origin_isolation.input-truncated`` signal.
"""
from __future__ import annotations

import json  # noqa: F401  (stdlib data transform kept available per analyzer contract)
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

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
    "MAX_BODY_CHARS",
    "COOP_VALUES",
    "COEP_VALUES",
    "CORP_VALUES",
    "analyze_cross_origin_isolation",
]

ANALYZER = "cross_origin_isolation"

#: Every ``cross_origin_isolation.*`` kind this analyzer can emit (distinct namespace).
KINDS = (
    "cross_origin_isolation.coop-absent",
    "cross_origin_isolation.coep-absent",
    "cross_origin_isolation.corp-permissive",
    "cross_origin_isolation.inconsistent-isolation",
    "cross_origin_isolation.malformed",
    "cross_origin_isolation.input-truncated",
    "cross_origin_isolation.input-ignored",
)

# Input bounds. Captured data is target-controlled, so all work is capped.
MAX_RESPONSES = 2000
MAX_HEADER_PAIRS = 20_000
MAX_HEADER_VALUE_CHARS = 8_192
MAX_VALUES_PER_HEADER = 20
MAX_BODY_CHARS = 1_000_000
MAX_SNIFF_CHARS = 2_048
MAX_URL_CHARS = 4096

_MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
_MDN_COOP = _MDN + "Cross-Origin-Opener-Policy"
_MDN_COEP = _MDN + "Cross-Origin-Embedder-Policy"
_MDN_CORP = _MDN + "Cross-Origin-Resource-Policy"
_MDN_ISOLATED = "https://developer.mozilla.org/en-US/docs/Web/API/crossOriginIsolated"
_WEB_DEV_COOP_COEP = "https://web.dev/articles/coop-coep"
_OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"

_COOP_HEADER = "cross-origin-opener-policy"
_COEP_HEADER = "cross-origin-embedder-policy"
_CORP_HEADER = "cross-origin-resource-policy"
_CONTENT_TYPE = "content-type"
_TRACKED = frozenset({_COOP_HEADER, _COEP_HEADER, _CORP_HEADER, _CONTENT_TYPE})
_DIGITS = frozenset("0123456789")

#: Recognised directive tokens per header (lower-case); anything else is malformed.
COOP_VALUES = frozenset({
    "unsafe-none", "same-origin", "same-origin-allow-popups", "noopener-allow-popups",
})
COEP_VALUES = frozenset({"unsafe-none", "require-corp", "credentialless"})
CORP_VALUES = frozenset({"same-origin", "same-site", "cross-origin"})

#: COOP / COEP tokens that contribute to ``window.crossOriginIsolated``.
_COOP_ISOLATING = "same-origin"
_COEP_ISOLATING = frozenset({"require-corp", "credentialless"})

# Declared media types that mark a response as an HTML document.
_HTML_TYPES = frozenset({"text/html", "application/xhtml+xml"})

# Credential masking: these headers should never carry a secret, but a malformed /
# junk value could echo one back, so mask credential-shaped tokens before showing.
_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|pwd|secret|"
    r"sig|signature|token|session|sid|bearer)\s{0,2}[=:]\s{0,2})([^\s&;,\"'<>)]+)"
)
_USERINFO_RE = re.compile(r"(://)([^/@\s]+)@")


# --------------------------------------------------------------------------- input model

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    Same shape as the other response analyzers: ``url`` labels the signal and its
    scheme decides whether review applies (https only); ``status`` is recorded for
    context; ``headers`` is a mapping or an iterable of ``(name, value)`` pairs
    (names case-insensitive, a repeated header may be a list/tuple value); ``body``
    is used only to help decide whether the response is an HTML document when the
    Content-Type does not say so. All fields are optional. Nothing here is sent
    anywhere.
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


def _show(value: Any, limit: int = 120) -> str:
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


def _collect_headers(headers: Any) -> tuple[dict[str, list[str]], bool, bool]:
    """Group the tracked headers by lower-case name.

    Returns ``(values by name, truncated flag, usable flag)``. ``usable`` is
    ``False`` only when ``headers`` is a type that cannot be read as a header
    collection, so "absent" signals are suppressed rather than guessed.
    """
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    elif headers is None or isinstance(headers, (str, bytes, bytearray, int, float, bool)):
        return {}, False, False
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            return {}, False, False
    store: dict[str, list[str]] = {}
    truncated = False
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
        key = _norm_name(name)
        if key not in _TRACKED:
            continue
        values = value if isinstance(value, (list, tuple)) else (value,)
        if len(values) > MAX_VALUES_PER_HEADER:
            truncated = True
        bucket = store.setdefault(key, [])
        for raw in values[:MAX_VALUES_PER_HEADER]:
            if len(bucket) >= MAX_VALUES_PER_HEADER:
                truncated = True
                break
            if isinstance(raw, (str, bytes, bytearray)) and len(raw) > MAX_HEADER_VALUE_CHARS:
                truncated = True
            text = _norm_value(raw)
            if text is not None:
                bucket.append(text)
    return {k: v for k, v in store.items() if v}, truncated, True


def _scheme(url: Any) -> str:
    """The lower-case url scheme via ``urllib.parse`` (empty when unparsable)."""
    if isinstance(url, (bytes, bytearray)):
        url = bound(url, MAX_URL_CHARS)
    if not isinstance(url, str):
        return ""
    text = url.strip()[:MAX_URL_CHARS]
    if not text:
        return ""
    try:
        return (urlsplit(text).scheme or "").lower()
    except ValueError:
        return ""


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


# --------------------------------------------------------------------------- header parsing

@dataclass(frozen=True)
class _Field:
    """The interpreted state of one tracked header on a response."""

    present: bool
    token: str | None       # first token, lower-case, or None when absent
    valid: bool             # token is a recognised directive for this header
    raw: str                # bounded, masked raw value for evidence ("" when absent)


def _first_token(value: str) -> str:
    """The effective directive token a browser reads: first value, first parameter."""
    token = value.split(",", 1)[0].split(";", 1)[0].strip().lower()
    return token


def _read_field(values: list[str], allowed: frozenset) -> _Field:
    if not values:
        return _Field(present=False, token=None, valid=False, raw="")
    raw = values[0]
    token = _first_token(raw)
    return _Field(present=True, token=token, valid=token in allowed, raw=_show(raw, 160))


def _declared_media(values: list[str]) -> str:
    if not values:
        return ""
    return values[0].partition(";")[0].strip().lower()


def _body_is_html(body: Any) -> tuple[bool, bool]:
    """``(looks like an HTML document, truncated)`` from a light structural sniff."""
    if isinstance(body, (Mapping, list, tuple)) or body is None:
        return False, False
    if isinstance(body, (bytes, bytearray)):
        truncated = len(body) > MAX_BODY_CHARS
        text = bytes(body[:MAX_BODY_CHARS]).decode("utf-8", "replace")
    elif isinstance(body, bool) or not isinstance(body, (str, int, float)):
        return False, False
    else:
        text = str(body)
        truncated = len(text) > MAX_BODY_CHARS
        text = text[:MAX_BODY_CHARS]
    head = text.lstrip("\ufeff \t\r\n")[:MAX_SNIFF_CHARS].lower()
    looks_html = head.startswith("<!doctype html") or head.startswith("<html") or "<html" in head[:512]
    return looks_html, truncated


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
    "Review priority only. Confirm the live cross-origin isolation posture before "
    "treating this as a finding."
)


def _analyze_one(resp: CapturedResponse, index: int) -> tuple[list[Signal], bool]:
    scheme = _scheme(resp.url)
    # COOP/COEP/CORP isolation posture has meaning only on an https document.
    if scheme != "https":
        return [], False

    store, truncated, usable = _collect_headers(resp.headers)
    html_body, body_trunc = _body_is_html(resp.body)
    truncated = truncated or body_trunc

    declared = _declared_media(store.get(_CONTENT_TYPE, []))
    is_document = declared in _HTML_TYPES or (declared == "" and html_body) or html_body
    if not is_document:
        return [], truncated

    coop = _read_field(store.get(_COOP_HEADER, []), COOP_VALUES)
    coep = _read_field(store.get(_COEP_HEADER, []), COEP_VALUES)
    corp = _read_field(store.get(_CORP_HEADER, []), CORP_VALUES)

    status = _coerce_status(resp.status)
    base = _loc_base(resp.url if isinstance(resp.url, (str, bytes, bytearray)) else "", index)
    url_show = _show(resp.url, 200) if isinstance(resp.url, (str, bytes, bytearray)) and resp.url else ""
    out: list[Signal] = []

    common = {"url": url_show, "status": status, "scheme": scheme}

    # ------------------------------------------------------------------ malformed values
    for field, header_label, refs in (
        (coop, "Cross-Origin-Opener-Policy", (_MDN_COOP, _OWASP_HEADERS)),
        (coep, "Cross-Origin-Embedder-Policy", (_MDN_COEP, _OWASP_HEADERS)),
        (corp, "Cross-Origin-Resource-Policy", (_MDN_CORP, _OWASP_HEADERS)),
    ):
        if field.present and not field.valid:
            out.append(_sig(
                "cross_origin_isolation.malformed",
                f"{header_label} carries an unrecognised value (to be confirmed)",
                "low", 0.6,
                location=f"{base} header:{header_label}",
                evidence=f"{header_label}: {field.raw or '(empty)'}",
                detail={**common, "header": header_label.lower(),
                        "value": field.raw or "(empty)",
                        "note": "the value is not a recognised directive token, so a browser may ignore "
                                "the policy. " + _NOTE_CONFIRM},
                refs=refs,
            ))

    # Effective tokens for the isolation reasoning: only recognised, present values.
    coop_eff = coop.token if (coop.present and coop.valid) else None
    coep_eff = coep.token if (coep.present and coep.valid) else None
    coop_show = coop.raw if coop.present else "(absent)"
    coep_show = coep.raw if coep.present else "(absent)"

    isolation_intent = (coop_eff == _COOP_ISOLATING) or (coep_eff in _COEP_ISOLATING)

    if isolation_intent:
        # One or both headers are set with isolation intent: evaluate the pair as a
        # unit instead of flagging each half separately.
        fully = (coop_eff == _COOP_ISOLATING) and (coep_eff in _COEP_ISOLATING)
        if not fully:
            out.append(_sig(
                "cross_origin_isolation.inconsistent-isolation",
                "COOP/COEP are set with isolation intent but do not grant crossOriginIsolated "
                "(to be confirmed)",
                "info", 0.6,
                location=f"{base} header:Cross-Origin-Opener-Policy+Embedder-Policy",
                evidence=f"COOP: {coop_show} | COEP: {coep_show}",
                detail={**common,
                        "cross_origin_opener_policy": coop_show,
                        "cross_origin_embedder_policy": coep_show,
                        "note": "crossOriginIsolated needs COOP same-origin together with COEP "
                                "require-corp or credentialless; here one side does not match, so "
                                "the isolated state is not reached. " + _NOTE_CONFIRM},
                refs=(_MDN_ISOLATED, _WEB_DEV_COOP_COEP, _MDN_COOP),
            ))
    else:
        # Neither header is set for isolation: review each posture on its own.
        if not (coop.present and not coop.valid):  # skip when already flagged malformed
            if coop_eff is None or coop_eff == "unsafe-none":
                state = "unsafe-none" if coop_eff == "unsafe-none" else "absent"
                out.append(_sig(
                    "cross_origin_isolation.coop-absent",
                    "Cross-Origin-Opener-Policy is absent or unsafe-none, so window isolation is not "
                    "enforced (to be confirmed)",
                    "low", 0.6,
                    location=f"{base} header:Cross-Origin-Opener-Policy",
                    evidence=f"Cross-Origin-Opener-Policy: {coop_show}",
                    detail={**common, "state": state,
                            "cross_origin_opener_policy": coop_show,
                            "note": "without a COOP of same-origin (or same-origin-allow-popups) a "
                                    "cross-origin opener keeps a reference to this window, which is a "
                                    "cross-window interaction review point. " + _NOTE_CONFIRM},
                    refs=(_MDN_COOP, _WEB_DEV_COOP_COEP, _OWASP_HEADERS),
                ))
        if not (coep.present and not coep.valid):
            if coep_eff is None or coep_eff == "unsafe-none":
                state = "unsafe-none" if coep_eff == "unsafe-none" else "absent"
                out.append(_sig(
                    "cross_origin_isolation.coep-absent",
                    "Cross-Origin-Embedder-Policy is absent or unsafe-none (informational)",
                    "info", 0.45,
                    location=f"{base} header:Cross-Origin-Embedder-Policy",
                    evidence=f"Cross-Origin-Embedder-Policy: {coep_show}",
                    detail={**common, "state": state,
                            "cross_origin_embedder_policy": coep_show,
                            "note": "a document that needs crossOriginIsolated (for SharedArrayBuffer or "
                                    "precise timers) requires COEP require-corp or credentialless; COEP "
                                    "is otherwise optional. " + _NOTE_CONFIRM},
                    refs=(_MDN_COEP, _MDN_ISOLATED, _WEB_DEV_COOP_COEP),
                ))

    # ------------------------------------------------------------------ CORP posture
    if not (corp.present and not corp.valid):  # skip when already flagged malformed
        if corp.token is None or corp.token == "cross-origin":
            state = "cross-origin" if corp.token == "cross-origin" else "absent"
            out.append(_sig(
                "cross_origin_isolation.corp-permissive",
                "Cross-Origin-Resource-Policy is absent or cross-origin, so this response is not scoped "
                "to its origin/site (to be confirmed)",
                "info", 0.4,
                location=f"{base} header:Cross-Origin-Resource-Policy",
                evidence=f"Cross-Origin-Resource-Policy: {corp.raw if corp.present else '(absent)'}",
                detail={**common, "state": state,
                        "cross_origin_resource_policy": corp.raw if corp.present else "(absent)",
                        "note": "CORP same-origin or same-site limits which documents may load this "
                                "response; absent or cross-origin leaves it loadable cross-origin, which "
                                "is a review point where same-origin/same-site may be intended. "
                                + _NOTE_CONFIRM},
                refs=(_MDN_CORP, _WEB_DEV_COOP_COEP, _OWASP_HEADERS),
            ))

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


def analyze_cross_origin_isolation(responses: Any) -> list[Signal]:
    """Review the cross-origin isolation (COOP/COEP/CORP) posture of captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or a
    bare headers mapping), or an iterable of those. Only https HTML documents are in
    scope; any other response produces no signal. Malformed items are skipped and
    reported with a ``cross_origin_isolation.input-ignored`` signal; the function
    never raises on bad input. Returns signals sorted by review priority. Evidence
    is the researcher's own captured header value, clipped and redacted — no payload
    or crafted header is ever produced.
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
            analyzer=ANALYZER, kind="cross_origin_isolation.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            detail={"ignored_items": ignored},
            references=(_OWASP_HEADERS,),
        ))
    if truncated:
        signals.append(Signal(
            analyzer=ANALYZER, kind="cross_origin_isolation.input-truncated",
            title="Some input was dropped because an analysis bound was reached",
            severity="info", confidence=0.9, location="input",
            detail={
                "max_responses": MAX_RESPONSES,
                "max_header_pairs": MAX_HEADER_PAIRS,
                "max_header_value_chars": MAX_HEADER_VALUE_CHARS,
                "max_values_per_header": MAX_VALUES_PER_HEADER,
                "max_body_chars": MAX_BODY_CHARS,
            },
            references=(_OWASP_HEADERS,),
        ))
    return sort_signals(signals)
