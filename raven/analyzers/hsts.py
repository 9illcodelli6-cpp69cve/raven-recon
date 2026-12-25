"""HTTP Strict-Transport-Security (HSTS) header posture review for captured responses.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads how an https
response declares (or omits) the ``Strict-Transport-Security`` header and points a
human at the HSTS decisions worth a closer look; it never claims a site is
downgrade-able, strippable or exploitable, only that the captured data leaves the
question open "to be confirmed".

Scope
-----
This module looks *narrowly* at the ``Strict-Transport-Security`` response header
and its directives on responses that were served over https. It is DISTINCT from
``cleartext_transport.py``: that module is about a request travelling over http at
all; this module never reasons about http transport — an http response is simply
out of scope here (it produces no signal). The HSTS header only has meaning on an
https response, so the scheme of the response's document url (compared with
``urllib.parse``) decides whether this analyzer runs at all.

What is reported
----------------
* ``hsts.missing`` — an https response carries no ``Strict-Transport-Security``
  header (medium).
* ``hsts.max-age-zero`` — ``max-age=0`` is declared, which tells the browser to
  stop enforcing HSTS (medium).
* ``hsts.short-max-age`` — ``max-age`` is below ~15552000 seconds (~6 months)
  but non-zero (low).
* ``hsts.no-subdomains`` — the ``includeSubDomains`` directive is absent from an
  otherwise active policy (low).
* ``hsts.no-preload`` — the ``preload`` directive is absent from an otherwise
  active policy (info).
* ``hsts.malformed`` — the header is present but has no well-formed, required
  ``max-age`` directive (medium).

Limits
------
* Offline and pure: the function only transforms the data it is given; stdlib
  (``re``, ``json``, ``urllib.parse``) plus the ``raven`` package only. Nothing is
  fetched, resolved or run.
* Detection-only: every ``evidence`` string is the researcher's OWN captured
  header value, clipped and credential-masked. No payload or crafted header is
  ever generated.
* Applies only to https responses; an http response (or one whose url scheme is
  not https) is out of scope and yields no signal — it is not treated as cleartext
  here, that is ``cleartext_transport``'s job.
* ``max-age`` is read with a small regex and the directives are matched
  case-insensitively per RFC 6797; the directive-absence signals are only raised
  once a positive ``max-age`` makes the policy active.
* All input is bounded (responses, header pairs, header-value bytes); anything past
  a cap is dropped and recorded with a ``hsts.input-truncated`` signal.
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
    "RECOMMENDED_MIN_MAX_AGE",
    "analyze_hsts",
]

ANALYZER = "hsts"

#: Every ``hsts.*`` kind this analyzer can emit (distinct ``hsts.`` namespace).
KINDS = (
    "hsts.missing",
    "hsts.max-age-zero",
    "hsts.short-max-age",
    "hsts.no-subdomains",
    "hsts.no-preload",
    "hsts.malformed",
    "hsts.input-truncated",
    "hsts.input-ignored",
)

# Input bounds. Captured data is target-controlled, so all work is capped.
MAX_RESPONSES = 2000
MAX_HEADER_PAIRS = 20_000
MAX_HEADER_VALUE_CHARS = 8_192
MAX_VALUES_PER_HEADER = 20
MAX_URL_CHARS = 4096
EVIDENCE_CHARS = 160

#: A review threshold only: ~6 months in seconds. Common guidance (and the HSTS
#: preload list) expects at least this; a shorter window is a review priority.
RECOMMENDED_MIN_MAX_AGE = 15_552_000

_MDN_STS = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"
_OWASP_HSTS = (
    "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Strict_Transport_Security_Cheat_Sheet.html"
)
_OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"
_RFC_6797 = "https://www.rfc-editor.org/rfc/rfc6797"

_STS_HEADER = "strict-transport-security"
_DIGITS = frozenset("0123456789")

# ``max-age`` is a required directive; value is digits, optionally quoted (RFC 6797).
_MAX_AGE_RE = re.compile(r'(?i)(?:^|[;\s])max-age\s*=\s*"?\s*(\d+)\s*"?')
_INCLUDE_SUBDOMAINS_RE = re.compile(r"(?i)(?:^|[;\s])includesubdomains(?:\s*;|\s*$)")
_PRELOAD_RE = re.compile(r"(?i)(?:^|[;\s])preload(?:\s*;|\s*$)")

# Credential masking: an STS value should never carry a secret, but a malformed /
# junk header could echo one back, so mask credential-shaped tokens before showing.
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
    scheme decides whether HSTS review applies (https only); ``status`` is recorded
    for context; ``headers`` is a mapping or an iterable of ``(name, value)`` pairs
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


def _collect_sts(headers: Any) -> tuple[list[str], bool, bool]:
    """Group the ``Strict-Transport-Security`` values.

    Returns ``(values, truncated flag, usable flag)``. ``usable`` is ``False`` only
    when ``headers`` is a type that cannot be read as a header collection, so a
    "missing" signal is suppressed rather than guessed.
    """
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    elif headers is None or isinstance(headers, (str, bytes, bytearray, int, float, bool)):
        return [], False, False
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            return [], False, False
    values: list[str] = []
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
        if _norm_name(name) != _STS_HEADER:
            continue
        raw_values = value if isinstance(value, (list, tuple)) else (value,)
        if len(raw_values) > MAX_VALUES_PER_HEADER:
            truncated = True
        for raw in raw_values[:MAX_VALUES_PER_HEADER]:
            if len(values) >= MAX_VALUES_PER_HEADER:
                truncated = True
                break
            if isinstance(raw, (str, bytes, bytearray)) and len(raw) > MAX_HEADER_VALUE_CHARS:
                truncated = True
            text = _norm_value(raw)
            if text is not None:
                values.append(text)
    return values, truncated, True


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


# --------------------------------------------------------------------------- STS parsing

@dataclass(frozen=True)
class _Policy:
    present: bool
    max_age: int | None            # None => no well-formed max-age directive
    include_subdomains: bool
    preload: bool
    raw: str


def _parse_policy(value: str) -> _Policy:
    text = value.strip()
    match = _MAX_AGE_RE.search(text)
    max_age: int | None = None
    if match:
        try:
            max_age = int(match.group(1))
        except ValueError:
            max_age = None
    return _Policy(
        present=True,
        max_age=max_age,
        include_subdomains=bool(_INCLUDE_SUBDOMAINS_RE.search(text)),
        preload=bool(_PRELOAD_RE.search(text)),
        raw=text,
    )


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
    "Review priority only. Confirm the live HSTS posture (and whether the first "
    "https visit is protected) before treating this as a finding."
)


def _analyze_one(resp: CapturedResponse, index: int) -> tuple[list[Signal], bool]:
    scheme = _scheme(resp.url)
    # HSTS has meaning only on https. Anything else is out of scope here.
    if scheme != "https":
        return [], False

    values, truncated, usable = _collect_sts(resp.headers)
    status = _coerce_status(resp.status)
    base = _loc_base(resp.url if isinstance(resp.url, (str, bytes, bytearray)) else "", index)
    url_show = _show(resp.url, 200) if isinstance(resp.url, (str, bytes, bytearray)) and resp.url else ""
    loc = f"{base} header:Strict-Transport-Security"
    out: list[Signal] = []

    if not values:
        # Only claim "missing" when the headers were actually readable.
        if usable:
            out.append(_sig(
                "hsts.missing",
                "No Strict-Transport-Security header on an https response (to be confirmed)",
                "medium", 0.6,
                location=loc,
                evidence="Strict-Transport-Security: (absent)",
                detail={
                    "url": url_show, "status": status, "scheme": scheme,
                    "strict_transport_security": "(absent)",
                    "note": "without HSTS a browser may be downgraded to http on a later visit; "
                            "this is a transport-hardening review point. " + _NOTE_CONFIRM,
                },
                refs=(_MDN_STS, _OWASP_HSTS, _RFC_6797),
            ))
        return out, truncated

    policy = _parse_policy(values[0])
    shown = _show(policy.raw, 160) or "(empty)"
    common = {
        "url": url_show, "status": status, "scheme": scheme,
        "strict_transport_security": shown,
    }

    if policy.max_age is None:
        # max-age is required by RFC 6797; its absence makes the header unusable.
        out.append(_sig(
            "hsts.malformed",
            "Strict-Transport-Security header has no well-formed max-age directive (to be confirmed)",
            "medium", 0.6,
            location=loc,
            evidence=f"Strict-Transport-Security: {shown}",
            detail={**common,
                    "note": "the required max-age directive is missing or not a valid number, so a "
                            "browser may ignore the policy. " + _NOTE_CONFIRM},
            refs=(_MDN_STS, _RFC_6797, _OWASP_HSTS),
        ))
        return out, truncated

    if policy.max_age == 0:
        # max-age=0 instructs the browser to drop the stored HSTS policy.
        out.append(_sig(
            "hsts.max-age-zero",
            "Strict-Transport-Security declares max-age=0, which disables HSTS (to be confirmed)",
            "medium", 0.65,
            location=loc,
            evidence=f"Strict-Transport-Security: {shown}",
            detail={**common, "max_age": 0,
                    "note": "max-age=0 tells the browser to stop enforcing HSTS for this host. "
                            + _NOTE_CONFIRM},
            refs=(_MDN_STS, _RFC_6797, _OWASP_HSTS),
        ))
        # Directive-absence is moot while the policy is being switched off.
        return out, truncated

    # A positive max-age: the policy is active, so review its strength.
    if policy.max_age < RECOMMENDED_MIN_MAX_AGE:
        out.append(_sig(
            "hsts.short-max-age",
            "Strict-Transport-Security max-age is below the recommended ~6 months (to be confirmed)",
            "low", 0.6,
            location=loc,
            evidence=f"Strict-Transport-Security: {shown}",
            detail={**common, "max_age": policy.max_age,
                    "recommended_min_max_age": RECOMMENDED_MIN_MAX_AGE,
                    "note": "a short max-age shrinks the window in which the browser enforces https. "
                            + _NOTE_CONFIRM},
            refs=(_MDN_STS, _OWASP_HSTS, _RFC_6797),
        ))

    if not policy.include_subdomains:
        out.append(_sig(
            "hsts.no-subdomains",
            "Strict-Transport-Security omits the includeSubDomains directive (to be confirmed)",
            "low", 0.5,
            location=loc,
            evidence=f"Strict-Transport-Security: {shown}",
            detail={**common, "max_age": policy.max_age,
                    "note": "without includeSubDomains the policy does not cover subdomains, which may "
                            "be reached over http. " + _NOTE_CONFIRM},
            refs=(_MDN_STS, _OWASP_HSTS),
        ))

    if not policy.preload:
        out.append(_sig(
            "hsts.no-preload",
            "Strict-Transport-Security omits the preload directive (informational)",
            "info", 0.4,
            location=loc,
            evidence=f"Strict-Transport-Security: {shown}",
            detail={**common, "max_age": policy.max_age,
                    "note": "without preload the very first https visit is not protected before the "
                            "header is seen; preload is optional. " + _NOTE_CONFIRM},
            refs=(_MDN_STS, _OWASP_HSTS),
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


def analyze_hsts(responses: Any) -> list[Signal]:
    """Review the HSTS (``Strict-Transport-Security``) posture of captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or a
    bare headers mapping), or an iterable of those. Only https responses are in
    scope; an http response (or one whose url scheme is not https) produces no
    signal. Malformed items are skipped and reported with an ``hsts.input-ignored``
    signal; the function never raises on bad input. Returns signals sorted by review
    priority. Evidence is the researcher's own captured header value, clipped and
    redacted — no payload or crafted header is ever produced.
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
            analyzer=ANALYZER, kind="hsts.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            detail={"ignored_items": ignored},
            references=(_OWASP_HEADERS,),
        ))
    if truncated:
        signals.append(Signal(
            analyzer=ANALYZER, kind="hsts.input-truncated",
            title="Some input was dropped because an analysis bound was reached",
            severity="info", confidence=0.9, location="input",
            detail={
                "max_responses": MAX_RESPONSES,
                "max_header_pairs": MAX_HEADER_PAIRS,
                "max_header_value_chars": MAX_HEADER_VALUE_CHARS,
                "max_values_per_header": MAX_VALUES_PER_HEADER,
            },
            references=(_OWASP_HEADERS,),
        ))
    return sort_signals(signals)
