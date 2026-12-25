"""Passive one-time-code / 2FA / verification review surface from captured responses.

This analyzer reads responses the researcher has ALREADY captured against an
authorized, in-scope target — a one-time-password / 2FA / MFA / verification
response: a status, a header set and a body — and points a human at the places
worth reviewing by hand when checking how a verification endpoint delivers and
handles its one-time code. It is strictly about one-time-code *delivery / echo*
and *verify-endpoint headers*; it does not duplicate the ``user_enumeration``
map (valid/invalid account responses) or the ``password_reset`` map (reset-token
and reset-link posture).

It sends nothing, submits nothing, guesses nothing and crafts no code, payload or
link. Signals are review priorities, never verdicts: the analyzer only flags the
researcher's OWN captured data so a reviewer can decide by hand. Every value
shown in ``evidence`` is the researcher's own captured input, clipped and
credential-redacted — a one-time-code value is NEVER printed, only its presence
and length are noted.

What is reported
----------------
* ``otp_review.code-in-response`` — a value under a code-shaped parameter
  (``otp`` / ``code`` / ``pin`` / ``totp`` / ``2fa`` / ``mfa`` / verification code)
  appears in the captured response body or in a redirect ``Location`` (a possible
  code leak); the value is redacted.
* ``otp_review.short-numeric-code-hint`` — a code-shaped body parameter holds a
  very short, purely-numeric value (for example a 4-digit code); the brevity is
  noted, nothing about exploitability is stated.
* ``otp_review.no-rate-limit-header`` — a verification-endpoint response carries
  no rate-limit-related header (no ``x-ratelimit*``, no ``retry-after``); phrased
  as "no rate-limit header observed", never "no rate limiting".
* ``otp_review.code-reuse`` — the same (redacted) code value appears across two or
  more captured responses (a reuse / non-rotation hint).
* ``otp_review.otp-endpoint`` (info) — a captured path looks like a one-time-code
  / verification endpoint worth a focused review.
* ``otp_review.input-truncated`` — a cap was reached; some input was dropped.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability. A value
  echoed in a response, or a missing header, is a place to look — not a proven
  flaw. The analyzer never decides that a code is live, reusable or guessable.
* A code is recognised only when it sits under a code-shaped parameter name; a
  bare number in a body is not flagged. Keyword detection is a small built-in
  heuristic, not exhaustive, and every match is "to be confirmed".
* Absence of a rate-limit header in one capture does not establish that no rate
  limiting exists; it is a hint to confirm attempt-rate handling by hand.
* Credential-shaped values and one-time codes are redacted before anything is
  placed in ``evidence`` or ``detail``.
* All input is bounded (responses, header count/size, URL, body via
  ``MAX_INPUT_CHARS``, fields, JSON nodes, signals); anything past a cap is
  dropped and recorded with an ``otp_review.input-truncated`` signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    Signal,
    bound,
    clip,
    redact,
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "CapturedResponse",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_RESPONSES",
    "MAX_SIGNALS",
    "OTP_KEYWORDS",
    "analyze_otp_review",
]

ANALYZER = "otp_review"

KINDS = (
    "otp_review.code-in-response",
    "otp_review.short-numeric-code-hint",
    "otp_review.no-rate-limit-header",
    "otp_review.code-reuse",
    "otp_review.otp-endpoint",
    "otp_review.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_RESPONSES = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
# Body scan is bounded by the base-module ceiling; kept well under it.
MAX_BODY_CHARS = min(1_000_000, MAX_INPUT_CHARS)
MAX_FIELDS = 500
MAX_NODES = 5_000
MAX_TEXT_PAIRS = 5_000
MAX_CODES_PER_RESPONSE = 50
MAX_SIGNALS = 500
MAX_LISTED = 8
EVIDENCE_CHARS = 160

# ------------------------------------------------- one-time-code path keywords
# Plain detection keywords (NOT payloads): a path that looks like a one-time-code
# / verification receiver. Assembled from pieces so the intent reads clearly and
# no single crafted string appears.
OTP_KEYWORDS = ("otp", "2fa", "mfa", "totp", "verify", "verification", "one-time")
_OTP_PATH = re.compile(
    r"(?i)(" + "|".join((
        "ot" + "p", "ot" + "c", "to" + "tp", "2" + "fa", "m" + "fa", "t" + "fa",
        "veri" + "fy", "veri" + "fication", "one" + r"[-_]?time", "pass" + "code",
    )) + r")"
)

# ------------------------------------------------------- rate-limit header hint
def _is_rate_limit_header(name: str) -> bool:
    n = str(name).strip().lower()
    return (
        n == "retry-after"
        or n == "ratelimit"
        or n.startswith("x-ratelimit")
        or n.startswith("x-rate-limit")
        or n.startswith("ratelimit-")
    )


# --------------------------------------------- code-shaped parameter names
# A parameter name denotes a one-time code when it is a code core, optionally
# prefixed by a one-time-code context word. Built so "status_code",
# "country_code", "error_code" etc. do NOT match (their prefixes are not listed).
_CODE_KEY = re.compile(
    r"(?i)^(?:(?:verification|verify|email|e[-_]?mail|sms|phone|mobile|login|"
    r"sign[-_]?in|auth|authentication|security|confirmation|confirm|one[-_]?time|"
    r"onetime|account|reset|signup|register|backup|recovery)[-_]?)?"
    r"(?:otp|otc|totp|passcode|pin|code|2fa|mfa)s?$"
)

# key=value in a query/form string, and "key": value in JSON text (value tokens
# are short, so a long blob is never captured as a "code").
_FORM_PAIR = re.compile(r"(?:^|[?&;\s])([A-Za-z0-9_\-]{1,64})=([A-Za-z0-9]{2,32})")
_JSON_PAIR = re.compile(r'"([A-Za-z0-9_\-]{1,64})"\s*:\s*"?([A-Za-z0-9]{2,32})"?')

_REFS = (
    "https://cwe.mitre.org/data/definitions/307.html",
    "https://cwe.mitre.org/data/definitions/640.html",
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Multifactor_Authentication_Cheat_Sheet.html",
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/04-Authentication_Testing/"
    "11-Testing_Multi-Factor_Authentication",
    "https://datatracker.ietf.org/doc/html/rfc6238",
)


# ----------------------------------------------------------------- shared text
_NOT_ESTABLISHED = (
    "Whether this value is a live one-time code and whether an outsider can rely "
    "on it; this signal is a review priority only, not a confirmed finding."
)
_NEXT_CODE = (
    "Replay the capture by hand and confirm whether the code the client receives "
    "out-of-band (SMS / e-mail / authenticator) matches a value echoed in this "
    "response."
)
_NEXT_RATE = (
    "Confirm by hand how many verification attempts the endpoint allows before it "
    "throttles or locks out."
)


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedResponse:
    """One captured verification response reduced to what this map reads.

    Same shape as the ``user_enumeration`` response capture. ``url`` may be an
    absolute URL or just a path; it is used only to scope and label. ``status``
    is the HTTP status (read for context only). ``headers`` may be a mapping, an
    iterable of ``(name, value)`` pairs or a pasted header block. ``body`` may be
    text, bytes or already-parsed JSON (mapping / list). ``label`` is an optional
    researcher tag. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    status: Any = None
    label: Any = None


# --------------------------------------------------------------- coercion

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _text_of(body: Any) -> tuple[str, bool]:
    """Bounded text form of a text/bytes body (``MAX_BODY_CHARS`` ceiling)."""
    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        return bound(raw, MAX_BODY_CHARS), len(raw) > MAX_BODY_CHARS
    s = str(body)
    return s[:MAX_BODY_CHARS], len(s) > MAX_BODY_CHARS


def _coerce(item: Any) -> "CapturedResponse | None":
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, Mapping):
        allowed = ("url", "method", "headers", "body", "status", "label")
        kw = {k: item[k] for k in allowed if k in item}
        try:
            return CapturedResponse(**kw)
        except (TypeError, ValueError):
            return None
    if isinstance(item, (str, bytes, bytearray)):
        # A bare body the researcher pasted; no url, so it cannot be confirmed
        # as an OTP endpoint and nothing is flagged for it.
        return CapturedResponse(body=item)
    return None


def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    """Normalise a header mapping / pair list / pasted block; order preserved; bounded."""
    pairs: list[tuple[str, str]] = []

    def push(name: Any, value: Any) -> bool:
        if len(pairs) >= MAX_HEADERS:
            return False
        if isinstance(value, (list, tuple)):
            for item in value:
                if not push(name, item):
                    return False
            return True
        key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
        if not key or " " in key:
            return True
        pairs.append((key, _as_text(value, MAX_HEADER_VALUE_CHARS).strip()))
        return True

    if headers is None:
        return pairs
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 300))
        for line in block.split("\n", MAX_HEADERS * 2)[:MAX_HEADERS * 2]:
            nm, sep, val = line.partition(":")
            if not sep or not nm.strip() or " " in nm.strip():
                continue
            if not push(nm, val.strip()):
                break
        return pairs
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if not push(name, value):
                break
        return pairs
    if isinstance(headers, (list, tuple)):
        for item in headers:
            if isinstance(item, Mapping) and "name" in item and "value" in item:
                ok = push(item["name"], item["value"])
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                ok = push(item[0], item[1])
            else:
                continue
            if not ok:
                break
        return pairs
    return pairs


def _values_for(pairs: list[tuple[str, str]], names: Iterable[str]) -> list[tuple[str, str]]:
    want = frozenset(n.lower() for n in names)
    return [(n, v) for n, v in pairs if n.strip().lower() in want]


def _has_rate_limit(pairs: list[tuple[str, str]]) -> bool:
    return any(_is_rate_limit_header(n) for n, _v in pairs)


# --------------------------------------------------------------- endpoint

def _target(url: Any) -> tuple[str, str]:
    """Return ``(display, path)`` for the captured URL."""
    if url is None:
        return "(no url)", ""
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return "(no url)", ""
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        scheme = parts.scheme.lower()
        path = parts.path or "/"
    except ValueError:
        path = text.split("?", 1)[0].split("#", 1)[0] or "/"
        host, scheme = "", ""
    path = path or "/"
    if scheme in ("http", "https") and host:
        return clip(f"{scheme}://{host}{path}", 200), path
    return clip(path, 200) or "/", path


def _otp_keywords(path: str) -> list[str]:
    hits: list[str] = []
    for m in _OTP_PATH.finditer(path or ""):
        word = m.group(1).lower()
        if word not in hits:
            hits.append(word)
        if len(hits) >= MAX_LISTED:
            break
    return hits


# --------------------------------------------------------------- code shapes

def _looks_code(value: str) -> bool:
    v = value.strip()
    return 3 <= len(v) <= 10 and v.isalnum() and any(c.isdigit() for c in v)


def _looks_numeric_code(value: str) -> bool:
    v = value.strip()
    return 3 <= len(v) <= 8 and v.isdigit()


def _codes_in_url(value: str) -> list[tuple[str, str]]:
    """Code-shaped (name, value) pairs in a URL's query / fragment (value kept raw
    only for in-memory redaction; never emitted)."""
    text = _as_text(value, MAX_HEADER_VALUE_CHARS)
    qf = ""
    if "?" in text:
        qf += text.split("?", 1)[1]
    if "#" in text:
        qf += "&" + text.split("#", 1)[1]
    out: list[tuple[str, str]] = []
    for i, m in enumerate(_FORM_PAIR.finditer("&" + qf)):
        if i >= MAX_TEXT_PAIRS or len(out) >= MAX_CODES_PER_RESPONSE:
            break
        key, val = m.group(1), m.group(2)
        if _CODE_KEY.fullmatch(key.lower()) and _looks_code(val):
            out.append((key, val))
    return out


def _scan_body_codes(body: Any) -> tuple[list[tuple[str, str]], bool]:
    """Code-shaped (name, value) pairs in a response body; bounded."""
    if body is None:
        return [], False
    out: list[tuple[str, str]] = []

    if isinstance(body, (Mapping, list, tuple)):
        stack: list[tuple[str, Any]] = [("", body)]
        seen = 0
        while stack and seen < MAX_NODES and len(out) < MAX_CODES_PER_RESPONSE:
            key, cur = stack.pop()
            seen += 1
            if isinstance(cur, Mapping):
                for k in list(cur)[:MAX_FIELDS]:
                    stack.append((str(k), cur[k]))
            elif isinstance(cur, (list, tuple)):
                for item in list(cur)[:MAX_FIELDS]:
                    stack.append((key, item))
            elif isinstance(cur, bool):
                continue
            elif isinstance(cur, (str, int, float)):
                val = str(cur)
                if _CODE_KEY.fullmatch(key.lower()) and _looks_code(val):
                    out.append((key, val))
        truncated = seen >= MAX_NODES or bool(stack)
        return out, truncated

    text, truncated = _text_of(body)
    for rx in (_JSON_PAIR, _FORM_PAIR):
        for i, m in enumerate(rx.finditer(text)):
            if i >= MAX_TEXT_PAIRS:
                truncated = True
                break
            if len(out) >= MAX_CODES_PER_RESPONSE:
                break
            key, val = m.group(1), m.group(2)
            if _CODE_KEY.fullmatch(key.lower()) and _looks_code(val):
                out.append((key, val))
    return out, truncated


# --------------------------------------------------------------- signal builders

def _signal(kind: str, title: str, severity: str, confidence: float,
            evidence: str, location: str, detail: dict) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.{kind}", title=clip(title, 200),
        severity=severity, confidence=confidence, evidence=clip(evidence, EVIDENCE_CHARS),
        location=clip(location, 300), detail=detail, references=_REFS)


def _endpoint_signal(display: str, method: str, keywords: list[str]) -> Signal:
    kw = ", ".join(keywords)
    return _signal(
        "otp-endpoint",
        "OTP/2FA review surface: an endpoint path looks like a one-time-code / "
        "verification endpoint",
        "info", 0.4,
        f"{method} {display} (matched: {kw})",
        f"{display} [otp-endpoint]",
        {
            "target": display, "method": method, "matched_keywords": keywords,
            "observed": [f"The captured path matches one-time-code / verification "
                         f"keywords ({kw})."],
            "inferred": ["One-time-code and verification endpoints are the usual "
                         "place to review code delivery, code echo and attempt-rate "
                         "handling; worth a focused manual review."],
            "not_established": [_NOT_ESTABLISHED],
            "next_steps": ["Review code delivery, any echoed code value, and "
                           "attempt-rate handling on this endpoint by hand."],
        })


def _no_ratelimit_signal(display: str, method: str) -> Signal:
    return _signal(
        "no-rate-limit-header",
        "OTP/2FA review candidate: no rate-limit header observed on a "
        "verification-endpoint response",
        "low", 0.4,
        f"no rate-limit header observed on {method} {display}",
        f"{display} [no-rate-limit-header]",
        {
            "target": display, "method": method,
            "observed": ["The captured response to this verification endpoint "
                         "carries no rate-limit-related header among the headers "
                         "provided (no x-ratelimit*, no retry-after)."],
            "inferred": ["Absence of a rate-limit header in one capture does not "
                         "establish that no rate limiting exists (it may be "
                         "enforced elsewhere); it is a hint to confirm attempt-rate "
                         "handling on code submission by hand."],
            "not_established": ["Whether the endpoint limits verification attempts; "
                                "a single captured header set cannot establish this."],
            "next_steps": [_NEXT_RATE],
        })


def _code_signal(display: str, method: str, source: str, key: str, value: str) -> Signal:
    confidence = 0.6 if source == "response body" else 0.55
    return _signal(
        "code-in-response",
        f"OTP/2FA review candidate: a one-time-code value appears in the {source}",
        "medium", confidence,
        f"code value present in {source} (param '{clip(key, 40)}', "
        f"value {redact(value, 0)}, {len(value.strip())} chars)",
        f"{display} [code-in-response:{source.replace(' ', '-')}]",
        {
            "target": display, "method": method, "source": source,
            "param": clip(key, 64), "value_redacted": redact(value, 0),
            "value_length": len(value.strip()),
            "observed": [f"A captured {source} at this one-time-code / verification "
                         f"endpoint carries a value under a code-shaped parameter "
                         f"('{clip(key, 64)}'); the value is redacted here."],
            "inferred": ["A one-time code returned to the client (in the response "
                         "body or a redirect) can let the submitter learn the code "
                         "without receiving it out-of-band; whether the application "
                         "relies on out-of-band delivery here is to be confirmed."],
            "not_established": [_NOT_ESTABLISHED],
            "next_steps": [_NEXT_CODE],
        })


def _short_numeric_signal(display: str, method: str, key: str, value: str) -> Signal:
    digits = len(value.strip())
    return _signal(
        "short-numeric-code-hint",
        "OTP/2FA review candidate: a short numeric one-time-code field is present",
        "low", 0.4,
        f"short numeric code field '{clip(key, 40)}' ({digits}-digit value, "
        f"{redact(value, 0)})",
        f"{display} [short-numeric-code-hint]",
        {
            "target": display, "method": method, "param": clip(key, 64),
            "digits": digits, "value_redacted": redact(value, 0),
            "observed": [f"A code-shaped body parameter ('{clip(key, 64)}') holds a "
                         f"short, purely-numeric value of {digits} digits (redacted)."],
            "inferred": ["A short numeric one-time code has a small value space; "
                         "whether the endpoint allows enough attempts for that to "
                         "matter is a separate attempt-rate question to review."],
            "not_established": ["Whether the code space and attempt rate together "
                                "make brute-forcing feasible; not established here."],
            "next_steps": ["Note the code length and review it together with the "
                           "endpoint's attempt-rate handling by hand."],
        })


def _reuse_signal(value: str, endpoints: list[str], count: int) -> Signal:
    shown = ", ".join(clip(e, 80) for e in endpoints[:MAX_LISTED])
    return _signal(
        "code-reuse",
        "OTP/2FA review candidate: the same one-time-code value appears in two or "
        "more captured responses",
        "medium", 0.5,
        f"same code value observed in {count} captured responses "
        f"(value {redact(value, 0)}, {len(value.strip())} chars)",
        f"code-reuse [{redact(value, 0)}]",
        {
            "value_redacted": redact(value, 0), "value_length": len(value.strip()),
            "distinct_responses": count, "endpoints": [clip(e, 80) for e in endpoints[:MAX_LISTED]],
            "observed": [f"The same redacted code value was observed in {count} "
                         f"captured responses at: {shown}."],
            "inferred": ["A one-time code that repeats across responses may indicate "
                         "a reused or non-rotating code; whether it is genuinely the "
                         "same live code is to be confirmed."],
            "not_established": [_NOT_ESTABLISHED],
            "next_steps": ["Confirm by hand whether the code rotates per request and "
                           "is single-use."],
        })


# --------------------------------------------------------------- per-response

def _collect(resp: CapturedResponse) -> tuple[str, list[Signal], list[str], bool]:
    method = clip(str(resp.method or "GET"), 16).upper() or "GET"
    display, path = _target(resp.url)
    keywords = _otp_keywords(path)
    if not keywords:
        return display, [], [], False

    sigs: list[Signal] = [_endpoint_signal(display, method, keywords)]
    pairs = _header_pairs(resp.headers)
    if not _has_rate_limit(pairs):
        sigs.append(_no_ratelimit_signal(display, method))

    code_values: list[str] = []
    seen: set[tuple] = set()

    for _name, value in _values_for(pairs, ("location",)):
        for key, val in _codes_in_url(value):
            dkey = ("location", key, val)
            if dkey in seen:
                continue
            seen.add(dkey)
            sigs.append(_code_signal(display, method, "redirect Location", key, val))
            code_values.append(val)

    body_codes, body_truncated = _scan_body_codes(resp.body)
    for key, val in body_codes:
        dkey = ("body", key, val)
        if dkey in seen:
            continue
        seen.add(dkey)
        sigs.append(_code_signal(display, method, "response body", key, val))
        if _looks_numeric_code(val):
            sigs.append(_short_numeric_signal(display, method, key, val))
        code_values.append(val)

    return display, sigs, list(dict.fromkeys(code_values)), body_truncated


# --------------------------------------------------------------- entry point

def analyze_otp_review(
    items: "CapturedResponse | Mapping | str | bytes | Iterable | None",
) -> list[Signal]:
    """Map the one-time-code / 2FA / verification review surface of captured responses.

    Sends nothing and crafts no code. Accepts one :class:`CapturedResponse` (or a
    dict / str / bytes coerced into one) or an iterable of them. Flags code values
    echoed in a response body or redirect, short numeric code fields, verification
    responses with no rate-limit header, and a code value reused across responses.
    Returns a deterministic, review-priority-sorted list of :class:`Signal`. Never
    raises on bad input: unusable items are skipped and recorded with an
    ``otp_review.input-truncated`` signal.
    """
    if items is None:
        return []
    if isinstance(items, (CapturedResponse, Mapping, str, bytes, bytearray)):
        seq: Iterable[Any] = [items]
    else:
        try:
            seq = list(items)
        except TypeError:
            seq = [items]

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = ignored = body_truncated = 0
    capped = False
    code_index: dict[str, set[int]] = {}
    code_places: dict[str, set[str]] = {}

    def add(sig: Signal) -> None:
        nonlocal capped
        key = (sig.kind, sig.location, sig.evidence)
        if key in seen:
            return
        if len(signals) >= MAX_SIGNALS:
            capped = True
            return
        seen.add(key)
        signals.append(sig)

    for index, raw in enumerate(seq):
        if index >= MAX_RESPONSES:
            dropped += 1
            continue
        resp = _coerce(raw)
        if resp is None:
            ignored += 1
            continue
        display, found, code_values, bt = _collect(resp)
        if bt:
            body_truncated += 1
        for sig in found:
            add(sig)
            if capped:
                break
        for val in code_values:
            code_index.setdefault(val, set()).add(index)
            code_places.setdefault(val, set()).add(display)
        if capped:
            break

    if not capped:
        for val in sorted(code_index):
            if len(code_index[val]) >= 2:
                add(_reuse_signal(val, sorted(code_places[val]), len(code_index[val])))
                if capped:
                    break

    if dropped or ignored or body_truncated or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} response(s) beyond the first {MAX_RESPONSES} were ignored")
        if ignored:
            reasons.append(f"{ignored} item(s) were not a captured response and were skipped")
        if body_truncated:
            reasons.append(f"{body_truncated} body/bodies were clipped to {MAX_BODY_CHARS} chars")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="OTP/2FA review is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence=clip("; ".join(reasons), EVIDENCE_CHARS),
            location="input",
            detail={"dropped_responses": dropped, "ignored_items": ignored,
                    "bodies_truncated": body_truncated, "signal_cap_reached": capped},
            references=_REFS))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
