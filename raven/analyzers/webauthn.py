"""WebAuthn / FIDO2 credential-options posture review from captured responses.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads the
``PublicKeyCredentialCreationOptions`` (registration) or
``PublicKeyCredentialRequestOptions`` (assertion) JSON that a researcher has
ALREADY captured from an authorized target's ``/webauthn`` / ``/fido2`` begin
endpoint, and points a human at the ceremony-options decisions worth a closer
look. It never claims an option is weak, bypassable or exploitable, only that
the captured data leaves the question open "to be confirmed".

Scope
-----
Offline and pure. The function parses the response body as JSON with the
standard library only and, when the object looks like a WebAuthn options object
(a ``challenge`` plus one of ``rp`` / ``rpId`` / ``allowCredentials`` /
``pubKeyCredParams``), reports review-worthy posture:

* ``webauthn.user-verification-discouraged`` (low) — ``userVerification`` is set
  to ``"discouraged"`` (top-level on an assertion, or under
  ``authenticatorSelection`` on a registration).
* ``webauthn.challenge-short`` (medium) — the ``challenge`` decodes to fewer
  than the recommended minimum number of bytes (review for replay resistance).
* ``webauthn.challenge-static`` (medium) — the ``challenge`` decodes to a
  low-entropy value, or an identical challenge was seen across more than one
  captured response (review for replay resistance).
* ``webauthn.rpid-broad`` (low) — the ``rp.id`` / ``rpId`` is a parent domain of
  the response origin host (a broader relying-party scope).
* ``webauthn.attestation-none`` (info) — a registration options object requests
  ``attestation: "none"`` (note only).
* ``webauthn.timeout-review`` (info) — the ``timeout`` is very long or absent
  (note only).
* ``webauthn.resident-key-inconsistency`` (info) — ``authenticatorSelection``
  ``requireResidentKey`` and ``residentKey`` disagree (note only).
* ``webauthn.input-truncated`` — a cap was reached; some input was dropped.

Limits
------
* Detection-only. Everything in ``evidence`` is derived from the researcher's
  OWN captured options object; no payload, credential or crafted string is ever
  produced. The ``challenge`` value itself is REDACTED — only its decoded byte
  length and a shape note are reported, never the value.
* ``severity`` / ``confidence`` rank review effort, not exploitability. A flagged
  option is a place to look, not a proven flaw; "to be confirmed" throughout.
* The challenge decode is a lightweight base64url/base64 length check and a
  small entropy heuristic, not a statistical randomness test.
* ``rpId`` scope is compared against the response origin host with
  ``urllib.parse`` only; a registrable-suffix check is out of scope.
* All input is bounded (responses, body bytes); anything past a cap is dropped
  and recorded with a ``webauthn.input-truncated`` signal.
"""
from __future__ import annotations

import base64
import json
import re  # noqa: F401  (kept for parity with sibling analyzers' import surface)
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    Signal,
    bound,
    clip,
    redact,  # noqa: F401  (available for evidence masking, parity with siblings)
    sort_signals,
)

__all__ = [
    "ANALYZER",
    "CapturedResponse",
    "KINDS",
    "MAX_INPUT_CHARS",
    "MAX_RESPONSES",
    "MIN_CHALLENGE_BYTES",
    "MAX_TIMEOUT_MS",
    "analyze_webauthn",
]

ANALYZER = "webauthn"

#: Every ``webauthn.*`` kind this analyzer can emit.
KINDS = (
    "webauthn.user-verification-discouraged",
    "webauthn.challenge-short",
    "webauthn.challenge-static",
    "webauthn.rpid-broad",
    "webauthn.attestation-none",
    "webauthn.timeout-review",
    "webauthn.resident-key-inconsistency",
    "webauthn.input-truncated",
)

# ------------------------------------------------------------------ input caps
MAX_RESPONSES = 2_000
MIN_CHALLENGE_BYTES = 16        # WebAuthn recommends at least 16 random bytes
MAX_TIMEOUT_MS = 600_000        # 10 minutes; longer is a review note
EVIDENCE_CHARS = 160
_FP_CAP = 256                   # bytes kept per challenge fingerprint

# ------------------------------------------------------------------ references
_SPEC = "https://www.w3.org/TR/webauthn-2/"
_SPEC_CHALLENGE = "https://www.w3.org/TR/webauthn-2/#sctn-cryptographic-challenges"
_SPEC_RPID = "https://www.w3.org/TR/webauthn-2/#relying-party-identifier"
_MDN = "https://developer.mozilla.org/en-US/docs/Web/API/Web_Authentication_API"
_OWASP = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Multifactor_Authentication_Cheat_Sheet.html"
)
_REFS = (_SPEC, _MDN, _OWASP)

# Keys that, together with "challenge", mark a WebAuthn options object.
_MARKERS = ("rp", "rpId", "allowCredentials", "pubKeyCredParams")

_B64URL = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=")
_B64STD = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")

_NOTE = (
    "Review priority only; this is a place to look, not a confirmed finding. "
    "Confirm the server's behaviour by hand before treating it as one."
)


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    ``url`` supplies the origin host used to compare against ``rpId`` and labels
    the signal; ``status`` is kept for context; ``headers`` is a mapping or an
    iterable of ``(name, value)`` pairs (read for context only); ``body`` is the
    captured response body as text, bytes, or already-parsed JSON (mapping /
    list). All fields are optional so a partial capture can still be analysed.
    Nothing here is sent anywhere.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()
    body: Any = None


# --------------------------------------------------------------- coercion

def _coerce(item: Any) -> CapturedResponse | None:
    """Best-effort coercion of one input item into a :class:`CapturedResponse`."""
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, Mapping):
        spec: dict[str, Any] = {}
        for key, value in item.items():
            name = key.lower() if isinstance(key, str) else key
            if name in ("url", "status", "headers", "body"):
                spec[name] = value
        if spec:
            return CapturedResponse(**spec)
        # A bare JSON object the researcher pasted as the body.
        return CapturedResponse(body=item)
    if isinstance(item, (str, bytes, bytearray, list, tuple)):
        return CapturedResponse(body=item)
    return None


def _as_items(responses: Any) -> tuple[list[Any], bool]:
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


def _body_obj(body: Any) -> tuple[Any, bool]:
    """Return ``(parsed object or None, body_truncated)`` for a captured body."""
    if body is None:
        return None, False
    if isinstance(body, Mapping):
        return body, False
    if isinstance(body, (list, tuple)):
        return list(body), False
    if isinstance(body, (bytes, bytearray)):
        raw = bytes(body)
        trunc = len(raw) > MAX_INPUT_CHARS
        text = raw[:MAX_INPUT_CHARS].decode("utf-8", "replace")
    elif isinstance(body, str):
        trunc = len(body) > MAX_INPUT_CHARS
        text = body[:MAX_INPUT_CHARS]
    else:
        return None, False
    text = text.strip()
    if not text:
        return None, trunc
    try:
        return json.loads(text), trunc
    except (ValueError, RecursionError):
        return None, trunc


# --------------------------------------------------------------- shape / helpers

def _options(obj: Any) -> Mapping | None:
    """Unwrap a ``{"publicKey": {...}}`` envelope and confirm the WebAuthn shape."""
    if isinstance(obj, Mapping):
        inner = obj.get("publicKey")
        opts = inner if isinstance(inner, Mapping) else obj
        if "challenge" in opts and any(k in opts for k in _MARKERS):
            return opts
    return None


def _ceremony(opts: Mapping) -> str:
    if "pubKeyCredParams" in opts or "rp" in opts or "user" in opts:
        return "registration"
    if "allowCredentials" in opts or "rpId" in opts:
        return "assertion"
    return "unknown"


def _origin_host(url: Any) -> str:
    if isinstance(url, (bytes, bytearray)):
        url = bound(url, 4096)
    if not isinstance(url, str) or not url.strip():
        return ""
    try:
        return (urlsplit(url.strip()).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _rp_id(opts: Mapping) -> str:
    rid = opts.get("rpId")
    if not isinstance(rid, str):
        rp = opts.get("rp")
        rid = rp.get("id") if isinstance(rp, Mapping) else None
    return rid.strip().lower().rstrip(".") if isinstance(rid, str) else ""


def _user_verification(opts: Mapping) -> str:
    top = opts.get("userVerification")
    if isinstance(top, str):
        return top.strip().lower()
    sel = opts.get("authenticatorSelection")
    if isinstance(sel, Mapping):
        val = sel.get("userVerification")
        if isinstance(val, str):
            return val.strip().lower()
    return ""


def _challenge_bytes(value: Any) -> tuple[int | None, bytes | None]:
    """Decoded ``(byte length, fingerprint bytes)`` for a challenge; value redacted."""
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return 0, b""
        pad = "=" * (-len(s) % 4)
        try:
            if set(s) <= _B64URL:
                raw = base64.urlsafe_b64decode(s + pad)
                return len(raw), raw[:_FP_CAP]
            if set(s) <= _B64STD:
                raw = base64.b64decode(s + pad)
                return len(raw), raw[:_FP_CAP]
        except ValueError:
            pass
        raw = s.encode("utf-8", "replace")
        return len(raw), raw[:_FP_CAP]
    if isinstance(value, (list, tuple)):
        out = bytearray()
        for v in value[:8192]:
            if isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 255:
                out.append(v)
            else:
                return None, None
        return len(out), bytes(out[:_FP_CAP])
    return None, None


def _low_entropy_reason(raw: bytes | None) -> str | None:
    if raw is None:
        return None
    n = len(raw)
    if n == 0:
        return "an empty challenge"
    distinct = len(set(raw))
    if distinct == 1:
        return "a single repeated byte value"
    if n >= 8 and distinct <= 2:
        return f"{distinct} distinct byte values across {n} bytes"
    if n >= 16 and distinct <= max(2, n // 8):
        return f"only {distinct} distinct byte values across {n} bytes"
    if n >= 6 and all(32 <= b < 127 for b in raw):
        return "a challenge that decodes to printable ASCII text"
    return None


def _timeout_note(opts: Mapping) -> str | None:
    if "timeout" not in opts:
        return "absent"
    tv = opts.get("timeout")
    if isinstance(tv, bool) or not isinstance(tv, (int, float)):
        return None
    if tv > MAX_TIMEOUT_MS:
        return "very-long"
    return None


def _resident_key_reason(opts: Mapping) -> str | None:
    sel = opts.get("authenticatorSelection")
    if not isinstance(sel, Mapping):
        return None
    rrk = sel.get("requireResidentKey")
    rk = sel.get("residentKey")
    rk_l = rk.strip().lower() if isinstance(rk, str) else None
    if not isinstance(rrk, bool) or rk_l not in ("required", "preferred", "discouraged"):
        return None
    if rrk and rk_l != "required":
        return f"requireResidentKey=true but residentKey='{rk_l}'"
    if not rrk and rk_l == "required":
        return "requireResidentKey=false but residentKey='required'"
    return None


# --------------------------------------------------------------- signal builder

def _sig(kind: str, title: str, severity: str, confidence: float, *,
         location: str, evidence: str, detail: dict) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title, severity=severity,
        confidence=confidence, evidence=clip(evidence, EVIDENCE_CHARS),
        location=clip(location, 300), detail=detail, references=_REFS,
    )


# --------------------------------------------------------------- per-response

def _analyze_one(opts: Mapping, origin: str, ceremony: str, loc: str,
                 challenge_repeats: bool) -> list[Signal]:
    out: list[Signal] = []

    # 1. userVerification: discouraged
    uv = _user_verification(opts)
    if uv == "discouraged":
        out.append(_sig(
            "webauthn.user-verification-discouraged",
            "WebAuthn userVerification is set to 'discouraged' (review)",
            "low", 0.6, location=f"{loc} userVerification",
            evidence="userVerification=discouraged",
            detail={"origin_host": origin, "ceremony": ceremony,
                    "user_verification": "discouraged",
                    "note": "a ceremony that does not require user verification "
                            "relies on possession of the authenticator alone; " + _NOTE}))

    # 2. challenge length / entropy (value redacted — only byte length reported)
    length, fp = _challenge_bytes(opts.get("challenge"))
    if length is not None and 0 < length < MIN_CHALLENGE_BYTES:
        out.append(_sig(
            "webauthn.challenge-short",
            "WebAuthn challenge decodes to few bytes (review for replay)",
            "medium", 0.6, location=f"{loc} challenge",
            evidence=f"challenge decodes to {length} bytes "
                     f"(recommended >= {MIN_CHALLENGE_BYTES})",
            detail={"origin_host": origin, "ceremony": ceremony,
                    "challenge_bytes": length,
                    "recommended_minimum_bytes": MIN_CHALLENGE_BYTES,
                    "note": "a short challenge lowers replay resistance; the "
                            "challenge value is redacted here. " + _NOTE}))
    entropy_reason = _low_entropy_reason(fp)
    if entropy_reason is not None or challenge_repeats:
        reasons = [r for r in (entropy_reason,
                   ("an identical challenge in more than one captured response"
                    if challenge_repeats else None)) if r]
        out.append(_sig(
            "webauthn.challenge-static",
            "WebAuthn challenge looks low-entropy or repeated (review for replay)",
            "medium", 0.6, location=f"{loc} challenge",
            evidence="challenge shows " + "; ".join(reasons)
                     + (f" ({length} bytes)" if length is not None else ""),
            detail={"origin_host": origin, "ceremony": ceremony,
                    "challenge_bytes": length,
                    "observations": reasons,
                    "repeated_across_responses": bool(challenge_repeats),
                    "note": "a predictable or reused challenge lowers replay "
                            "resistance; the challenge value is redacted, only its "
                            "decoded byte length is reported. " + _NOTE}))

    # 3. rpId broader than the response origin host
    rid = _rp_id(opts)
    if rid and origin and origin != rid and origin.endswith("." + rid):
        out.append(_sig(
            "webauthn.rpid-broad",
            "WebAuthn rpId is broader than the response origin host (review)",
            "low", 0.55, location=f"{loc} rpId",
            evidence=f"rpId={clip(rid, 80)} vs origin host {clip(origin, 80)}",
            detail={"origin_host": origin, "ceremony": ceremony, "rp_id": rid,
                    "note": "the rpId is a parent domain of the origin, so a "
                            "credential is scoped more broadly than this host; " + _NOTE}))

    # 4. attestation none on a registration ceremony (note only)
    att = opts.get("attestation")
    if ceremony == "registration" and isinstance(att, str) and att.strip().lower() == "none":
        out.append(_sig(
            "webauthn.attestation-none",
            "WebAuthn registration requests attestation 'none' (note)",
            "info", 0.4, location=f"{loc} attestation",
            evidence="attestation=none",
            detail={"origin_host": origin, "ceremony": ceremony,
                    "attestation": "none",
                    "note": "attestation 'none' means the server does not receive "
                            "authenticator attestation; whether that matters depends "
                            "on the threat model. " + _NOTE}))

    # 5. timeout very long or absent (note only)
    tnote = _timeout_note(opts)
    if tnote is not None:
        word = "absent" if tnote == "absent" else "very long"
        out.append(_sig(
            "webauthn.timeout-review",
            "WebAuthn timeout is very long or absent (note)",
            "info", 0.35, location=f"{loc} timeout",
            evidence=f"timeout is {word}",
            detail={"origin_host": origin, "ceremony": ceremony,
                    "timeout_posture": tnote,
                    "timeout": opts.get("timeout") if tnote != "absent" else None,
                    "max_reviewed_ms": MAX_TIMEOUT_MS,
                    "note": "a very long or absent ceremony timeout widens the "
                            "window for an in-flight challenge. " + _NOTE}))

    # 6. authenticatorSelection resident-key inconsistency (note only)
    rk_reason = _resident_key_reason(opts)
    if rk_reason is not None:
        out.append(_sig(
            "webauthn.resident-key-inconsistency",
            "WebAuthn authenticatorSelection resident-key fields are inconsistent (note)",
            "info", 0.4, location=f"{loc} authenticatorSelection",
            evidence=rk_reason,
            detail={"origin_host": origin, "ceremony": ceremony,
                    "inconsistency": rk_reason,
                    "note": "requireResidentKey (legacy) and residentKey disagree; "
                            "clients may resolve this differently. " + _NOTE}))

    return out


# --------------------------------------------------------------- entry point

def analyze_webauthn(responses: Any) -> list[Signal]:
    """Review the WebAuthn / FIDO2 options posture of one or more captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec or a
    bare options object), a JSON string / bytes, or an iterable of those. Each
    body is parsed as JSON with the standard library; non-JSON and non-WebAuthn
    bodies produce no signals. The function never raises on bad input and returns
    a deterministic, review-priority-sorted list of :class:`Signal`. The
    ``challenge`` value is redacted throughout — only its decoded byte length is
    reported. Nothing is sent anywhere.
    """
    items, truncated = _as_items(responses)

    # Pass 1: parse bodies, collect challenge fingerprints for repeat detection.
    parsed: list[tuple[Mapping, str, str, str, bytes | None]] = []
    fp_counts: dict[bytes, int] = {}
    for index, item in enumerate(items):
        resp = _coerce(item)
        if resp is None:
            continue
        try:
            obj, body_trunc = _body_obj(resp.body)
            truncated = truncated or body_trunc
            opts = _options(obj)
            if opts is None:
                continue
            origin = _origin_host(resp.url)
            ceremony = _ceremony(opts)
            url_show = (clip(bound(resp.url, 4096), 160)
                        if isinstance(resp.url, (str, bytes, bytearray)) and resp.url
                        else f"response[{index}]")
            _, fp = _challenge_bytes(opts.get("challenge"))
            if fp:
                fp_counts[fp] = fp_counts.get(fp, 0) + 1
            parsed.append((opts, origin, ceremony, url_show, fp))
        except Exception:
            continue

    # Pass 2: emit signals, using the repeat counts gathered above.
    signals: list[Signal] = []
    for opts, origin, ceremony, loc, fp in parsed:
        try:
            repeats = bool(fp) and fp_counts.get(fp, 0) > 1
            signals.extend(_analyze_one(opts, origin, ceremony, loc, repeats))
        except Exception:
            continue

    if truncated:
        signals.append(Signal(
            analyzer=ANALYZER, kind="webauthn.input-truncated",
            title="WebAuthn review is incomplete: an input bound was reached",
            severity="info", confidence=0.9, location="input",
            detail={"max_responses": MAX_RESPONSES,
                    "max_input_chars": MAX_INPUT_CHARS},
            references=_REFS))

    return sort_signals(signals)
