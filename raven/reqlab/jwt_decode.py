"""Offline JWT (JWS/JWT compact) decode-and-inspect workbench.

Signals are review priorities, never verdicts: this module emits no signals at
all. Like :mod:`raven.reqlab.encoders` and :mod:`raven.reqlab.cookie_editor` it
is a pure text/data transform — a bench where a researcher takes apart a JSON
Web Token they ALREADY captured against an authorized, in-scope target, and
reads its header, payload and claims after decoding. Nothing is ever sent,
resolved, read from disk or written.

The golden rule for this bench

* **Decode only.** It splits a compact token, base64url-decodes the header and
  payload to JSON, and surfaces the structure. It NEVER verifies a signature,
  re-signs, forges, alters-and-reencodes, or mints a token, and it contains no
  ``alg:none`` or key-confusion attack helper. There is simply no code path that
  produces a token or a signature; ``hmac``/``hashlib`` are not even imported.
  Observations such as the declared ``alg`` are reported as neutral decoding
  facts, never as advice to craft anything.

What it does

* :func:`decode` splits a compact JWS/JWT into its segments, base64url-decodes
  the header and payload to JSON and returns a :class:`DecodedToken` with the
  ``header``, ``payload``, whether a ``signature`` is present, the ``alg`` and
  ``typ``, the standard ``claims`` found, and neutral ``notes``. A five-segment
  JWE is reported as encrypted; its payload is not readable here and is not
  decoded.
* :func:`claims_summary` pulls the standard registered claims (``iss``, ``sub``,
  ``aud``, ``exp``, ``iat``, ``nbf``, ``jti``) into a :class:`ClaimsSummary`. For
  the temporal claims it surfaces the raw epoch value and an ISO rendering of
  that same value; it never reads the system clock and never decides whether a
  token is expired or valid — that is for the researcher.

Limits, by design

* Pure standard library (``base64``, ``binascii``, ``json``, ``re``,
  ``datetime``, ``dataclasses``, ``typing``) plus the ``raven`` package. No
  sockets, no filesystem, no subprocess, no ``eval``/``exec``, no ``pickle``, no
  network, and no signing or hashing primitives.
* **Defensive: nothing here raises on bad input.** A malformed, wrongly typed or
  oversized token is coerced to what can be read and the reason is recorded as a
  ``kind: message`` note (kinds come from :data:`NOTE_KINDS`); a result object is
  always returned.
* Everything is bounded: :data:`MAX_INPUT` characters of token text and
  :data:`MAX_SEGMENT_CHARS` characters per segment; anything past a cap is
  dropped and a note records it.
* **Secrets stay out of display.** The raw signature bytes are never emitted
  (only whether one is present and its length). ``to_dict(redact=True)`` (the
  default) masks long or secret-shaped string values in the header, payload and
  claims with the base ``redact`` helper; epoch numbers and short values are left
  readable. The dataclass fields keep the real decoded values for inspection.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional, Union

from raven.analyzers.base import MAX_INPUT_CHARS, redact as _mask

__all__ = [
    "MAX_INPUT",
    "MAX_SEGMENT_CHARS",
    "MAX_SEGMENTS",
    "STANDARD_CLAIMS",
    "NOTE_KINDS",
    "DecodedToken",
    "ClaimsSummary",
    "decode",
    "claims_summary",
]

Token = Union[str, bytes, bytearray, memoryview]

MAX_INPUT = MAX_INPUT_CHARS          # characters of token text accepted per call
MAX_SEGMENT_CHARS = 256 * 1024       # characters of one dot-separated segment
MAX_SEGMENTS = 5                     # a compact JWS has 3 segments, a JWE has 5

# Registered claim names this bench recognises, in canonical order (RFC 7519 §4.1).
STANDARD_CLAIMS = ("iss", "sub", "aud", "exp", "iat", "nbf", "jti")

# Every machine id that can start a note ("kind: message"). A note never contains
# a header value, claim value or signature — only structural facts and counts.
NOTE_KINDS = frozenset({
    # input handling
    "input-ignored", "input-truncated", "empty-input", "bearer-prefix-stripped",
    "segment-count",
    # header
    "header-not-base64url", "header-not-json", "header-not-object",
    # algorithm (neutral decoding observations, never verdicts or advice)
    "alg-none",
    # payload
    "payload-not-base64url", "payload-not-json", "payload-not-object",
    # signature (presence only; raw bytes are never emitted)
    "signature-absent", "signature-not-base64url",
    # encrypted tokens
    "jwe-encrypted",
    # claims_summary
    "no-payload-object", "claim-not-number",
})

_B64URL_RE = re.compile(r"[A-Za-z0-9_-]*\Z")
# A token/secret-shaped run with no spaces and only "safe" alphabet characters.
_TOKENISH_RE = re.compile(r"[A-Za-z0-9_\-+/.=]+\Z")

_LONG_VALUE = 48                     # string values this long are masked under redact
_TOKENISH_MIN = 20                   # shorter token-shaped runs are left readable
_REF = "https://www.rfc-editor.org/rfc/rfc7519"

# Header/claim key names whose value is treated as a credential and always masked.
_SENSITIVE_KEY_PARTS = (
    "password", "passwd", "secret", "token", "apikey", "api_key", "api-key",
    "credential", "signature", "private", "session", "sessionid", "pwd", "auth",
)


# --------------------------------------------------------------------------- notes

class _Notes:
    """Ordered, de-duplicated and bounded list of ``kind: message`` strings.

    Only structural facts and counts are passed in — never a header value, a
    claim value or signature bytes — so the notes stay safe to log.
    """

    _MAX = 128

    def __init__(self) -> None:
        self.items: list[str] = []
        self._seen: set[str] = set()

    def add(self, kind: str, message: str) -> None:
        text = f"{kind}: {message}"
        if text in self._seen or len(self.items) >= self._MAX:
            return
        self._seen.add(text)
        self.items.append(text)

    def result(self) -> tuple:
        return tuple(self.items)


# --------------------------------------------------------------------------- redaction

def _sensitive_key(key: str) -> bool:
    low = str(key).lower()
    return any(part in low for part in _SENSITIVE_KEY_PARTS)


def _looks_secret(value: str) -> bool:
    """True for a long or token/secret-shaped string value (safe-to-display heuristic)."""
    stripped = value.strip()
    if len(stripped) >= _LONG_VALUE:
        return True
    if len(stripped) >= _TOKENISH_MIN and " " not in stripped and _TOKENISH_RE.match(stripped):
        return True
    return False


def _redact(value: Any, do_redact: bool, key: str = "") -> Any:
    """Recursively mask long/secret-shaped string values; keep numbers and short text.

    The parent ``key`` gives a value its name context: a value under a sensitive
    key (``password``, ``token`` …) is masked whatever its length.
    """
    if isinstance(value, dict):
        return {str(k): _redact(v, do_redact, str(k)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact(item, do_redact, key) for item in value]
    if isinstance(value, str):
        if do_redact and (_sensitive_key(key) or _looks_secret(value)):
            return _mask(value)
        return value
    # int, float, bool, None are never secret-shaped and are left as-is.
    return value


# --------------------------------------------------------------------------- segment decoding

def _coerce_text(token: Any, notes: _Notes) -> str:
    if isinstance(token, str):
        text = token
    elif isinstance(token, (bytes, bytearray, memoryview)):
        text = bytes(token).decode("utf-8", "replace")
    elif token is None:
        return ""
    else:
        notes.add("input-ignored", f"a {type(token).__name__} input was coerced to text")
        text = str(token)
    if len(text) > MAX_INPUT:
        notes.add("input-truncated", f"the token was longer than {MAX_INPUT} characters")
        text = text[:MAX_INPUT]
    return text


def _b64url_bytes(segment: str, what: str, notes: _Notes) -> Optional[bytes]:
    """Base64url-decode one segment defensively; note and return ``None`` on failure."""
    if len(segment) > MAX_SEGMENT_CHARS:
        notes.add("input-truncated", f"the {what} segment was longer than {MAX_SEGMENT_CHARS} characters")
        segment = segment[:MAX_SEGMENT_CHARS]
    if segment == "" or len(segment) % 4 == 1 or not _B64URL_RE.match(segment):
        notes.add(f"{what}-not-base64url", f"the {what} segment is not valid base64url")
        return None
    try:
        return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    except (binascii.Error, ValueError):
        notes.add(f"{what}-not-base64url", f"the {what} segment could not be base64url-decoded")
        return None


def _json_value(raw: bytes) -> tuple[Any, bool]:
    """Parse ``raw`` as JSON. Returns ``(value, ok)``; ``ok`` is False on any failure."""
    try:
        return json.loads(raw.decode("utf-8")), True
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None, False


def _decode_header(segment: str, notes: _Notes) -> tuple[dict, Optional[str], Optional[str]]:
    raw = _b64url_bytes(segment, "header", notes)
    if raw is None:
        return {}, None, None
    value, ok = _json_value(raw)
    if not ok:
        notes.add("header-not-json", "the header segment is not valid JSON")
        return {}, None, None
    if not isinstance(value, dict):
        notes.add("header-not-object", "the header is valid JSON but not an object")
        return {}, None, None
    alg = value.get("alg")
    typ = value.get("typ")
    alg = alg if isinstance(alg, str) else None
    typ = typ if isinstance(typ, str) else None
    if alg is not None and alg.lower() == "none":
        notes.add("alg-none", 'the header declares alg "none"; such a token carries no signature to decode')
    return value, alg, typ


def _decode_payload(segment: str, notes: _Notes) -> tuple[Any, Optional[str], dict]:
    """Return ``(payload_value, payload_text, claims)``.

    ``payload_value`` is the parsed JSON (normally a dict). When the payload is
    not JSON its verbatim text is returned as ``payload_text`` so nothing is lost.
    ``claims`` holds the standard registered claims present in a JSON object.
    """
    raw = _b64url_bytes(segment, "payload", notes)
    if raw is None:
        return None, None, {}
    value, ok = _json_value(raw)
    if not ok:
        notes.add("payload-not-json", "the payload segment is not valid JSON; its text is kept verbatim")
        return None, raw.decode("utf-8", "replace"), {}
    if not isinstance(value, dict):
        notes.add("payload-not-object", "the payload is valid JSON but not an object")
        return value, None, {}
    claims = {name: value[name] for name in STANDARD_CLAIMS if name in value}
    return value, None, claims


def _inspect_signature(segment: str, notes: _Notes) -> tuple[bool, int]:
    """Report only whether a signature segment is present and its decoded length."""
    if segment == "":
        notes.add("signature-absent", "the signature segment is empty")
        return False, 0
    raw = _b64url_bytes(segment, "signature", notes)
    if raw is None:
        return False, 0
    return True, len(raw)


# --------------------------------------------------------------------------- data shapes

@dataclass(frozen=True)
class DecodedToken:
    """The decoded parts of a compact JWS/JWT. The raw signature is never kept."""

    header: dict = field(default_factory=dict)
    payload: Any = None                      # parsed JSON payload (normally a dict)
    payload_text: Optional[str] = None       # verbatim text when the payload is not JSON
    signature_present: bool = False
    signature_length: int = 0                # decoded signature length in bytes
    alg: Optional[str] = None
    typ: Optional[str] = None
    claims: dict = field(default_factory=dict)
    segment_count: int = 0
    kind: str = "unknown"                    # "jws" | "jwe" | "unknown" | "empty"
    notes: tuple = ()

    def to_dict(self, redact: bool = True) -> dict:
        """JSON-ready view. With ``redact`` (the default) long/secret-shaped string
        values in the header, payload and claims are masked; epoch numbers and
        short values stay readable. The structured keys are header, payload,
        signature_present, alg, typ, claims and notes."""
        if self.payload is not None:
            payload_out = _redact(self.payload, redact, "payload")
        elif self.payload_text is not None:
            payload_out = _redact(self.payload_text, redact, "payload")
        else:
            payload_out = None
        return {
            "header": _redact(self.header, redact, ""),
            "payload": payload_out,
            "signature_present": self.signature_present,
            "alg": self.alg,
            "typ": self.typ,
            "claims": _redact(self.claims, redact, ""),
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class ClaimsSummary:
    """The standard registered claims pulled from a decoded payload.

    The temporal members (:attr:`expires_at`, :attr:`issued_at`,
    :attr:`not_before`) each hold ``{"epoch": <raw value>, "iso": <ISO string or
    None>}``. The ISO rendering is a conversion of that same epoch value; no
    current time is read and no expiry/validity decision is made.
    """

    present: tuple = ()
    issuer: Any = None
    subject: Any = None
    audience: Any = None
    jwt_id: Any = None
    expires_at: Optional[dict] = None
    issued_at: Optional[dict] = None
    not_before: Optional[dict] = None
    notes: tuple = ()

    def to_dict(self, redact: bool = True) -> dict:
        """JSON-ready view keyed by claim name. With ``redact`` (the default) long
        or secret-shaped ``iss``/``sub``/``aud``/``jti`` values are masked; the
        temporal epoch values and their ISO renderings stay readable."""
        return {
            "present": list(self.present),
            "iss": _redact(self.issuer, redact, "iss"),
            "sub": _redact(self.subject, redact, "sub"),
            "aud": _redact(self.audience, redact, "aud"),
            "jti": _redact(self.jwt_id, redact, "jti"),
            "exp": dict(self.expires_at) if self.expires_at is not None else None,
            "iat": dict(self.issued_at) if self.issued_at is not None else None,
            "nbf": dict(self.not_before) if self.not_before is not None else None,
            "notes": list(self.notes),
        }


# --------------------------------------------------------------------------- public API

def decode(token: Any) -> DecodedToken:
    """Decode a compact JWS/JWT into its structured parts (decode only; never verified).

    Splits ``token`` on dots, base64url-decodes the header and payload to JSON
    and reports whether a signature segment is present (its raw bytes are never
    emitted). A five-segment JWE is reported as encrypted and its payload is not
    decoded. Never raises: malformed, wrongly typed or oversized input is coerced
    and the reason recorded in ``notes`` (kinds from :data:`NOTE_KINDS`).
    """
    notes = _Notes()
    try:
        text = _coerce_text(token, notes).strip()
        if not text:
            notes.add("empty-input", "no token text was given")
            return DecodedToken(kind="empty", notes=notes.result())
        if text[:7].lower() == "bearer ":
            text = text[7:].strip()
            notes.add("bearer-prefix-stripped", "a leading 'Bearer ' scheme was removed")

        segments = text.split(".")
        count = len(segments)
        if count == 3:
            kind = "jws"
        elif count == 5:
            kind = "jwe"
        else:
            kind = "unknown"
            notes.add("segment-count",
                      f"a compact JWS has 3 segments and a JWE has 5; found {count}")

        header, alg, typ = _decode_header(segments[0], notes)

        if count == 5:
            # JWE: the payload is encrypted and cannot be read without the key.
            notes.add("jwe-encrypted",
                      "five segments: the payload is encrypted (JWE) and is not decoded here")
            return DecodedToken(
                header=header, payload=None, payload_text=None,
                signature_present=False, signature_length=0,
                alg=alg, typ=typ, claims={}, segment_count=count,
                kind=kind, notes=notes.result(),
            )

        payload, payload_text, claims = _decode_payload(segments[1] if count >= 2 else "", notes)
        if count >= 3:
            sig_present, sig_len = _inspect_signature(segments[2], notes)
        else:
            sig_present, sig_len = False, 0
            notes.add("signature-absent", "the token has no signature segment")

        return DecodedToken(
            header=header, payload=payload, payload_text=payload_text,
            signature_present=sig_present, signature_length=sig_len,
            alg=alg, typ=typ, claims=claims, segment_count=count,
            kind=kind, notes=notes.result(),
        )
    except Exception:  # pragma: no cover - the bench must never raise
        notes.add("input-ignored", "the input could not be read as a token")
        return DecodedToken(kind="unknown", notes=notes.result())


def _temporal(value: Any) -> tuple[dict, bool]:
    """``({"epoch": value, "iso": iso_or_None}, is_numeric)`` for a temporal claim.

    The ISO rendering converts the given epoch to UTC; it does not read the clock.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return {"epoch": value, "iso": None}, False
    iso: Optional[str]
    try:
        moment = datetime.fromtimestamp(float(value), tz=timezone.utc)
        iso = moment.isoformat().replace("+00:00", "Z")
    except (OverflowError, OSError, ValueError):
        iso = None
    return {"epoch": value, "iso": iso}, True


def claims_summary(token: Any) -> ClaimsSummary:
    """Summarise the standard registered claims of a token (no clock, no expiry call).

    Decodes ``token`` with :func:`decode`, then pulls ``iss``, ``sub``, ``aud``,
    ``exp``, ``iat``, ``nbf`` and ``jti``. For the temporal claims it surfaces the
    raw epoch value and an ISO rendering of that same value; it never reads the
    system clock and never decides whether the token is expired or valid. Never
    raises; carries the decode notes plus its own.
    """
    notes = _Notes()
    try:
        decoded = decode(token)
        payload = decoded.payload
        if not isinstance(payload, dict):
            notes.add("no-payload-object",
                      "no JSON payload object was decoded; there are no standard claims to summarise")
            return ClaimsSummary(notes=tuple(decoded.notes) + notes.result())

        present = tuple(name for name in STANDARD_CLAIMS if name in payload)

        def temporal(name: str) -> Optional[dict]:
            if name not in payload:
                return None
            rendered, numeric = _temporal(payload[name])
            if not numeric:
                notes.add("claim-not-number",
                          f"the {name} claim is present but is not a number; no ISO time was rendered")
            return rendered

        return ClaimsSummary(
            present=present,
            issuer=payload.get("iss"),
            subject=payload.get("sub"),
            audience=payload.get("aud"),
            jwt_id=payload.get("jti"),
            expires_at=temporal("exp"),
            issued_at=temporal("iat"),
            not_before=temporal("nbf"),
            notes=tuple(decoded.notes) + notes.result(),
        )
    except Exception:  # pragma: no cover - the bench must never raise
        notes.add("input-ignored", "the input could not be read as a token")
        return ClaimsSummary(notes=notes.result())
