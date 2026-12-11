"""Offline JWT (JWS compact) decoder and auditor.

Purpose
-------
Decode and review JSON Web Tokens that a researcher already holds from their own
authorised test accounts, so weak or dangerous configurations can be spotted
before a token is used in further testing.

Limits
------
* **Offline and pure.** Nothing here opens a socket, resolves DNS, reads the
  filesystem or spawns a process. It only transforms the string it is given.
* **Signals are review priorities, not verdicts.** A symmetric algorithm or a
  remote-key header is flagged as *worth reviewing*; the module never claims a
  token is exploitable. In particular it cannot see whether a service also
  publishes an RSA key, so it never asserts an algorithm-confusion bug, only
  that one should be reviewed.
* **No signature verification except HMAC.** ``check_hmac_secret`` can confirm an
  HS256/384/512 signature offline against caller-supplied candidate secrets. It
  does not fetch or verify RSA/EC keys and never brute-forces beyond the capped,
  caller-provided list plus a short built-in placeholder set.
* **Secrets are redacted.** The full token, the raw signature and any matched
  secret are never placed in signal evidence or detail.
* Encrypted tokens (JWE, five segments) are reported as encrypted rather than
  decoded; their payload is not readable without the recipient key.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from itertools import islice
from typing import Any, Iterable, Optional

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "JwtError",
    "JweError",
    "DecodedJwt",
    "decode_jwt",
    "find_jwts",
    "analyze_jwt",
    "check_hmac_secret",
]

ANALYZER = "jwt"

# Hard ceilings. A single JWT is tiny; anything much larger is suspicious input.
MAX_TOKEN_CHARS = 128 * 1024
MAX_SEGMENT_CHARS = 64 * 1024
MAX_CANDIDATES = 1000
MAX_FOUND = 10_000

# Lifetime thresholds (seconds) for the exp - iat check.
LONG_LIFETIME = 24 * 3600
VERY_LONG_LIFETIME = 30 * 24 * 3600

_HMAC_ALGS = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}

# Well-known placeholder secrets shipped with tutorials and libraries. Kept short
# on purpose: this is a defensive sanity check, not a password cracker.
_PLACEHOLDER_SECRETS = (
    "secret",
    "changeme",
    "password",
    "your-256-bit-secret",   # jwt.io default sample
    "your-384-bit-secret",
    "your-512-bit-secret",
    "secretkey",
    "jwt_secret",
    "jwtsecret",
    "s3cr3t",
    "admin",
    "test",
    "key",
    "",
)

_B64URL = re.compile(r"[A-Za-z0-9_-]*\Z")

# Candidate finder. Possessive quantifiers (Python 3.11+) stop any backtracking,
# so a long run of base64 characters without dots fails in linear time instead of
# triggering quadratic rescans. Matches a 3-segment JWS or a 5-segment JWE.
_FIND = re.compile(
    r"eyJ[A-Za-z0-9_-]{0,8192}+"
    r"(?:\.[A-Za-z0-9_-]{0,8192}+){2}"
    r"(?:(?:\.[A-Za-z0-9_-]{0,8192}+){2})?"
)

# Claim names that usually carry sensitive data. severity, short note.
_SENSITIVE_TERMS = {
    "password": ("low", "credential-like claim"),
    "passwd": ("low", "credential-like claim"),
    "secret": ("low", "credential-like claim"),
    "token": ("low", "credential-like claim"),
    "apikey": ("low", "credential-like claim"),
    "ssn": ("low", "government identifier claim"),
    "card": ("low", "payment-related claim"),
    "creditcard": ("low", "payment-related claim"),
    "email": ("info", "low-priority PII claim"),
}

# Claim names worth testing for authorisation boundaries.
_AUTHZ_TERMS = (
    "role",
    "roles",
    "admin",
    "is_admin",
    "isadmin",
    "scope",
    "scopes",
    "permission",
    "permissions",
    "group",
    "groups",
    "acl",
    "authorities",
    "privilege",
    "privileges",
)

_REF_RFC7519 = "https://www.rfc-editor.org/rfc/rfc7519"
_REF_RFC7515 = "https://www.rfc-editor.org/rfc/rfc7515"
_REF_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html"


class JwtError(Exception):
    """Raised when a token cannot be parsed as a compact JWT."""


class JweError(JwtError):
    """Raised when a token is a JWE (five segments, encrypted), not a signed JWS.

    The decoded protected header, when readable, is attached as ``header`` so the
    caller can report the ``alg``/``enc`` without decrypting anything.
    """

    def __init__(self, message: str, header: Optional[dict] = None):
        super().__init__(message)
        self.header = header if isinstance(header, dict) else {}


@dataclass(frozen=True)
class DecodedJwt:
    """A decoded compact JWS. Raw segments are kept for re-verification only."""

    header: dict
    payload: dict
    signature_length: int        # length of the decoded signature in bytes
    segments: tuple              # raw (header_b64, payload_b64, signature_b64)
    alg: Optional[str]
    typ: Optional[str]

    def to_dict(self) -> dict:
        # The raw signature segment is deliberately excluded so serialisation
        # never carries the signature bytes downstream.
        return {
            "alg": self.alg,
            "typ": self.typ,
            "header": self.header,
            "payload": self.payload,
            "signature_length": self.signature_length,
        }


def _coerce_token(token: Any) -> str:
    if isinstance(token, (bytes, bytearray)):
        try:
            token = bytes(token).decode("ascii")
        except UnicodeDecodeError as exc:
            raise JwtError("token contains non-ASCII bytes") from exc
    if not isinstance(token, str):
        raise JwtError("token must be a string")
    token = token.strip()
    if not token:
        raise JwtError("token is empty")
    if len(token) > MAX_TOKEN_CHARS:
        raise JwtError("token exceeds size cap")
    return token


def _b64url_decode(segment: str) -> bytes:
    if len(segment) > MAX_SEGMENT_CHARS:
        raise JwtError("segment exceeds size cap")
    if not _B64URL.match(segment):
        raise JwtError("segment is not valid base64url")
    if len(segment) % 4 == 1:
        raise JwtError("segment has an impossible base64url length")
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise JwtError("segment failed base64url decoding") from exc


def _decode_json_object(segment: str, what: str) -> dict:
    raw = _b64url_decode(segment)
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise JwtError(f"{what} is not valid JSON") from exc
    if not isinstance(obj, dict):
        raise JwtError(f"{what} is not a JSON object")
    return obj


def _split(token: Any) -> list:
    return _coerce_token(token).split(".")


def decode_jwt(token: Any) -> DecodedJwt:
    """Decode a compact JWS into its header, payload and signature length.

    Raises ``JweError`` for a five-segment JWE (encrypted) token and ``JwtError``
    for anything malformed. Base64url handling is strict (no padding, no standard
    base64 characters).
    """
    parts = _split(token)
    if len(parts) == 5:
        try:
            header = _decode_json_object(parts[0], "JWE header")
        except JwtError:
            header = {}
        raise JweError("token is a JWE (five segments, encrypted)", header)
    if len(parts) != 3:
        raise JwtError(f"expected 3 segments, found {len(parts)}")

    header = _decode_json_object(parts[0], "header")
    payload = _decode_json_object(parts[1], "payload")
    signature = _b64url_decode(parts[2])

    alg = header.get("alg")
    typ = header.get("typ")
    return DecodedJwt(
        header=header,
        payload=payload,
        signature_length=len(signature),
        segments=(parts[0], parts[1], parts[2]),
        alg=alg if isinstance(alg, str) else None,
        typ=typ if isinstance(typ, str) else None,
    )


def find_jwts(text: Any) -> list:
    """Locate candidate JWTs in arbitrary text and validate each by its header.

    Input is bounded before the (non-backtracking) regex runs. A candidate is
    kept only if its first segment decodes to a JSON object. Order is preserved
    and duplicates are removed.
    """
    try:
        text = bound(text)
    except Exception:
        return []
    found = []
    seen = set()
    for match in _FIND.finditer(text):
        if len(found) >= MAX_FOUND:
            break
        candidate = match.group(0)
        if candidate in seen:
            continue
        seen.add(candidate)
        header_seg = candidate.split(".", 1)[0]
        try:
            _decode_json_object(header_seg, "header")
        except JwtError:
            continue
        found.append(candidate)
    return found


def _candidate_secrets(candidates: Any) -> Iterable:
    if candidates is None:
        provided = []
    else:
        provided = list(islice(candidates, MAX_CANDIDATES))
    seen = set()
    for cand in list(provided) + list(_PLACEHOLDER_SECRETS):
        if not isinstance(cand, (str, bytes, bytearray)):
            continue
        key = bytes(cand) if isinstance(cand, (bytes, bytearray)) else cand.encode("utf-8")
        marker = (type(cand).__name__, key)
        if marker in seen:
            continue
        seen.add(marker)
        yield cand, key


def check_hmac_secret(token: Any, candidates: Any) -> Optional[str]:
    """Return the first secret that validates an HS256/384/512 signature, else None.

    The caller list is capped at ``MAX_CANDIDATES`` entries and a short built-in
    placeholder list is always appended. Non-HMAC algorithms and JWE tokens
    return ``None``; malformed tokens raise ``JwtError``. Uses
    ``hmac.compare_digest`` for the comparison.
    """
    parts = _split(token)
    if len(parts) == 5:
        return None
    if len(parts) != 3:
        raise JwtError(f"expected 3 segments, found {len(parts)}")

    header = _decode_json_object(parts[0], "header")
    alg = header.get("alg")
    digest = _HMAC_ALGS.get(alg) if isinstance(alg, str) else None
    if digest is None:
        return None

    signature = _b64url_decode(parts[2])
    signing_input = (parts[0] + "." + parts[1]).encode("ascii")

    for original, key in _candidate_secrets(candidates):
        mac = hmac.new(key, signing_input, digest).digest()
        if hmac.compare_digest(mac, signature):
            if isinstance(original, str):
                return original
            return key.decode("utf-8", "replace")
    return None


def _sig(kind: str, title: str, severity: str, confidence: float, **kw) -> Signal:
    kw.setdefault("references", (_REF_RFC7519, _REF_RFC7515, _REF_OWASP))
    return Signal(
        analyzer=ANALYZER,
        kind=kind,
        title=title,
        severity=severity,
        confidence=confidence,
        **kw,
    )


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _suspicious_kid(value: str) -> bool:
    if any(ch in value for ch in "/\\'\";"):
        return True
    if ".." in value or "--" in value:
        return True
    lowered = value.lower()
    return any(tok in lowered for tok in (" or ", " union ", " select ", " and "))


def _walk_claims(payload: dict, limit: int = 500):
    """Yield (path, key, value) for nested claim keys, bounded in count and depth."""
    stack = [("", payload, 0)]
    count = 0
    while stack and count < limit:
        prefix, node, depth = stack.pop()
        if not isinstance(node, dict) or depth > 4:
            continue
        for key, value in node.items():
            count += 1
            if count >= limit:
                break
            path = f"{prefix}.{key}" if prefix else str(key)
            yield path, str(key), value
            if isinstance(value, dict):
                stack.append((path, value, depth + 1))


def analyze_jwt(token: Any, *, now: Optional[float] = None) -> list:
    """Audit a token and return review signals, highest priority first.

    ``now`` (epoch seconds) is injectable for deterministic time checks; when
    omitted the current clock is used.
    """
    try:
        decoded = decode_jwt(token)
    except JweError as exc:
        return [
            _sig(
                "jwt.encrypted",
                "Token is a JWE (five segments); payload is encrypted, not signed",
                "info",
                0.9,
                detail={
                    "alg": exc.header.get("alg"),
                    "enc": exc.header.get("enc"),
                },
            )
        ]
    except JwtError as exc:
        return [
            _sig(
                "jwt.undecodable",
                "Input could not be decoded as a compact JWT",
                "info",
                0.6,
                evidence=clip(str(exc)),
            )
        ]

    now_val = time.time() if now is None else float(now)
    header = decoded.header
    payload = decoded.payload
    signals = []

    # --- algorithm ---
    alg = decoded.alg
    if alg is None:
        signals.append(
            _sig("jwt.alg-missing", "Header has no alg parameter", "low", 0.6,
                 location="header:alg")
        )
    elif alg.lower() == "none":
        signals.append(
            _sig(
                "jwt.alg-none",
                'Header alg is "none" (unsigned token)',
                "high",
                0.9,
                location="header:alg",
                evidence=clip(alg),
            )
        )
    elif alg in _HMAC_ALGS:
        signals.append(
            _sig(
                "jwt.symmetric-alg",
                f"Symmetric signing algorithm {alg} in use",
                "low",
                0.6,
                location="header:alg",
                evidence=clip(alg),
                detail={
                    "note": "Review for key confusion only if the service also "
                            "publishes an asymmetric (RSA/EC) key; not confirmed here.",
                },
            )
        )

    # --- header parameters that pull keys from elsewhere ---
    if "jku" in header:
        signals.append(
            _sig("jwt.header-jku", "Header declares jku (remote JWK Set URL)", "medium", 0.7,
                 location="header:jku", evidence=clip(header.get("jku")))
        )
    if "x5u" in header:
        signals.append(
            _sig("jwt.header-x5u", "Header declares x5u (remote X.509 URL)", "medium", 0.7,
                 location="header:x5u", evidence=clip(header.get("x5u")))
        )
    if "jwk" in header:
        signals.append(
            _sig("jwt.header-jwk", "Header embeds a jwk public key", "medium", 0.7,
                 location="header:jwk")
        )
    kid = header.get("kid")
    if isinstance(kid, str) and _suspicious_kid(kid):
        signals.append(
            _sig(
                "jwt.kid-suspicious",
                "kid contains path-like or SQL-like characters",
                "medium",
                0.6,
                location="header:kid",
                evidence=clip(kid),
            )
        )

    # --- temporal claims ---
    exp = payload.get("exp")
    iat = payload.get("iat")
    nbf = payload.get("nbf")

    if "exp" not in payload:
        signals.append(
            _sig("jwt.missing-exp", "exp (expiry) claim is missing", "low", 0.6,
                 location="payload:exp")
        )
    elif _is_number(exp):
        if exp < now_val:
            signals.append(
                _sig("jwt.expired", "Token is expired relative to now", "info", 0.8,
                     location="payload:exp",
                     detail={"exp": exp, "now": now_val})
            )
        if _is_number(iat) and exp - iat > LONG_LIFETIME:
            lifetime = exp - iat
            sev = "medium" if lifetime > VERY_LONG_LIFETIME else "low"
            signals.append(
                _sig("jwt.long-lifetime", "Token lifetime (exp - iat) is long", sev, 0.6,
                     location="payload:exp",
                     detail={"lifetime_seconds": lifetime})
            )

    if _is_number(nbf) and nbf > now_val:
        signals.append(
            _sig("jwt.not-yet-valid", "Token is not yet valid (nbf is in the future)", "info", 0.7,
                 location="payload:nbf",
                 detail={"nbf": nbf, "now": now_val})
        )

    # --- missing audience / issuer ---
    if "aud" not in payload:
        signals.append(
            _sig("jwt.missing-aud", "aud (audience) claim is missing", "low", 0.5,
                 location="payload:aud")
        )
    if "iss" not in payload:
        signals.append(
            _sig("jwt.missing-iss", "iss (issuer) claim is missing", "low", 0.5,
                 location="payload:iss")
        )

    # --- claim content review ---
    for path, key, value in _walk_claims(payload):
        low = key.lower()
        for term, (sev, note) in _SENSITIVE_TERMS.items():
            if term in low:
                signals.append(
                    _sig(
                        "jwt.sensitive-claim",
                        f"Claim name suggests sensitive data: {clip(key, 60)}",
                        sev,
                        0.4,
                        location=f"payload:{path}",
                        evidence=redact(value) if not isinstance(value, (dict, list)) else "",
                        detail={"note": note},
                    )
                )
                break
        if low in _AUTHZ_TERMS:
            signals.append(
                _sig(
                    "jwt.authz-claim",
                    f"Authorisation-related claim present: {clip(key, 60)}",
                    "low",
                    0.5,
                    location=f"payload:{path}",
                    evidence=clip(value) if not isinstance(value, (dict, list)) else "",
                    detail={"note": "Worth testing for authorisation boundary enforcement."},
                )
            )

    # --- weak placeholder secret (HMAC only) ---
    if alg in _HMAC_ALGS:
        try:
            match = check_hmac_secret(token, ())
        except JwtError:
            match = None
        if match is not None:
            signals.append(
                _sig(
                    "jwt.weak-secret",
                    "Signature verifies with a well-known placeholder secret",
                    "high",
                    0.95,
                    location="signature",
                    evidence=redact(match),
                    detail={"algorithm": alg},
                )
            )

    return sort_signals(signals)
