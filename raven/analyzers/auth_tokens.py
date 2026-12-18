"""Passive authentication-token hygiene analyzer.

Works on request/response pairs RAVEN has already captured and looks only at the
*hygiene* of authentication, password-reset, verification and session tokens the
operator can already see in that data. It sends nothing, fetches nothing and
decides nothing: every result is a place to look, not a bug.

**Signals are review priorities, never vulnerability verdicts.** A human confirms
the server behaviour (is the token single-use? does it expire? is it checked at
all?) before anything here becomes a finding.

What it reports, as review priorities
-------------------------------------
* A token carried in a URL query string or path (query strings end up in access
  logs, browser history, the ``Referer`` header and shared links).
* A session identifier carried in a URL rather than a cookie.
* A password-reset / verification token whose value *looks* short, low-entropy or
  sequential. The entropy figure is a **Shannon-entropy heuristic over the
  observed characters, never a verdict** on real randomness: a value can score
  low and still be unguessable (server-side rate limiting, single use), or score
  high and still be weak. The number only tells a reviewer where to look first.
* A token value seen in more than one distinct request (same value reused across
  different endpoints), worth a review of whether it should have been rotated.
* A reset / verification token with no visible expiry or one-time indicator in
  the same captured message (to be confirmed against the server, which may
  enforce one invisibly).

What it is NOT
--------------
This is not ``jwt_inspect``: a JWT-shaped value is recognised only so its URL
exposure and reuse can be flagged; its structure, header and claims are never
parsed here. It is not ``id_patterns``: no identifier is decoded. The scope is
auth / reset / verify / session token *hygiene* only.

Safety limits
-------------
* Offline and pure: input is data already captured. Nothing is sent, run,
  opened or imported beyond the standard library and the ``raven`` package.
* Every token value is redacted. Evidence and detail show the value's length and
  character-class and a short correlation fingerprint, **never the token**.
* Hostile input is bounded before any scan (observation, header, pair, value and
  occurrence caps). Oversized or binary content never raises.
* Deterministic: no randomness and no wall-clock reads; the same input always
  yields identical output.
"""
from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from raven.analyzers.base import Signal, bound, clip, sort_signals

__all__ = [
    "ANALYZER",
    "CATEGORIES",
    "MAX_HEADERS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_OBSERVATIONS",
    "MAX_PAIRS",
    "MAX_URL_CHARS",
    "MAX_VALUE_SCAN",
    "TokenObservation",
    "analyze_auth_tokens",
    "charset_class",
    "shannon_bits_per_char",
]

ANALYZER = "auth_tokens"

MAX_OBSERVATIONS = 2000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_PAIRS = 500
MAX_PATH_SEGMENTS = 40
MAX_VALUE_SCAN = 512
MAX_OCCURRENCES = 5000
MAX_SIGNALS = 500
MAX_JSON_NODES = 4000
MAX_JSON_DEPTH = 24
MAX_LISTED = 8

# Hygiene heuristics (all tunables are review thresholds, not verdicts).
MIN_TOKEN_VALUE_CHARS = 3        # shorter values are treated as too trivial to classify
SHORT_TOKEN_CHARS = 16           # reset/verify tokens shorter than this are worth a look
LOW_ENTROPY_BITS = 48            # total Shannon bits below this is "worth a look"
SEQUENTIAL_MIN_RUN = 4           # a monotonic/constant run at least this long looks sequential
FINGERPRINT_CHARS = 12

_FINGERPRINT_DOMAIN = b"raven-auth-tokens\x00"

_REFERENCES = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/06-Session_Management_Testing/"
    "04-Testing_for_Exposed_Session_Variables",
    "https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html",
)
_REF_ENTROPY = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html",
) + _REFERENCES[:1]

_HEURISTIC = ("The entropy figure is a Shannon-entropy heuristic over the observed "
              "characters; it is a review priority, not a verdict on real randomness.")
_CONFIRM = ("Confirm against the server by hand whether the token is single-use, expires, "
            "and is actually validated; this signal does not establish any of that.")

# --------------------------------------------------------------------------- #
# Name classification
# --------------------------------------------------------------------------- #

# Category precedence is the order of this tuple (most specific first).
CATEGORIES = ("session", "reset", "verify", "otp", "auth")

# Substrings tested against a name reduced to [a-z0-9].
_CATEGORY_PARTS: dict[str, tuple[str, ...]] = {
    "session": ("phpsessid", "jsessionid", "aspsessionid", "aspnetsessionid", "connectsid",
                "sessionid", "sessionkey", "sessiontoken", "session", "sessid"),
    "reset": ("passwordreset", "pwreset", "pwdreset", "resettoken", "resetkey",
              "resetcode", "reset"),
    "verify": ("emailverification", "verificationtoken", "verificationcode", "verification",
               "verifytoken", "verifycode", "verify", "confirmationtoken", "confirmation",
               "confirmtoken", "confirm", "activationtoken", "activationcode", "activation",
               "activate", "magiclink", "magictoken", "magic", "signuptoken", "invitetoken",
               "invite"),
    "otp": ("onetimepassword", "onetimecode", "onetimetoken", "onetime", "otp", "totp", "mfacode"),
    "auth": ("authtoken", "accesstoken", "refreshtoken", "idtoken", "bearertoken",
             "logintoken", "apitoken", "sessiontoken", "token", "auth", "bearer"),
}
# Exact short names that would otherwise be too ambiguous as substrings.
_EXACT_NAMES: dict[str, str] = {
    "sid": "session", "ssid": "session", "sess": "session", "sessid": "session",
    "otp": "otp", "otc": "otp", "totp": "otp",
}

# Categories whose tokens are single-use links where short/low-entropy matters.
_ENTROPY_CATEGORIES = frozenset({"reset", "verify"})
# Categories where a visible expiry / one-time indicator is expected.
_EXPIRY_CATEGORIES = frozenset({"reset", "verify"})

# Expiry / one-time hints looked for in the names of the SAME captured message.
_EXPIRY_PARTS = ("expiresat", "expiresin", "expires", "expiry", "expire", "expiration",
                 "validuntil", "validto", "notafter", "maxage", "ttl", "lifetime",
                 "onetime", "singleuse", "oneuse", "consumed", "redeemed", "used")


def _norm(name: str) -> str:
    """A name reduced to lower-case letters and digits."""
    return "".join(c for c in str(name).lower() if c.isalnum())[:128]


def _classify_name(name: str) -> str | None:
    """Return the token category a parameter / field / cookie name suggests, or ``None``."""
    norm = _norm(name)
    if not norm:
        return None
    if norm in _EXACT_NAMES:
        return _EXACT_NAMES[norm]
    for category in CATEGORIES:
        for part in _CATEGORY_PARTS[category]:
            if part in norm:
                return category
    return None


def _name_hints_expiry(name: str) -> bool:
    norm = _norm(name)
    return any(part in norm for part in _EXPIRY_PARTS)


# --------------------------------------------------------------------------- #
# Value shape heuristics
# --------------------------------------------------------------------------- #

_HEX = frozenset("0123456789abcdefABCDEF")
_B32 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
_B64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")
_B64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")


def charset_class(value: str) -> str:
    """A coarse, display-safe label for the character class of ``value``."""
    core = value.rstrip("=") or value
    if not core:
        return "empty"
    if core.isdigit():
        return "digits"
    chars = set(core)
    if chars <= _HEX and any(c.isalpha() for c in core):
        return "hex"
    if chars <= _HEX:
        return "digits"
    if chars <= _B32:
        return "base32"
    if core.isalpha():
        return "alpha"
    if core.isalnum():
        return "alnum"
    if chars <= _B64URL:
        return "base64url"
    if chars <= _B64:
        return "base64"
    return "mixed"


def shannon_bits_per_char(value: str) -> float:
    """Shannon entropy of ``value`` in bits per character (0.0 for empty/one symbol).

    A heuristic observation, not a measure of true randomness: it sees only the
    characters present, not how the token was generated.
    """
    if not value:
        return 0.0
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(value)
    bits = 0.0
    for c in counts.values():
        p = c / n
        bits -= p * math.log2(p)
    return bits


def _longest_monotonic_run(value: str) -> int:
    """Longest run with a constant step of -1, 0 or +1 between code points."""
    n = len(value)
    if n < 2:
        return n
    best = 1
    i = 0
    while i < n - 1:
        step = ord(value[i + 1]) - ord(value[i])
        if step in (-1, 0, 1):
            j = i
            while j + 1 < n and ord(value[j + 1]) - ord(value[j]) == step:
                j += 1
            best = max(best, j - i + 1)
            i = j
        else:
            i += 1
    return best


def _looks_sequential(value: str) -> bool:
    if len(value) < SEQUENTIAL_MIN_RUN:
        return False
    run = _longest_monotonic_run(value)
    return run >= max(SEQUENTIAL_MIN_RUN, (len(value) + 1) // 2)


def _looks_jwt(value: str) -> bool:
    return value.startswith("eyJ") and value.count(".") >= 2 and len(value) >= 20


def _fingerprint(value: str) -> str:
    """Short, stable correlation id for a value. Never reveals the value itself."""
    digest = hashlib.sha256(_FINGERPRINT_DOMAIN + value.encode("utf-8", "replace"))
    return digest.hexdigest()[:FINGERPRINT_CHARS]


# --------------------------------------------------------------------------- #
# Hostile-input parsing (no urllib; bounded and lenient)
# --------------------------------------------------------------------------- #

def _unquote(text: str, plus: bool = False) -> str:
    if plus:
        text = text.replace("+", " ")
    if "%" not in text:
        return text
    out: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "%" and i + 2 < n and text[i + 1] in _HEX and text[i + 2] in _HEX:
            out.append(chr(int(text[i + 1:i + 3], 16)))
            i += 3
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _url_parts(url: Any) -> tuple[str, str, str]:
    """(host, path, query) from a URL, lenient and bounded. No network, no urllib."""
    text = bound(url, MAX_URL_CHARS).strip()
    text = text.split("#", 1)[0]
    before, sep, query = text.partition("?")
    host = ""
    if "://" in before:
        after = before.split("://", 1)[1]
        slash = after.find("/")
        if slash < 0:
            host, path = after, ""
        else:
            host, path = after[:slash], after[slash:]
        if "@" in host:
            host = host.rsplit("@", 1)[1]
        host = host.split(":", 1)[0]
    else:
        path = before
    return host.lower(), path, query


def _split_pairs(encoded: str) -> list[tuple[str, str]]:
    """Form/query pairs from ``a=b&c=d``, bounded, values url-decoded."""
    out: list[tuple[str, str]] = []
    parts = encoded.split("&", MAX_PAIRS)
    for part in parts[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        if sep:
            out.append((_unquote(key, True), _unquote(value, True)))
    return out


def _header_items(headers: Any) -> list[tuple[str, str]]:
    """Normalise a header mapping / pair list / pasted block to bounded (lower-name, value)."""
    out: list[tuple[str, str]] = []

    def push(name: Any, value: Any) -> bool:
        if len(out) >= MAX_HEADERS:
            return False
        if isinstance(value, (list, tuple)):
            for item in value:
                if not push(name, item):
                    return False
            return True
        if value is None or isinstance(value, bool):
            return True
        key = bound(name, MAX_HEADER_NAME_CHARS).strip().lower()
        if not key:
            return True
        out.append((key, bound(value, MAX_HEADER_VALUE_CHARS).strip()))
        return True

    if headers is None:
        return out
    if isinstance(headers, (str, bytes, bytearray)):
        block = bound(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 128))
        for line in block.split("\n", MAX_HEADERS * 2)[: MAX_HEADERS * 2]:
            name, sep, value = line.partition(":")
            if not sep or not name.strip() or " " in name.strip():
                continue
            if not push(name, value.strip()):
                break
        return out
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if not push(name, value):
                break
        return out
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
        return out
    return out


def _flatten_json(doc: Any) -> list[tuple[str, str]]:
    """Flatten a parsed JSON document to (dotted-path, string value) pairs, bounded."""
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", doc, 0)]
    visited = 0
    while stack:
        path, node, depth = stack.pop()
        visited += 1
        if visited > MAX_JSON_NODES:
            break
        if isinstance(node, str):
            out.append((path or "$", node))
        elif isinstance(node, (int, float)) and not isinstance(node, bool):
            out.append((path or "$", repr(node)))
        elif isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in list(node)[:MAX_JSON_NODES]:
                label = str(key)[:64]
                stack.append((f"{path}.{label}" if path else label, node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES)):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
    return out


def _body_pairs(body: Any, content_type: str) -> list[tuple[str, str]]:
    """(name, value) pairs from a request/response body (JSON or urlencoded form)."""
    if isinstance(body, (Mapping, list, tuple)):
        return _flatten_json(body)
    if not isinstance(body, (str, bytes, bytearray)):
        return []
    text = bound(body, MAX_BODY_CHARS).strip()
    if not text:
        return []
    ctype = content_type.lower()
    looks_json = text[:1] in ("{", "[")
    if "json" in ctype or looks_json:
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            return []
        return _flatten_json(doc)
    if "x-www-form-urlencoded" in ctype or (
            "=" in text and "\n" not in text and "<" not in text[:200] and " " not in text[:200]):
        return _split_pairs(text)
    return []


def _cookie_pairs(value: str) -> list[tuple[str, str]]:
    """``name=value`` pairs from a Cookie header (attributes of Set-Cookie dropped elsewhere)."""
    out: list[tuple[str, str]] = []
    for part in value.split(";", MAX_PAIRS)[:MAX_PAIRS]:
        name, sep, val = part.strip().partition("=")
        if sep and name:
            out.append((name.strip(), val.strip()))
    return out


_COOKIE_ATTRS = frozenset({
    "expires", "max-age", "domain", "path", "secure", "httponly", "samesite",
    "priority", "partitioned",
})


def _set_cookie_pair(value: str) -> tuple[str, str, bool] | None:
    """(name, value, has_expiry) from one Set-Cookie line; attributes stripped."""
    head, sep, attrs = value.partition(";")
    name, eq, val = head.strip().partition("=")
    if not eq or not name:
        return None
    has_expiry = False
    for attr in attrs.split(";", 32)[:32]:
        key = attr.strip().split("=", 1)[0].strip().lower()
        if key in ("expires", "max-age"):
            has_expiry = True
    return name.strip(), val.strip(), has_expiry


# --------------------------------------------------------------------------- #
# Public input type
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class TokenObservation:
    """One captured request (and optionally its response), reduced for token review.

    ``request_headers`` / ``response_headers`` may each be a mapping, an iterable
    of ``(name, value)`` pairs, or a pasted header block. Bodies may be raw text
    or already-parsed JSON (a mapping or list). Nothing here is sent.
    """

    url: str
    method: str = "GET"
    request_headers: Any = None
    request_body: Any = None
    response_headers: Any = None
    response_body: Any = None
    status: int | None = None

    def to_dict(self) -> dict:
        host, path, _ = _url_parts(self.url)
        return {
            "method": clip(self.method, 16).upper() or "GET",
            "host": clip(host, 120),
            "path": clip(path or "/", 200),
            "has_request_body": self.request_body not in (None, "", b""),
            "has_response_body": self.response_body not in (None, "", b""),
            "status": self.status if isinstance(self.status, int) and not isinstance(self.status, bool) else None,
        }


# --------------------------------------------------------------------------- #
# One token occurrence, digested
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Occurrence:
    index: int                 # observation index
    request_key: tuple         # (method, path) of the owning request
    endpoint: str              # "METHOD /path" for display
    location: str              # url-query | url-path | request-body | response-body | ...
    category: str
    name: str                  # redacted/clipped name
    value: str                 # the raw value (never shown)
    length: int
    charset: str
    fingerprint: str

    @property
    def order(self) -> tuple:
        return (self.index, self.location, self.category, self.name, self.fingerprint)

    @property
    def where(self) -> str:
        return f"{self.endpoint} [{self.location}:{self.name}]"


_LOCATION_TEXT = {
    "url-query": "a URL query string",
    "url-path": "a URL path segment",
    "request-body": "a request body",
    "response-body": "a response body",
    "request-cookie": "a request Cookie header",
    "response-set-cookie": "a response Set-Cookie header",
    "response-location": "a response Location header URL",
}
_URL_LOCATIONS = frozenset({"url-query", "url-path", "response-location"})


def _digest(index: int, obs: TokenObservation) -> tuple[list[_Occurrence], tuple[bool, bool]]:
    host, path, query = _url_parts(obs.url)
    method = clip(obs.method, 16).upper() or "GET"
    request_key = (method, path or "/")
    endpoint = clip(f"{method} {path or '/'}", 160)
    req_headers = _header_items(obs.request_headers)
    resp_headers = _header_items(obs.response_headers)
    req_ctype = next((v for k, v in req_headers if k == "content-type"), "")
    resp_ctype = next((v for k, v in resp_headers if k == "content-type"), "")

    # Collect candidate (name, value, location) triples.
    raw: list[tuple[str, str, str]] = []
    for name, value in _split_pairs(query):
        raw.append((name, value, "url-query"))
    segments = [seg for seg in path.split("/", MAX_PATH_SEGMENTS + 1) if seg][:MAX_PATH_SEGMENTS]
    for pos in range(len(segments) - 1):
        label = _unquote(segments[pos], False)
        if _classify_name(label):
            raw.append((label, _unquote(segments[pos + 1], False), "url-path"))
    for name, value in _body_pairs(obs.request_body, req_ctype):
        raw.append((name, value, "request-body"))
    for name, value in _body_pairs(obs.response_body, resp_ctype):
        raw.append((name, value, "response-body"))
    for key, value in req_headers:
        if key == "cookie":
            for cname, cval in _cookie_pairs(value):
                raw.append((cname, cval, "request-cookie"))
    for key, value in resp_headers:
        if key == "set-cookie":
            parsed = _set_cookie_pair(value)
            if parsed is not None:
                raw.append((parsed[0], parsed[1], "response-set-cookie"))
        elif key == "location":
            _, loc_path, loc_query = _url_parts(value)
            for name, qval in _split_pairs(loc_query):
                raw.append((name, qval, "response-location"))

    # Build a set of names visible in this message for the expiry-hint check.
    expiry_visible = any(_name_hints_expiry(n) for n, _, _ in raw)
    for key, value in resp_headers:
        if key in ("expires",) or (key == "cache-control" and "max-age" in value.lower()):
            expiry_visible = True
        if key == "set-cookie":
            p = _set_cookie_pair(value)
            if p is not None and p[2]:
                expiry_visible = True

    occurrences: list[_Occurrence] = []
    truncated = False
    seen: set[tuple] = set()
    for name, value, location in raw:
        category = _classify_name(name)
        if category is None:
            continue
        scanned = value[:MAX_VALUE_SCAN]
        if len(scanned) < MIN_TOKEN_VALUE_CHARS:
            continue
        key = (location, _norm(name), value)
        if key in seen:
            continue
        seen.add(key)
        if len(occurrences) >= MAX_OCCURRENCES:
            truncated = True
            break
        occurrences.append(_Occurrence(
            index=index, request_key=request_key, endpoint=endpoint, location=location,
            category=category, name=clip(name, 60), value=scanned, length=len(scanned),
            charset=charset_class(scanned), fingerprint=_fingerprint(scanned),
        ))
    return occurrences, (truncated, expiry_visible)


# --------------------------------------------------------------------------- #
# Signal construction
# --------------------------------------------------------------------------- #

def _signal(kind: str, title: str, severity: str, confidence: float, occ: _Occurrence,
            observed: list[str], inferred: list[str], not_established: list[str],
            next_steps: list[str], *, references: tuple = _REFERENCES, **extra: Any) -> Signal:
    detail = {
        "category": occ.category,
        "location": occ.location,
        "name": occ.name,
        "value_length": occ.length,
        "charset": occ.charset,
        "fingerprint": occ.fingerprint,
        "endpoint": occ.endpoint,
        "observed": observed,
        "inferred": inferred,
        "not_established": not_established,
        "next_steps": next_steps,
    }
    detail.update(extra)
    evidence = (f"{occ.category} token in {_LOCATION_TEXT.get(occ.location, occ.location)} "
                f"of {occ.endpoint} (name {occ.name}; length {occ.length}, {occ.charset})")
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title, severity=severity, confidence=confidence,
        evidence=evidence, location=occ.where, detail=detail, references=references,
    )


def _url_exposure_signal(occ: _Occurrence) -> Signal:
    carrier = "path" if occ.location == "url-path" else (
        "response Location header" if occ.location == "response-location" else "query string")
    if occ.category == "session":
        return _signal(
            "auth_tokens.session-id-in-url",
            "A session identifier is carried in a URL",
            "medium", 0.7, occ,
            [f"A session-named value was observed in {_LOCATION_TEXT[occ.location]} "
             f"({carrier}) rather than in a cookie."],
            ["URL query strings and paths are commonly stored in server and proxy access logs, "
             "browser history and the Referer header sent to other origins, so a session "
             "identifier placed there can leak to places a cookie would not."],
            ["Whether this value is actually a live session identifier and whether the server "
             "accepts it for authentication."],
            ["Review whether the session can instead be carried only in a Secure, HttpOnly "
             "cookie, and check the Referer sent to third-party resources on this page.", _CONFIRM],
            carrier=carrier)
    severity = "medium" if occ.category in ("reset", "verify") else (
        "low" if occ.category in ("otp", "auth") else "low")
    return _signal(
        "auth_tokens.token-in-url",
        f"A {occ.category} token is carried in a URL",
        severity, 0.7 if occ.category in ("reset", "verify") else 0.6, occ,
        [f"A {occ.category}-named token value was observed in {_LOCATION_TEXT[occ.location]} "
         f"({carrier})."],
        ["Tokens placed in a URL are commonly written to access logs, kept in browser history "
         "and shared when the link is forwarded, and leak through the Referer header to other "
         "origins loaded by the page."],
        ["Whether the token is still valid when it reaches a log or a third party, and whether "
         "it is single-use."],
        ["Review whether this token can be delivered in a request body or a short-lived header "
         "instead of a URL, and check the Referer behaviour of the page that receives it.",
         _CONFIRM],
        carrier=carrier)


def _entropy_signal(occ: _Occurrence) -> Signal | None:
    if occ.category not in _ENTROPY_CATEGORIES:
        return None
    if _looks_jwt(occ.value):
        return None  # JWT-shaped: left to jwt_inspect, never parsed here
    bits_per_char = shannon_bits_per_char(occ.value)
    total_bits = bits_per_char * occ.length
    short = occ.length < SHORT_TOKEN_CHARS
    low_entropy = total_bits < LOW_ENTROPY_BITS
    sequential = _looks_sequential(occ.value)
    reasons: list[str] = []
    if short:
        reasons.append(f"short ({occ.length} characters)")
    if low_entropy:
        reasons.append(f"low estimated entropy (~{total_bits:.0f} bits over the value)")
    if sequential:
        reasons.append("a long monotonic / constant run of characters (sequential-looking)")
    if not reasons:
        return None
    severity = "medium" if (sequential or (short and low_entropy)) else "low"
    return _signal(
        "auth_tokens.low-entropy-token",
        f"A {occ.category} token looks short, low-entropy or sequential (heuristic)",
        severity, 0.5, occ,
        [f"The observed {occ.category} token value is " + "; ".join(reasons) + ".",
         f"Character class: {occ.charset}; estimated {bits_per_char:.2f} bits per character."],
        ["A value a human could guess or iterate would let a reset or verification flow be "
         "brute-forced if the server does not rate-limit or expire it."],
        [_HEURISTIC,
         "Whether the server enforces rate limiting, single use or a short expiry, any of which "
         "makes a short value safe; none of that is visible in the captured data."],
        ["Review the server-side generation and validation of this token by hand before "
         "treating the entropy figure as meaningful.", _CONFIRM],
        references=_REF_ENTROPY,
        bits_per_char=round(bits_per_char, 3), estimated_total_bits=round(total_bits, 1),
        short=short, low_entropy=low_entropy, sequential=sequential)


def _no_expiry_signal(occ: _Occurrence) -> Signal:
    return _signal(
        "auth_tokens.no-expiry-indicator",
        f"A {occ.category} token has no visible expiry or one-time indicator",
        "info", 0.4, occ,
        [f"No field or header hinting at an expiry or one-time use (for example expires, ttl, "
         f"max-age, single-use) was observed in the same captured message as this {occ.category} "
         "token."],
        ["A reset or verification token that never expires or can be replayed widens the window "
         "for a leaked link to be reused."],
        ["The server may enforce an expiry or single use that is simply not reflected in the "
         "captured request or response."],
        ["Confirm by hand whether the token expires and whether it is invalidated after first "
         "use.", _CONFIRM])


def _reuse_signal(occurrences: list[_Occurrence]) -> Signal:
    first = min(occurrences, key=lambda o: o.order)
    endpoints = sorted({o.endpoint for o in occurrences})[:MAX_LISTED]
    locations = sorted({o.location for o in occurrences})
    return _signal(
        "auth_tokens.token-reused",
        f"A {first.category} token value appears in more than one distinct request",
        "medium" if first.category in ("session", "reset", "verify") else "low", 0.7, first,
        [f"The same token value (correlation fingerprint {first.fingerprint}) was observed in "
         f"{len(occurrences)} occurrence(s) across {len(endpoints)} distinct request(s): "
         + ", ".join(endpoints) + "."],
        ["A single token value reused across different endpoints was not rotated between uses, "
         "so a leak of one request exposes the others."],
        ["Whether these requests should share a token at all, and whether the value is meant to "
         "be single-use."],
        ["Review whether the token should be rotated per request or per endpoint.", _CONFIRM],
        reused_endpoints=endpoints, locations=locations, occurrences=len(occurrences))


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def analyze_auth_tokens(
    observations: TokenObservation | Iterable[TokenObservation] | None,
) -> list[Signal]:
    """Review signals for authentication / reset / verification / session token hygiene.

    Accepts one :class:`TokenObservation` or an iterable of them. Sends nothing
    and parses nothing beyond the captured data. Every signal is a review
    priority, never a verdict; token values are redacted in all output.

    Raises ``TypeError`` when an item is not a ``TokenObservation``. Hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if observations is None:
        return []
    if isinstance(observations, TokenObservation):
        observations = [observations]
    elif isinstance(observations, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_auth_tokens expects TokenObservation instances")
    try:
        iterator = iter(observations)
    except TypeError:
        raise TypeError("analyze_auth_tokens expects TokenObservation instances") from None

    all_occurrences: list[_Occurrence] = []
    expiry_seen: dict[int, bool] = {}
    dropped = 0
    occ_truncated = False
    for index, obs in enumerate(iterator):
        if not isinstance(obs, TokenObservation):
            raise TypeError("analyze_auth_tokens expects TokenObservation instances")
        if index >= MAX_OBSERVATIONS:
            dropped += 1
            continue
        occurrences, flags = _digest(index, obs)
        trunc, expiry_visible = flags
        occ_truncated = occ_truncated or trunc
        expiry_seen[index] = expiry_visible
        all_occurrences.extend(occurrences)

    signals: list[Signal] = []

    # Per-occurrence signals (deduplicated by their natural key).
    seen_url: set[tuple] = set()
    seen_entropy: set[str] = set()
    seen_expiry: set[tuple] = set()
    for occ in all_occurrences:
        if occ.location in _URL_LOCATIONS:
            key = (occ.category, occ.location, occ.name, occ.fingerprint, occ.endpoint)
            if key not in seen_url:
                seen_url.add(key)
                signals.append(_url_exposure_signal(occ))
        if occ.category in _ENTROPY_CATEGORIES and occ.fingerprint not in seen_entropy:
            entropy = _entropy_signal(occ)
            if entropy is not None:
                seen_entropy.add(occ.fingerprint)
                signals.append(entropy)
        if occ.category in _EXPIRY_CATEGORIES and not expiry_seen.get(occ.index, False):
            ekey = (occ.index, occ.category, occ.location, occ.name)
            if ekey not in seen_expiry:
                seen_expiry.add(ekey)
                signals.append(_no_expiry_signal(occ))

    # Reuse across distinct requests (grouped by value fingerprint).
    by_fingerprint: dict[str, list[_Occurrence]] = {}
    for occ in all_occurrences:
        by_fingerprint.setdefault(occ.fingerprint, []).append(occ)
    for fingerprint in sorted(by_fingerprint):
        group = by_fingerprint[fingerprint]
        if len({o.request_key for o in group}) >= 2:
            signals.append(_reuse_signal(group))

    if dropped:
        signals.append(Signal(
            analyzer=ANALYZER, kind="auth_tokens.input-truncated",
            title="Some observations were not analysed",
            severity="info", confidence=1.0,
            evidence=f"{dropped} observation(s) beyond the first {MAX_OBSERVATIONS} were ignored",
            location="input", detail={"analysed": MAX_OBSERVATIONS, "ignored": dropped}))
    elif occ_truncated:
        signals.append(Signal(
            analyzer=ANALYZER, kind="auth_tokens.input-truncated",
            title="Some token occurrences were not analysed",
            severity="info", confidence=1.0,
            evidence=f"the per-observation occurrence cap of {MAX_OCCURRENCES} was reached",
            location="input", detail={"occurrence_cap": MAX_OCCURRENCES}))

    # Stable pre-sort so the result never depends on observation / dict order.
    signals.sort(key=lambda s: (s.kind, s.location, s.evidence,
                                repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals[:MAX_SIGNALS])
