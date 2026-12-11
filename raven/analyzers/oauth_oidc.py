"""Passive review of captured OAuth 2.0 / OpenID Connect traffic and metadata.

Purpose
-------
Read artefacts a researcher has already captured from their own authorised test
accounts (authorization request URLs, redirect callbacks, token endpoint
requests and responses, discovery documents) and point at the parts of the flow
that deserve a manual look: implicit or hybrid response types, weak or missing
``state``, missing or ``plain`` PKCE, missing ``nonce``, unusual ``redirect_uri``
shapes, tokens that travel in URLs, cache headers on token responses and
weak options advertised in discovery metadata.

Limits
------
* **Offline and pure.** Nothing here opens a socket, resolves DNS, reads the
  filesystem or spawns a process. No request is built or sent; the module only
  describes what it was given.
* **Signals are review candidates, never verdicts.** Every title ends with
  "candidate for manual review". A passive observation cannot show how the
  authorization server validates a parameter, so nothing is asserted about
  exploitability.
* **Client type is a guess.** Whether a client is public or confidential cannot
  be read from one request. Custom-scheme or loopback redirects, browser-side
  response modes and a token request without client authentication are treated
  as hints; pass ``public_client=True/False`` when it is known.
* **Registrable domain is a heuristic.** A short built-in list of multi-label
  suffixes is used. It is not the Public Suffix List.
* **Entropy is an estimate.** ``state`` is judged by length and a Shannon
  estimate of that single value. It cannot prove a value is unpredictable.
* **id_token inspection is optional.** Claims are decoded with
  ``raven.analyzers.jwt_inspect.decode_jwt`` when that module imports; without
  it the token is only reported as present. Signatures are never verified.
* **Secrets are redacted.** Tokens, authorization codes, client secrets, PKCE
  values, ``state`` and ``nonce`` never appear in evidence, detail, ``repr()``
  or ``to_dict()`` output; they pass through :func:`raven.analyzers.base.redact`.
* Input is bounded: 64 KiB per URL, 200 parameters per URL or body, 200 items
  per :func:`flow_summary` call, :data:`MAX_INPUT_CHARS` per JSON text.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Mapping, Optional
from urllib.parse import unquote_plus, urlsplit

from raven.analyzers.base import (
    MAX_INPUT_CHARS,
    SEVERITIES,
    Signal,
    bound,
    clip,
    redact,
    sort_signals,
)

# Optional sibling analyzer. Any import problem only disables id_token decoding.
try:
    from raven.analyzers.jwt_inspect import decode_jwt as _decode_jwt
except Exception:  # pragma: no cover - exercised by patching _decode_jwt in tests
    _decode_jwt = None

__all__ = [
    "ANALYZER",
    "FLOW_LABELS",
    "OAuthParseError",
    "AuthRequest",
    "Callback",
    "parse_authorization_request",
    "analyze_authorization_request",
    "parse_callback",
    "analyze_callback",
    "analyze_token_response",
    "analyze_discovery",
    "flow_summary",
]

ANALYZER = "oauth_oidc"

MAX_URL_CHARS = 65_536
MAX_PARAMS = 200
MAX_NAME_CHARS = 200
MAX_SCOPES = 100
MAX_LIST_ITEMS = 200
MAX_FLOW_ITEMS = 200
MAX_METADATA_KEYS = 300

MIN_STATE_CHARS = 12
# Per-character Shannon estimate below which a state value is called repetitive.
MIN_STATE_BITS_PER_CHAR = 2.5
LONG_EXPIRES_IN = 24 * 3600
VERY_LONG_EXPIRES_IN = 30 * 24 * 3600
LONG_DEVICE_EXPIRES_IN = 30 * 60

FLOW_LABELS = {
    "authorization_code_pkce": "Authorization code with PKCE",
    "authorization_code": "Authorization code without PKCE",
    "implicit": "Implicit",
    "hybrid": "Hybrid",
    "device_code": "Device authorization",
    "client_credentials": "Client credentials",
    "password": "Resource owner password credentials",
    "refresh_token": "Refresh token",
    "unknown": "Not determined from the supplied artefacts",
}

_SUFFIX = ": candidate for manual review"

_REF_RFC6749 = "https://www.rfc-editor.org/rfc/rfc6749"
_REF_RFC6750 = "https://www.rfc-editor.org/rfc/rfc6750"
_REF_PKCE = "https://www.rfc-editor.org/rfc/rfc7636"
_REF_BCP = "https://www.rfc-editor.org/rfc/rfc9700"
_REF_ISS = "https://www.rfc-editor.org/rfc/rfc9207"
_REF_META = "https://www.rfc-editor.org/rfc/rfc8414"
_REF_NATIVE = "https://www.rfc-editor.org/rfc/rfc8252"
_REF_DEVICE = "https://www.rfc-editor.org/rfc/rfc8628"
_REF_JAR = "https://www.rfc-editor.org/rfc/rfc9101"
_REF_DCR = "https://www.rfc-editor.org/rfc/rfc7591"
_REF_REVOKE = "https://www.rfc-editor.org/rfc/rfc7009"
_REF_INTROSPECT = "https://www.rfc-editor.org/rfc/rfc7662"
_REF_OIDC = "https://openid.net/specs/openid-connect-core-1_0.html"
_REF_OIDC_DISCOVERY = "https://openid.net/specs/openid-connect-discovery-1_0.html"

_PAR_PREFIX = "urn:ietf:params:oauth:request_uri:"
_OOB_REDIRECTS = ("urn:ietf:wg:oauth:2.0:oob", "urn:ietf:wg:oauth:2.0:oob:auto")

# Parameter names whose values are always masked.
_SECRET_NAMES = frozenset({
    "code", "state", "nonce", "sid", "key", "sig", "otp", "pin", "request",
    "code_challenge", "login_hint", "username", "ticket", "assertion", "jwt",
})
_SECRET_NAME_HINTS = (
    "token", "secret", "password", "passwd", "assertion", "verifier",
    "credential", "signature", "session", "api_key", "apikey", "_code",
)
_TOKENISH = re.compile(r"[A-Za-z0-9._~+/=-]{24,4096}\Z")

_STATIC_STATES = frozenset({
    "state", "test", "none", "null", "undefined", "xyz", "abc", "foo", "bar",
    "random", "csrf", "default", "true", "false", "login",
})

_ADMIN_SCOPE = re.compile(
    r"(?:^|[.:/_-])(?:admin|administrator|root|superuser|sudo|owner|manage|delete|all"
    r"|full[_-]?access|write[_-]?all)(?:$|[.:/_-])|\*",
    re.IGNORECASE,
)

_NESTED_REDIRECT_PARAMS = frozenset({
    "next", "url", "redirect", "redirect_to", "redirect_url", "redirecturl",
    "return", "return_to", "returnto", "returnurl", "return_url", "continue",
    "dest", "destination", "target", "goto", "rurl", "forward", "r", "u",
})
_ENCODED_DELIMITERS = ("%2f", "%5c", "%40", "%23", "%3f", "%25", "%0d", "%0a", "%00", "%09")

# Heuristic stand-in for the Public Suffix List (see module limits).
_MULTI_LABEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "ne.jp", "or.jp", "co.kr", "co.in", "co.il", "org.il",
    "ac.il", "co.za", "com.br", "com.cn", "com.mx", "com.tr", "com.sg", "com.hk",
    "com.tw", "com.ar", "com.co", "com.ua", "com.pl", "co.id", "co.th",
    "github.io", "gitlab.io", "herokuapp.com", "azurewebsites.net", "cloudfront.net",
    "appspot.com", "web.app", "firebaseapp.com", "netlify.app", "vercel.app",
    "pages.dev", "workers.dev", "ngrok.io", "ngrok-free.app", "onrender.com",
})

_URL_ENDPOINT_KEYS = ("issuer", "jwks_uri")
_TOKEN_NAMES = ("access_token", "id_token", "refresh_token")
_DISCOVERY_KEYS = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")
_TOKEN_RESPONSE_KEYS = _TOKEN_NAMES + ("token_type", "error")
_GRANT_FLOWS = (
    ("urn:ietf:params:oauth:grant-type:device_code", "device_code"),
    ("client_credentials", "client_credentials"),
    ("password", "password"),
)
_KIND_ALIASES = {
    "authorization_request": "authorization_request",
    "authorize": "authorization_request",
    "auth_request": "authorization_request",
    "callback": "callback",
    "redirect": "callback",
    "token_request": "token_request",
    "token_response": "token_response",
    "discovery": "discovery",
    "metadata": "discovery",
    "device_authorization": "device_authorization",
}
_STAGES = (
    "discovery", "authorization_request", "callback", "device_authorization",
    "token_request", "token_response", "flow",
)


class OAuthParseError(ValueError):
    """Raised by the ``parse_*`` functions when the input is not usable text."""


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _sig(kind: str, title: str, severity: str, confidence: float, *, evidence: str = "",
         location: str = "", detail: Optional[dict] = None, references: tuple = ()) -> Signal:
    return Signal(
        analyzer=ANALYZER,
        kind="oauth." + kind,
        title=title + _SUFFIX,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        location=location,
        detail=detail or {},
        references=references or (_REF_BCP,),
    )


def _text(value: Any, what: str, limit: int = MAX_URL_CHARS) -> tuple[str, bool]:
    """Bounded text and a truncation flag, or ``OAuthParseError``."""
    if isinstance(value, (bytes, bytearray)):
        value = bound(value, limit + 1)
    if not isinstance(value, str):
        raise OAuthParseError(f"{what} must be text, got {type(value).__name__}")
    text = value[:limit].strip()
    if not text:
        raise OAuthParseError(f"{what} is empty")
    return text, len(value) > limit


def _pairs(text: str) -> tuple[list, bool]:
    """Decode ``a=b&c=d`` into ordered (name, value) pairs, capped at MAX_PARAMS."""
    chunks = text.split("&", MAX_PARAMS)
    truncated = len(chunks) > MAX_PARAMS
    out = []
    for chunk in chunks[:MAX_PARAMS]:
        if not chunk:
            continue
        name, _, value = chunk.partition("=")
        name = unquote_plus(name[:MAX_NAME_CHARS * 3])[:MAX_NAME_CHARS]
        if name:
            out.append((name, unquote_plus(value)))
    return out, truncated


def _first_values(pairs: list) -> tuple[dict, tuple]:
    """First value per name plus the sorted names that occur more than once."""
    values: dict = {}
    repeated = set()
    for name, value in pairs:
        if name in values:
            repeated.add(name)
        else:
            values[name] = value
    return values, tuple(sorted(repeated))


def _split_url(url: str):
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _host(parts) -> str:
    if parts is None:
        return ""
    try:
        return (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _registrable(host: str) -> str:
    """Heuristic registrable domain of ``host`` (see module limits)."""
    host = host.lower().strip(".")
    if not host or _is_ip(host):
        return host
    labels = [label for label in host.split(".") if label]
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _endpoint(url: str) -> str:
    """``scheme://host[:port]/path`` of a URL, without userinfo, query or fragment."""
    head = url.split("#", 1)[0].split("?", 1)[0]
    parts = _split_url(head)
    if parts is None or not parts.scheme:
        return clip(head if "=" not in head else "", 200)
    netloc = parts.netloc.rpartition("@")[2]
    return clip(f"{parts.scheme.lower()}://{netloc.lower()}{parts.path}", 200)


def _is_secret_name(name: str) -> bool:
    lowered = name.lower()
    if lowered == "code_challenge_method":
        return False
    return lowered in _SECRET_NAMES or any(hint in lowered for hint in _SECRET_NAME_HINTS)


def _looks_secret_value(text: str) -> bool:
    if text.startswith("eyJ") and text.count(".") >= 2:
        return True
    return bool(_TOKENISH.match(text[:4097]))


def _safe_value(name: str, value: Any, limit: int = 120, depth: int = 0) -> str:
    """Display form of a parameter value: masked when the name or shape is secret-like."""
    text = value if isinstance(value, str) else str(value)
    if _is_secret_name(name) or _looks_secret_value(text[:4097]):
        return redact(text)
    if "://" in text[:32]:
        # Nested URLs are unpacked a bounded number of times, then masked.
        return _safe_url(text, limit, depth + 1) if depth < 2 else redact(text)
    return clip(text[:4096], limit)


def _safe_pairs(text: str, depth: int) -> str:
    out = []
    for chunk in text.split("&", 30)[:30]:
        name, eq, value = chunk.partition("=")
        name = name[:60]
        if eq:
            shown = _safe_value(unquote_plus(name), unquote_plus(value[:4096]), 80, depth)
            out.append(f"{name}={shown}")
        else:
            out.append(clip(name, 60))
    return "&".join(out)


def _safe_url(url: Any, limit: int = 200, depth: int = 0) -> str:
    """A URL for evidence: userinfo password and secret-like query values masked."""
    text = (url if isinstance(url, str) else str(url))[:4096]
    head, hash_sep, fragment = text.partition("#")
    base, query_sep, query = head.partition("?")
    scheme, scheme_sep, rest = base.partition("://")
    if scheme_sep:
        authority, slash, path = rest.partition("/")
        userinfo, at, hostpart = authority.rpartition("@")
        if at:
            user, colon, _password = userinfo.partition(":")
            user = redact(user) if _looks_secret_value(user) else user[:40]
            authority = user + (":***" if colon else "") + "@" + hostpart
        base = scheme + scheme_sep + authority + slash + path
    out = base
    if query_sep:
        out += "?" + _safe_pairs(query, depth)
    if hash_sep:
        out += "#" + (_safe_pairs(fragment, depth) if "=" in fragment else fragment[:60])
    return clip(out, limit)


def _shannon_bits(value: str) -> float:
    sample = value[:1024]
    if not sample:
        return 0.0
    total = len(sample)
    counts = Counter(sample)
    per_char = -sum((n / total) * math.log2(n / total) for n in counts.values())
    return per_char * total


def _s(value: Any, limit: int = 2048) -> str:
    return value[:limit] if isinstance(value, str) else ""


def _str_list(value: Any) -> list:
    """Metadata list values as bounded strings; a bare string counts as one entry."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return []
    return [item[:200] for item in value[:MAX_LIST_ITEMS] if isinstance(item, str)]


def _load_object(value: Any) -> tuple[Optional[dict], str]:
    """A JSON object from a mapping or JSON text, or ``(None, reason)``."""
    if isinstance(value, Mapping):
        return dict(value), ""
    if not isinstance(value, (str, bytes, bytearray)):
        return None, f"unsupported input type {type(value).__name__}"
    text = bound(value, MAX_INPUT_CHARS).strip()
    if not text:
        return None, "empty input"
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        return None, "not valid JSON"
    if not isinstance(obj, dict):
        return None, "JSON value is not an object"
    return obj, ""


def _header_map(headers: Any) -> Optional[dict]:
    """Lower-cased header names to joined values; ``None`` when nothing was supplied."""
    if headers is None:
        return None
    if isinstance(headers, (str, bytes, bytearray)):
        items = []
        for line in bound(headers, 65_536).splitlines()[:MAX_LIST_ITEMS]:
            name, sep, value = line.partition(":")
            if sep:
                items.append((name, value))
    elif isinstance(headers, Mapping):
        items = list(headers.items())[:MAX_LIST_ITEMS]
    else:
        try:
            items = [pair for pair in list(headers)[:MAX_LIST_ITEMS]
                     if isinstance(pair, (tuple, list)) and len(pair) == 2]
        except TypeError:
            return {}
    out: dict = {}
    for name, value in items:
        key = str(name)[:200].strip().lower()
        if not key:
            continue
        text = str(value)[:4096].strip()
        out[key] = f"{out[key]}, {text}" if key in out else text
    return out


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        number = float(value) if abs(value) < 1e300 else math.inf
    elif isinstance(value, str) and re.fullmatch(r"\d{1,18}", value.strip()):
        number = float(value.strip())
    else:
        return None
    return number if math.isfinite(number) else None


# ---------------------------------------------------------------------------
# authorization request
# ---------------------------------------------------------------------------

_AUTH_FIELDS = (
    "response_type", "client_id", "redirect_uri", "scope", "state", "nonce",
    "code_challenge", "code_challenge_method", "prompt", "response_mode",
    "request", "request_uri",
)


@dataclass(frozen=True)
class AuthRequest:
    """One parsed authorization request. ``None`` means the parameter was absent.

    Secret-like fields are excluded from ``repr()`` and masked by ``to_dict()``.
    """

    endpoint: str = ""
    response_type: str = ""
    response_types: tuple = ()
    client_id: str = ""
    redirect_uri: Optional[str] = field(default=None, repr=False)
    scope: list = field(default_factory=list)
    state: Optional[str] = field(default=None, repr=False)
    nonce: Optional[str] = field(default=None, repr=False)
    code_challenge: Optional[str] = field(default=None, repr=False)
    code_challenge_method: Optional[str] = None
    prompt: Optional[str] = None
    response_mode: Optional[str] = None
    has_request: bool = False
    has_request_uri: bool = False
    request: str = field(default="", repr=False)
    request_uri: str = field(default="", repr=False)
    extra: dict = field(default_factory=dict, repr=False)
    duplicates: tuple = ()
    truncated: bool = False

    def to_dict(self) -> dict:
        def masked(value: Optional[str]) -> Optional[str]:
            return None if value is None else redact(value)

        return {
            "endpoint": self.endpoint,
            "response_type": clip(self.response_type, 120),
            "response_types": [clip(t, 60) for t in self.response_types],
            "client_id": clip(self.client_id, 120),
            "redirect_uri": None if self.redirect_uri is None else _safe_url(self.redirect_uri),
            "scope": [clip(s, 120) for s in self.scope],
            "state": masked(self.state),
            "nonce": masked(self.nonce),
            "code_challenge": masked(self.code_challenge),
            "code_challenge_method": self.code_challenge_method,
            "prompt": self.prompt,
            "response_mode": self.response_mode,
            "has_request": self.has_request,
            "has_request_uri": self.has_request_uri,
            "request_uri": _safe_request_uri(self.request_uri),
            "extra": {clip(k, 80): _safe_value(k, v) for k, v in sorted(self.extra.items())},
            "duplicates": list(self.duplicates),
            "truncated": self.truncated,
        }


def _safe_request_uri(value: str) -> str:
    if not value:
        return ""
    if value.lower().startswith(_PAR_PREFIX):
        # The PAR reference is a one-time handle; keep only the URN prefix.
        return _PAR_PREFIX + redact(value[len(_PAR_PREFIX):])
    return _safe_url(value)


def _query_of(text: str) -> tuple[str, str]:
    """Split text into (endpoint, parameter string). Bare ``a=b&c=d`` has no endpoint."""
    head = text.split("#", 1)[0]
    if "?" in head:
        base, _, query = head.partition("?")
        return _endpoint(base), query
    if "://" in head[:64] or head.startswith("/"):
        return _endpoint(head), ""
    return "", head


def parse_authorization_request(url: Any) -> AuthRequest:
    """Parse an authorization request URL (or a bare parameter string).

    The first occurrence of a repeated parameter is used and its name is listed
    in ``duplicates``. Raises :class:`OAuthParseError` when ``url`` is not text
    or is empty; any other input yields an ``AuthRequest`` with whatever could
    be read.
    """
    text, truncated = _text(url, "authorization request")
    endpoint, query = _query_of(text)
    pairs, too_many = _pairs(query)
    values, duplicates = _first_values(pairs)

    def opt(name: str) -> Optional[str]:
        return values.get(name)

    response_type = " ".join(values.get("response_type", "").split())
    lowered_types = tuple(part.lower() for part in response_type.split()[:10])
    method = opt("code_challenge_method")
    return AuthRequest(
        endpoint=endpoint,
        response_type=response_type[:200],
        response_types=lowered_types,
        client_id=values.get("client_id", "")[:512],
        redirect_uri=opt("redirect_uri"),
        scope=[part[:200] for part in values.get("scope", "").split()[:MAX_SCOPES]],
        state=opt("state"),
        nonce=opt("nonce"),
        code_challenge=opt("code_challenge"),
        code_challenge_method=None if method is None else clip(method, 40),
        prompt=None if opt("prompt") is None else clip(opt("prompt"), 80),
        response_mode=None if opt("response_mode") is None else clip(opt("response_mode"), 40),
        has_request="request" in values,
        has_request_uri="request_uri" in values,
        request=values.get("request", ""),
        request_uri=values.get("request_uri", ""),
        extra={k: v for k, v in values.items() if k not in _AUTH_FIELDS},
        duplicates=duplicates,
        truncated=truncated or too_many,
    )


def _public_hints(req: AuthRequest) -> list:
    """Reasons the request looks like it comes from a public (browser/native) client."""
    hints = []
    uri = req.redirect_uri or ""
    parts = _split_url(uri)
    scheme = parts.scheme.lower() if parts is not None else ""
    if uri.lower() in _OOB_REDIRECTS:
        hints.append("out-of-band redirect")
    elif scheme and scheme not in ("http", "https"):
        hints.append("custom-scheme redirect")
    elif scheme == "http" and _is_loopback(_host(parts)):
        hints.append("loopback redirect")
    if (req.response_mode or "").lower() in ("fragment", "web_message"):
        hints.append("browser-side response_mode")
    if set(req.response_types) & {"token", "id_token"}:
        hints.append("tokens requested in the front channel")
    return hints


def _state_signals(req: AuthRequest, has_pkce: bool) -> list:
    if req.state is None or req.state == "":
        return [_sig(
            "authz.state-missing", "state parameter is missing or empty",
            "low" if has_pkce else "medium", 0.8, location="state",
            detail={"pkce_present": has_pkce,
                    "note": "PKCE or nonce can also bind the response to the browser session"},
            references=(_REF_RFC6749, _REF_BCP),
        )]
    state = req.state
    reasons = []
    bits = _shannon_bits(state)
    if state.lower() in _STATIC_STATES:
        reasons.append("well-known static value")
    if state.isdigit():
        reasons.append("digits only (counter or timestamp shape)")
    if len(set(state)) <= 3:
        reasons.append("three or fewer distinct characters")
    if bits / min(len(state), 1024) < MIN_STATE_BITS_PER_CHAR:
        reasons.append("repetitive characters (low Shannon estimate)")
    detail = {"length": len(state), "estimated_bits": round(bits, 1), "reasons": reasons}
    if len(state) < MIN_STATE_CHARS:
        return [_sig(
            "authz.state-short", f"state is short ({len(state)} characters)", "low", 0.6,
            evidence=f"state={redact(state)}", location="state", detail=detail,
            references=(_REF_RFC6749, _REF_BCP),
        )]
    if reasons:
        return [_sig(
            "authz.state-low-entropy", "state looks predictable or low in entropy", "low", 0.5,
            evidence=f"state={redact(state)}", location="state", detail=detail,
            references=(_REF_RFC6749, _REF_BCP),
        )]
    return []


def _pkce_signals(req: AuthRequest, public_client: Optional[bool], hints: list) -> list:
    out = []
    types = set(req.response_types)
    challenge = req.code_challenge
    method = (req.code_challenge_method or "").strip()
    if not challenge:
        if "code" in types:
            if public_client is True or (public_client is None and hints):
                severity, confidence = "medium", 0.6
            elif public_client is False:
                severity, confidence = "info", 0.4
            else:
                severity, confidence = "low", 0.4
            out.append(_sig(
                "authz.pkce-missing", "code flow without a PKCE code_challenge", severity,
                confidence, location="code_challenge",
                detail={"public_client": public_client, "public_client_hints": hints,
                        "note": "client type cannot be confirmed from one request"},
                references=(_REF_PKCE, _REF_BCP),
            ))
        return out
    if method.lower() == "plain" or not method:
        title = ("code_challenge_method is plain" if method
                 else "code_challenge sent without a method (defaults to plain)")
        out.append(_sig(
            "authz.pkce-plain", title, "medium" if method else "low", 0.8 if method else 0.6,
            evidence=f"code_challenge_method={clip(method, 20) or '(absent)'}",
            location="code_challenge_method",
            detail={"note": "with plain the challenge equals the verifier"},
            references=(_REF_PKCE, _REF_BCP),
        ))
    elif method != "S256":
        out.append(_sig(
            "authz.pkce-unknown-method", "code_challenge_method is not S256 or plain", "info",
            0.6, evidence=f"code_challenge_method={clip(method, 20)}",
            location="code_challenge_method", references=(_REF_PKCE,),
        ))
    elif not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge[:64]):
        out.append(_sig(
            "authz.pkce-challenge-shape",
            "code_challenge does not have the shape of an S256 digest", "info", 0.6,
            evidence=f"code_challenge length={len(challenge)}", location="code_challenge",
            references=(_REF_PKCE,),
        ))
    return out


def _known_redirect_index(known_redirects: Any) -> dict:
    if isinstance(known_redirects, (str, bytes, bytearray)):
        known_redirects = [known_redirects]
    exact, hosts, wildcards, sites, schemes = set(), set(), set(), set(), set()
    try:
        entries = list(known_redirects)[:MAX_LIST_ITEMS]
    except TypeError:
        entries = []
    for entry in entries:
        if isinstance(entry, (bytes, bytearray)):
            entry = bound(entry, 4096)
        if not isinstance(entry, str) or not entry.strip():
            continue
        entry = entry.strip()[:4096]
        if "://" in entry:
            exact.add(entry)
            parts = _split_url(entry)
            host = _host(parts)
            if parts is not None and parts.scheme:
                schemes.add(parts.scheme.lower())
        elif entry.startswith("*."):
            host = entry[2:].lower().strip(".")
            wildcards.add(host)
        else:
            host = entry.lower().strip(".")
        if host:
            hosts.add(host)
            sites.add(_registrable(host))
    return {"exact": exact, "hosts": hosts, "wildcards": wildcards, "sites": sites,
            "schemes": schemes}


def _redirect_expectation_signals(uri: str, known_redirects: Any) -> list:
    known = _known_redirect_index(known_redirects)
    if uri in known["exact"] or not (known["exact"] or known["hosts"]):
        return []
    parts = _split_url(uri)
    host = _host(parts)
    scheme = parts.scheme.lower() if parts is not None else ""
    shown = _safe_url(uri)
    detail = {"redirect_host": clip(host, 120), "known_hosts": sorted(known["hosts"])[:20]}
    refs = (_REF_RFC6749, _REF_BCP)
    if not host:
        if scheme and scheme in known["schemes"]:
            return []
        return [_sig(
            "authz.redirect-unlisted", "redirect_uri is not in the list of known redirects",
            "low", 0.5, evidence=shown, location="redirect_uri", detail=detail, references=refs,
        )]
    site = _registrable(host)
    if site not in known["sites"]:
        detail["redirect_site"] = clip(site, 120)
        detail["known_sites"] = sorted(known["sites"])[:20]
        return [_sig(
            "authz.redirect-domain-mismatch",
            "redirect_uri is on a different registrable domain than expected", "medium", 0.7,
            evidence=shown, location="redirect_uri", detail=detail, references=refs,
        )]
    listed = host in known["hosts"] or any(host.endswith("." + w) for w in known["wildcards"])
    if not listed:
        return [_sig(
            "authz.redirect-host-unlisted",
            "redirect_uri host is an unlisted subdomain of an expected domain", "low", 0.5,
            evidence=shown, location="redirect_uri", detail=detail, references=refs,
        )]
    if known["exact"]:
        return [_sig(
            "authz.redirect-path-unlisted",
            "redirect_uri host is expected but the exact URL is not in the known list",
            "info", 0.5, evidence=shown, location="redirect_uri", detail=detail, references=refs,
        )]
    return []


def _redirect_shape_signals(uri: str) -> list:
    """Shapes that make exact redirect matching worth checking by hand."""
    shapes = []
    lowered = uri.lower()
    parts = _split_url(uri)
    netloc = parts.netloc if parts is not None else ""
    path = parts.path if parts is not None else ""
    host = _host(parts)
    if parts is None:
        shapes.append(("unparseable", "low", 0.5, "the URL could not be split"))
    if any(ord(c) < 33 or ord(c) == 127 for c in uri[:4096]):
        shapes.append(("control-characters", "low", 0.6, "whitespace or control characters"))
    if "\\" in uri:
        shapes.append(("backslash", "medium", 0.6,
                       "browsers read a backslash as a path separator"))
    if "@" in netloc:
        shapes.append(("userinfo", "medium", 0.7,
                       "userinfo before the host can hide the real host"))
    if "*" in netloc or "*" in path:
        shapes.append(("wildcard", "medium", 0.6, "wildcard character in host or path"))
    segments = path.split("/")
    if (".." in segments or "." in segments or "%2e%2e" in lowered or "..;" in lowered
            or "%2e." in lowered or ".%2e" in lowered):
        shapes.append(("path-traversal", "medium", 0.6, "dot segments in the path"))
    before_query = lowered.split("?", 1)[0]
    if any(token in before_query for token in _ENCODED_DELIMITERS):
        shapes.append(("encoded-delimiter", "low", 0.5,
                       "percent-encoded delimiter survives one decoding pass"))
    if "#" in uri:
        shapes.append(("fragment", "low", 0.7, "RFC 6749 forbids a fragment in redirect_uri"))
    if parts is not None and parts.query:
        shapes.append(("extra-query", "info", 0.6, "query component on the redirect_uri"))
        names = {name.lower() for name, _ in _pairs(parts.query[:4096])[0]}
        nested = sorted(names & _NESTED_REDIRECT_PARAMS)
        if nested:
            shapes.append(("nested-redirect-parameter", "low", 0.6,
                           "redirect-style parameter: " + ", ".join(nested)[:120]))
    if host and _is_ip(host) and not _is_loopback(host):
        shapes.append(("ip-literal-host", "info", 0.6, "IP literal as redirect host"))
    shown = _safe_url(uri)
    return [
        _sig(f"authz.redirect-shape.{shape}", f"redirect_uri shape: {note}", severity,
             confidence, evidence=shown, location="redirect_uri", detail={"shape": shape},
             references=(_REF_RFC6749, _REF_BCP))
        for shape, severity, confidence, note in shapes
    ]


def _redirect_signals(req: AuthRequest, known_redirects: Any) -> list:
    uri = req.redirect_uri
    if not uri:
        return [_sig(
            "authz.redirect-missing", "redirect_uri is not sent in the request", "info", 0.6,
            location="redirect_uri",
            detail={"note": "the server falls back to a registered default"},
            references=(_REF_RFC6749,),
        )]
    out = []
    uri = uri[:MAX_URL_CHARS]
    parts = _split_url(uri)
    scheme = parts.scheme.lower() if parts is not None else ""
    host = _host(parts)
    shown = _safe_url(uri)
    if scheme == "http":
        if _is_loopback(host):
            out.append(_sig(
                "authz.redirect-loopback", "loopback http redirect_uri (native client pattern)",
                "info", 0.8, evidence=shown, location="redirect_uri", references=(_REF_NATIVE,),
            ))
        else:
            out.append(_sig(
                "authz.redirect-http", "redirect_uri uses plain http", "medium", 0.9,
                evidence=shown, location="redirect_uri", references=(_REF_RFC6749, _REF_BCP),
            ))
    elif scheme and scheme != "https" and uri.lower() not in _OOB_REDIRECTS:
        out.append(_sig(
            "authz.redirect-custom-scheme", "redirect_uri uses a custom URI scheme", "info", 0.8,
            evidence=shown, location="redirect_uri",
            detail={"scheme": clip(scheme, 60),
                    "note": "another app can register the same scheme"},
            references=(_REF_NATIVE,),
        ))
    out.extend(_redirect_shape_signals(uri))
    if known_redirects is not None:
        out.extend(_redirect_expectation_signals(uri, known_redirects))
    return out


def _request_object_signals(req: AuthRequest) -> list:
    out = []
    if req.has_request_uri:
        is_par = req.request_uri.lower().startswith(_PAR_PREFIX)
        if is_par:
            out.append(_sig(
                "authz.request-uri-par", "request_uri is a pushed authorization request handle",
                "info", 0.8, evidence=_safe_request_uri(req.request_uri),
                location="request_uri", references=(_REF_JAR,),
            ))
        else:
            out.append(_sig(
                "authz.request-uri", "request_uri is present (server-side fetch)", "low", 0.6,
                evidence=_safe_request_uri(req.request_uri), location="request_uri",
                detail={"note": "check which hosts the server is willing to fetch from"},
                references=(_REF_JAR, _REF_OIDC),
            ))
    if req.has_request:
        alg = None
        if _decode_jwt is not None and req.request:
            try:
                alg = _decode_jwt(req.request).alg
            except Exception:  # sibling parser: any failure means "not decodable"
                alg = None
        unsigned = isinstance(alg, str) and alg.lower() == "none"
        out.append(_sig(
            "authz.request-object",
            "request object is present" + (" and declares alg none" if unsigned else ""),
            "low" if unsigned else "info", 0.7, evidence=f"request={redact(req.request)}",
            location="request", detail={"alg": clip(alg, 20) if isinstance(alg, str) else None},
            references=(_REF_JAR,),
        ))
    return out


def analyze_authorization_request(req: Any, *, known_redirects: Any = None,
                                  public_client: Optional[bool] = None) -> list:
    """Review candidates for one authorization request.

    ``req`` is an :class:`AuthRequest` or text accepted by
    :func:`parse_authorization_request`. ``known_redirects`` is an optional
    iterable of expected redirect URLs, hosts or ``*.host`` patterns.
    ``public_client`` overrides the client-type guess when it is known.
    """
    if not isinstance(req, AuthRequest):
        req = parse_authorization_request(req)
    out = []
    types = set(req.response_types)
    hints = _public_hints(req)
    wants_code = "code" in types
    front_tokens = sorted(types & {"token", "id_token"})
    type_evidence = f"response_type={clip(req.response_type, 80)}"

    if not req.response_types:
        out.append(_sig(
            "authz.response-type-missing", "response_type is missing", "info", 0.7,
            location="response_type", references=(_REF_RFC6749,),
        ))
    elif wants_code and front_tokens:
        out.append(_sig(
            "authz.hybrid-flow", "hybrid flow returns tokens in the URL fragment",
            "medium" if "token" in types else "low", 0.8, evidence=type_evidence,
            location="response_type", detail={"front_channel": front_tokens},
            references=(_REF_OIDC, _REF_BCP),
        ))
    elif "token" in types:
        out.append(_sig(
            "authz.implicit-flow", "implicit flow returns an access token in the URL fragment",
            "medium", 0.9, evidence=type_evidence, location="response_type",
            detail={"front_channel": front_tokens}, references=(_REF_RFC6749, _REF_BCP),
        ))
    elif "id_token" in types:
        out.append(_sig(
            "authz.implicit-id-token", "implicit flow returns an id_token in the URL fragment",
            "low", 0.8, evidence=type_evidence, location="response_type",
            references=(_REF_OIDC, _REF_BCP),
        ))

    out.extend(_state_signals(req, bool(req.code_challenge)))
    out.extend(_pkce_signals(req, public_client, hints))

    if not req.nonce:
        if "id_token" in types:
            out.append(_sig(
                "authz.nonce-missing", "id_token requested in the front channel without a nonce",
                "medium", 0.8, evidence=type_evidence, location="nonce",
                references=(_REF_OIDC,),
            ))
        elif wants_code and "openid" in {s.lower() for s in req.scope}:
            out.append(_sig(
                "authz.nonce-missing-code-flow", "openid code flow without a nonce", "info", 0.4,
                location="nonce", detail={"note": "nonce is optional for the code flow"},
                references=(_REF_OIDC,),
            ))

    out.extend(_redirect_signals(req, known_redirects))

    lowered_scopes = [s.lower() for s in req.scope]
    if "offline_access" in lowered_scopes:
        out.append(_sig(
            "authz.scope-offline-access", "offline_access scope requests a refresh token",
            "info", 0.9, evidence="scope=offline_access", location="scope",
            references=(_REF_OIDC,),
        ))
    broad = sorted({s for s in req.scope if _ADMIN_SCOPE.search(s)})
    if broad:
        out.append(_sig(
            "authz.scope-broad", "broad or admin-like scope requested", "low", 0.5,
            evidence="scope=" + " ".join(clip(s, 60) for s in broad[:8]), location="scope",
            detail={"scopes": [clip(s, 120) for s in broad[:20]]}, references=(_REF_RFC6749,),
        ))

    mode = (req.response_mode or "").lower()
    if mode == "query" and front_tokens:
        out.append(_sig(
            "authz.response-mode-query-tokens",
            "response_mode=query requested for a token-returning response_type", "medium", 0.8,
            evidence=f"{type_evidence} response_mode=query", location="response_mode",
            detail={"note": "tokens in the query reach server logs and Referer headers"},
            references=(_REF_OIDC, _REF_BCP),
        ))
    elif mode == "web_message":
        out.append(_sig(
            "authz.response-mode-web-message", "response_mode=web_message (postMessage delivery)",
            "info", 0.7, evidence="response_mode=web_message", location="response_mode",
            detail={"note": "check the target origin used for postMessage"},
        ))

    out.extend(_request_object_signals(req))

    if "none" in {p.lower() for p in (req.prompt or "").split()} and (front_tokens or wants_code):
        out.append(_sig(
            "authz.prompt-none", "prompt=none requests a silent response", "info", 0.7,
            evidence="prompt=none", location="prompt", references=(_REF_OIDC,),
        ))
    if "client_secret" in req.extra:
        out.append(_sig(
            "authz.client-secret-in-url", "client_secret observed in the authorization request",
            "medium", 0.9, evidence=f"client_secret={redact(req.extra['client_secret'])}",
            location="client_secret", references=(_REF_RFC6749,),
        ))
    for name in sorted(set(req.duplicates) & set(_AUTH_FIELDS))[:10]:
        out.append(_sig(
            "authz.duplicate-parameter", f"parameter {name} is sent more than once", "low", 0.7,
            location=name, detail={"note": "servers differ on which occurrence they honour"},
            references=(_REF_RFC6749,),
        ))
    if req.truncated:
        out.append(_sig(
            "authz.input-truncated", "request exceeded the analysis size cap and was cut",
            "info", 0.9, location="url",
        ))
    return sort_signals(out)


# ---------------------------------------------------------------------------
# callback
# ---------------------------------------------------------------------------

_CALLBACK_FIELDS = (
    "code", "access_token", "id_token", "refresh_token", "state", "error",
    "error_description", "error_uri", "iss", "token_type", "expires_in",
)


@dataclass(frozen=True)
class Callback:
    """One parsed redirect back to the client.

    ``locations`` maps each parameter name to ``query``, ``fragment`` or
    ``body`` (a bare parameter string, as with ``response_mode=form_post``).
    """

    endpoint: str = ""
    code: Optional[str] = field(default=None, repr=False)
    access_token: Optional[str] = field(default=None, repr=False)
    id_token: Optional[str] = field(default=None, repr=False)
    refresh_token: Optional[str] = field(default=None, repr=False)
    state: Optional[str] = field(default=None, repr=False)
    error: Optional[str] = None
    error_description: Optional[str] = field(default=None, repr=False)
    error_uri: Optional[str] = field(default=None, repr=False)
    iss: Optional[str] = None
    token_type: Optional[str] = None
    expires_in: Optional[str] = None
    locations: dict = field(default_factory=dict)
    extra: dict = field(default_factory=dict, repr=False)
    duplicates: tuple = ()
    truncated: bool = False

    def to_dict(self) -> dict:
        def masked(value: Optional[str]) -> Optional[str]:
            return None if value is None else redact(value)

        def shown(name: str, value: Optional[str]) -> Optional[str]:
            return None if value is None else _safe_value(name, value)

        return {
            "endpoint": self.endpoint,
            "code": masked(self.code),
            "access_token": masked(self.access_token),
            "id_token": masked(self.id_token),
            "refresh_token": masked(self.refresh_token),
            "state": masked(self.state),
            "error": None if self.error is None else clip(self.error, 80),
            "error_description": shown("error_description", self.error_description),
            "error_uri": shown("error_uri", self.error_uri),
            "iss": None if self.iss is None else clip(self.iss, 200),
            "token_type": None if self.token_type is None else clip(self.token_type, 40),
            "expires_in": None if self.expires_in is None else clip(self.expires_in, 20),
            "locations": {clip(k, 80): v for k, v in sorted(self.locations.items())},
            "extra": {clip(k, 80): _safe_value(k, v) for k, v in sorted(self.extra.items())},
            "duplicates": list(self.duplicates),
            "truncated": self.truncated,
        }


def parse_callback(url: Any) -> Callback:
    """Parse a redirect callback URL (query and fragment) or a ``form_post`` body.

    Raises :class:`OAuthParseError` when ``url`` is not text or is empty.
    """
    text, truncated = _text(url, "callback")
    head, _, fragment = text.partition("#")
    sources = []
    if "?" in head:
        base, _, query = head.partition("?")
        endpoint = _endpoint(base)
        sources.append(("query", query))
    elif "://" in head[:64] or head.startswith("/") or not head:
        endpoint = _endpoint(head)
    else:
        endpoint = ""
        sources.append(("body", head))
    if fragment:
        # SPA routers put a path first: "#/callback?code=...".
        sources.append(("fragment", fragment.partition("?")[2] if "?" in fragment else fragment))

    values: dict = {}
    locations: dict = {}
    repeated = set()
    too_many = False
    for where, raw in sources:
        pairs, over = _pairs(raw)
        too_many = too_many or over
        for name, value in pairs:
            if name in values:
                repeated.add(name)
            else:
                values[name] = value
                locations[name] = where

    def opt(name: str) -> Optional[str]:
        return values.get(name)

    return Callback(
        endpoint=endpoint,
        code=opt("code"),
        access_token=opt("access_token"),
        id_token=opt("id_token"),
        refresh_token=opt("refresh_token"),
        state=opt("state"),
        error=opt("error"),
        error_description=opt("error_description"),
        error_uri=opt("error_uri"),
        iss=opt("iss"),
        token_type=opt("token_type"),
        expires_in=opt("expires_in"),
        locations=locations,
        extra={k: v for k, v in values.items() if k not in _CALLBACK_FIELDS},
        duplicates=tuple(sorted(repeated)),
        truncated=truncated or too_many,
    )


def _id_token_signals(token: str, location: str, *, sent_nonce: Optional[str] = None,
                      expected_issuer: Optional[str] = None) -> list:
    """Passive claims review of an id_token; never verifies the signature."""
    refs = (_REF_OIDC,)
    if _decode_jwt is None:
        return [_sig(
            "id-token.not-decoded", "id_token present but the JWT decoder is unavailable",
            "info", 0.9, evidence=f"id_token={redact(token)}", location=location, references=refs,
        )]
    try:
        decoded = _decode_jwt(token)
        header = decoded.header if isinstance(decoded.header, dict) else {}
        payload = decoded.payload if isinstance(decoded.payload, dict) else {}
    except Exception as exc:  # sibling parser: report its outcome instead of failing
        encrypted = type(exc).__name__ == "JweError"
        return [_sig(
            "id-token.encrypted" if encrypted else "id-token.undecodable",
            "id_token is encrypted (JWE); claims not readable" if encrypted
            else "id_token is not a decodable compact JWS",
            "info", 0.8, evidence=f"id_token={redact(token)}", location=location, references=refs,
        )]
    out = []
    alg = header.get("alg")
    alg_text = clip(alg, 20) if isinstance(alg, str) else "(absent)"
    if isinstance(alg, str) and alg.lower() == "none":
        out.append(_sig(
            "id-token.alg-none", "id_token header declares alg none", "medium", 0.9,
            evidence="alg=none", location=location, references=refs,
        ))
    elif isinstance(alg, str) and alg.upper().startswith("HS"):
        out.append(_sig(
            "id-token.symmetric-alg", "id_token is signed with a symmetric algorithm", "info",
            0.8, evidence=f"alg={alg_text}", location=location,
            detail={"note": "the client secret is the verification key"}, references=refs,
        ))
    nonce = payload.get("nonce")
    if sent_nonce is not None and nonce != sent_nonce:
        missing = nonce is None
        out.append(_sig(
            "id-token.nonce-missing" if missing else "id-token.nonce-mismatch",
            "nonce was sent but the id_token has no nonce claim" if missing
            else "id_token nonce claim differs from the nonce that was sent",
            "medium", 0.8, evidence=f"sent nonce={redact(sent_nonce)}", location=location,
            references=refs,
        ))
    elif sent_nonce is None and nonce is None:
        out.append(_sig(
            "id-token.no-nonce-claim", "id_token carries no nonce claim", "info", 0.5,
            evidence=f"alg={alg_text}", location=location, references=refs,
        ))
    issuer = payload.get("iss")
    if expected_issuer and isinstance(issuer, str) and issuer != expected_issuer:
        out.append(_sig(
            "id-token.iss-mismatch", "id_token iss claim differs from the expected issuer",
            "medium", 0.8, evidence=f"iss={clip(issuer, 120)}", location=location,
            detail={"expected": clip(expected_issuer, 200)}, references=refs,
        ))
    issued, expires = _number(payload.get("iat")), _number(payload.get("exp"))
    if issued is not None and expires is not None and expires - issued > LONG_EXPIRES_IN:
        out.append(_sig(
            "id-token.long-lifetime", "id_token lifetime exceeds 24 hours", "low", 0.8,
            evidence=f"exp - iat = {int(expires - issued)} seconds", location=location,
            references=refs,
        ))
    return out


def analyze_callback(cb: Any, *, sent_state: Optional[str] = None,
                     expected_issuer: Optional[str] = None,
                     sent_nonce: Optional[str] = None) -> list:
    """Review candidates for one redirect callback.

    ``cb`` is a :class:`Callback` or text accepted by :func:`parse_callback`.
    ``sent_state`` is the ``state`` of the matching authorization request.
    ``expected_issuer`` (for the RFC 9207 ``iss`` check) and ``sent_nonce`` are
    optional extra context.
    """
    if not isinstance(cb, Callback):
        cb = parse_callback(cb)
    if sent_state is not None and not isinstance(sent_state, str):
        sent_state = bound(sent_state, MAX_URL_CHARS)
    out = []
    where = cb.locations
    has_tokens = any(getattr(cb, name) is not None for name in _TOKEN_NAMES)
    success = cb.code is not None or has_tokens

    if cb.code is not None and where.get("code") in ("query", "fragment"):
        place = where["code"]
        out.append(_sig(
            f"callback.code-in-{place}", f"authorization code delivered in the URL {place}",
            "info", 0.9, evidence=f"code={redact(cb.code)}", location="code",
            detail={"note": "check Referrer-Policy, logging and single use of the code"},
            references=(_REF_RFC6749, _REF_BCP),
        ))
    for name in _TOKEN_NAMES:
        value = getattr(cb, name)
        place = where.get(name)
        if value is None or place not in ("query", "fragment"):
            continue
        if place == "query":
            severity = "high" if name == "refresh_token" else "medium"
            note = "query strings reach server logs, proxies and Referer headers"
        else:
            severity = "low" if name == "id_token" else "medium"
            note = "fragments stay in browser history and are readable by page scripts"
        out.append(_sig(
            f"callback.token-in-{place}", f"{name} observed in the URL {place}", severity, 0.9,
            evidence=f"{name}={redact(value)}", location=name, detail={"note": note},
            references=(_REF_RFC6750, _REF_BCP),
        ))
    if not success and cb.error is None:
        out.append(_sig(
            "callback.no-oauth-parameters", "no code, token or error parameter in the callback",
            "info", 0.6, location="url",
        ))

    if cb.state is None:
        if success or cb.error is not None:
            sent = sent_state is not None
            out.append(_sig(
                "callback.state-missing",
                "state was sent but is absent from the callback" if sent
                else "callback carries no state parameter",
                "medium" if sent else "low", 0.8 if sent else 0.6, location="state",
                references=(_REF_RFC6749, _REF_BCP),
            ))
    elif sent_state is not None and cb.state != sent_state \
            and cb.state != unquote_plus(sent_state[:MAX_URL_CHARS]):
        out.append(_sig(
            "callback.state-mismatch", "callback state differs from the state that was sent",
            "medium", 0.9,
            evidence=f"sent={redact(sent_state)} received={redact(cb.state)}",
            location="state", references=(_REF_RFC6749, _REF_BCP),
        ))

    if cb.error is not None:
        described = _safe_value("error_description", cb.error_description or "", 120)
        out.append(_sig(
            "callback.error", "error response returned to the client", "info", 0.9,
            evidence=f"error={clip(cb.error, 60)} description={described}", location="error",
            detail={"error": clip(cb.error, 80), "has_error_uri": cb.error_uri is not None},
            references=(_REF_RFC6749,),
        ))

    if cb.iss is None:
        if success or cb.error is not None:
            out.append(_sig(
                "callback.iss-missing", "no iss parameter in the authorization response", "info",
                0.5, location="iss",
                detail={"note": "RFC 9207 iss lets a client detect mix-up between servers"},
                references=(_REF_ISS,),
            ))
    elif expected_issuer and cb.iss != expected_issuer:
        out.append(_sig(
            "callback.iss-mismatch", "iss parameter differs from the expected issuer", "medium",
            0.8, evidence=f"iss={clip(cb.iss, 120)}", location="iss",
            detail={"expected": clip(expected_issuer, 200)}, references=(_REF_ISS,),
        ))

    parts = _split_url(cb.endpoint)
    if success and parts is not None and parts.scheme == "http" and not _is_loopback(_host(parts)):
        out.append(_sig(
            "callback.plain-http", "callback with credentials delivered over plain http",
            "medium", 0.9, evidence=cb.endpoint, location="url", references=(_REF_BCP,),
        ))
    if cb.id_token is not None:
        out.extend(_id_token_signals(cb.id_token, "id_token", sent_nonce=sent_nonce,
                                     expected_issuer=expected_issuer))
    for name in sorted(set(cb.duplicates) & set(_CALLBACK_FIELDS))[:10]:
        out.append(_sig(
            "callback.duplicate-parameter", f"parameter {name} appears more than once", "low",
            0.7, location=name, references=(_REF_RFC6749,),
        ))
    if cb.truncated:
        out.append(_sig(
            "callback.input-truncated", "callback exceeded the analysis size cap and was cut",
            "info", 0.9, location="url",
        ))
    return sort_signals(out)


# ---------------------------------------------------------------------------
# token response
# ---------------------------------------------------------------------------

def analyze_token_response(response: Any, *, headers: Any = None,
                           public_client: Optional[bool] = None,
                           sent_nonce: Optional[str] = None,
                           expected_issuer: Optional[str] = None) -> list:
    """Review candidates for one token endpoint response.

    ``response`` is a mapping or JSON text. ``headers`` (mapping, pairs or raw
    header text) enables the cache-header checks. Never raises: unusable input
    yields a single ``oauth.token.unparseable`` signal.
    """
    obj, problem = _load_object(response)
    if obj is None:
        return [_sig(
            "token.unparseable", "token response is not a JSON object", "info", 0.9,
            evidence=problem, location="body", references=(_REF_RFC6749,),
        )]
    out = []
    if "error" in obj and "access_token" not in obj:
        described = _safe_value("error_description", _s(obj.get("error_description")), 120)
        out.append(_sig(
            "token.error", "token endpoint returned an error response", "info", 0.9,
            evidence=f"error={clip(obj.get('error'), 60)} description={described}",
            location="error", references=(_REF_RFC6749,),
        ))
        return out

    token_type = obj.get("token_type")
    if not isinstance(token_type, str) or not token_type.strip():
        out.append(_sig(
            "token.token-type-missing", "token_type is missing from the token response", "low",
            0.8, location="token_type", references=(_REF_RFC6749,),
        ))
    elif token_type.strip().lower() == "bearer":
        out.append(_sig(
            "token.bearer", "bearer access token (not sender-constrained)", "info", 0.9,
            evidence="token_type=Bearer", location="token_type",
            references=(_REF_RFC6750, _REF_BCP),
        ))
    elif token_type.strip().lower() not in ("dpop", "mac", "n_a"):
        out.append(_sig(
            "token.token-type-unusual", "unusual token_type value", "info", 0.6,
            evidence=f"token_type={clip(token_type, 40)}", location="token_type",
            references=(_REF_RFC6749,),
        ))

    lifetime = _number(obj.get("expires_in"))
    if "access_token" in obj:
        if "expires_in" not in obj:
            out.append(_sig(
                "token.expires-in-missing", "expires_in is missing from the token response",
                "info", 0.8, location="expires_in", references=(_REF_RFC6749,),
            ))
        elif lifetime is None:
            out.append(_sig(
                "token.expires-in-invalid", "expires_in is not a finite number", "info", 0.7,
                evidence=f"expires_in={clip(obj.get('expires_in'), 40)}", location="expires_in",
                references=(_REF_RFC6749,),
            ))
        elif lifetime > LONG_EXPIRES_IN:
            very_long = lifetime > VERY_LONG_EXPIRES_IN
            out.append(_sig(
                "token.long-expires-in",
                "access token lifetime exceeds " + ("30 days" if very_long else "24 hours"),
                "medium" if very_long else "low", 0.8,
                evidence=f"expires_in={int(lifetime)}", location="expires_in",
                detail={"seconds": int(lifetime)}, references=(_REF_BCP,),
            ))

    refresh = obj.get("refresh_token")
    if refresh:
        if public_client is True:
            severity, confidence = "low", 0.7
            title = "refresh token issued to a public-client-looking flow"
        else:
            severity, confidence = "info", 0.6
            title = "refresh token issued"
        out.append(_sig(
            "token.refresh-token-issued", title, severity, confidence,
            evidence=f"refresh_token={redact(refresh)}", location="refresh_token",
            detail={"public_client": public_client,
                    "note": "check rotation, reuse detection and sender-constraining"},
            references=(_REF_BCP,),
        ))

    header_map = _header_map(headers)
    if header_map is not None:
        cache_control = header_map.get("cache-control", "").lower()
        directives = {part.strip() for part in cache_control[:2048].split(",")}
        if "no-store" not in directives:
            out.append(_sig(
                "token.cache-no-store-missing",
                "token response lacks Cache-Control: no-store", "low", 0.8,
                evidence=f"Cache-Control: {clip(cache_control, 80) or '(absent)'}",
                location="Cache-Control",
                detail={"pragma_no_cache": "no-cache" in header_map.get("pragma", "").lower()},
                references=(_REF_RFC6749,),
            ))
        content_type = header_map.get("content-type", "")
        if content_type and "json" not in content_type.lower():
            out.append(_sig(
                "token.content-type", "token response Content-Type is not JSON", "info", 0.6,
                evidence=f"Content-Type: {clip(content_type, 80)}", location="Content-Type",
                references=(_REF_RFC6749,),
            ))

    id_token = obj.get("id_token")
    if isinstance(id_token, str) and id_token:
        out.extend(_id_token_signals(id_token, "id_token", sent_nonce=sent_nonce,
                                     expected_issuer=expected_issuer))
    elif id_token is not None:
        out.append(_sig(
            "id-token.undecodable", "id_token is not a decodable compact JWS", "info", 0.8,
            location="id_token", references=(_REF_OIDC,),
        ))
    return sort_signals(out)


# ---------------------------------------------------------------------------
# discovery metadata
# ---------------------------------------------------------------------------

def _url_key(url: str) -> str:
    parts = _split_url(url.split("#", 1)[0].split("?", 1)[0])
    if parts is None:
        return url.rstrip("/")
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}{parts.path}".rstrip("/")


def _expected_metadata_urls(issuer: str) -> set:
    parts = _split_url(issuer)
    if parts is None:
        return set()
    origin = f"{parts.scheme.lower()}://{parts.netloc.lower()}"
    path = parts.path.rstrip("/")
    return {
        f"{origin}{path}/.well-known/openid-configuration",
        f"{origin}/.well-known/openid-configuration{path}",
        f"{origin}/.well-known/oauth-authorization-server{path}",
        f"{origin}{path}/.well-known/oauth-authorization-server",
    }


def _issuer_signals(meta: dict, source_url: Any) -> list:
    issuer = _s(meta.get("issuer"))
    refs = (_REF_META, _REF_OIDC_DISCOVERY)
    if not issuer:
        return [_sig("discovery.issuer-missing", "issuer is missing from the metadata", "low",
                     0.8, location="issuer", references=refs)]
    out = []
    parts = _split_url(issuer)
    if parts is None or parts.query or parts.fragment:
        out.append(_sig(
            "discovery.issuer-shape", "issuer is not a plain URL without query or fragment",
            "low", 0.7,
            evidence=f"issuer={_safe_url(issuer)}", location="issuer", references=refs,
        ))
    if isinstance(source_url, (bytes, bytearray)):
        source_url = bound(source_url, 4096)
    if isinstance(source_url, str) and source_url.strip():
        source = source_url.strip()[:4096]
        source_key = _url_key(source)
        if "/.well-known/" in source_key:
            matches = source_key in _expected_metadata_urls(issuer)
        else:
            src, iss = _split_url(source_key), _split_url(_url_key(issuer))
            matches = (src is not None and iss is not None
                       and (src.scheme, src.netloc) == (iss.scheme, iss.netloc))
        if not matches:
            out.append(_sig(
                "discovery.issuer-mismatch",
                "issuer does not match the URL the metadata was read from", "medium", 0.8,
                evidence=f"issuer={_safe_url(issuer, 120)} source={_safe_url(source, 120)}",
                location="issuer",
                detail={"issuer": _safe_url(issuer), "source_url": _safe_url(source)},
                references=refs,
            ))
    return out


def analyze_discovery(metadata: Any, *, source_url: Any = None) -> list:
    """Review candidates for an OIDC discovery / RFC 8414 metadata document.

    ``metadata`` is a mapping or JSON text. ``source_url`` is the URL the
    document was read from; when given, the issuer is compared with it. Never
    raises: unusable input yields a single ``oauth.discovery.unparseable`` signal.
    """
    meta, problem = _load_object(metadata)
    if meta is None:
        return [_sig(
            "discovery.unparseable", "metadata document is not a JSON object", "info", 0.9,
            evidence=problem, location="body", references=(_REF_META,),
        )]
    refs = (_REF_META, _REF_OIDC_DISCOVERY)
    out = _issuer_signals(meta, source_url)
    issuer_host = _host(_split_url(_s(meta.get("issuer"))))

    for key in ("id_token_signing_alg_values_supported", "userinfo_signing_alg_values_supported",
                "request_object_signing_alg_values_supported",
                "authorization_signing_alg_values_supported"):
        algs = [a.lower() for a in _str_list(meta.get(key))]
        if "none" in algs:
            primary = key.startswith("id_token")
            out.append(_sig(
                "discovery.alg-none", f"{key} includes none", "medium" if primary else "low",
                0.8, evidence=f"{key}: none", location=key, references=(_REF_OIDC, _REF_META),
            ))

    response_types = _str_list(meta.get("response_types_supported"))
    implicit_types = sorted({rt for rt in response_types
                             if set(rt.lower().split()) & {"token", "id_token"}})
    if implicit_types:
        out.append(_sig(
            "discovery.implicit-response-types",
            "implicit or hybrid response types are still advertised", "low", 0.8,
            evidence="response_types_supported: " + ", ".join(implicit_types[:8]),
            location="response_types_supported",
            detail={"response_types": implicit_types[:20]}, references=(_REF_BCP,),
        ))
    grants = [g.lower() for g in _str_list(meta.get("grant_types_supported"))]
    if "implicit" in grants:
        out.append(_sig(
            "discovery.implicit-grant", "implicit grant is still advertised", "low", 0.8,
            evidence="grant_types_supported: implicit", location="grant_types_supported",
            references=(_REF_BCP,),
        ))
    if "password" in grants:
        out.append(_sig(
            "discovery.password-grant", "resource owner password grant is advertised", "low",
            0.8, evidence="grant_types_supported: password", location="grant_types_supported",
            references=(_REF_BCP,),
        ))

    pkce_key = "code_challenge_methods_supported"
    methods = _str_list(meta.get(pkce_key))
    if pkce_key not in meta or not methods:
        out.append(_sig(
            "discovery.pkce-not-advertised", "PKCE methods are not advertised", "low", 0.6,
            location=pkce_key, detail={"note": "the server may still accept PKCE"},
            references=(_REF_PKCE, _REF_META),
        ))
    elif "S256" not in methods:
        only_plain = {m.lower() for m in methods} == {"plain"}
        out.append(_sig(
            "discovery.pkce-no-s256",
            "PKCE methods include only plain" if only_plain
            else "PKCE methods do not include S256",
            "medium", 0.8, evidence=f"{pkce_key}: " + ", ".join(clip(m, 20) for m in methods[:8]),
            location=pkce_key, references=(_REF_PKCE, _REF_BCP),
        ))
    elif "plain" in {m.lower() for m in methods}:
        out.append(_sig(
            "discovery.pkce-plain-allowed", "PKCE plain method is advertised next to S256",
            "low", 0.7, evidence=f"{pkce_key}: " + ", ".join(clip(m, 20) for m in methods[:8]),
            location=pkce_key, references=(_REF_PKCE, _REF_BCP),
        ))

    auth_key = "token_endpoint_auth_methods_supported"
    if "none" in [m.lower() for m in _str_list(meta.get(auth_key))]:
        out.append(_sig(
            "discovery.token-auth-none", "token endpoint accepts clients without authentication",
            "low", 0.5, evidence=f"{auth_key}: none", location=auth_key,
            detail={"note": "expected for public clients; check which clients may use it"},
            references=(_REF_META,),
        ))
    if _s(meta.get("registration_endpoint")):
        out.append(_sig(
            "discovery.registration-endpoint", "dynamic client registration endpoint is exposed",
            "low", 0.7,
            evidence="registration_endpoint=" + _safe_url(_s(meta.get("registration_endpoint"))),
            location="registration_endpoint",
            detail={"note": "check whether registration is open and how metadata URLs are used"},
            references=(_REF_DCR,),
        ))

    keys = [k for k in list(meta)[:MAX_METADATA_KEYS] if isinstance(k, str)]
    url_keys = sorted(k for k in keys if k.endswith("_endpoint") or k in _URL_ENDPOINT_KEYS)
    for raw_key in url_keys:
        value = _s(meta.get(raw_key))
        key = clip(raw_key, 80)  # key names are target-controlled and end up in titles
        parts = _split_url(value)
        if parts is None or not parts.scheme:
            continue
        host = _host(parts)
        if parts.scheme.lower() == "http" and not _is_loopback(host):
            out.append(_sig(
                "discovery.plain-http-endpoint", f"{key} uses plain http", "medium", 0.9,
                evidence=f"{key}={_safe_url(value)}", location=key, references=refs,
            ))
        if (key != "issuer" and issuer_host and host
                and _registrable(host) != _registrable(issuer_host)):
            out.append(_sig(
                "discovery.endpoint-other-domain",
                f"{key} is on a different registrable domain than the issuer", "info", 0.5,
                evidence=f"{key}={_safe_url(value)}", location=key, references=refs,
            ))

    for key, ref in (("revocation_endpoint", _REF_REVOKE),
                     ("introspection_endpoint", _REF_INTROSPECT)):
        if not _s(meta.get(key)):
            out.append(_sig(
                f"discovery.{key.replace('_', '-')}-missing", f"{key} is not advertised", "info",
                0.6, location=key, references=(ref, _REF_META),
            ))
    if (meta.get("request_uri_parameter_supported") is True
            and meta.get("require_request_uri_registration") is not True):
        out.append(_sig(
            "discovery.request-uri-unregistered",
            "request_uri is supported without required registration (server-side fetch)",
            "low", 0.6, location="request_uri_parameter_supported",
            references=(_REF_JAR, _REF_OIDC_DISCOVERY),
        ))
    if meta.get("authorization_response_iss_parameter_supported") is not True:
        out.append(_sig(
            "discovery.iss-parameter-not-advertised",
            "authorization response iss parameter is not advertised", "info", 0.5,
            location="authorization_response_iss_parameter_supported", references=(_REF_ISS,),
        ))
    return sort_signals(out)


# ---------------------------------------------------------------------------
# flow summary
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _TokenRequest:
    grant_type: str = ""
    # unknown | none | client_secret_post | client_secret_basic | assertion
    client_auth: str = "unknown"
    has_code_verifier: bool = False
    redirect_uri: Optional[str] = None
    in_url: bool = False
    scope: tuple = ()


def _parse_token_request(value: Any, options: dict) -> Optional[_TokenRequest]:
    in_url = False
    if isinstance(value, Mapping):
        params = {str(k)[:MAX_NAME_CHARS]: v for k, v in list(value.items())[:MAX_PARAMS]}
    elif isinstance(value, (str, bytes, bytearray)):
        text = bound(value, MAX_URL_CHARS).strip()
        head = text.split("#", 1)[0]
        if "?" in head:
            in_url = True
            head = head.partition("?")[2]
        params, _ = _first_values(_pairs(head)[0])
    else:
        return None
    grant = params.get("grant_type")
    if not isinstance(grant, str) or not grant:
        return None
    header_map = _header_map(options.get("headers"))
    authorization = (header_map or {}).get("authorization", "").lower()
    if "client_assertion" in params:
        client_auth = "assertion"
    elif "client_secret" in params:
        client_auth = "client_secret_post"
    elif authorization.startswith("basic "):
        client_auth = "client_secret_basic"
    elif header_map is not None:
        client_auth = "none"
    else:
        client_auth = "unknown"
    redirect = params.get("redirect_uri")
    scope = params.get("scope")
    return _TokenRequest(
        grant_type=clip(grant, 120),
        client_auth=client_auth,
        has_code_verifier=bool(params.get("code_verifier")),
        redirect_uri=redirect if isinstance(redirect, str) else None,
        in_url=in_url,
        scope=tuple(scope.split()[:MAX_SCOPES]) if isinstance(scope, str) else (),
    )


def _analyze_token_request(tr: _TokenRequest) -> list:
    out = []
    if tr.grant_type.lower() == "password":
        out.append(_sig(
            "token-request.password-grant", "resource owner password grant observed", "low", 0.9,
            evidence="grant_type=password", location="grant_type", references=(_REF_BCP,),
        ))
    if tr.in_url:
        out.append(_sig(
            "token-request.parameters-in-url", "token request parameters travel in the URL",
            "medium", 0.8, evidence=f"grant_type={tr.grant_type}", location="url",
            detail={"note": "credentials in a URL reach logs and intermediaries"},
            references=(_REF_RFC6749,),
        ))
    return out


def _analyze_device_authorization(obj: dict) -> list:
    out = []
    uri = _s(obj.get("verification_uri")) or _s(obj.get("verification_url"))
    parts = _split_url(uri)
    if parts is not None and parts.scheme.lower() == "http" and not _is_loopback(_host(parts)):
        out.append(_sig(
            "device.verification-uri-http", "device verification_uri uses plain http", "medium",
            0.9, evidence=f"verification_uri={_safe_url(uri)}", location="verification_uri",
            references=(_REF_DEVICE,),
        ))
    if _s(obj.get("verification_uri_complete")):
        out.append(_sig(
            "device.verification-uri-complete",
            "verification_uri_complete embeds the user code in a link", "info", 0.8,
            location="verification_uri_complete",
            detail={"note": "review the confirmation step shown to the user"},
            references=(_REF_DEVICE,),
        ))
    lifetime = _number(obj.get("expires_in"))
    if lifetime is not None and lifetime > LONG_DEVICE_EXPIRES_IN:
        out.append(_sig(
            "device.long-expires-in", "device code lifetime exceeds 30 minutes", "info", 0.7,
            evidence=f"expires_in={int(lifetime)}", location="expires_in",
            references=(_REF_DEVICE,),
        ))
    return out


def _classify_text(text: str) -> tuple[str, Any]:
    stripped = text.strip()
    if stripped.startswith("{"):
        obj, _ = _load_object(stripped)
        return _classify_mapping(obj) if obj is not None else ("unrecognised", None)
    if not stripped:
        return "unrecognised", None
    head, _, fragment = stripped.partition("#")
    query = head.partition("?")[2] if "?" in head else ("" if "://" in head[:64] else head)
    names = {name for name, _ in _pairs(query)[0]}
    fragment_names = {name for name, _ in _pairs(fragment.partition("?")[2]
                                                 if "?" in fragment else fragment)[0]}
    if "grant_type" in names:
        return "token_request", stripped
    result = {"code", "access_token", "id_token", "error"}
    if "response_type" in names or ("client_id" in names and not (names & result)
                                    and names & {"redirect_uri", "scope"}):
        return "authorization_request", stripped
    if (names | fragment_names) & (result | {"state"}):
        return "callback", stripped
    return "unrecognised", None


def _classify_mapping(obj: Mapping) -> tuple[str, Any]:
    if "grant_type" in obj:
        return "token_request", obj
    if any(key in obj for key in _DISCOVERY_KEYS):
        return "discovery", obj
    if "device_code" in obj:
        return "device_authorization", obj
    if any(key in obj for key in _TOKEN_RESPONSE_KEYS):
        return "token_response", obj
    return "unrecognised", None


def _classify(item: Any) -> tuple[str, Any, dict]:
    """``(kind, payload, options)`` for one flow item; kind may be ``unrecognised``."""
    options: dict = {}
    if isinstance(item, (tuple, list)) and 2 <= len(item) <= 3 and isinstance(item[0], str):
        kind = _KIND_ALIASES.get(item[0].strip().lower())
        if len(item) == 3 and isinstance(item[2], Mapping):
            options = dict(item[2])
        return (kind, item[1], options) if kind else ("unrecognised", None, {})
    if isinstance(item, AuthRequest):
        return "authorization_request", item, options
    if isinstance(item, Callback):
        return "callback", item, options
    if isinstance(item, Mapping):
        tag = item.get("kind", item.get("type"))
        if isinstance(tag, str) and "data" in item and tag.strip().lower() in _KIND_ALIASES:
            options = {k: v for k, v in item.items() if k not in ("kind", "type", "data")}
            return _KIND_ALIASES[tag.strip().lower()], item["data"], options
        return (*_classify_mapping(item), options)
    if isinstance(item, (bytes, bytearray)):
        item = bound(item, MAX_INPUT_CHARS)
    if isinstance(item, str):
        return (*_classify_text(item[:MAX_INPUT_CHARS]), options)
    return "unrecognised", None, options


def _flow_name(auth: list, callbacks: list, token_requests: list, device_seen: bool,
               verifier_seen: bool) -> tuple[str, list]:
    grants = [tr.grant_type.lower() for tr in token_requests]
    if auth:
        req = next((r for r in auth if r.response_types), auth[0])
        types = set(req.response_types)
        front = types & {"token", "id_token"}
        basis = [f"authorization request response_type={clip(req.response_type, 60)}"]
        if "code" in types and front:
            return "hybrid", basis
        if "code" in types:
            if any(r.code_challenge for r in auth) or verifier_seen:
                return "authorization_code_pkce", basis + ["PKCE parameters observed"]
            return "authorization_code", basis + ["no PKCE parameters observed"]
        if front:
            return "implicit", basis
    for grant, name in _GRANT_FLOWS:
        if grant in grants:
            return name, [f"token request grant_type={grant}"]
    if device_seen:
        return "device_code", ["device authorization response observed"]
    if "authorization_code" in grants:
        name = "authorization_code_pkce" if verifier_seen else "authorization_code"
        return name, ["token request grant_type=authorization_code"]
    for cb in callbacks:
        has_tokens = cb.access_token is not None or cb.id_token is not None
        if cb.code is not None and has_tokens:
            return "hybrid", ["callback carries a code and tokens"]
        if cb.code is not None:
            return "authorization_code", ["callback carries a code; PKCE not observable"]
        if has_tokens:
            return "implicit", ["callback carries tokens"]
    if "refresh_token" in grants:
        return "refresh_token", ["token request grant_type=refresh_token"]
    return "unknown", []


def flow_summary(items: Any) -> dict:
    """Describe the flow observed in an ordered, mixed list of captured artefacts.

    Accepted items: :class:`AuthRequest`, :class:`Callback`, authorization
    request or callback URLs, token request bodies (``grant_type=...`` text or
    mapping), token responses, device authorization responses and discovery
    documents (mapping or JSON text). An item can be tagged explicitly as
    ``(kind, data)`` or ``(kind, data, options)`` or as
    ``{"kind": kind, "data": data, ...options}``; options are ``headers`` and
    ``source_url``. Never raises: unusable items are listed in ``unrecognised``.
    """
    if isinstance(items, (str, bytes, bytearray, Mapping, AuthRequest, Callback)):
        items = [items]
    try:
        sequence = list(items)[:MAX_FLOW_ITEMS + 1]
    except TypeError:
        sequence = []
    truncated = len(sequence) > MAX_FLOW_ITEMS
    sequence = sequence[:MAX_FLOW_ITEMS]

    records = []          # (index, kind, parsed payload, options)
    unrecognised = []
    for index, item in enumerate(sequence):
        kind, payload, options = _classify(item)
        parsed: Any = None
        try:
            if kind == "authorization_request":
                parsed = (payload if isinstance(payload, AuthRequest)
                          else parse_authorization_request(payload))
            elif kind == "callback":
                parsed = payload if isinstance(payload, Callback) else parse_callback(payload)
            elif kind == "token_request":
                parsed = _parse_token_request(payload, options)
            elif kind in ("token_response", "discovery", "device_authorization"):
                parsed, _ = _load_object(payload)
        except OAuthParseError:
            parsed = None
        if parsed is None:
            unrecognised.append(index)
        else:
            records.append((index, kind, parsed, options))

    auth = [p for _, k, p, _ in records if k == "authorization_request"]
    callbacks = [p for _, k, p, _ in records if k == "callback"]
    token_requests = [p for _, k, p, _ in records if k == "token_request"]
    device_seen = any(k == "device_authorization" for _, k, _, _ in records)
    verifier_seen = any(tr.has_code_verifier for tr in token_requests)
    issuer = next((_s(p.get("issuer")) for _, k, p, _ in records
                   if k == "discovery" and _s(p.get("issuer"))), None)

    client_auth = next((tr.client_auth for tr in token_requests if tr.client_auth != "unknown"),
                       "unknown")
    native_hints = sorted({hint for req in auth for hint in _public_hints(req)
                           if "redirect" in hint})
    if client_auth in ("client_secret_post", "client_secret_basic", "assertion"):
        public_client: Optional[bool] = False
    elif client_auth == "none" or native_hints:
        public_client = True
    else:
        public_client = None

    grouped: dict = {stage: [] for stage in _STAGES}
    steps = []
    all_signals = []
    last_auth: Optional[AuthRequest] = None
    requested_scopes: set = set()

    def record(stage: str, index: Optional[int], signals: list) -> None:
        for signal in sort_signals(signals):
            entry = signal.to_dict()
            entry["step"] = index
            grouped[stage].append(entry)
            all_signals.append(signal)

    for index, kind, parsed, options in records:
        signals: list = []
        if kind == "authorization_request":
            last_auth = parsed
            requested_scopes = {s.lower() for s in parsed.scope}
            signals = analyze_authorization_request(parsed, public_client=public_client)
            pkce = parsed.code_challenge_method or (
                "unspecified" if parsed.code_challenge else "none")
            summary = (f"response_type={clip(parsed.response_type, 60) or '(absent)'} "
                       f"client_id={clip(parsed.client_id, 60) or '(absent)'} pkce={pkce}")
        elif kind == "callback":
            signals = analyze_callback(
                parsed, sent_state=last_auth.state if last_auth is not None else None,
                expected_issuer=issuer,
                sent_nonce=last_auth.nonce if last_auth is not None else None)
            present = [n for n in ("code",) + _TOKEN_NAMES if getattr(parsed, n) is not None]
            summary = ", ".join(f"{n} in {parsed.locations.get(n, '?')}" for n in present)
            if parsed.error is not None:
                summary = f"error={clip(parsed.error, 60)}"
            summary = summary or "no OAuth result parameters"
            expected = last_auth.redirect_uri if last_auth is not None else None
            if expected and parsed.endpoint and _endpoint(expected) != parsed.endpoint:
                record("flow", index, [_sig(
                    "flow.callback-redirect-differs",
                    "callback URL differs from the redirect_uri that was requested", "low", 0.6,
                    evidence=f"redirect_uri={_endpoint(expected)} callback={parsed.endpoint}",
                    location="redirect_uri", references=(_REF_RFC6749,),
                )])
        elif kind == "token_request":
            signals = _analyze_token_request(parsed)
            summary = f"grant_type={parsed.grant_type} client_auth={parsed.client_auth}"
            is_code_grant = parsed.grant_type.lower() == "authorization_code"
            if is_code_grant and last_auth is not None:
                if last_auth.code_challenge and not parsed.has_code_verifier:
                    record("flow", index, [_sig(
                        "flow.code-verifier-not-observed",
                        "code_challenge was sent but no code_verifier is in the token request",
                        "low", 0.6, location="code_verifier", references=(_REF_PKCE,),
                    )])
                if (parsed.redirect_uri is not None and last_auth.redirect_uri is not None
                        and parsed.redirect_uri != last_auth.redirect_uri):
                    record("flow", index, [_sig(
                        "flow.token-redirect-differs",
                        "token request redirect_uri differs from the authorization request",
                        "info", 0.7,
                        evidence=f"token request={_safe_url(parsed.redirect_uri, 120)}",
                        location="redirect_uri", references=(_REF_RFC6749,),
                    )])
            if parsed.client_auth == "client_secret_post" and native_hints:
                record("flow", index, [_sig(
                    "flow.secret-in-native-client",
                    "client_secret sent by a flow that uses a native-app redirect", "medium", 0.6,
                    location="client_secret", detail={"hints": native_hints},
                    references=(_REF_NATIVE,),
                )])
            if parsed.scope:
                requested_scopes |= {s.lower() for s in parsed.scope}
        elif kind == "token_response":
            signals = analyze_token_response(
                parsed, headers=options.get("headers"), public_client=public_client,
                sent_nonce=last_auth.nonce if last_auth is not None else None,
                expected_issuer=issuer)
            present = [n for n in _TOKEN_NAMES if parsed.get(n)]
            summary = (", ".join(present) + " present") if present else (
                f"error={clip(parsed.get('error'), 60)}" if "error" in parsed else "no tokens")
            granted = _s(parsed.get("scope"), 8192).split()[:MAX_SCOPES]
            extra_scopes = sorted({s for s in granted if s.lower() not in requested_scopes})
            if requested_scopes and extra_scopes:
                record("flow", index, [_sig(
                    "flow.scope-broader-than-requested",
                    "token response grants scopes that were not requested", "low", 0.6,
                    evidence="scope=" + " ".join(clip(s, 60) for s in extra_scopes[:8]),
                    location="scope", detail={"scopes": [clip(s, 120) for s in extra_scopes[:20]]},
                    references=(_REF_RFC6749,),
                )])
        elif kind == "discovery":
            signals = analyze_discovery(parsed, source_url=options.get("source_url"))
            summary = f"issuer={_safe_url(_s(parsed.get('issuer')), 120) or '(absent)'}"
        else:
            signals = _analyze_device_authorization(parsed)
            summary = "device_code and user_code issued"
        record(kind, index, signals)
        steps.append({"index": index, "kind": kind, "summary": clip(summary, 200),
                      "signals": len(signals)})

    flow, basis = _flow_name(auth, callbacks, token_requests, device_seen, verifier_seen)
    pkce_methods = sorted({(r.code_challenge_method or "unspecified") for r in auth
                           if r.code_challenge})
    counts = Counter(signal.severity for signal in all_signals)
    client_id = next((r.client_id for r in auth if r.client_id), "")
    return {
        "analyzer": ANALYZER,
        "flow": flow,
        "flow_label": FLOW_LABELS[flow],
        "basis": basis,
        "grants_observed": sorted({tr.grant_type for tr in token_requests}),
        "pkce": {
            "challenge_sent": bool(pkce_methods),
            "methods": pkce_methods,
            "verifier_observed": verifier_seen,
        },
        "client": {
            "client_id": clip(client_id, 120),
            "authentication": client_auth,
            "public_client_likely": public_client,
            "hints": native_hints,
        },
        "issuer": clip(issuer, 200) if issuer else None,
        "steps": steps,
        "candidates": {stage: entries for stage, entries in grouped.items() if entries},
        "kinds": sorted({signal.kind for signal in all_signals}),
        "by_severity": {name: counts.get(name, 0) for name in reversed(SEVERITIES)},
        "signal_count": len(all_signals),
        "unrecognised": unrecognised,
        "truncated": truncated,
    }
