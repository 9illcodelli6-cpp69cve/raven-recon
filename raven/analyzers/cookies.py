"""Set-Cookie parsing and passive review of cookie attributes.

Purpose
    Parse ``Set-Cookie`` response header values the way browsers do (the
    RFC 6265bis algorithm, not the stricter RFC 6265 grammar) and turn the
    result into review signals: missing ``Secure``/``HttpOnly``/``SameSite``,
    ``__Host-``/``__Secure-`` prefix rule violations, broad ``Domain`` scope,
    long-lived session cookies, JWT-shaped values, weak-looking session
    identifiers, the same name set with different scopes, and values that look
    like serialised objects.

Why not ``http.cookies``
    The standard library parser rejects names browsers accept, silently drops
    whole headers on one bad attribute and has no notion of the browser rules
    (last attribute wins, nameless cookies, size limits, cookie-date parsing).

Limits
    * Offline and pure: only the strings passed in are inspected.
    * Cookie names are classified by naming convention only. A session cookie
      with an unusual name is treated as ``other`` and gets fewer checks; a
      flag cookie whose name contains ``session`` is treated as a session id.
    * Entropy is a Shannon estimate from a single value. It cannot prove that
      an identifier is unpredictable, it only points at short, numeric or
      repetitive ones.
    * The public-suffix check uses a small built-in list plus "single label".
      It is not the Public Suffix List.
    * JWTs are recognised by shape. Only the header segment is decoded, to read
      ``alg``; the payload and signature are never decoded or verified.
    * ``Expires`` is compared with a clock only when ``now`` is injected.
      Without it, only ``Max-Age`` drives the lifetime check and an ``Expires``
      before the year 2001 is taken as a deletion.
    * Input is bounded: 16 KiB and 64 attributes per header value, 500 values
      per call.

Cookie values never appear in evidence, details or ``Cookie.to_dict()``; they
are always passed through :func:`raven.analyzers.base.redact`.
"""
from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import math
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import unquote, urlsplit

from .base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "COOKIE_CLASSES",
    "Cookie",
    "parse_set_cookie",
    "parse_cookie_header",
    "classify_cookie_name",
    "shannon_entropy",
    "analyze_cookies",
]

ANALYZER = "cookies"

MAX_SET_COOKIE_CHARS = 16_384          # one header value; longer input is cut here
MAX_NAME_VALUE_OCTETS = 4096           # RFC 6265bis: larger name+value is ignored
MAX_ATTRIBUTE_VALUE_OCTETS = 1024      # RFC 6265bis: larger attribute is ignored
MAX_ATTRIBUTES = 64                    # attributes read per header; the rest are dropped
MAX_EXTENSION_ATTRIBUTES = 32
MAX_COOKIES = 500                      # Set-Cookie values analysed per call
MAX_COOKIE_HEADER_CHARS = 262_144      # request Cookie header
MAX_COOKIE_PAIRS = 2000
MAX_AGE_BROWSER_CAP = 400 * 86_400     # browsers clamp lifetimes to 400 days

LONG_LIFETIME_SECONDS = 30 * 86_400
MIN_SESSION_ID_CHARS = 16
MIN_SESSION_ID_BITS = 40.0             # deliberately low: one sample under-estimates
_MAX_AGE_CLAMP = 10 ** 12
_STALE_EXPIRES_YEAR = 2001

COOKIE_CLASSES = ("session", "auth", "csrf", "analytics", "consent", "infrastructure", "other")
_IGNORED_CLASSES = frozenset({"analytics", "consent", "infrastructure"})
_SENSITIVE_CLASSES = frozenset({"session", "auth"})

_REF_MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"
_REF_RFC = "https://datatracker.ietf.org/doc/draft-ietf-httpbis-rfc6265bis/"
_REF_SESSION = "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"
_REF_DESER = "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html"
_REF_JWT = "https://www.rfc-editor.org/rfc/rfc8725"

# CTLs that make a browser drop the whole header (HTAB is allowed).
_CTL_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f]")
_HEADER_NAME_RE = re.compile(r"\s{0,8}set-cookie\s{0,8}:", re.IGNORECASE)
_MAX_AGE_RE = re.compile(r"-?[0-9]{1,1024}")
_DATE_DELIM_RE = re.compile(r"[\x09\x20-\x2f\x3b-\x40\x5b-\x60\x7b-\x7e]+")
_DATE_TIME_RE = re.compile(r"([0-9]{1,2}):([0-9]{1,2}):([0-9]{1,2})(?:[^0-9]|$)")
_DATE_DAY_RE = re.compile(r"([0-9]{1,2})(?:[^0-9]|$)")
_DATE_YEAR_RE = re.compile(r"([0-9]{2,4})(?:[^0-9]|$)")
_MONTHS = ("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec")

_ASCII_LOWER = {c: c + 32 for c in range(ord("A"), ord("Z") + 1)}


def _lower(text: str) -> str:
    """ASCII-only lower-casing; ``str.lower`` folds some non-ASCII letters into ASCII."""
    return text.translate(_ASCII_LOWER)


def _octets(text: str) -> int:
    return len(text.encode("utf-8", "replace"))


# --------------------------------------------------------------------------- model

@dataclass(frozen=True, repr=False)
class Cookie:
    """One parsed ``Set-Cookie`` header value.

    ``rejected`` is non-empty when a browser would ignore the header at parse
    time (``control-character``, ``empty`` or ``too-large``); the other fields
    are then a best-effort parse kept for reporting.
    """

    name: str
    value: str
    domain: str | None = None          # lower-cased, leading dot removed; None = host-only
    path: str | None = None            # None = default path (absent or not starting with "/")
    expires: datetime | None = None    # UTC; None when absent or unparseable
    max_age: int | None = None         # as sent (clamped to +/- 10**12); None when absent/invalid
    secure: bool = False
    http_only: bool = False
    same_site: str = ""                # "Strict" | "Lax" | "None" | "" (absent or unrecognised)
    same_site_raw: str | None = None   # attribute value as sent; None when absent
    partitioned: bool = False
    priority: str = ""                 # "Low" | "Medium" | "High" | ""
    extensions: tuple = ()             # unknown attributes as (name, value), in order
    rejected: str = ""

    def __repr__(self) -> str:
        return (f"Cookie(name={clip(self.name, 64)!r}, value={redact(self.value)!r}, "
                f"domain={self.domain!r}, path={self.path!r})")

    @property
    def prefix(self) -> str:
        """Canonical cookie-name prefix (``__Host-`` and so on) or ``""``."""
        return _name_prefix(self.name)

    def to_dict(self) -> dict:
        return {
            "name": clip(self.name, 256),
            "value": redact(self.value),
            "value_length": len(self.value),
            "domain": None if self.domain is None else clip(self.domain, 256),
            "path": None if self.path is None else clip(self.path, 256),
            "expires": None if self.expires is None else self.expires.isoformat(),
            "max_age": self.max_age,
            "secure": self.secure,
            "http_only": self.http_only,
            "same_site": self.same_site,
            "same_site_raw": None if self.same_site_raw is None else clip(self.same_site_raw, 64),
            "partitioned": self.partitioned,
            "priority": self.priority,
            "extensions": [[clip(n, 64), clip(v, 100)] for n, v in self.extensions],
            "class": classify_cookie_name(self.name),
            "rejected": self.rejected,
        }


# -------------------------------------------------------------------------- parsing

def _parse_cookie_date(text: str) -> datetime | None:
    """RFC 6265 section 5.1.1 cookie-date algorithm; ``None`` when it fails."""
    time_ = day = month = year = None
    for token in _DATE_DELIM_RE.split(text):
        if not token:
            continue
        if time_ is None:
            m = _DATE_TIME_RE.match(token)
            if m:
                time_ = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
                continue
        if day is None:
            m = _DATE_DAY_RE.match(token)
            if m:
                day = int(m.group(1))
                continue
        if month is None and _lower(token[:3]) in _MONTHS:
            month = _MONTHS.index(_lower(token[:3])) + 1
            continue
        if year is None:
            m = _DATE_YEAR_RE.match(token)
            if m:
                year = int(m.group(1))
    if time_ is None or day is None or month is None or year is None:
        return None
    if 70 <= year <= 99:
        year += 1900
    elif 0 <= year <= 69:
        year += 2000
    if year < 1601 or not 1 <= day <= 31 or time_[0] > 23 or time_[1] > 59 or time_[2] > 59:
        return None
    try:
        return datetime(year, month, day, time_[0], time_[1], time_[2], tzinfo=timezone.utc)
    except ValueError:      # e.g. 31 February
        return None


def parse_set_cookie(value: str | bytes) -> Cookie:
    """Parse one ``Set-Cookie`` header value with browser (RFC 6265bis) rules.

    A leading ``Set-Cookie:`` and a trailing line break are tolerated so raw
    header lines can be passed. Unknown attributes are kept in ``extensions``;
    a repeated attribute overrides the earlier one. Input longer than 16 KiB is
    cut and only the first 64 attributes are read. Raises ``TypeError`` for
    anything that is not ``str`` or ``bytes``.
    """
    if not isinstance(value, (str, bytes, bytearray)):
        raise TypeError("Set-Cookie value must be str or bytes")
    text = bound(value, MAX_SET_COOKIE_CHARS).rstrip("\r\n")
    m = _HEADER_NAME_RE.match(text)
    if m:
        text = text[m.end():]

    rejected = "control-character" if _CTL_RE.search(text) else ""
    pair, has_attributes, rest = text.partition(";")
    if "=" in pair:
        name, _, cookie_value = pair.partition("=")
    else:
        name, cookie_value = "", pair
    name = name.strip(" \t")
    cookie_value = cookie_value.strip(" \t")
    if not rejected:
        if not name and not cookie_value:
            rejected = "empty"
        elif _octets(name) + _octets(cookie_value) > MAX_NAME_VALUE_OCTETS:
            rejected = "too-large"

    domain = path = expires = max_age = same_site_raw = None
    secure = http_only = partitioned = False
    same_site = priority = ""
    extensions: list[tuple[str, str]] = []
    attributes = rest.split(";", MAX_ATTRIBUTES)[:MAX_ATTRIBUTES] if has_attributes else ()
    for attribute in attributes:
        attr_name, _, attr_value = attribute.partition("=")
        attr_name = attr_name.strip(" \t")
        attr_value = attr_value.strip(" \t")
        if not attr_name and not attr_value:
            continue
        if _octets(attr_value) > MAX_ATTRIBUTE_VALUE_OCTETS:
            continue
        key = _lower(attr_name)
        if key == "expires":
            parsed = _parse_cookie_date(attr_value)
            if parsed is not None:
                expires = parsed
        elif key == "max-age":
            if _MAX_AGE_RE.fullmatch(attr_value):
                max_age = max(-_MAX_AGE_CLAMP, min(_MAX_AGE_CLAMP, int(attr_value)))
        elif key == "domain":
            host = attr_value[1:] if attr_value.startswith(".") else attr_value
            domain = _lower(host) or None
        elif key == "path":
            path = attr_value if attr_value.startswith("/") else None
        elif key == "secure":
            secure = True
        elif key == "httponly":
            http_only = True
        elif key == "samesite":
            same_site_raw = attr_value
            same_site = {"strict": "Strict", "lax": "Lax", "none": "None"}.get(_lower(attr_value), "")
        elif key == "partitioned":
            partitioned = True
        elif key == "priority":
            priority = {"low": "Low", "medium": "Medium", "high": "High"}.get(_lower(attr_value), "")
        elif len(extensions) < MAX_EXTENSION_ATTRIBUTES:
            extensions.append((attr_name[:256], attr_value))

    return Cookie(
        name=name, value=cookie_value, domain=domain, path=path, expires=expires,
        max_age=max_age, secure=secure, http_only=http_only, same_site=same_site,
        same_site_raw=same_site_raw, partitioned=partitioned, priority=priority,
        extensions=tuple(extensions), rejected=rejected,
    )


def parse_cookie_header(value: str | bytes) -> list[tuple[str, str]]:
    """Split a request ``Cookie`` header into ``(name, value)`` pairs.

    Lenient on purpose: order and duplicates are kept, surrounding spaces are
    trimmed, quotes are left as sent, and a piece without ``=`` is returned as a
    nameless cookie ``("", piece)`` (that is how browsers serialise one). At
    most 256 KiB and 2000 pairs are read. Raises ``TypeError`` for anything that
    is not ``str`` or ``bytes``.
    """
    if not isinstance(value, (str, bytes, bytearray)):
        raise TypeError("Cookie header value must be str or bytes")
    text = bound(value, MAX_COOKIE_HEADER_CHARS).rstrip("\r\n")
    if _lower(text[:7]) == "cookie:":
        text = text[7:]
    pairs: list[tuple[str, str]] = []
    for piece in text.split(";", MAX_COOKIE_PAIRS)[:MAX_COOKIE_PAIRS]:
        piece = piece.strip(" \t")
        if not piece:
            continue
        if "=" in piece:
            name, _, cookie_value = piece.partition("=")
            pairs.append((name.strip(" \t"), cookie_value.strip(" \t")))
        else:
            pairs.append(("", piece))
    return pairs


# ------------------------------------------------------------------- classification

_PREFIXES = ("__Host-Http-", "__Host-", "__Secure-", "__Http-")


def _name_prefix(name: str) -> str:
    lowered = _lower(name[:16])
    for prefix in _PREFIXES:
        if lowered.startswith(_lower(prefix)):
            return prefix
    return ""


_ANALYTICS_EXACT = frozenset({
    "_ga", "_gid", "_gat", "_fbp", "_fbc", "_clck", "_clsk", "_uetsid", "_uetvid", "_dd_s",
    "hubspotutk", "_mkto_trk", "nid", "ide", "_scid", "_pin_unauth", "_rdt_uuid", "_ttp",
    "_tt_enable_cookie", "muid", "__gads", "__gpi", "__qca", "_parsely_visitor", "s_cc",
    "s_sq", "s_vi", "s_ecid", "__stripe_mid", "__stripe_sid", "_shopify_y", "_shopify_s",
})
_ANALYTICS_PREFIXES = (
    "_ga_", "_gat_", "_gac_", "_gcl_", "__utm", "_hj", "_pk_", "amplitude_", "amp_", "_vwo",
    "_vis_opt_", "optimizely", "intercom-", "ajs_", "_sp_", "_ym", "__hs", "amcv_", "amcvs_",
)
_ANALYTICS_SUFFIXES = ("_mixpanel", "_posthog")
_CONSENT_EXACT = frozenset({
    "optanonconsent", "optanonalertboxclosed", "euconsent", "euconsent-v2", "usprivacy",
    "cookie_notice_accepted", "cookiecontrol", "cc_cookie", "didomi_token", "gdpr",
    "borlabs-cookie", "cookies_accepted", "cookiesaccepted", "cookie_policy",
})
_CONSENT_PREFIXES = (
    "cookielawinfo-", "cmplz_", "_iub_cs-", "cookieyes", "osano_consentmanager", "onetrust",
    "eupubconsent", "cookieconsent", "cookie_consent", "cookie-consent",
)
_INFRA_EXACT = frozenset({
    "awsalb", "awsalbcors", "awselb", "awselbcors", "awsalbtg", "awsalbtgcors", "__cf_bm",
    "__cfduid", "_cfuvid", "cf_clearance", "__cflb", "__cfruid", "ak_bmsc", "bm_sv", "bm_sz",
    "_abck", "route", "serverid", "arraffinity", "arraffinitysamesite", "datadome",
})
_INFRA_PREFIXES = ("bigipserver", "incap_ses_", "visid_incap_", "nlbi_", "akavpau_")
_CSRF_MARKERS = ("csrf", "xsrf", "antiforgery", "anti-forgery", "requestverificationtoken",
                 "authenticity_token")
_SESSION_EXACT = frozenset({
    "sid", "hsid", "ssid", "symfony", "cfid", "cftoken", ".aspxauth",
    ".aspnet.applicationcookie", ".aspnetcore.cookies", "keycloak_identity",
})
_SESSION_PREFIXES = ("sess", "ssess", "wordpress_logged_in_", "wordpress_sec_",
                     ".aspnetcore.identity.")
_SESSION_TOKENS = frozenset({"sess", "sid", "sessid", "ssid"})
_AUTH_TOKENS = frozenset({
    "auth", "authn", "authz", "authorization", "authentication", "bearer", "sso", "oidc",
    "saml", "apikey", "secret", "password", "passwd", "credential", "credentials",
    "remember", "rememberme", "identity",
})
_AUTH_MARKERS = ("token", "jwt", "oauth")
_CAMEL_RE = re.compile(r"([a-z0-9])([A-Z])")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9]+")


def classify_cookie_name(name: str) -> str:
    """Classify a cookie name by convention into one of :data:`COOKIE_CLASSES`.

    ``analytics``, ``consent`` and ``infrastructure`` (load balancer, CDN and
    bot-management cookies) are skipped by :func:`analyze_cookies`.
    """
    raw = str(name)[:256]
    prefix = _name_prefix(raw)
    raw = raw[len(prefix):]
    lowered = _lower(raw)
    if not lowered:
        return "other"
    tokens = frozenset(t for t in _TOKEN_SPLIT_RE.split(_lower(_CAMEL_RE.sub(r"\1 \2", raw))) if t)

    if lowered in _INFRA_EXACT or lowered.startswith(_INFRA_PREFIXES):
        return "infrastructure"
    if (lowered in _ANALYTICS_EXACT or lowered.startswith(_ANALYTICS_PREFIXES)
            or lowered.endswith(_ANALYTICS_SUFFIXES)):
        return "analytics"
    if lowered in _CONSENT_EXACT or lowered.startswith(_CONSENT_PREFIXES) or "consent" in tokens:
        return "consent"
    if any(marker in lowered for marker in _CSRF_MARKERS):
        return "csrf"
    if (lowered in _SESSION_EXACT or lowered.startswith(_SESSION_PREFIXES)
            or "session" in lowered or "sessid" in lowered or tokens & _SESSION_TOKENS):
        return "session"
    if (tokens & _AUTH_TOKENS or any(marker in lowered for marker in _AUTH_MARKERS)
            or ("api" in tokens and "key" in tokens)):
        return "auth"
    return "other"


# ------------------------------------------------------------------- value analysis

def shannon_entropy(value: Any) -> float:
    """Shannon entropy of ``value`` in bits per character (first 4096 characters)."""
    text = bound(value, 4096)
    if not text:
        return 0.0
    total = len(text)
    entropy = -sum((n / total) * math.log2(n / total) for n in Counter(text).values())
    return max(0.0, entropy)


def _analysis_value(value: str) -> str:
    """Value as an application would see it: unquoted and percent-decoded once."""
    text = value[:MAX_NAME_VALUE_OCTETS]
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1]
    if "%" in text:
        text = unquote(text)
    return text


# The payload must start like a JSON object too, otherwise signed session blobs
# (itsdangerous: payload.timestamp.signature) would be reported as JWTs.
_JWS_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,2048}\.eyJ[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{0,1024}")
_JWE_RE = re.compile(
    r"eyJ[A-Za-z0-9_-]{4,2048}\.[A-Za-z0-9_-]{0,1024}\.[A-Za-z0-9_-]{1,512}"
    r"\.[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{1,512}"
)


def _b64_bytes(text: str) -> bytes:
    """Decode a base64/base64url run (4-aligned prefix); ``b""`` when it is not one."""
    chunk = text.replace("-", "+").replace("_", "/")
    chunk = chunk[: len(chunk) // 4 * 4]
    try:
        return base64.b64decode(chunk, validate=True)
    except (binascii.Error, ValueError):
        return b""


def _jwt_shape(text: str) -> dict | None:
    """``{"form", "alg", "unsigned"}`` when ``text`` has the shape of a JWT."""
    if _lower(text[:7]) == "bearer ":
        text = text[7:]
    if _JWS_RE.fullmatch(text):
        form = "jws"
    elif _JWE_RE.fullmatch(text):
        form = "jwe"
    else:
        return None
    segments = text.split(".")
    head = segments[0]
    try:
        header = json.loads(_b64_bytes(head + "=" * (-len(head) % 4)).decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(header, dict) or not isinstance(header.get("alg"), str):
        return None
    alg = clip(header["alg"], 24)
    unsigned = form == "jws" and (_lower(alg) == "none" or not segments[2])
    return {"form": form, "alg": alg, "unsigned": unsigned}


_B64_HEAD_RE = re.compile(r"[A-Za-z0-9+/_-]{8,64}")
_PHP_RE = re.compile(r'(?:a:[0-9]{1,6}:\{|[OC]:[0-9]{1,4}:"|s:[0-9]{1,6}:")')
_JSON_OPENERS = ('{"', "[{", '["')
_NATIVE_FORMATS = frozenset({
    "java-serialization", "dotnet-binaryformatter", "dotnet-viewstate", "python-pickle",
    "ruby-marshal", "php-serialize",
})
_FORMAT_CONFIDENCE = {
    "java-serialization": 0.8, "dotnet-binaryformatter": 0.8, "php-serialize": 0.7,
    "json": 0.7, "python-pickle": 0.6, "ruby-marshal": 0.6, "dotnet-viewstate": 0.5,
    "gzip": 0.5, "zlib": 0.5,
}


def _serialized_format(text: str) -> tuple[str, str]:
    """``(format, encoding)`` for values that look like serialised data, else ``("", "")``."""
    if _lower(text[:8]) == "aced0005":
        return "java-serialization", "hex"
    if text.lstrip(" \t")[:2] in _JSON_OPENERS:
        return "json", "plain"
    if _PHP_RE.match(text):
        return "php-serialize", "plain"

    dotted = text.startswith(".")
    m = _B64_HEAD_RE.match(text[1:] if dotted else text)
    head = _b64_bytes(m.group(0)) if m else b""
    if len(head) < 4:
        return "", ""
    if head.startswith(b"\xac\xed\x00\x05"):
        return "java-serialization", "base64"
    if head.startswith(b"\x00\x01\x00\x00\x00\xff\xff\xff\xff"):
        return "dotnet-binaryformatter", "base64"
    if head.startswith(b"\xff\x01"):
        return "dotnet-viewstate", "base64"
    if head[0] == 0x80 and (
        (head[1] in (4, 5) and head[2] == 0x95) or (head[1] in (2, 3) and head[2] in b"}](cXKU")
    ):
        return "python-pickle", "base64"
    if head.startswith(b"\x04\x08") and head[2] in b'{[oIu:"':
        return "ruby-marshal", "base64"
    if head.startswith(b"\x1f\x8b\x08"):
        return "gzip", "base64"
    # itsdangerous marks a compressed payload with a leading dot.
    if dotted and head[0] == 0x78 and head[1] in (0x01, 0x9c, 0xda):
        return "zlib", "base64"
    if all(32 <= b < 127 or b in (9, 10, 13) for b in head):
        decoded = head.decode("ascii")
        if decoded.lstrip()[:2] in _JSON_OPENERS:
            return "json", "base64"
        if _PHP_RE.match(decoded):
            return "php-serialize", "base64"
    return "", ""


# -------------------------------------------------------------------- scope helpers

# Not the Public Suffix List: common registry and shared-hosting suffixes only.
_SUFFIX_LIKE = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au", "co.nz",
    "co.jp", "ne.jp", "or.jp", "co.kr", "co.in", "co.il", "org.il", "ac.il", "co.za",
    "com.br", "com.cn", "com.mx", "com.tr", "com.sg", "com.hk", "com.tw", "com.ar",
    "github.io", "gitlab.io", "herokuapp.com", "appspot.com", "cloudfront.net",
    "azurewebsites.net", "web.app", "firebaseapp.com", "netlify.app", "vercel.app",
    "pages.dev", "workers.dev", "blogspot.com", "amazonaws.com", "s3.amazonaws.com",
})


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _suffix_like(domain: str) -> bool:
    if _is_ip(domain):
        return False
    return "." not in domain.strip(".") or domain.strip(".") in _SUFFIX_LIKE


def _origin(url: Any) -> tuple[str, str]:
    """``(scheme, host)`` of ``url``; scheme is ``"https"``, ``"http"`` or ``""`` (unknown)."""
    if not isinstance(url, (str, bytes, bytearray)):
        return "", ""
    text = bound(url, 4096).strip()
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
    except ValueError:
        return "", ""
    scheme = {"https": "https", "wss": "https", "http": "http", "ws": "http"}.get(
        _lower(parts.scheme), "")
    return scheme, _lower(host).rstrip(".")


def _coerce_now(now: Any) -> datetime | None:
    if now is None:
        return None
    if isinstance(now, datetime):
        return now.replace(tzinfo=timezone.utc) if now.tzinfo is None else now
    if isinstance(now, (int, float)) and not isinstance(now, bool):
        try:
            return datetime.fromtimestamp(now, timezone.utc)
        except (OverflowError, OSError, ValueError):
            raise ValueError("now is out of range") from None
    raise TypeError("now must be a datetime, epoch seconds or None")


def _lifetime(cookie: Cookie, now: datetime | None) -> int | None:
    """Requested lifetime in seconds; ``Max-Age`` wins over ``Expires`` as in browsers."""
    if cookie.max_age is not None:
        return cookie.max_age
    if cookie.expires is not None and now is not None:
        return int((cookie.expires - now).total_seconds())
    return None


def _is_deletion(cookie: Cookie, now: datetime | None) -> bool:
    if cookie.max_age is not None:
        return cookie.max_age <= 0
    if cookie.expires is not None:
        if now is not None:
            return cookie.expires <= now
        return cookie.expires.year < _STALE_EXPIRES_YEAR
    return False


def _evidence(cookie: Cookie) -> str:
    parts = [f"{clip(cookie.name, 64)}={redact(cookie.value)}"]
    if cookie.domain is not None:
        parts.append("Domain=" + clip(cookie.domain, 64))
    if cookie.path is not None:
        parts.append("Path=" + clip(cookie.path, 48))
    if cookie.max_age is not None:
        parts.append(f"Max-Age={cookie.max_age}")
    if cookie.expires is not None:
        parts.append("Expires=" + cookie.expires.strftime("%Y-%m-%dT%H:%M:%SZ"))
    if cookie.secure:
        parts.append("Secure")
    if cookie.http_only:
        parts.append("HttpOnly")
    if cookie.same_site_raw is not None:
        parts.append("SameSite=" + clip(cookie.same_site_raw, 16))
    if cookie.partitioned:
        parts.append("Partitioned")
    return "; ".join(parts)


# ------------------------------------------------------------------------- analysis

def _analyze_one(index: int, cookie: Cookie, scheme: str, host: str,
                 now: datetime | None) -> list[Signal]:
    label = clip(cookie.name, 48) or "(nameless)"
    location = f"set-cookie[{index}]:{clip(cookie.name, 64)}"
    evidence = _evidence(cookie)
    out: list[Signal] = []

    def noun() -> str:
        return "cookie" if cls == "other" else f"{cls} cookie"

    def emit(kind: str, title: str, severity: str, confidence: float,
             refs: tuple = (_REF_MDN,), **detail: Any) -> None:
        base = {"cookie": clip(cookie.name, 128), "class": cls}
        base.update(detail)
        out.append(Signal(analyzer=ANALYZER, kind=f"cookies.{kind}", title=title,
                          severity=severity, confidence=confidence, evidence=evidence,
                          location=location, detail=base, references=refs))

    cls = classify_cookie_name(cookie.name)
    if cookie.rejected:
        emit("rejected", f"Set-Cookie for '{label}' would be ignored by browsers "
             f"({cookie.rejected})", "info", 0.8, (_REF_RFC,), reason=cookie.rejected)
        return out
    if cls in _IGNORED_CLASSES or _is_deletion(cookie, now):
        return out

    text = _analysis_value(cookie.value)
    jwt = _jwt_shape(text) if text else None
    if jwt and cls == "other":
        cls = "auth"            # a bearer-style token under a neutral name
    sensitive = cls in _SENSITIVE_CLASSES

    # -- Secure -----------------------------------------------------------------
    if not cookie.secure:
        if scheme == "https":
            emit("secure-missing", f"Secure attribute is missing on {noun()} '{label}' "
                 "set over HTTPS", "medium" if sensitive else "low",
                 0.8 if sensitive else 0.6 if cls == "csrf" else 0.5, scheme=scheme)
        elif scheme == "" and sensitive:
            emit("secure-missing", f"Secure attribute is missing on {noun()} '{label}' "
                 "(response scheme unknown)", "low", 0.4, scheme="unknown")
    elif scheme == "http" and host not in ("localhost", "127.0.0.1", "::1"):
        emit("secure-over-http", f"Cookie '{label}' carries Secure but was set over plain "
             "HTTP; browsers ignore it", "info", 0.7, (_REF_RFC,), scheme=scheme)

    # -- HttpOnly ---------------------------------------------------------------
    if not cookie.http_only and sensitive:
        emit("httponly-missing", f"HttpOnly attribute is missing on {noun()} '{label}'",
             "medium" if cls == "session" else "low", 0.7 if cls == "session" else 0.5,
             (_REF_MDN, _REF_SESSION))

    # -- SameSite / Partitioned -------------------------------------------------
    if cookie.same_site == "None":
        if not cookie.secure:
            emit("samesite-none-insecure", f"Cookie '{label}' sets SameSite=None without "
                 "Secure; browsers reject it", "low", 0.9, (_REF_MDN, _REF_RFC))
        else:
            emit("samesite-none", f"SameSite=None on {noun()} '{label}': it is sent on "
                 "cross-site requests", "low" if sensitive or cls == "csrf" else "info", 0.6)
    elif cookie.same_site_raw is not None and not cookie.same_site:
        emit("samesite-invalid", f"Cookie '{label}' has an unrecognised SameSite value; "
             "browsers apply their default", "info", 0.7, (_REF_RFC,),
             same_site=clip(cookie.same_site_raw, 32))
    elif cookie.same_site_raw is None and sensitive:
        emit("samesite-missing", f"SameSite attribute is missing on {noun()} '{label}'; "
             "the browser default applies", "low", 0.6)
    if cookie.partitioned and not cookie.secure:
        emit("partitioned-insecure", f"Cookie '{label}' sets Partitioned without Secure; "
             "browsers reject it", "low", 0.8)

    # -- name prefixes ----------------------------------------------------------
    prefix = cookie.prefix
    broken: list[str] = []
    if prefix:
        if not cookie.secure:
            broken.append("Secure attribute required")
        if scheme == "http":
            broken.append("must be set from a secure origin")
        if prefix.startswith("__Host-"):
            if cookie.domain is not None:
                broken.append("Domain attribute not allowed")
            if cookie.path != "/":
                broken.append("Path=/ required")
        if prefix.endswith("Http-") and not cookie.http_only:
            broken.append("HttpOnly attribute required")
    elif not cookie.name and _lower(cookie.value[:9]).startswith(("__secure-", "__host-")):
        prefix = "(nameless)"
        broken.append("nameless cookie whose value starts with a reserved prefix")
    if broken:
        emit("prefix-violation", f"Cookie '{label}' breaks the {prefix} prefix rules; "
             "browsers reject it", "medium", 0.9, (_REF_MDN, _REF_RFC),
             prefix=prefix, violations=broken)

    # -- Domain -----------------------------------------------------------------
    domain = cookie.domain
    if domain is not None and domain != host:
        shown = clip(domain, 128)
        if host and (_is_ip(host) or not host.endswith("." + domain)):
            emit("domain-mismatch", f"Domain attribute of cookie '{label}' does not match the "
                 "response host; browsers ignore the cookie", "low", 0.8, (_REF_RFC,),
                 domain=shown, host=clip(host, 128))
        elif _suffix_like(domain):
            emit("domain-public-suffix", f"Domain attribute of cookie '{label}' looks like a "
                 "public suffix or a single label", "low", 0.6 if host else 0.5, (_REF_RFC,),
                 domain=shown, host=clip(host, 128))
        elif host:
            emit("domain-broad", f"{noun().capitalize()} '{label}' is scoped to parent "
                 f"domain {clip(domain, 64)} and shared with every subdomain",
                 "low" if sensitive or cls == "csrf" else "info", 0.7 if sensitive else 0.6,
                 domain=shown, host=clip(host, 128),
                 extra_labels=host.count(".") - domain.count("."))

    # -- lifetime ---------------------------------------------------------------
    lifetime = _lifetime(cookie, now)
    if sensitive and lifetime is not None and lifetime > LONG_LIFETIME_SECONDS:
        days = lifetime // 86_400
        emit("long-lifetime", f"{noun().capitalize()} '{label}' requests a lifetime of "
             f"{days} days", "low", 0.6, (_REF_SESSION,), lifetime_seconds=lifetime,
             lifetime_days=days, source="max-age" if cookie.max_age is not None else "expires",
             capped_by_browsers=lifetime > MAX_AGE_BROWSER_CAP)

    if not text:
        return out

    # -- value shape ------------------------------------------------------------
    fmt = ""
    if jwt:
        script_readable = not cookie.http_only
        title = f"JWT-shaped value observed in cookie '{label}'"
        if jwt["unsigned"]:
            title = f"Unsigned JWT-shaped value (alg none or empty signature) in cookie '{label}'"
        elif script_readable:
            title += " readable by scripts"
        emit("jwt-value", title, "medium" if jwt["unsigned"] else "low" if script_readable
             else "info", 0.8, (_REF_JWT,), form=jwt["form"], alg=jwt["alg"],
             unsigned=jwt["unsigned"], script_readable=script_readable)
    else:
        fmt, encoding = _serialized_format(text)
        if fmt:
            emit("serialized-value", f"Value of cookie '{label}' looks like serialised data "
                 f"({fmt}); inspect how the server reads it", "info", _FORMAT_CONFIDENCE[fmt],
                 (_REF_DESER,), format=fmt, encoding=encoding,
                 native_object_format=fmt in _NATIVE_FORMATS)

    # -- session identifier strength --------------------------------------------
    if cls == "session" and not jwt and not fmt:
        length = len(text)
        per_char = shannon_entropy(text)
        bits = per_char * min(length, 4096)
        reason = ""
        if length < MIN_SESSION_ID_CHARS:
            reason = "short"
        elif text.isascii() and text.isdigit() and length <= 19:
            reason = "numeric"
        elif bits < MIN_SESSION_ID_BITS:
            reason = "repetitive"
        if reason:
            emit("weak-session-id", f"Session cookie '{label}' holds a {reason} identifier "
                 f"({length} characters)", "low", 0.7 if length < 8 else 0.5, (_REF_SESSION,),
                 reason=reason, length=length, entropy_bits_per_char=round(per_char, 2),
                 estimated_bits=round(bits, 1))
    return out


def _duplicate_signals(entries: list[tuple[int, Cookie]]) -> list[Signal]:
    groups: dict[str, list[tuple[int, Cookie]]] = {}
    for index, cookie in entries:
        groups.setdefault(cookie.name, []).append((index, cookie))
    out: list[Signal] = []
    for name in sorted(groups):
        members = groups[name]
        scopes = sorted({(c.domain or "", c.path or "") for _, c in members})
        if len(scopes) < 2:
            continue
        cls = classify_cookie_name(name)
        shown = [f"Domain={clip(d, 64) or '(host-only)'}; Path={clip(p, 48) or '(default)'}"
                 for d, p in scopes]
        out.append(Signal(
            analyzer=ANALYZER, kind="cookies.duplicate-scope",
            title=f"Cookie '{clip(name, 48) or '(nameless)'}' is set {len(members)} times with "
                  f"{len(scopes)} different scopes",
            severity="low" if cls in _SENSITIVE_CLASSES else "info", confidence=0.7,
            evidence=f"{clip(name, 64)}: " + " | ".join(shown[:4]),
            location=f"set-cookie:{clip(name, 64)}",
            detail={"cookie": clip(name, 128), "class": cls, "scopes": shown[:16],
                    "indexes": [i for i, _ in members][:32]},
            references=(_REF_RFC,),
        ))
    return out


def analyze_cookies(set_cookie_values: Iterable[str | bytes] | str | bytes | None, *,
                    url: str = "", now: datetime | float | None = None) -> list[Signal]:
    """Review ``Set-Cookie`` header values and return sorted review signals.

    ``set_cookie_values`` is one value per ``Set-Cookie`` header (a single
    string is accepted; embedded line breaks separate values). ``url`` is the
    response URL: its scheme enables the HTTPS checks and its host the
    ``Domain`` checks; without it those checks are reduced. ``now`` (aware
    ``datetime`` or epoch seconds) enables ``Expires``-based lifetime checks.

    Analytics, consent and infrastructure cookies, and cookie deletions, produce
    no signals. Items that are not ``str``/``bytes`` are skipped; at most 500
    values are analysed (a ``cookies.truncated`` signal marks the cut). Raises
    ``TypeError`` when ``set_cookie_values`` is not iterable or ``now`` has an
    unsupported type, ``ValueError`` when ``now`` is out of range.
    """
    clock = _coerce_now(now)
    scheme, host = _origin(url)
    if set_cookie_values is None:
        return []
    if isinstance(set_cookie_values, (str, bytes, bytearray)):
        set_cookie_values = [set_cookie_values]

    values: list[str] = []
    truncated = False
    for examined, item in enumerate(set_cookie_values):
        if len(values) > MAX_COOKIES or examined >= 4 * MAX_COOKIES:
            truncated = True
            break
        if not isinstance(item, (str, bytes, bytearray)):
            continue
        # Only CR/LF separate values; other control characters stay in place so
        # the parser can report the header as one a browser would drop.
        text = bound(item, MAX_INPUT_CHARS).replace("\r\n", "\n").replace("\r", "\n")
        for line in text.split("\n", MAX_COOKIES + 1)[: MAX_COOKIES + 1]:
            if line.strip(" \t"):
                values.append(line)
    truncated = truncated or len(values) > MAX_COOKIES
    values = values[:MAX_COOKIES]

    signals: list[Signal] = []
    live: list[tuple[int, Cookie]] = []
    for index, raw in enumerate(values):
        cookie = parse_set_cookie(raw)
        signals.extend(_analyze_one(index, cookie, scheme, host, clock))
        if (not cookie.rejected and not _is_deletion(cookie, clock)
                and classify_cookie_name(cookie.name) not in _IGNORED_CLASSES):
            live.append((index, cookie))
    signals.extend(_duplicate_signals(live))
    if truncated:
        signals.append(Signal(
            analyzer=ANALYZER, kind="cookies.truncated",
            title=f"More than {MAX_COOKIES} Set-Cookie values supplied; the rest were not analysed",
            severity="info", confidence=1.0, location="set-cookie",
            detail={"analysed": MAX_COOKIES},
        ))
    return sort_signals(signals)
