"""Passive audit of HTTP response security headers.

Purpose
-------
Given the headers of one captured HTTP response, parse the browser-enforced
hardening headers and report what a reviewer should look at:

* ``Strict-Transport-Security`` (max-age, includeSubDomains, preload
  eligibility; only meaningful on HTTPS responses),
* ``X-Frame-Options`` (valid values, deprecated ``ALLOW-FROM``, disagreement
  with CSP ``frame-ancestors``),
* ``X-Content-Type-Options``, ``Referrer-Policy`` (weak values and the
  "last recognised value wins" fallback rule),
* ``Permissions-Policy`` (structured-field syntax, wildcard grants for
  sensitive features),
* ``Cross-Origin-Opener-Policy`` / ``-Embedder-Policy`` / ``-Resource-Policy``,
* deprecated or harmful headers (``X-XSS-Protection``, ``Public-Key-Pins``,
  ``Expect-CT``, ``Feature-Policy``, legacy CSP header names),
* information-disclosure headers (``Server`` with a version, ``X-Powered-By``,
  ``X-AspNet-Version``, ``X-Debug-Token`` and similar).

Limits
------
* Offline and pure: the function only transforms the data it is given.
* One response at a time. The status code is not known, so "missing" signals
  on redirects or error pages still need a human look.
* Content-Security-Policy is *not* analysed here (the CSP analyzer owns it).
  This module only notes whether a CSP header is present and reads the
  ``frame-ancestors`` directive to compare it with ``X-Frame-Options``.
* Preload "eligibility" is the header-level part only. The redirect and
  apex-domain requirements of the preload list cannot be seen in one response.
* Permissions-Policy feature names are not checked against a registry, because
  that list changes between browser releases.
* Every signal is a review priority, never a vulnerability verdict. Missing
  hardening headers stay at "info"/"low".
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from .base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "HEADER_REFERENCE",
    "HeaderGrade",
    "HstsPolicy",
    "PermissionsPolicy",
    "analyze_security_headers",
    "effective_referrer_policy",
    "grade_security_headers",
    "parse_hsts",
    "parse_permissions_policy",
]

ANALYZER = "security_headers"

# Input bounds. Header data is target-controlled, so all work is capped up front.
MAX_HEADER_PAIRS = 20_000
MAX_NAME_CHARS = 128
MAX_VALUE_CHARS = 16_384
MAX_VALUES_PER_HEADER = 20
MAX_LIST_ITEMS = 64
MAX_SF_MEMBERS = 256
MAX_GRADE_SIGNALS = 10_000

HSTS_SIX_MONTHS = 15_552_000
HSTS_ONE_YEAR = 31_536_000

_MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
_OWASP_PROJECT = "https://owasp.org/www-project-secure-headers/"
_OWASP_CHEATSHEET = "https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html"
_OWASP_FINGERPRINT = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server"
)

#: Header name -> documentation URL (MDN where a page exists, otherwise OWASP).
HEADER_REFERENCE: dict[str, str] = {
    "Strict-Transport-Security": _MDN + "Strict-Transport-Security",
    "X-Frame-Options": _MDN + "X-Frame-Options",
    "X-Content-Type-Options": _MDN + "X-Content-Type-Options",
    "Referrer-Policy": _MDN + "Referrer-Policy",
    "Permissions-Policy": _MDN + "Permissions-Policy",
    "Feature-Policy": _MDN + "Permissions-Policy",
    "Cross-Origin-Opener-Policy": _MDN + "Cross-Origin-Opener-Policy",
    "Cross-Origin-Embedder-Policy": _MDN + "Cross-Origin-Embedder-Policy",
    "Cross-Origin-Resource-Policy": _MDN + "Cross-Origin-Resource-Policy",
    "Content-Security-Policy": _MDN + "Content-Security-Policy",
    "Content-Security-Policy-Report-Only": _MDN + "Content-Security-Policy-Report-Only",
    "X-Content-Security-Policy": _MDN + "Content-Security-Policy",
    "X-WebKit-CSP": _MDN + "Content-Security-Policy",
    "X-XSS-Protection": _MDN + "X-XSS-Protection",
    "Expect-CT": _MDN + "Expect-CT",
    "Public-Key-Pins": _OWASP_CHEATSHEET + "#public-key-pins-hpkp",
    "Public-Key-Pins-Report-Only": _OWASP_CHEATSHEET + "#public-key-pins-hpkp",
    "Server": _MDN + "Server",
    "Via": _MDN + "Via",
    "X-Powered-By": _OWASP_CHEATSHEET + "#x-powered-by",
    "X-AspNet-Version": _OWASP_CHEATSHEET + "#x-aspnet-version",
    "X-AspNetMvc-Version": _OWASP_CHEATSHEET + "#x-aspnetmvc-version",
    "X-Debug-Token": _OWASP_FINGERPRINT,
    "X-Debug-Token-Link": _OWASP_FINGERPRINT,
}

# Disclosure headers: lower-case name -> (display name, class, severity).
# "debug" values are fully redacted because they can carry tokens or dumps.
_DISCLOSURE_HEADERS: dict[str, tuple[str, str, str]] = {
    "x-aspnet-version": ("X-AspNet-Version", "framework-version", "low"),
    "x-aspnetmvc-version": ("X-AspNetMvc-Version", "framework-version", "low"),
    "x-debug-token": ("X-Debug-Token", "debug", "low"),
    "x-debug-token-link": ("X-Debug-Token-Link", "debug", "low"),
    "x-debug-exception": ("X-Debug-Exception", "debug", "low"),
    "x-debug-exception-file": ("X-Debug-Exception-File", "debug", "low"),
    "x-debug-info": ("X-Debug-Info", "debug", "low"),
    "x-debug": ("X-Debug", "debug", "low"),
    "x-chromelogger-data": ("X-ChromeLogger-Data", "debug", "low"),
    "x-chromephp-data": ("X-ChromePhp-Data", "debug", "low"),
    "x-generator": ("X-Generator", "internal-detail", "info"),
    "x-powered-cms": ("X-Powered-CMS", "internal-detail", "info"),
    "x-runtime": ("X-Runtime", "internal-detail", "info"),
    "x-version": ("X-Version", "internal-detail", "info"),
    "x-app-version": ("X-App-Version", "internal-detail", "info"),
    "x-application-context": ("X-Application-Context", "internal-detail", "info"),
    "x-backend-server": ("X-Backend-Server", "internal-detail", "info"),
    "x-backend": ("X-Backend", "internal-detail", "info"),
    "x-served-by": ("X-Served-By", "internal-detail", "info"),
    "x-envoy-upstream-service-time": ("X-Envoy-Upstream-Service-Time", "internal-detail", "info"),
    "x-sourcemap": ("X-SourceMap", "source-map", "info"),
    "sourcemap": ("SourceMap", "source-map", "info"),
}

_CANONICAL: dict[str, str] = {name.lower(): name for name in HEADER_REFERENCE}
_CANONICAL.update({key: meta[0] for key, meta in _DISCLOSURE_HEADERS.items()})
_CANONICAL["content-type"] = "Content-Type"
_CANONICAL["cross-origin-opener-policy-report-only"] = "Cross-Origin-Opener-Policy-Report-Only"
_CANONICAL["cross-origin-embedder-policy-report-only"] = "Cross-Origin-Embedder-Policy-Report-Only"

_REFERRER_POLICIES = (
    # strictest first; the index is used to compare strength
    "no-referrer",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "origin",
    "origin-when-cross-origin",
    "no-referrer-when-downgrade",
    "unsafe-url",
)
_REFERRER_RANK = {name: rank for rank, name in enumerate(_REFERRER_POLICIES)}
# Values that are only understood in <meta name="referrer">, not in the header.
_REFERRER_LEGACY = frozenset({"never", "default", "always", "origin-when-crossorigin"})

_COOP_VALUES = ("unsafe-none", "same-origin-allow-popups", "same-origin", "noopener-allow-popups")
_COEP_VALUES = ("unsafe-none", "require-corp", "credentialless")
_CORP_VALUES = ("same-site", "same-origin", "cross-origin")

_SENSITIVE_FEATURES = frozenset({
    "accelerometer", "bluetooth", "browsing-topics", "camera", "clipboard-read",
    "display-capture", "geolocation", "gyroscope", "hid", "identity-credentials-get",
    "idle-detection", "local-fonts", "magnetometer", "microphone", "midi",
    "otp-credentials", "payment", "publickey-credentials-create",
    "publickey-credentials-get", "serial", "storage-access", "usb",
    "window-management", "xr-spatial-tracking",
})

_DIGITS = frozenset("0123456789")
_LCALPHA = frozenset("abcdefghijklmnopqrstuvwxyz")
_ALPHA = _LCALPHA | frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_SF_KEY_START = _LCALPHA | {"*"}
_SF_KEY_CHARS = _LCALPHA | _DIGITS | frozenset("_-.*")
_SF_TOKEN_CHARS = _ALPHA | _DIGITS | frozenset("!#$%&'*+-.^_`|~:/")
_SF_BINARY_CHARS = _ALPHA | _DIGITS | frozenset("+/=")

# Single, non-nested quantifiers only; inputs are bounded before these run.
_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|pwd|secret|"
    r"sig|signature|token)\s{0,2}[=:]\s{0,2})([^\s&;,\"'<>)]+)"
)
_SLASH_VERSION_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9_.+-]{0,40})/v?(\d{1,5}(?:\.[0-9A-Za-z-]{1,16}){0,5})(?!\w)"
)
_BARE_VERSION_RE = re.compile(r"(?<![\w./])v?(\d{1,5}(?:\.\d{1,6}){1,4})(?!\w)")
_OS_HINT_RE = re.compile(
    r"(?i)\((ubuntu|debian|centos|red hat|rhel|fedora|suse|freebsd|unix|win32|win64|amazon linux)"
)


# --------------------------------------------------------------------------- input

def _mask(value: Any) -> str:
    """Redact credential-like ``name=value`` pairs inside a header value."""
    text = bound(value, MAX_VALUE_CHARS)
    return _SECRET_PARAM_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)


def _show(value: Any, limit: int = 80) -> str:
    """Masked, clipped text for ``detail`` fields."""
    return clip(_mask(value), limit)


def _norm_name(name: Any) -> str:
    if isinstance(name, (bytes, bytearray)):
        name = bytes(name[: MAX_NAME_CHARS + 1]).decode("latin-1")
    if not isinstance(name, str) or len(name) > MAX_NAME_CHARS * 4:
        return ""
    name = name.strip().lower()
    return name if 0 < len(name) <= MAX_NAME_CHARS else ""


def _norm_value(value: Any) -> str | None:
    """One header value as bounded single-line text, or ``None`` for unusable types."""
    if value is None:
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, bytes, bytearray, int, float)):
        return None
    text = bound(value, MAX_VALUE_CHARS)
    return "".join(c if c >= " " and c != "\x7f" else " " for c in text).strip()


def _collect(headers: Any) -> tuple[dict[str, list[str]], int, bool]:
    """Group tracked headers by lower-case name.

    Returns ``(values by name, number of usable pairs seen, truncated flag)``.
    """
    if headers is None:
        return {}, 0, False
    if isinstance(headers, (str, bytes, bytearray)):
        raise TypeError("headers must be a mapping or an iterable of (name, value) pairs")
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            raise TypeError(
                "headers must be a mapping or an iterable of (name, value) pairs"
            ) from None
    store: dict[str, list[str]] = {}
    usable = 0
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
        if not key:
            continue
        usable += 1
        if key not in _CANONICAL:
            continue
        values = value if isinstance(value, (list, tuple)) else (value,)
        bucket = store.setdefault(key, [])
        for raw in values[: MAX_VALUES_PER_HEADER]:
            if len(bucket) >= MAX_VALUES_PER_HEADER:
                break
            text = _norm_value(raw)
            if text is not None:
                bucket.append(text)
    return {key: vals for key, vals in store.items() if vals}, usable, truncated


def _url_context(url: Any) -> tuple[str, bool]:
    """``(scheme, host_is_ip_literal)``; scheme is "" when it cannot be told."""
    if not isinstance(url, (str, bytes, bytearray)):
        return "", False
    text = bound(url, 4096).strip()
    low = text.lower()
    if low.startswith("https://"):
        scheme, rest = "https", text[8:]
    elif low.startswith("http://"):
        scheme, rest = "http", text[7:]
    else:
        return "", False
    for sep in "/?#":
        rest = rest.split(sep, 1)[0]
    host = rest.rsplit("@", 1)[-1]
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    else:
        host = host.split(":", 1)[0]
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return scheme, False
    return scheme, True


def _split_list(values: Iterable[str]) -> list[str]:
    """Comma-separated list members across repeated header lines (bounded)."""
    out: list[str] = []
    for value in values:
        for part in value.split(",", MAX_LIST_ITEMS)[: MAX_LIST_ITEMS]:
            part = part.strip()
            if part:
                out.append(part)
            if len(out) >= MAX_LIST_ITEMS:
                return out
    return out


@dataclass
class _Context:
    headers: dict[str, list[str]]
    scheme: str
    host_is_ip: bool
    is_html: bool | None
    truncated: bool
    signals: list[Signal] = field(default_factory=list)

    def get(self, name: str) -> list[str]:
        return self.headers.get(name, [])

    def missing_confidence(self, document_only: bool) -> float:
        if self.truncated:
            return 0.3
        if document_only and self.is_html is None:
            return 0.5
        return 0.85

    def add(
        self,
        slug: str,
        title: str,
        *,
        header: str,
        severity: str = "info",
        confidence: float = 0.9,
        value: str | None = None,
        detail: dict | None = None,
        evidence: str | None = None,
    ) -> None:
        if evidence is None:
            evidence = f"{header}: {_mask(value)}" if value is not None else ""
        info = dict(detail or {})
        if self.truncated:
            info["input_truncated"] = True
        references = [HEADER_REFERENCE[header]] if header in HEADER_REFERENCE else []
        if _OWASP_PROJECT not in references:
            references.append(_OWASP_PROJECT)
        self.signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.{slug}",
            title=title,
            severity=severity,
            confidence=confidence,
            evidence=evidence,
            location=f"header:{header}",
            detail=info,
            references=tuple(references),
        ))


# --------------------------------------------------------------------------- HSTS

@dataclass(frozen=True)
class HstsPolicy:
    """Parsed ``Strict-Transport-Security`` value (RFC 6797 section 6.1)."""

    valid: bool
    max_age: int | None = None
    include_subdomains: bool = False
    preload: bool = False
    errors: tuple = ()
    unknown_directives: tuple = ()

    @property
    def preload_eligible(self) -> bool:
        """Header-level preload-list requirements only."""
        return bool(
            self.valid
            and self.preload
            and self.include_subdomains
            and self.max_age is not None
            and self.max_age >= HSTS_ONE_YEAR
        )

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "max_age": self.max_age,
            "include_subdomains": self.include_subdomains,
            "preload": self.preload,
            "preload_eligible": self.preload_eligible,
            "errors": list(self.errors),
            "unknown_directives": list(self.unknown_directives),
        }


def parse_hsts(value: Any) -> HstsPolicy:
    """Parse one ``Strict-Transport-Security`` header value. Never raises."""
    text = _norm_value(value) or ""
    max_age: int | None = None
    include = preload = False
    errors: list[str] = []
    unknown: list[str] = []
    seen: set[str] = set()
    max_age_seen = False
    for part in text.split(";", MAX_LIST_ITEMS)[: MAX_LIST_ITEMS]:
        part = part.strip()
        if not part:
            continue
        name, sep, raw = part.partition("=")
        name = name.strip().lower()
        raw = raw.strip()
        if name in seen:
            errors.append(f"directive {clip(name, 40)} appears more than once")
            continue
        seen.add(name)
        if name == "max-age":
            max_age_seen = True
            number = raw[1:-1] if len(raw) >= 2 and raw[0] == raw[-1] == '"' else raw
            # Explicit ASCII check: str.isdigit() also accepts characters int() rejects.
            if number and len(number) <= 20 and all(c in _DIGITS for c in number):
                max_age = int(number)
            elif "," in raw:
                errors.append("max-age is not an integer (directives must be separated by ';', not ',')")
            else:
                errors.append("max-age is not a non-negative integer")
        elif name == "includesubdomains":
            include = True
            if sep:
                errors.append("includeSubDomains does not take a value")
        elif name == "preload":
            preload = True
            if sep:
                errors.append("preload does not take a value")
        elif not name:
            errors.append("directive with an empty name")
        else:
            unknown.append(clip(name, 40))
    if not max_age_seen:
        errors.append("required max-age directive is missing")
    return HstsPolicy(
        valid=not errors,
        max_age=max_age,
        include_subdomains=include,
        preload=preload,
        errors=tuple(errors),
        unknown_directives=tuple(unknown[:10]),
    )


def _check_hsts(ctx: _Context) -> None:
    header = "Strict-Transport-Security"
    values = ctx.get("strict-transport-security")
    if not values:
        if ctx.scheme == "http" or ctx.host_is_ip:
            return
        known = ctx.scheme == "https"
        ctx.add(
            "hsts.missing",
            "Strict-Transport-Security is missing on an HTTPS response" if known
            else "Strict-Transport-Security is missing (response scheme unknown)",
            header=header,
            severity="low" if known else "info",
            confidence=0.3 if ctx.truncated else (0.9 if known else 0.5),
            detail={"scheme": ctx.scheme or "unknown"},
        )
        return
    first = values[0]
    if ctx.scheme == "http":
        ctx.add(
            "hsts.over-http",
            "Strict-Transport-Security observed on a plain-HTTP response (browsers ignore it there)",
            header=header, value=first,
        )
        return
    if ctx.host_is_ip:
        ctx.add(
            "hsts.ip-host",
            "Strict-Transport-Security observed for an IP-literal host (browsers do not store it)",
            header=header, value=first,
        )
        return
    if len(values) > 1:
        differ = len(set(values)) > 1
        ctx.add(
            "hsts.multiple",
            "Strict-Transport-Security is sent more than once (only the first header is processed)",
            header=header,
            severity="low" if differ else "info",
            value=first,
            detail={"count": len(values), "values_differ": differ},
        )
    policy = parse_hsts(first)
    detail = policy.to_dict()
    if not policy.valid:
        ctx.add(
            "hsts.invalid",
            "Strict-Transport-Security value does not parse and is likely ignored",
            header=header, severity="low", value=first, detail=detail,
        )
        return
    age = policy.max_age or 0
    detail["max_age_days"] = age // 86_400
    if age == 0:
        ctx.add(
            "hsts.max-age-zero",
            "Strict-Transport-Security max-age is 0 (the HSTS entry is cleared)",
            header=header, severity="low", value=first, detail=detail,
        )
    elif age < HSTS_SIX_MONTHS:
        ctx.add(
            "hsts.short-max-age",
            "Strict-Transport-Security max-age is shorter than six months",
            header=header, severity="low", value=first, detail=detail,
        )
    elif age < HSTS_ONE_YEAR:
        ctx.add(
            "hsts.max-age-below-one-year",
            "Strict-Transport-Security max-age is shorter than one year",
            header=header, value=first, detail=detail,
        )
    if age and not policy.include_subdomains:
        ctx.add(
            "hsts.no-include-subdomains",
            "Strict-Transport-Security does not set includeSubDomains",
            header=header, value=first, detail=detail,
        )
    if policy.preload:
        if policy.preload_eligible:
            ctx.add(
                "hsts.preload-ready",
                "Strict-Transport-Security meets the header-level preload requirements",
                header=header, value=first, detail=detail,
            )
        else:
            unmet = []
            if age < HSTS_ONE_YEAR:
                unmet.append("max-age below 31536000")
            if not policy.include_subdomains:
                unmet.append("includeSubDomains missing")
            ctx.add(
                "hsts.preload-not-eligible",
                "Strict-Transport-Security has preload but does not meet the preload requirements",
                header=header, severity="low", value=first, detail={**detail, "unmet": unmet},
            )
    if policy.unknown_directives:
        ctx.add(
            "hsts.unknown-directive",
            "Strict-Transport-Security contains unrecognised directives (ignored by browsers)",
            header=header, confidence=0.8, value=first, detail=detail,
        )


# --------------------------------------------------------------------------- framing

def _frame_ancestors(csp_values: list[str]) -> list[tuple]:
    """Source lists of every enforced ``frame-ancestors`` directive (one per policy)."""
    found: list[tuple] = []
    for value in csp_values:
        for policy in value.split(",", MAX_LIST_ITEMS)[: MAX_LIST_ITEMS]:
            for directive in policy.split(";", MAX_SF_MEMBERS)[: MAX_SF_MEMBERS]:
                parts = directive.split(None, MAX_LIST_ITEMS)
                if parts and parts[0].lower() == "frame-ancestors":
                    found.append(tuple(p.lower() for p in parts[1:MAX_LIST_ITEMS]))
                    break  # the first occurrence in a policy wins
    return found


def _classify_frame_ancestors(policies: list[tuple]) -> str:
    def broad(sources: tuple) -> bool:
        return any(s == "*" or s in ("http:", "https:") for s in sources)

    if any(not sources or sources == ("'none'",) for sources in policies):
        return "none"
    if all(sources == ("'self'",) for sources in policies):
        return "self"
    if all(broad(sources) for sources in policies):
        return "broad"
    return "custom"


def _check_framing(ctx: _Context) -> None:
    header = "X-Frame-Options"
    values = ctx.get("x-frame-options")
    ancestors = _frame_ancestors(ctx.get("content-security-policy"))
    ancestors_class = _classify_frame_ancestors(ancestors) if ancestors else ""
    if not values:
        if not ancestors and ctx.is_html is not False:
            ctx.add(
                "framing.missing",
                "No framing restriction: X-Frame-Options and CSP frame-ancestors are both missing",
                header=header, severity="low", confidence=ctx.missing_confidence(True),
            )
        return
    tokens: list[str] = []
    for token in _split_list(values):
        token = token.lower()
        if token not in tokens:
            tokens.append(token)
    shown = ", ".join(values)
    detail: dict = {"values": [_show(t) for t in tokens[:10]]}
    if ancestors:
        detail["frame_ancestors"] = [" ".join(_show(s) for s in p[:10]) for p in ancestors[:5]]
    softer = "info" if ancestors else "low"
    if len(tokens) > 1:
        ctx.add(
            "xfo.conflicting-values",
            "X-Frame-Options carries several different values (handling differs between browsers)",
            header=header, severity=softer, value=shown, detail=detail,
        )
        return
    token = tokens[0] if tokens else ""
    if token in ("deny", "sameorigin"):
        expected = "none" if token == "deny" else "self"
        if ancestors and ancestors_class != expected:
            ctx.add(
                "xfo.frame-ancestors-mismatch",
                "X-Frame-Options and CSP frame-ancestors disagree (frame-ancestors takes precedence)",
                header=header,
                severity="low" if ancestors_class == "broad" else "info",
                confidence=0.8,
                value=shown,
                detail={**detail, "frame_ancestors_class": ancestors_class},
            )
        return
    if token.startswith("allow-from"):
        ctx.add(
            "xfo.allow-from",
            "X-Frame-Options uses the deprecated ALLOW-FROM value (ignored by current browsers)",
            header=header, severity=softer, value=shown, detail=detail,
        )
        return
    ctx.add(
        "xfo.invalid",
        "X-Frame-Options value is not DENY or SAMEORIGIN and is likely ignored",
        header=header, severity=softer, value=shown, detail=detail,
    )


# --------------------------------------------------------------------------- simple headers

def _check_content_type_options(ctx: _Context) -> None:
    header = "X-Content-Type-Options"
    values = ctx.get("x-content-type-options")
    if not values:
        ctx.add(
            "xcto.missing", "X-Content-Type-Options is missing",
            header=header, severity="low", confidence=ctx.missing_confidence(False),
        )
        return
    # Fetch only looks at the first list member.
    tokens = _split_list(values)
    first = tokens[0].lower() if tokens else ""
    if first != "nosniff":
        ctx.add(
            "xcto.invalid",
            "X-Content-Type-Options is present but its first value is not nosniff",
            header=header, severity="low", value=", ".join(values),
            detail={"first_value": _show(first)},
        )


def effective_referrer_policy(values: Any) -> tuple[str, tuple, tuple]:
    """Apply the Referrer-Policy fallback rule to one value or a list of values.

    Returns ``(effective, recognised, unrecognised)``. Unknown tokens are skipped
    and the *last* recognised token wins; ``effective`` is "" when none is valid.
    """
    if isinstance(values, (str, bytes, bytearray)) or values is None:
        values = [values]
    cleaned: list[str] = []
    try:
        for raw in values:
            if len(cleaned) >= MAX_VALUES_PER_HEADER:
                break
            text = _norm_value(raw)
            if text is not None:
                cleaned.append(text)
    except TypeError:
        cleaned = []
    recognised: list[str] = []
    unrecognised: list[str] = []
    for token in _split_list(cleaned):
        token = token.lower()
        if token in _REFERRER_RANK:
            recognised.append(token)
        else:
            unrecognised.append(_show(token, 60))
    effective = recognised[-1] if recognised else ""
    return effective, tuple(recognised), tuple(unrecognised)


def _check_referrer_policy(ctx: _Context) -> None:
    header = "Referrer-Policy"
    values = ctx.get("referrer-policy")
    if not values:
        if ctx.is_html is not False:
            ctx.add(
                "referrer-policy.missing",
                "Referrer-Policy is missing (the browser default applies)",
                header=header, confidence=ctx.missing_confidence(True),
            )
        return
    effective, recognised, unrecognised = effective_referrer_policy(values)
    shown = ", ".join(values)
    detail = {
        "effective": effective,
        "recognised": list(recognised),
        "unrecognised": list(unrecognised[:10]),
    }
    legacy = sorted(set(unrecognised) & _REFERRER_LEGACY)
    if legacy:
        detail["legacy_meta_only_values"] = legacy
    if not effective:
        ctx.add(
            "referrer-policy.no-valid-value",
            "Referrer-Policy has no recognised value (the browser default applies)",
            header=header, severity="low", value=shown, detail=detail,
        )
        return
    if unrecognised:
        ctx.add(
            "referrer-policy.unrecognised-token",
            "Referrer-Policy lists unrecognised values (skipped by browsers)",
            header=header, value=shown, detail=detail,
        )
    stricter = [name for name in recognised if _REFERRER_RANK[name] < _REFERRER_RANK[effective]]
    if stricter:
        ctx.add(
            "referrer-policy.fallback-order",
            "Referrer-Policy lists a stricter value before the effective one (the last recognised value wins)",
            header=header, value=shown, detail={**detail, "stricter_listed_earlier": sorted(set(stricter))},
        )
    if effective == "unsafe-url":
        ctx.add(
            "referrer-policy.unsafe-url",
            "Referrer-Policy is unsafe-url (full URLs are sent to every origin, including over HTTP)",
            header=header, severity="low", value=shown, detail=detail,
        )
    elif effective == "no-referrer-when-downgrade":
        ctx.add(
            "referrer-policy.no-referrer-when-downgrade",
            "Referrer-Policy is no-referrer-when-downgrade (full URLs are sent to other HTTPS origins)",
            header=header, severity="low", value=shown, detail=detail,
        )
    elif effective in ("origin", "origin-when-cross-origin"):
        ctx.add(
            "referrer-policy.origin-on-downgrade",
            "Referrer-Policy sends the origin even on HTTPS to HTTP downgrades",
            header=header, value=shown, detail=detail,
        )


# --------------------------------------------------------------------------- Permissions-Policy

class _SfError(ValueError):
    def __init__(self, position: int, message: str):
        super().__init__(message)
        self.position = position
        self.message = message


def _sf_key(text: str, i: int) -> tuple[str, int]:
    if i >= len(text) or text[i] not in _SF_KEY_START:
        raise _SfError(i, "expected a lower-case key")
    j = i + 1
    while j < len(text) and text[j] in _SF_KEY_CHARS:
        j += 1
    return text[i:j], j


def _sf_bare_item(text: str, i: int) -> tuple[tuple[str, str], int]:
    n = len(text)
    if i >= n:
        raise _SfError(i, "value is missing")
    c = text[i]
    if c == '"':
        j = i + 1
        out: list[str] = []
        while j < n:
            ch = text[j]
            if ch == "\\":
                if j + 1 >= n or text[j + 1] not in '"\\':
                    raise _SfError(j, "invalid escape in string")
                out.append(text[j + 1])
                j += 2
            elif ch == '"':
                return ("string", "".join(out)), j + 1
            elif not " " <= ch <= "~":
                raise _SfError(j, "non-ASCII character in string")
            else:
                out.append(ch)
                j += 1
        raise _SfError(i, "unterminated string")
    if c in _ALPHA or c == "*":
        j = i + 1
        while j < n and text[j] in _SF_TOKEN_CHARS:
            j += 1
        return ("token", text[i:j]), j
    if c == "-" or c in _DIGITS:
        j = i + 1 if c == "-" else i
        start = j
        dots = 0
        while j < n and (text[j] in _DIGITS or text[j] == "."):
            dots += text[j] == "."
            j += 1
        if j == start or dots > 1 or text[j - 1] == "." or j - start > 16:
            raise _SfError(i, "malformed number")
        return ("number", text[i:j]), j
    if c == "?":
        if i + 1 < n and text[i + 1] in "01":
            return ("boolean", text[i + 1]), i + 2
        raise _SfError(i, "malformed boolean")
    if c == ":":
        j = i + 1
        while j < n and text[j] in _SF_BINARY_CHARS:
            j += 1
        if j < n and text[j] == ":":
            return ("binary", ""), j + 1
        raise _SfError(i, "unterminated byte sequence")
    raise _SfError(i, "unexpected character")


def _sf_params(text: str, i: int) -> int:
    n = len(text)
    while i < n and text[i] == ";":
        i += 1
        while i < n and text[i] == " ":
            i += 1
        _, i = _sf_key(text, i)
        if i < n and text[i] == "=":
            _, i = _sf_bare_item(text, i + 1)
    return i


def _sf_member_value(text: str, i: int) -> tuple[list[tuple[str, str]], int]:
    n = len(text)
    if i < n and text[i] == "(":
        i += 1
        items: list[tuple[str, str]] = []
        while True:
            while i < n and text[i] == " ":
                i += 1
            if i >= n:
                raise _SfError(i, "unterminated inner list")
            if text[i] == ")":
                return items, _sf_params(text, i + 1)
            item, i = _sf_bare_item(text, i)
            i = _sf_params(text, i)
            items.append(item)
            if i < n and text[i] not in " )":
                raise _SfError(i, "expected a space or ')' in inner list")
    item, i = _sf_bare_item(text, i)
    return [item], _sf_params(text, i)


def _sf_dictionary(text: str) -> list[tuple[str, list[tuple[str, str]]]]:
    """Strict RFC 8941 dictionary parser; one linear pass, raises ``_SfError``."""
    n = len(text)
    i = 0
    members: list[tuple[str, list[tuple[str, str]]]] = []
    while i < n and text[i] == " ":
        i += 1
    while i < n:
        key, i = _sf_key(text, i)
        if i < n and text[i] == "=":
            items, i = _sf_member_value(text, i + 1)
        else:
            items = [("boolean", "1")]
            i = _sf_params(text, i)
        members.append((key, items))
        if len(members) > MAX_SF_MEMBERS:
            raise _SfError(i, "too many dictionary members")
        while i < n and text[i] == " ":
            i += 1
        if i >= n:
            break
        if text[i] != ",":
            raise _SfError(i, "expected ',' between members")
        i += 1
        while i < n and text[i] == " ":
            i += 1
        if i >= n:
            raise _SfError(i, "trailing comma")
    return members


@dataclass(frozen=True)
class PermissionsPolicy:
    """Parsed ``Permissions-Policy`` header.

    ``features`` maps a feature to its allowlist: ``("*",)``, ``("self",)``,
    origins, or ``()`` when the feature is disabled. ``ignored`` holds allowlist
    entries a browser would not recognise (for example unquoted origins).
    """

    valid: bool
    features: dict = field(default_factory=dict)
    ignored: dict = field(default_factory=dict)
    duplicates: tuple = ()
    error: str = ""
    error_position: int = -1

    def to_dict(self) -> dict:
        return {
            "valid": self.valid,
            "features": {name: list(allow) for name, allow in sorted(self.features.items())},
            "ignored": {name: list(items) for name, items in sorted(self.ignored.items())},
            "duplicates": list(self.duplicates),
            "error": self.error,
            "error_position": self.error_position,
        }


def parse_permissions_policy(value: Any) -> PermissionsPolicy:
    """Parse a ``Permissions-Policy`` value (repeated headers joined by ", "). Never raises."""
    text = _norm_value(value) or ""
    try:
        members = _sf_dictionary(text)
    except _SfError as exc:
        return PermissionsPolicy(valid=False, error=exc.message, error_position=exc.position)
    features: dict[str, tuple] = {}
    ignored: dict[str, tuple] = {}
    duplicates: list[str] = []
    for name, items in members:
        allow: list[str] = []
        skipped: list[str] = []
        for kind, item in items:
            if kind == "token" and item in ("*", "self", "src"):
                allow.append(item)
            elif kind == "string" and "://" in item:
                allow.append(clip(_mask(item), 120))
            else:
                skipped.append(clip(_mask(item), 60) if kind in ("token", "string") else kind)
        if name in features and name not in duplicates:
            duplicates.append(name)
        # Dictionary semantics: a repeated key replaces the earlier member.
        features[name] = tuple(allow)
        if skipped:
            ignored[name] = tuple(skipped[:10])
        else:
            ignored.pop(name, None)
    return PermissionsPolicy(
        valid=True, features=features, ignored=ignored, duplicates=tuple(sorted(duplicates)),
    )


def _permissions_hint(text: str) -> str:
    low = text.lower()
    if "'self'" in low or "'none'" in low or "'src'" in low:
        return "quoted keywords such as 'self' or 'none' are Feature-Policy syntax; use self, * or ()"
    if "=" not in text:
        return "looks like Feature-Policy syntax; Permissions-Policy uses feature=(allowlist) pairs separated by commas"
    if ";" in text and "," not in text:
        return "members are separated by commas, not semicolons"
    if any(c in _ALPHA and c not in _LCALPHA for c in text.split("=", 1)[0]):
        return "feature names must be lower-case"
    return ""


def _check_permissions_policy(ctx: _Context) -> None:
    header = "Permissions-Policy"
    values = ctx.get("permissions-policy")
    if not values:
        if ctx.is_html is not False:
            ctx.add(
                "permissions-policy.missing", "Permissions-Policy is missing",
                header=header, confidence=ctx.missing_confidence(True),
                detail={"feature_policy_present": bool(ctx.get("feature-policy"))},
            )
        return
    joined = ", ".join(values)[:MAX_VALUE_CHARS]
    policy = parse_permissions_policy(joined)
    if not policy.valid:
        ctx.add(
            "permissions-policy.syntax-error",
            "Permissions-Policy does not parse as a structured-field dictionary and is likely ignored",
            header=header, severity="low", value=joined,
            detail={
                "error": policy.error,
                "position": policy.error_position,
                "hint": _permissions_hint(joined),
            },
        )
        return
    if not policy.features:
        ctx.add(
            "permissions-policy.empty", "Permissions-Policy is present but declares no features",
            header=header, value=joined,
        )
        return
    wildcard = sorted(name for name, allow in policy.features.items() if "*" in allow)
    sensitive = [name for name in wildcard if name in _SENSITIVE_FEATURES]
    if sensitive:
        ctx.add(
            "permissions-policy.wildcard-sensitive",
            "Permissions-Policy grants sensitive features to every origin (*)",
            header=header, severity="low", value=joined,
            detail={"features": sensitive[:40], "all_wildcard_features": wildcard[:40]},
        )
    if policy.ignored:
        ctx.add(
            "permissions-policy.unrecognised-allowlist",
            "Permissions-Policy has allowlist entries browsers do not recognise",
            header=header, confidence=0.8, value=joined,
            detail={
                "features": {n: list(v) for n, v in sorted(policy.ignored.items())[:40]},
                "note": "origins must be double-quoted strings; valid keywords are self, src, * and ()",
            },
        )
    if policy.duplicates:
        ctx.add(
            "permissions-policy.duplicate-feature",
            "Permissions-Policy declares a feature more than once (the last declaration wins)",
            header=header, value=joined, detail={"features": list(policy.duplicates[:40])},
        )


# --------------------------------------------------------------------------- cross-origin policies

def _item_token(values: list[str]) -> str:
    """Bare item of a structured-field item header (parameters dropped)."""
    return ", ".join(values).split(";", 1)[0].strip()


def _check_token_header(
    ctx: _Context, key: str, header: str, slug: str, allowed: tuple, *, document_only: bool,
) -> str:
    """Shared COOP/COEP/CORP check. Returns the valid value or ""."""
    values = ctx.get(key)
    if not values:
        if not document_only or ctx.is_html is not False:
            ctx.add(
                f"{slug}.missing", f"{header} is missing",
                header=header,
                confidence=min(ctx.missing_confidence(document_only), 0.6),
                detail={"report_only_present": bool(ctx.get(key + "-report-only"))},
            )
        return ""
    token = _item_token(values)
    shown = ", ".join(values)
    if token in allowed:
        if token == "unsafe-none":
            ctx.add(
                f"{slug}.unsafe-none", f"{header} is explicitly set to unsafe-none",
                header=header, value=shown,
            )
        return token
    detail: dict = {"value": _show(token), "allowed": list(allowed)}
    if token.lower() in allowed:
        detail["hint"] = "the value is compared case-sensitively"
    elif "," in token:
        detail["hint"] = "only a single value is allowed"
    ctx.add(
        f"{slug}.invalid", f"{header} value is not recognised and is likely ignored",
        header=header, severity="low", value=shown, detail=detail,
    )
    return ""


def _check_cross_origin(ctx: _Context) -> None:
    coop = _check_token_header(
        ctx, "cross-origin-opener-policy", "Cross-Origin-Opener-Policy", "coop",
        _COOP_VALUES, document_only=True,
    )
    coep = _check_token_header(
        ctx, "cross-origin-embedder-policy", "Cross-Origin-Embedder-Policy", "coep",
        _COEP_VALUES, document_only=True,
    )
    _check_token_header(
        ctx, "cross-origin-resource-policy", "Cross-Origin-Resource-Policy", "corp",
        _CORP_VALUES, document_only=False,
    )
    if coep in ("require-corp", "credentialless") and coop != "same-origin":
        ctx.add(
            "coep.without-coop-same-origin",
            "Cross-Origin-Embedder-Policy is set without Cross-Origin-Opener-Policy: same-origin "
            "(the page is not cross-origin isolated)",
            header="Cross-Origin-Embedder-Policy",
            value=", ".join(ctx.get("cross-origin-embedder-policy")),
            detail={"coop": coop or "missing-or-invalid", "coep": coep},
        )


# --------------------------------------------------------------------------- CSP presence

def _check_csp_presence(ctx: _Context) -> None:
    header = "Content-Security-Policy"
    if ctx.get("content-security-policy"):
        return
    note = "presence check only; policy contents are reviewed by the CSP analyzer"
    if ctx.get("content-security-policy-report-only"):
        ctx.add(
            "csp.report-only",
            "Only Content-Security-Policy-Report-Only is present (no policy is enforced)",
            header=header, detail={"note": note},
        )
    elif ctx.is_html is not False:
        ctx.add(
            "csp.missing", "Content-Security-Policy is missing",
            header=header, severity="low", confidence=ctx.missing_confidence(True),
            detail={"note": note},
        )


# --------------------------------------------------------------------------- deprecated headers

def _check_deprecated(ctx: _Context) -> None:
    values = ctx.get("x-xss-protection")
    if values:
        header = "X-XSS-Protection"
        value = values[0]
        parts = [p.strip().lower() for p in value.split(";", MAX_LIST_ITEMS)[: MAX_LIST_ITEMS]]
        state = parts[0] if parts else ""
        block = any(p.replace(" ", "") == "mode=block" for p in parts[1:])
        detail = {"enabled": state == "1", "mode_block": block,
                  "report": any(p.startswith("report") for p in parts[1:])}
        if state == "1" and not block:
            ctx.add(
                "xxp.filter-without-block",
                "X-XSS-Protection enables the legacy XSS filter without mode=block",
                header=header, severity="low", value=value, detail=detail,
            )
        elif state == "1":
            ctx.add(
                "xxp.enabled",
                "X-XSS-Protection enables the deprecated legacy XSS filter (current guidance is 0 or no header)",
                header=header, value=value, detail=detail,
            )
        elif state != "0":
            ctx.add(
                "xxp.invalid", "X-XSS-Protection value is not recognised",
                header=header, value=value, detail=detail,
            )
    for key, header, enforced in (
        ("public-key-pins", "Public-Key-Pins", True),
        ("public-key-pins-report-only", "Public-Key-Pins-Report-Only", False),
    ):
        values = ctx.get(key)
        if values:
            ctx.add(
                "deprecated.public-key-pins",
                f"Deprecated {header} header observed (HPKP was removed from browsers)",
                header=header, severity="low" if enforced else "info", value=values[0],
            )
    values = ctx.get("expect-ct")
    if values:
        ctx.add(
            "deprecated.expect-ct", "Deprecated Expect-CT header observed",
            header="Expect-CT", value=values[0],
        )
    values = ctx.get("feature-policy")
    if values:
        ctx.add(
            "deprecated.feature-policy",
            "Deprecated Feature-Policy header observed (replaced by Permissions-Policy)",
            header="Feature-Policy", value=values[0],
            detail={"permissions_policy_present": bool(ctx.get("permissions-policy"))},
        )
    for key in ("x-content-security-policy", "x-webkit-csp"):
        values = ctx.get(key)
        if values:
            header = _CANONICAL[key]
            ctx.add(
                "deprecated.legacy-csp-header",
                f"Legacy {header} header observed (ignored by current browsers)",
                header=header, evidence=f"{header}: [{len(values[0])} chars]",
            )


# --------------------------------------------------------------------------- disclosure

def _versions(text: str, *, allow_bare: bool) -> list[dict]:
    text = text[:512]
    found: list[dict] = []
    for match in _SLASH_VERSION_RE.finditer(text):
        product, version = match.group(1), match.group(2)
        if product.upper() == "HTTP":
            continue
        entry = {"product": product, "version": version}
        if entry not in found:
            found.append(entry)
        if len(found) >= 5:
            return found
    if not found and allow_bare:
        match = _BARE_VERSION_RE.search(text)
        if match:
            found.append({"product": "", "version": match.group(1)})
    return found


def _redact_debug(key: str, value: str) -> str:
    if key == "x-debug-token-link" and "/" in value:
        prefix, _, tail = value.rpartition("/")
        return f"{_mask(prefix)}/{redact(tail)}"
    return redact(value)


def _check_disclosure(ctx: _Context) -> None:
    values = ctx.get("server")
    if values:
        value = values[0]
        versions = _versions(value, allow_bare=True)
        os_hint = _OS_HINT_RE.search(value[:512])
        if versions or os_hint:
            detail: dict = {"products": versions}
            if os_hint:
                detail["os_hint"] = os_hint.group(1)
            ctx.add(
                "disclosure.server-version",
                "Server header discloses a software version" if versions
                else "Server header discloses the operating system",
                header="Server", severity="low" if versions else "info", value=value, detail=detail,
            )
    values = ctx.get("x-powered-by")
    if values:
        value = ", ".join(values)
        versions = _versions(value, allow_bare=True)
        ctx.add(
            "disclosure.x-powered-by",
            "X-Powered-By discloses the technology stack with a version" if versions
            else "X-Powered-By discloses the technology stack",
            header="X-Powered-By", severity="low" if versions else "info", value=value,
            detail={"products": versions},
        )
    values = ctx.get("via")
    if values:
        value = ", ".join(values)
        versions = _versions(value, allow_bare=False)
        if versions:
            ctx.add(
                "disclosure.via-version", "Via header discloses a proxy software version",
                header="Via", value=value, detail={"products": versions},
            )
    for key in sorted(_DISCLOSURE_HEADERS):
        values = ctx.get(key)
        if not values:
            continue
        header, group, severity = _DISCLOSURE_HEADERS[key]
        value = values[0]
        if group == "debug":
            ctx.add(
                "disclosure.debug-header",
                f"Debug header {header} observed in the response",
                header=header, severity=severity,
                evidence=f"{header}: {_redact_debug(key, value)}",
                detail={"value_length": len(value)},
            )
        elif group == "framework-version":
            ctx.add(
                "disclosure.framework-version", f"{header} discloses a framework version",
                header=header, severity=severity, value=value,
                detail={"products": _versions(value, allow_bare=True)},
            )
        elif group == "source-map":
            ctx.add(
                "disclosure.source-map", f"{header} header points to a source map",
                header=header, severity=severity, value=value,
            )
        else:
            ctx.add(
                "disclosure.internal-detail", f"{header} discloses implementation details",
                header=header, severity=severity, confidence=0.7, value=value,
            )


# --------------------------------------------------------------------------- entry points

def _infer_html(ctx_headers: dict[str, list[str]]) -> bool | None:
    values = ctx_headers.get("content-type")
    if not values:
        return None
    media = values[0].split(";", 1)[0].strip().lower()
    return media in ("text/html", "application/xhtml+xml")


def analyze_security_headers(
    headers: Any, *, url: str = "", is_html: bool | None = None,
) -> list[Signal]:
    """Audit the security headers of one HTTP response.

    ``headers`` is a mapping or an iterable of ``(name, value)`` pairs. Names are
    case-insensitive, repeated headers are supported (repeat the pair, or give a
    list/tuple of values in a mapping). ``url`` tells HTTPS from HTTP for the
    HSTS checks. ``is_html`` says whether the response is an HTML document; when
    ``None`` it is inferred from ``Content-Type`` (unknown when that is absent,
    which lowers the confidence of document-only "missing" signals).

    Returns signals sorted by review priority. An empty or ``None`` header set
    yields a single ``security_headers.no-headers`` signal. Raises ``TypeError``
    when ``headers`` is a string/bytes object or is not iterable; malformed
    entries inside an iterable are skipped.
    """
    collected, usable, truncated = _collect(headers)
    if not usable:
        return [Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.no-headers",
            title="No response headers were supplied, so nothing was audited",
            confidence=1.0,
            references=(_OWASP_PROJECT,),
        )]
    scheme, host_is_ip = _url_context(url)
    html = bool(is_html) if is_html is not None else _infer_html(collected)
    ctx = _Context(
        headers=collected, scheme=scheme, host_is_ip=host_is_ip, is_html=html, truncated=truncated,
    )
    _check_hsts(ctx)
    _check_csp_presence(ctx)
    _check_framing(ctx)
    _check_content_type_options(ctx)
    _check_referrer_policy(ctx)
    _check_permissions_policy(ctx)
    _check_cross_origin(ctx)
    _check_deprecated(ctx)
    _check_disclosure(ctx)
    return sort_signals(ctx.signals)


_GRADE_BANDS = ((90, "A"), (75, "B"), (60, "C"), (40, "D"), (0, "F"))
_PENALTY_BY_SEVERITY = {"info": 2, "low": 8, "medium": 15, "high": 25}
_INFO_PENALTY_CAP = 5
_PENALTY_OVERRIDES = {
    "no-headers": 0,
    "hsts.preload-ready": 0,
    "hsts.over-http": 0,
    "hsts.ip-host": 0,
    "referrer-policy.fallback-order": 0,
    "hsts.missing": 20,
    "hsts.invalid": 20,
    "hsts.max-age-zero": 20,
    "hsts.short-max-age": 10,
    "csp.missing": 20,
    "csp.report-only": 5,
    "framing.missing": 15,
    "xcto.missing": 10,
    "xcto.invalid": 10,
    "referrer-policy.missing": 5,
    "referrer-policy.unsafe-url": 10,
    "permissions-policy.missing": 5,
}
# The same kind may repeat (one disclosure signal per header); count it at most twice.
_MAX_REPEAT_PER_KIND = 2
_GRADE_NOTE = (
    "Header-configuration grade only. It summarises review signals and is not "
    "a vulnerability assessment."
)


@dataclass(frozen=True)
class HeaderGrade:
    """Letter grade derived from this analyzer's signals."""

    grade: str
    score: int | None
    reasons: tuple = ()
    counts: dict = field(default_factory=dict)
    considered: int = 0
    note: str = _GRADE_NOTE

    def to_dict(self) -> dict:
        return {
            "grade": self.grade,
            "score": self.score,
            "reasons": [dict(reason) for reason in self.reasons],
            "counts": dict(self.counts),
            "considered": self.considered,
            "note": self.note,
        }


def _signal_fields(item: Any) -> tuple[str, str, str, str, str] | None:
    if isinstance(item, Signal):
        raw = (item.analyzer, item.kind, item.severity, item.title, item.location)
    elif isinstance(item, Mapping):
        raw = tuple(item.get(k, "") for k in ("analyzer", "kind", "severity", "title", "location"))
    else:
        return None
    if not all(isinstance(part, str) for part in raw):
        return None
    analyzer, kind, severity, title, location = raw
    prefix = ANALYZER + "."
    if analyzer != ANALYZER or not kind.startswith(prefix) or severity not in _PENALTY_BY_SEVERITY:
        return None
    return kind[len(prefix):][:120], severity, clip(title, 200), clip(location, 120), kind[:140]


def grade_security_headers(signals: Iterable[Any]) -> dict:
    """Turn this analyzer's signals into a simple A-F grade with reasons.

    Accepts ``Signal`` objects or their ``to_dict()`` form; entries from other
    analyzers and malformed entries are ignored. The score starts at 100 and
    each signal subtracts a small penalty. Returns ``HeaderGrade.to_dict()``:
    ``grade``, ``score``, ``reasons`` (largest penalty first), ``counts`` per
    severity, ``considered`` and ``note``. The grade is ``"N/A"`` (score
    ``None``) when the signals say that no headers were supplied. An empty
    signal list grades as ``"A"`` because nothing was flagged.
    """
    try:
        iterator = iter(signals if signals is not None else ())
    except TypeError:
        raise TypeError("signals must be an iterable of Signal objects or dicts") from None
    counts = {name: 0 for name in _PENALTY_BY_SEVERITY}
    reasons: list[dict] = []
    seen: set[tuple[str, str]] = set()
    per_kind: dict[str, int] = {}
    considered = 0
    not_applicable = False
    for index, item in enumerate(iterator):
        if index >= MAX_GRADE_SIGNALS:
            break
        fields = _signal_fields(item)
        if fields is None:
            continue
        slug, severity, title, location, kind = fields
        if (kind, location) in seen:
            continue
        seen.add((kind, location))
        considered += 1
        counts[severity] += 1
        if slug == "no-headers":
            not_applicable = True
        penalty = _PENALTY_OVERRIDES.get(slug, _PENALTY_BY_SEVERITY[severity])
        if severity == "info":
            penalty = min(penalty, _INFO_PENALTY_CAP)
        per_kind[kind] = per_kind.get(kind, 0) + 1
        if per_kind[kind] > _MAX_REPEAT_PER_KIND:
            penalty = 0
        if penalty:
            reasons.append({
                "kind": kind, "title": title, "severity": severity,
                "location": location, "penalty": penalty,
            })
    reasons.sort(key=lambda r: (-r["penalty"], r["kind"], r["location"]))
    if not_applicable:
        return HeaderGrade("N/A", None, (), counts, considered).to_dict()
    score = max(0, 100 - sum(reason["penalty"] for reason in reasons))
    grade = next(letter for floor, letter in _GRADE_BANDS if score >= floor)
    return HeaderGrade(grade, score, tuple(reasons), counts, considered).to_dict()
