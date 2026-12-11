"""Content-Security-Policy parser and evaluator.

Purpose
-------
Turn a captured ``Content-Security-Policy`` value (header or ``<meta>`` content)
into a structured :class:`CspPolicy` and a list of review signals describing
where the policy is permissive, incomplete, outdated or malformed.

Parsing follows the CSP3 algorithms: directives are split on ``;``, names are
ASCII case-insensitive, the first occurrence of a duplicated directive wins,
directives containing non-ASCII characters are dropped, and a header value may
carry several comma-separated policies. Fallback follows CSP3 as well
(``script-src-elem`` -> ``script-src`` -> ``default-src``, ``worker-src`` ->
``child-src`` -> ``script-src`` -> ``default-src`` and so on).

Limits
------
* Offline and pure: nothing is fetched, so the analyzer cannot tell whether an
  allow-listed host really serves JSONP, whether a nonce is regenerated per
  response (reuse is not detectable from one response), or whether a reporting
  endpoint works.
* Signals are review priorities, not verdicts. A permissive directive only
  matters together with an injection point that a human has to find.
* With several enforced policies the effective policy is their intersection.
  "Missing directive" checks are evaluated across all enforced policies, but
  allow-list checks are reported per policy with reduced confidence, because a
  sibling policy may already block what one policy allows.
* The page URL is not an input, so "plain-http source" signals cannot confirm
  that the page itself is served over https; they say which hints were seen.
* The JSONP / user-content host table is a small curated list of *indicators*.
  It is neither complete nor a statement about the current behaviour of a host.
* Host wildcards are judged structurally (``*`` or ``*.tld``); there is no
  public-suffix list, so ``*.co.uk`` is not recognised as broad.
* Nonce values, URL query strings, userinfo and long opaque path segments are
  redacted in every evidence, detail and ``to_dict()`` output. The raw tokens
  stay available on ``CspPolicy.directives`` for further analysis.
"""
from __future__ import annotations

import difflib
import ipaddress
import math
import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CspPolicy",
    "FALLBACKS",
    "INDICATOR_HOSTS",
    "KNOWN_DIRECTIVES",
    "analyze_csp",
    "parse_csp",
    "parse_csp_header_list",
]

ANALYZER = "csp"

# Work bounds. Real policies are far below these; hostile ones are cut here.
MAX_POLICIES = 16
MAX_DIRECTIVES = 128
MAX_SOURCES = 256
MAX_TOKEN_CHARS = 512
MAX_NAME_CHARS = 64
MAX_HEADERS = 2000
_MAX_PIECES = MAX_DIRECTIVES * 8

# CSP splits on ASCII whitespace only; str.split() would also split on NBSP etc.
_WS = " \t\n\f\r"
_WS_SPLIT = re.compile(r"[ \t\n\f\r]+")
_SCHEME_ONLY = re.compile(r"^([a-z][a-z0-9+.\-]{0,31}):$")
_SCHEME_PREFIX = re.compile(r"^([a-z][a-z0-9+.\-]{0,31})://")
_NONCE_VALUE = re.compile(r"^[A-Za-z0-9+/_\-]{1,512}={0,2}$")
_HOST_CHARS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-_")
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_DIGITS = frozenset("0123456789")

HEADER_ENFORCE = "content-security-policy"
HEADER_REPORT_ONLY = "content-security-policy-report-only"

_REF_SPEC = "https://www.w3.org/TR/CSP3/"
_REF_MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy"
_REF_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"
_REF_STRICT = "https://csp.withgoogle.com/docs/strict-csp.html"
_REFS = (_REF_SPEC, _REF_MDN)

# CSP3 "get fetch directive fallback list": first directive present wins.
FALLBACKS: dict[str, tuple[str, ...]] = {
    "default-src": ("default-src",),
    "script-src": ("script-src", "default-src"),
    "script-src-elem": ("script-src-elem", "script-src", "default-src"),
    "script-src-attr": ("script-src-attr", "script-src", "default-src"),
    "style-src": ("style-src", "default-src"),
    "style-src-elem": ("style-src-elem", "style-src", "default-src"),
    "style-src-attr": ("style-src-attr", "style-src", "default-src"),
    "worker-src": ("worker-src", "child-src", "script-src", "default-src"),
    "frame-src": ("frame-src", "child-src", "default-src"),
    "child-src": ("child-src", "default-src"),
    "connect-src": ("connect-src", "default-src"),
    "font-src": ("font-src", "default-src"),
    "img-src": ("img-src", "default-src"),
    "manifest-src": ("manifest-src", "default-src"),
    "media-src": ("media-src", "default-src"),
    "object-src": ("object-src", "default-src"),
    "prefetch-src": ("prefetch-src", "default-src"),
}

# Directives whose value is a source list (the only ones whose tokens are judged).
_SOURCE_LIST_DIRECTIVES = frozenset(FALLBACKS) | {"base-uri", "form-action", "frame-ancestors", "navigate-to"}

KNOWN_DIRECTIVES = frozenset(_SOURCE_LIST_DIRECTIVES | {
    "sandbox", "report-uri", "report-to", "upgrade-insecure-requests",
    "block-all-mixed-content", "plugin-types", "require-trusted-types-for",
    "trusted-types", "webrtc", "fenced-frame-src", "referrer", "reflected-xss",
    "require-sri-for",
})

# Directives that have no effect when the policy is delivered through <meta>.
_META_IGNORED = frozenset({"frame-ancestors", "report-uri", "sandbox"})

_DEPRECATED: dict[str, str] = {
    "block-all-mixed-content": "obsolete; browsers block or upgrade mixed content by default "
                               "and upgrade-insecure-requests supersedes it",
    "plugin-types": "removed from CSP3 and no longer honoured by current browsers",
    "referrer": "removed from CSP; the Referrer-Policy header replaces it",
    "reflected-xss": "never standardised and not honoured by current browsers",
    "prefetch-src": "deprecated and removed from current browsers",
    "navigate-to": "dropped from the CSP3 draft and not shipped by browsers",
    "require-sri-for": "removed from the Subresource Integrity specification",
}

_KEYWORDS = frozenset({
    "self", "none", "unsafe-inline", "unsafe-eval", "strict-dynamic", "unsafe-hashes",
    "report-sample", "unsafe-allow-redirects", "wasm-unsafe-eval", "wasm-eval",
    "trusted-types-eval", "report-sha256", "report-sha384", "report-sha512",
    "inline-speculation-rules", "unsafe-webtransport-hashes",
})
_HASH_PREFIXES = ("sha256-", "sha384-", "sha512-")
_UNQUOTED_PREFIXES = ("nonce-",) + _HASH_PREFIXES

# Things a directive can govern. "script-src" stands for eval-like string
# compilation, which CSP checks against script-src (then default-src) only.
_TARGETS = (
    "script-src", "script-src-elem", "script-src-attr", "style-src-elem", "style-src-attr",
    "worker-src", "object-src", "img-src", "font-src", "connect-src", "media-src",
    "frame-src", "manifest-src", "base-uri", "form-action", "frame-ancestors",
)
_INLINE_SCRIPT = ("script-src-elem", "script-src-attr")
_INLINE_STYLE = ("style-src-elem", "style-src-attr")

# Which review class a governed target belongs to when a URL-matching source is lax.
_TARGET_CLASS = {
    "script-src-elem": "script", "worker-src": "worker", "object-src": "object",
    "base-uri": "base", "frame-ancestors": "ancestors", "form-action": "form",
    "style-src-elem": "style", "connect-src": "connect", "frame-src": "frame",
    "img-src": "passive", "font-src": "passive", "media-src": "passive",
    "manifest-src": "passive",
}
# Review priority per (target class, source class). "any" = every host is allowed.
_LAX_SEVERITY: dict[str, dict[str, str]] = {
    "script":    {"any": "high",   "data": "high",   "blob": "medium", "other": "low"},
    "worker":    {"any": "medium", "data": "medium", "blob": "low",    "other": "low"},
    "object":    {"any": "medium", "data": "medium", "blob": "low",    "other": "low"},
    "base":      {"any": "medium", "data": "low",    "blob": "low",    "other": "low"},
    "ancestors": {"any": "medium", "data": "info",   "blob": "info",   "other": "info"},
    "form":      {"any": "low",    "data": "low",    "blob": "info",   "other": "info"},
    "style":     {"any": "low",    "data": "low",    "blob": "low",    "other": "info"},
    "connect":   {"any": "low",    "data": "info",   "blob": "info",   "other": "info"},
    "frame":     {"any": "low",    "data": "low",    "blob": "low",    "other": "info"},
    "passive":   {"any": "info",   "data": "info",   "blob": "info",   "other": "info"},
}
_SEVERITY_ORDER = ("info", "low", "medium", "high")
_SCHEME_CLASS = {
    "https": "any", "http": "any", "wss": "any", "ws": "any",
    "data": "data", "blob": "blob", "filesystem": "blob",
}

# INDICATORS ONLY. Hosts that have publicly documented JSONP-style callback
# endpoints, serve arbitrary public packages, or let anyone publish content.
# An entry means "check whether this allow-list entry can be made to return
# attacker-chosen script", nothing more. Endpoints come and go; verify by hand.
# Exact names match that host; "*.suffix" entries describe multi-tenant
# platforms and only match a source that allows every tenant ("*.suffix").
INDICATOR_HOSTS: tuple[tuple[str, str, str], ...] = (
    ("accounts.google.com", "jsonp", "callback-style endpoints have been documented"),
    ("www.google.com", "jsonp", "callback-style endpoints have been documented"),
    ("www.googleapis.com", "jsonp", "APIs accept a callback parameter"),
    ("maps.googleapis.com", "jsonp", "API loader accepts a callback parameter"),
    ("api.github.com", "jsonp", "API accepts a callback parameter"),
    ("graph.facebook.com", "jsonp", "API has accepted a callback parameter"),
    ("ajax.googleapis.com", "library-cdn", "hosts many library versions, including AngularJS"),
    ("www.gstatic.com", "library-cdn", "hosts many first-party libraries"),
    ("code.angularjs.org", "library-cdn", "hosts every AngularJS version"),
    ("cdnjs.cloudflare.com", "library-cdn", "hosts many public libraries"),
    ("cdn.jsdelivr.net", "library-cdn", "serves any public npm package or GitHub repository"),
    ("unpkg.com", "library-cdn", "serves any public npm package"),
    ("www.googletagmanager.com", "script-loader", "serves any account's tag container by id"),
    ("s3.amazonaws.com", "user-content", "bucket name is only a path component"),
    ("storage.googleapis.com", "user-content", "bucket name is only a path component"),
    ("*.amazonaws.com", "user-content", "anyone can create a bucket or endpoint"),
    ("*.cloudfront.net", "user-content", "anyone can create a distribution"),
    ("*.appspot.com", "user-content", "anyone can deploy an application"),
    ("*.web.app", "user-content", "anyone can deploy a site"),
    ("*.firebaseapp.com", "user-content", "anyone can deploy a site"),
    ("*.herokuapp.com", "user-content", "anyone can deploy an application"),
    ("*.github.io", "user-content", "anyone can publish a site"),
    ("*.gitlab.io", "user-content", "anyone can publish a site"),
    ("*.netlify.app", "user-content", "anyone can deploy a site"),
    ("*.vercel.app", "user-content", "anyone can deploy a site"),
    ("*.pages.dev", "user-content", "anyone can deploy a site"),
    ("*.workers.dev", "user-content", "anyone can deploy a worker"),
    ("*.azurewebsites.net", "user-content", "anyone can deploy an application"),
    ("*.blob.core.windows.net", "user-content", "anyone can create a storage account"),
)
_MAX_INDICATOR_MATCHES = 8

# Spelled out instead of ipaddress.is_private, whose range list differs between
# Python versions; these are the ranges that point at internal infrastructure.
_INTERNAL_NETWORKS = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10",
))


@dataclass
class CspPolicy:
    """One parsed policy: directive name -> list of raw value tokens."""

    directives: dict[str, list[str]] = field(default_factory=dict)
    duplicates: list[str] = field(default_factory=list)   # names seen again (later copies are ignored)
    ignored: list[str] = field(default_factory=list)      # dropped directives (non-ASCII), clipped
    report_only: bool = False
    meta: bool = False
    truncated: bool = False                               # a work bound cut the input

    def has(self, directive: str) -> bool:
        """True when ``directive`` itself is present (no fallback)."""
        return _norm_name(directive) in self.directives

    def governing(self, directive: str) -> str | None:
        """Name of the directive that decides ``directive`` after CSP3 fallback.

        ``None`` means the policy does not restrict it. Directives that have no
        effect in a ``<meta>`` policy (frame-ancestors, report-uri, sandbox) are
        treated as absent when ``meta`` is set.
        """
        name = _norm_name(directive)
        for candidate in FALLBACKS.get(name, (name,)):
            if candidate in self.directives and not (self.meta and candidate in _META_IGNORED):
                return candidate
        return None

    def effective(self, directive: str) -> list[str] | None:
        """Source list that applies to ``directive`` after fallback.

        ``None`` means unrestricted by this policy; an empty list behaves like
        ``'none'``.
        """
        name = self.governing(directive)
        return None if name is None else list(self.directives[name])

    def to_dict(self) -> dict:
        """JSON-ready form. Nonces and URL secrets are redacted."""
        return {
            "directives": {name: [_safe_token(t) for t in values] for name, values in self.directives.items()},
            "duplicates": list(self.duplicates),
            "ignored": list(self.ignored),
            "report_only": self.report_only,
            "meta": self.meta,
            "truncated": self.truncated,
            "governing": {target: self.governing(target) for target in _TARGETS},
        }


def _norm_name(directive: Any) -> str:
    return str(directive)[:MAX_NAME_CHARS * 4].strip(_WS).lower()


def _as_text(value: Any) -> tuple[str, bool]:
    """Bounded text plus a flag telling whether the bound cut it."""
    if value is None:
        return "", False
    if isinstance(value, (str, bytes, bytearray)):
        return bound(value), len(value) > MAX_INPUT_CHARS
    raise TypeError("CSP value must be str or bytes")


def parse_csp(value: Any, *, report_only: bool = False, meta: bool = False) -> CspPolicy:
    """Parse one serialized policy (CSP3 "parse a serialized CSP").

    Commas are *not* treated as policy separators here; use
    :func:`parse_csp_header_list` for a header value. Raises ``TypeError`` when
    ``value`` is neither text, bytes nor ``None``.
    """
    text, cut = _as_text(value)
    policy = CspPolicy(report_only=bool(report_only), meta=bool(meta), truncated=cut)
    seen = 0
    for piece in text.split(";"):
        token = piece.strip(_WS)
        if not token:
            continue
        seen += 1
        if seen > _MAX_PIECES:
            policy.truncated = True
            break
        if not token.isascii():
            # Browsers drop the whole directive, which can silently remove a restriction.
            if len(policy.ignored) < 16:
                policy.ignored.append(clip(_safe_token(token[:MAX_TOKEN_CHARS]), 120))
            continue
        parts = _WS_SPLIT.split(token, MAX_SOURCES + 1)
        name = parts[0].lower()
        if len(name) > MAX_NAME_CHARS:
            name = name[:MAX_NAME_CHARS]
            policy.truncated = True
        if name in policy.directives:
            if name not in policy.duplicates:
                policy.duplicates.append(name)
            continue
        if len(policy.directives) >= MAX_DIRECTIVES:
            policy.truncated = True
            break
        values = parts[1:]
        if len(values) > MAX_SOURCES:
            values = values[:MAX_SOURCES]
            policy.truncated = True
        if any(len(v) > MAX_TOKEN_CHARS for v in values):
            values = [v[:MAX_TOKEN_CHARS] for v in values]
            policy.truncated = True
        policy.directives[name] = values
    return policy


def parse_csp_header_list(value: Any, *, report_only: bool = False) -> list[CspPolicy]:
    """Parse a header value that may hold several comma-separated policies.

    Empty policies are skipped, as browsers do. At most ``MAX_POLICIES`` are
    returned; when more were present the last one is marked ``truncated``.
    """
    text, cut = _as_text(value)
    policies: list[CspPolicy] = []
    for chunk in text.split(","):
        if not chunk.strip(_WS + ";"):
            continue
        if len(policies) >= MAX_POLICIES:
            policies[-1].truncated = True
            break
        policy = parse_csp(chunk, report_only=report_only)
        if policy.directives or policy.ignored:
            policies.append(policy)
    if cut and policies:
        policies[-1].truncated = True
    return policies


# --------------------------------------------------------------------------- #
# Source expressions
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Source:
    raw: str
    kind: str            # keyword | nonce | hash | scheme | host | invalid
    keyword: str = ""
    scheme: str = ""
    host: str = ""
    port: str = ""
    path: str = ""
    value: str = ""      # nonce payload


def _valid_host(host: str) -> bool:
    if host == "*":
        return True
    if host.startswith("*."):
        host = host[2:]
    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > 253:
        return False
    return all(label and all(c in _HOST_CHARS for c in label) for label in host.split("."))


def _parse_source(token: str) -> _Source:
    lower = token.lower()
    if len(token) >= 2 and token[0] == "'" and token[-1] == "'":
        inner = lower[1:-1]
        if inner.startswith("nonce-"):
            return _Source(token, "nonce", value=token[7:-1])
        if inner.startswith(_HASH_PREFIXES):
            return _Source(token, "hash")
        if inner in _KEYWORDS:
            return _Source(token, "keyword", keyword=inner)
        return _Source(token, "invalid")
    if "'" in token or '"' in token:
        return _Source(token, "invalid")
    if token == "*":
        return _Source(token, "host", host="*")
    match = _SCHEME_ONLY.match(lower)
    if match:
        return _Source(token, "scheme", scheme=match.group(1))
    scheme, rest = "", lower
    match = _SCHEME_PREFIX.match(lower)
    if match:
        scheme, rest = match.group(1), lower[match.end():]
    hostport, slash, path = rest.partition("/")
    path = slash + path
    host, port = hostport, ""
    if hostport.startswith("["):
        end = hostport.find("]")
        if end == -1:
            return _Source(token, "invalid")
        host, tail = hostport[: end + 1], hostport[end + 1:]
        if tail.startswith(":"):
            port = tail[1:]
        elif tail:
            return _Source(token, "invalid")
    elif ":" in hostport:
        host, _, port = hostport.rpartition(":")
        if not port:
            return _Source(token, "invalid")
    if port and port != "*" and not all(c in _DIGITS for c in port):
        return _Source(token, "invalid")
    if not host.startswith("[") and not _valid_host(host):
        return _Source(token, "invalid")
    return _Source(token, "host", scheme=scheme, host=host, port=port, path=path)


def _safe_token(token: str) -> str:
    """Token with nonce payloads, query strings, userinfo and opaque segments masked."""
    core = token.strip("'")
    if core[:6].lower() == "nonce-":
        lead = "'" if token.startswith("'") else ""
        trail = "'" if token.endswith("'") and len(token) > 1 else ""
        return f"{lead}{core[:6]}{redact(core[6:])}{trail}"
    base, mark, secret = token, "", ""
    for sep in ("?", "#"):
        if sep in base:
            base, _, tail = base.partition(sep)
            mark, secret = sep, tail + (mark + secret if mark else "")
    scheme, sep, rest = base.partition("://")
    if sep:
        authority, slash, path = rest.partition("/")
        if "@" in authority:
            userinfo, _, hostpart = authority.rpartition("@")
            authority = redact(userinfo, keep=0) + "@" + hostpart
        if path:
            path = "/".join(redact(seg) if len(seg) >= 32 else seg for seg in path.split("/"))
        base = scheme + sep + authority + slash + path
    if mark:
        base += mark + redact(secret, keep=0)
    return base


def _show(name: str, values: Iterable[str]) -> str:
    return clip(" ".join([name] + [_safe_token(v) for v in list(values)[:40]]))


def _ip_of(host: str):
    candidate = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    if not host.startswith("[") and not (candidate and all(c in "0123456789." for c in candidate)):
        return None
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def _indicator_matches(host: str) -> list[tuple[str, str, str]]:
    """Indicator entries a host-source pattern can reach."""
    wildcard = host.startswith("*.")
    suffix = host[2:] if wildcard else ""
    found = []
    for pattern, category, note in INDICATOR_HOSTS:
        if pattern.startswith("*."):
            tenant_suffix = pattern[2:]
            hit = wildcard and (suffix == tenant_suffix or tenant_suffix.endswith("." + suffix))
        else:
            hit = host == pattern or (wildcard and pattern.endswith("." + suffix))
        if hit:
            found.append((pattern, category, note))
    return found


def _nonce_bits(value: str) -> tuple[float, str]:
    """Rough upper estimate of the bits a nonce can carry, from its alphabet."""
    body = value.rstrip("=")
    if body and all(c in _DIGITS for c in body):
        return len(body) * math.log2(10), "decimal"
    if body and all(c in _HEX_CHARS for c in body):
        return len(body) * 4.0, "hex"
    return len(body) * 6.0, "base64"


# --------------------------------------------------------------------------- #
# Per-policy evaluation
# --------------------------------------------------------------------------- #

class _Ctx:
    """Collects signals for one policy and applies the shared adjustments."""

    def __init__(self, policy: CspPolicy, index: int, header: str, enforced: list[CspPolicy], env: dict):
        self.policy = policy
        self.index = index
        self.location = f"{header}[{index}]"
        self.enforced_count = len(enforced)
        self.siblings = [p for p in enforced if p is not policy] if not policy.report_only else []
        self.env = env
        self.signals: list[Signal] = []

    def also_governed(self, targets: Iterable[str]) -> list[str]:
        """Targets that another enforced policy restricts as well (it may be stricter)."""
        return sorted(t for t in targets if any(p.governing(t) is not None for p in self.siblings))

    def add(self, kind: str, title: str, severity: str, confidence: float, *, directive: str = "",
            evidence: str = "", detail: dict | None = None, weakness: bool = False,
            references: tuple = _REFS) -> None:
        info = dict(detail or {})
        info["policy_index"] = self.index
        if self.policy.report_only:
            # Nothing here is enforced, so nothing here can outrank an enforced gap.
            severity = "info"
            info["report_only"] = True
        elif weakness and self.enforced_count > 1:
            # A sibling policy may already block this; the intersection is not computed.
            confidence = round(confidence * 0.6, 3)
            info["other_enforced_policies"] = self.enforced_count - 1
        self.signals.append(Signal(
            analyzer=ANALYZER, kind=kind, title=title, severity=severity, confidence=confidence,
            evidence=evidence, location=self.location + (":" + directive if directive else ""),
            detail=info, references=references,
        ))


def _max_severity(values: Iterable[str]) -> str:
    return max(values, key=_SEVERITY_ORDER.index, default="info")


def _check_structure(ctx: _Ctx) -> None:
    policy = ctx.policy
    if policy.truncated:
        ctx.add("csp.truncated", "Policy exceeded analysis bounds and was cut", "info", 0.9,
                detail={"max_directives": MAX_DIRECTIVES, "max_sources": MAX_SOURCES})
    for dropped in policy.ignored:
        ctx.add("csp.non-ascii-directive",
                "Directive containing non-ASCII characters is dropped by browsers", "low", 0.8,
                evidence=dropped)
    for name in policy.duplicates:
        ctx.add("csp.duplicate-directive",
                f"Directive {clip(name, 70)} is repeated; only the first occurrence applies",
                "low", 0.9, directive=name, evidence=_show(name, policy.directives.get(name, [])))
    for name, values in policy.directives.items():
        shown = clip(name, 70)
        if policy.meta and name in _META_IGNORED:
            ctx.add("csp.meta-ignored-directive",
                    f"{shown} has no effect in a meta-delivered policy", "low", 0.9,
                    directive=name, evidence=_show(name, values))
        if name in _DEPRECATED:
            ctx.add("csp.deprecated-directive", f"Deprecated directive {shown} observed", "info", 0.9,
                    directive=name, evidence=_show(name, values), detail={"reason": _DEPRECATED[name]})
        elif name not in KNOWN_DIRECTIVES:
            close = difflib.get_close_matches(name, sorted(KNOWN_DIRECTIVES), n=1, cutoff=0.8)
            ctx.add("csp.unknown-directive",
                    f"Unknown directive {shown} observed; browsers ignore it", "low", 0.8,
                    directive=name, evidence=_show(name, values),
                    detail={"closest_known": close[0] if close else ""})
    if "report-uri" in policy.directives and "report-to" not in policy.directives:
        ctx.add("csp.report-uri-without-report-to",
                "report-uri is present without report-to", "info", 0.9, directive="report-uri",
                evidence=_show("report-uri", policy.directives["report-uri"]),
                detail={"reason": "report-uri is deprecated in favour of report-to; "
                                  "sending both keeps older and newer browsers reporting"})


def _check_inline(ctx: _Ctx, name: str, sources: list[_Source], governs: list[str]) -> None:
    if not any(s.keyword == "unsafe-inline" for s in sources):
        return
    kinds = {s.kind for s in sources}
    has_nonce_or_hash = bool(kinds & {"nonce", "hash"})
    strict_dynamic = any(s.keyword == "strict-dynamic" for s in sources)
    evidence = _show(name, [s.raw for s in sources])
    for label, group, live_severity in (("script", _INLINE_SCRIPT, "high"), ("style", _INLINE_STYLE, "low")):
        applies = [t for t in governs if t in group]
        if not applies:
            continue
        neutralised_by = []
        if has_nonce_or_hash:
            neutralised_by.append("nonce-or-hash")
        if strict_dynamic and label == "script":
            neutralised_by.append("strict-dynamic")
        detail: dict[str, Any] = {"applies_to": applies, "neutralised_by": neutralised_by}
        if ctx.siblings:
            detail["also_governed_by_other_policy"] = ctx.also_governed(applies)
        if neutralised_by:
            detail["note"] = ("browsers without support for the neutralising expression "
                              "still honour 'unsafe-inline'")
            ctx.add("csp.unsafe-inline-ignored",
                    f"'unsafe-inline' in {name} is ignored for inline {label} because a nonce, "
                    "hash or 'strict-dynamic' is present", "info", 0.9, directive=name,
                    evidence=evidence, detail=detail)
        else:
            ctx.add("csp.unsafe-inline", f"'unsafe-inline' is allowed for inline {label} by {name}",
                    live_severity, 0.9, directive=name, evidence=evidence, detail=detail,
                    weakness=True, references=_REFS + (_REF_OWASP,))


def _check_lax_sources(ctx: _Ctx, name: str, sources: list[_Source], governs: list[str]) -> None:
    strict_dynamic = any(s.keyword == "strict-dynamic" for s in sources)
    seen: set[str] = set()
    for source in sources:
        if source.kind == "scheme":
            source_class = _SCHEME_CLASS.get(source.scheme, "other")
            kind, what = "csp.scheme-source", f"Scheme-only source {clip(source.scheme, 34)}:"
        elif source.kind == "host" and source.host == "*":
            source_class = "any"
            kind, what = "csp.wildcard-source", f"Wildcard source {clip(source.raw, 60)}"
        elif source.kind == "host" and source.host.startswith("*.") and "." not in source.host[2:].rstrip("."):
            source_class = "any"
            kind, what = "csp.wildcard-source", f"Top-level wildcard source {clip(source.raw, 60)}"
        else:
            continue
        key = source.raw.lower()
        if key in seen:
            continue
        seen.add(key)
        per_target = {}
        for target in governs:
            target_class = _TARGET_CLASS.get(target)
            if target_class is None:
                continue
            severity = _LAX_SEVERITY[target_class][source_class]
            # 'strict-dynamic' makes host and scheme sources irrelevant wherever the
            # script-src algorithm runs, which includes workers that fall back to it.
            if strict_dynamic and (target_class == "script" or (
                    target_class == "worker" and name in ("script-src", "default-src"))):
                severity = "info"
            per_target[target] = severity
        if not per_target:
            continue
        severity = _max_severity(per_target.values())
        detail: dict[str, Any] = {
            "source": _safe_token(source.raw),
            "governs": sorted(per_target),
            "highest_priority_for": sorted(t for t, s in per_target.items() if s == severity),
        }
        if strict_dynamic and "script-src-elem" in per_target:
            detail["ignored_for_script_by_strict_dynamic"] = True
        if source.host == "*" and not source.scheme:
            detail["note"] = "'*' does not match data:, blob: or filesystem: URLs"
        if source.scheme in ("http", "ws"):
            detail["insecure_scheme"] = True
        if ctx.siblings:
            detail["also_governed_by_other_policy"] = ctx.also_governed(per_target)
        ctx.add(kind, f"{what} observed in {name}", severity, 0.9, directive=name,
                evidence=f"{name} {_safe_token(source.raw)}", detail=detail, weakness=True,
                references=_REFS + (_REF_OWASP,))


def _check_hosts(ctx: _Ctx, name: str, sources: list[_Source], governs: list[str]) -> None:
    policy = ctx.policy
    scripty = any(_TARGET_CLASS.get(t) in ("script", "worker", "object") for t in governs)
    governs_script = "script-src-elem" in governs
    strict_dynamic = any(s.keyword == "strict-dynamic" for s in sources)
    upgrade = "upgrade-insecure-requests" in policy.directives
    https_hints = []
    if upgrade:
        https_hints.append("upgrade-insecure-requests directive")
    if ctx.env.get("hsts"):
        https_hints.append("strict-transport-security header")
    if any(s.scheme in ("https", "wss") for s in sources):
        https_hints.append("https sources in the same directive")
    seen: set[str] = set()
    for source in sources:
        if source.kind != "host" or source.raw.lower() in seen:
            continue
        seen.add(source.raw.lower())
        shown = _safe_token(source.raw)
        if source.scheme in ("http", "ws"):
            severity = "low" if scripty and not upgrade else "info"
            ctx.add("csp.http-source", f"Plain-{source.scheme} source observed in {name}", severity,
                    0.8 if ctx.env.get("hsts") else 0.5, directive=name, evidence=f"{name} {shown}",
                    detail={"source": shown, "https_hints": list(https_hints),
                            "note": "the page scheme is not known to this analysis; on an https "
                                    "page active mixed content is blocked or upgraded anyway"},
                    weakness=True)
        address = _ip_of(source.host)
        if address is not None:
            internal = any(address.version == net.version and address in net for net in _INTERNAL_NETWORKS)
            ctx.add("csp.ip-source", f"IP-address source observed in {name}",
                    "low" if scripty else "info", 0.8, directive=name, evidence=f"{name} {shown}",
                    detail={"source": shown, "ip_version": address.version, "internal_range": internal,
                            "note": "CSP defines no reliable matching for IP literals and browsers differ"},
                    weakness=True)
            continue
        if not governs_script:
            continue
        matches = _indicator_matches(source.host)
        if matches:
            categories = sorted({category for _, category, _ in matches})
            ctx.add("csp.allowlist-indicator-host",
                    f"Allow-listed host in {name} matches a known {'/'.join(categories)} indicator",
                    "info" if strict_dynamic else "medium", 0.35 if source.path not in ("", "/") else 0.5,
                    directive=name, evidence=f"{name} {shown}",
                    detail={"source": shown, "categories": categories,
                            "indicators": [{"host": h, "category": c, "note": n}
                                           for h, c, n in matches[:_MAX_INDICATOR_MATCHES]],
                            "indicator_count": len(matches),
                            "path_restricted": source.path not in ("", "/"),
                            "ignored_by_strict_dynamic": strict_dynamic,
                            "note": "indicator only: confirm by hand that the host can return "
                                    "attacker-chosen script; path restrictions are not applied "
                                    "after a redirect"},
                    weakness=True, references=_REFS + (_REF_STRICT,))


def _check_nonces(ctx: _Ctx, name: str, sources: list[_Source], governs: list[str]) -> None:
    for_script = "script-src-elem" in governs
    if not for_script and "style-src-elem" not in governs:
        return
    seen: set[str] = set()
    for source in sources:
        if source.kind != "nonce" or source.value in seen:
            continue
        seen.add(source.value)
        value = source.value
        evidence = f"{name} {_safe_token(source.raw)}"
        base_detail = {"length": len(value),
                       "note": "reuse across responses cannot be judged from a single response"}
        if not _NONCE_VALUE.match(value):
            ctx.add("csp.nonce-malformed",
                    f"Nonce in {name} is not a valid base64 value; browsers ignore the expression",
                    "low", 0.8, directive=name, evidence=evidence, detail=base_detail)
            continue
        bits, alphabet = _nonce_bits(value)
        detail = dict(base_detail, estimated_max_bits=int(bits), alphabet=alphabet)
        if bits < 128:
            ctx.add("csp.nonce-short",
                    f"Nonce in {name} carries at most about {int(bits)} bits (128 recommended)",
                    "medium" if for_script else "low", 0.8, directive=name, evidence=evidence,
                    detail=detail, weakness=True)
        distinct = len(set(value.rstrip("=")))
        if len(value) >= 8 and distinct <= max(3, min(len(value) // 4, 8)):
            ctx.add("csp.nonce-low-variety",
                    f"Nonce in {name} uses only {distinct} distinct characters",
                    "medium" if for_script else "low", 0.7, directive=name, evidence=evidence,
                    detail=dict(detail, distinct_characters=distinct), weakness=True)


def _check_syntax(ctx: _Ctx, name: str, sources: list[_Source]) -> None:
    seen: set[str] = set()
    for source in sources:
        lower = source.raw.lower()
        if lower in seen:
            continue
        seen.add(lower)
        shown = _safe_token(source.raw)
        if lower in _KEYWORDS or lower.startswith(_UNQUOTED_PREFIXES):
            ctx.add("csp.unquoted-keyword",
                    f"Keyword without single quotes observed in {name}; it is read as a host name",
                    "low", 0.8, directive=name, evidence=f"{name} {shown}", detail={"source": shown})
        elif source.kind == "invalid":
            ctx.add("csp.invalid-source",
                    f"Unrecognised source expression observed in {name}; browsers ignore it",
                    "low", 0.7, directive=name, evidence=f"{name} {shown}", detail={"source": shown})
    if len(sources) > 1 and any(s.keyword == "none" for s in sources):
        ctx.add("csp.none-with-other-sources",
                f"'none' is combined with other expressions in {name} and is therefore ignored",
                "info", 0.8, directive=name, evidence=_show(name, [s.raw for s in sources]))


def _check_policy(ctx: _Ctx) -> None:
    policy = ctx.policy
    _check_structure(ctx)
    governs: dict[str, list[str]] = {}
    for target in _TARGETS:
        owner = policy.governing(target)
        if owner is not None:
            governs.setdefault(owner, []).append(target)
    for name, values in policy.directives.items():
        if name not in _SOURCE_LIST_DIRECTIVES or (policy.meta and name in _META_IGNORED):
            continue
        sources = [_parse_source(v) for v in values]
        _check_syntax(ctx, name, sources)
        owned = governs.get(name, [])
        if not owned:
            continue   # shadowed by more specific directives; its sources decide nothing
        _check_inline(ctx, name, sources, owned)
        if "script-src" in owned and any(s.keyword == "unsafe-eval" for s in sources):
            ctx.add("csp.unsafe-eval", f"'unsafe-eval' is allowed by {name}", "medium", 0.9,
                    directive=name, evidence=_show(name, values), weakness=True,
                    detail={"note": "eval(), new Function() and string timers stay available"},
                    references=_REFS + (_REF_OWASP,))
        _check_lax_sources(ctx, name, sources, owned)
        _check_hosts(ctx, name, sources, owned)
        _check_nonces(ctx, name, sources, owned)


# --------------------------------------------------------------------------- #
# Checks across all policies of one disposition
# --------------------------------------------------------------------------- #

def _check_missing(policies: list[CspPolicy], header: str, env: dict, capped: bool) -> list[Signal]:
    """Restrictions that no policy in the group provides.

    A directive counts as present when *any* policy has it, because a resource
    has to satisfy every enforced policy.
    """
    signals: list[Signal] = []
    if not any(p.directives for p in policies):
        return signals
    all_meta = all(p.meta for p in policies)

    def restricted(target: str) -> bool:
        return any(p.governing(target) is not None for p in policies)

    def add(kind: str, title: str, severity: str, confidence: float, detail: dict, refs: tuple = _REFS):
        info = dict(detail, policies_considered=len(policies))
        if capped:
            severity = "info"
            info["report_only"] = True
        signals.append(Signal(analyzer=ANALYZER, kind=kind, title=title, severity=severity,
                              confidence=confidence, location=header, detail=info, references=refs))

    open_script = [t for t in _INLINE_SCRIPT if not restricted(t)]
    if open_script:
        add("csp.missing-script-src",
            "No directive restricts script execution (script-src and default-src are absent)",
            "medium", 0.9, {"unrestricted": open_script}, _REFS + (_REF_OWASP,))
    if not restricted("object-src"):
        add("csp.missing-object-src", "object-src is not restricted (no object-src or default-src)",
            "low", 0.9, {"note": "plugin content is rarely supported today, hence the low priority"})
    if not restricted("base-uri"):
        relies_on_nonce = False
        for policy in policies:
            for token in policy.effective("script-src-elem") or []:
                lower = token.lower()
                if lower.startswith("'nonce-") or lower == "'strict-dynamic'":
                    relies_on_nonce = True
        add("csp.missing-base-uri", "base-uri is not restricted (it has no fallback to default-src)",
            "medium" if relies_on_nonce else "low", 0.9,
            {"script_policy_uses_nonce_or_strict_dynamic": relies_on_nonce,
             "note": "an injected <base> element changes where relative script URLs load from"},
            _REFS + (_REF_STRICT,))
    if not restricted("form-action"):
        add("csp.missing-form-action", "form-action is not restricted (it has no fallback to default-src)",
            "low", 0.9, {})
    # A meta policy can never carry frame-ancestors, so its absence there says nothing.
    if not all_meta and not restricted("frame-ancestors"):
        xfo = env.get("xfo")
        covered = bool(xfo) and xfo.strip().lower() in ("deny", "sameorigin")
        add("csp.missing-frame-ancestors",
            "frame-ancestors is not restricted (it has no fallback to default-src)",
            "info" if covered else "low", 0.9,
            {"x_frame_options": clip(xfo, 60) if xfo else "",
             "x_frame_options_visible": bool(env.get("from_headers")),
             "note": "X-Frame-Options can provide framing protection instead"})
    return signals


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #

def _header_text(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [bound(v) for v in value[:MAX_POLICIES] if v is not None]
    return [] if value is None else [bound(value)]


def _collect(headers_or_value: Any, report_only: bool, meta: bool) -> tuple[list[tuple[str, bool]], dict]:
    """Normalise the input to ``[(value, is_report_only)]`` plus header context."""
    env: dict[str, Any] = {"from_headers": False, "xfo": None, "hsts": False}
    if isinstance(headers_or_value, (str, bytes, bytearray)):
        return [(bound(headers_or_value), bool(report_only))], env
    if headers_or_value is None:
        raise TypeError("analyze_csp() needs a header value or a headers mapping, not None")
    if isinstance(headers_or_value, Mapping):
        pairs: Iterable = headers_or_value.items()
    elif isinstance(headers_or_value, Iterable):
        pairs = headers_or_value
    else:
        raise TypeError("analyze_csp() needs a header value, a headers mapping or (name, value) pairs")
    if report_only or meta:
        raise ValueError("report_only and meta describe a bare policy value, not a set of headers")
    env["from_headers"] = True
    entries: list[tuple[str, bool]] = []
    for count, pair in enumerate(pairs):
        if count >= MAX_HEADERS:
            break
        if isinstance(pair, (str, bytes, bytearray)) or not isinstance(pair, (tuple, list)) or len(pair) != 2:
            raise TypeError("headers must be a mapping or an iterable of (name, value) pairs")
        name = bound(pair[0], 256).strip().lower()
        if name in (HEADER_ENFORCE, HEADER_REPORT_ONLY):
            entries.extend((text, name == HEADER_REPORT_ONLY) for text in _header_text(pair[1]))
        elif name == "x-frame-options":
            texts = _header_text(pair[1])
            env["xfo"] = texts[0][:200] if texts else env["xfo"]
        elif name == "strict-transport-security":
            env["hsts"] = True
    return entries, env


def analyze_csp(headers_or_value: Any, *, report_only: bool = False, meta: bool = False) -> list[Signal]:
    """Evaluate a CSP and return review signals, highest priority first.

    ``headers_or_value`` is either one policy value (``str``/``bytes``) or the
    response headers as a mapping or an iterable of ``(name, value)`` pairs
    (names are case-insensitive, repeated headers and list values are allowed).

    ``report_only`` marks a bare value as coming from
    ``Content-Security-Policy-Report-Only``; ``meta`` marks it as the content of
    ``<meta http-equiv="Content-Security-Policy">`` (parsed as a single policy,
    with frame-ancestors, report-uri and sandbox ignored).

    Raises ``TypeError`` for unsupported input types and ``ValueError`` when
    ``report_only``/``meta`` are combined with headers, where the header names
    already decide the disposition.
    """
    entries, env = _collect(headers_or_value, report_only, meta)
    enforce_header = "meta:" + HEADER_ENFORCE if meta else HEADER_ENFORCE
    signals: list[Signal] = []

    if not entries:
        signals.append(Signal(
            analyzer=ANALYZER, kind="csp.missing", title="Content-Security-Policy header is absent",
            severity="low", confidence=0.9, location=HEADER_ENFORCE,
            detail={"note": "a policy may still be delivered through a meta element in the body"},
            references=_REFS + (_REF_OWASP,)))
        return signals

    policies: list[CspPolicy] = []
    overflow = False
    for text, is_report_only in entries:
        if meta:
            parsed = [parse_csp(text, report_only=is_report_only, meta=True)]
            parsed = [p for p in parsed if p.directives or p.ignored]
            if "," in text:
                signals.append(Signal(
                    analyzer=ANALYZER, kind="csp.meta-comma",
                    title="Comma observed in a meta-delivered policy", severity="info", confidence=0.5,
                    location=enforce_header,
                    detail={"note": "the HTML specification parses meta content as one policy, so the "
                                    "comma is part of a token here; browsers have not always agreed"},
                    references=_REFS))
        else:
            parsed = parse_csp_header_list(text, report_only=is_report_only)
        for policy in parsed:
            if len(policies) >= MAX_POLICIES:
                overflow = True
                break
            policies.append(policy)
    if overflow:
        policies[-1].truncated = True

    if not policies:
        signals.append(Signal(
            analyzer=ANALYZER, kind="csp.empty", title="Policy contains no directives",
            severity="low", confidence=0.9,
            location=HEADER_REPORT_ONLY if entries[0][1] and not meta else enforce_header,
            detail={"note": "an empty policy restricts nothing"}, references=_REFS))
        return sort_signals(signals)

    enforced = [p for p in policies if not p.report_only]
    reporting = [p for p in policies if p.report_only]

    for index, policy in enumerate(policies):
        header = enforce_header if (meta or not policy.report_only) else HEADER_REPORT_ONLY
        ctx = _Ctx(policy, index, header, enforced, env)
        _check_policy(ctx)
        signals.extend(ctx.signals)

    if enforced:
        signals.extend(_check_missing(enforced, enforce_header, env, capped=False))
    else:
        signals.extend(_check_missing(reporting, enforce_header if meta else HEADER_REPORT_ONLY, env, capped=True))

    if reporting:
        if meta:
            signals.append(Signal(
                analyzer=ANALYZER, kind="csp.meta-report-only",
                title="Report-only policies are not supported in meta elements; this one has no effect",
                severity="low", confidence=0.9, location=enforce_header, references=_REFS))
        signals.append(Signal(
            analyzer=ANALYZER, kind="csp.report-only",
            title=("Report-only policy observed next to an enforced policy; it blocks nothing" if enforced
                   else "Only a report-only policy is present; nothing is enforced"),
            severity="info" if enforced else "low", confidence=0.95,
            location=enforce_header if meta else HEADER_REPORT_ONLY,
            detail={"report_only_policies": len(reporting), "enforced_policies": len(enforced)},
            references=_REFS))

    if len(policies) > 1:
        signals.append(Signal(
            analyzer=ANALYZER, kind="csp.multiple-policies",
            title=f"{len(policies)} policies observed; the effective policy is their intersection",
            severity="info", confidence=0.95, location=enforce_header,
            detail={"enforced_policies": len(enforced), "report_only_policies": len(reporting),
                    "note": "a load must satisfy every enforced policy; per-policy allow-list signals "
                            "are not intersected here and carry reduced confidence"},
            references=_REFS))

    return sort_signals(signals)
