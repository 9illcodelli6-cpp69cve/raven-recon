"""Passive HTTP caching analysis for already-captured responses.

This analyzer never sends a request. It reads headers and small flags that the
workbench already collected and reasons about shared-cache behaviour using the
semantics of RFC 9111 (HTTP Caching) and RFC 9211 (the ``Cache-Status`` header).
It answers three questions a reviewer asks about a captured response:

* How did the response describe its own cacheability (``parse_cache_control``,
  ``is_cacheable_by_shared_cache``)?
* Does the wire evidence say a shared cache served it (``cache_state``)?
* Where is manual follow-up worth the reviewer's time (``analyze_caching``)?

Everything here is a *review signal*, never a verdict. In particular, the web
cache deception and cache poisoning angles only point a human at a manual check:
``deception_path_variants`` returns textual descriptions of path-confusion URLs
for use in a proxy's Repeater by hand. This module sends nothing.

Limits: the analyzer sees headers and the caller-supplied flags only. It cannot
observe response bodies, so "user-specific body" and "reflected header in body"
rely on the caller's ``body_looks_personal`` hint; header-to-header reflection is
detected directly. Any conclusion that depends on data not present is reported as
*inferred* in ``detail`` and given lower confidence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional, Tuple
from urllib.parse import urlsplit

from .base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "parse_cache_control",
    "CacheState",
    "cache_state",
    "is_cacheable_by_shared_cache",
    "deception_path_variants",
    "analyze_caching",
]

ANALYZER = "cache"

# RFC 9110 15.1: status codes a shared cache may store without explicit freshness.
HEURISTIC_CACHEABLE_STATUS = frozenset(
    {200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 451, 501}
)

# Cache-Control directives whose argument is a delta-seconds integer.
_INT_DIRECTIVES = frozenset(
    {"max-age", "s-maxage", "min-fresh", "max-stale", "stale-while-revalidate", "stale-if-error"}
)
# Valueless flag directives (no-cache and private may also carry a quoted field list).
_FLAG_DIRECTIVES = frozenset(
    {
        "no-store",
        "no-cache",
        "public",
        "private",
        "must-revalidate",
        "proxy-revalidate",
        "immutable",
        "no-transform",
        "must-understand",
        "only-if-cached",
    }
)
# Response directives that let a shared cache store an Authorization-bearing request
# (RFC 9111 3.5).
_AUTH_OVERRIDE = ("public", "s-maxage", "must-revalidate")

# delta-seconds overflow is clamped to 2**31 per RFC 9111 1.2.2.
_DELTA_MAX = 2 ** 31
# A full day is already a long time to cache an HTML document; flag anything longer.
LONG_HTML_MAX_AGE = 86_400

_TOKEN_RE = re.compile(r"[!#$%&'*+.^_`|~0-9a-z-]{1,256}")

# Request headers that are frequently left unkeyed by shared caches; a reflected
# value is a cache-poisoning review lead.
_UNKEYED_HEADERS = (
    "x-forwarded-host",
    "x-forwarded-scheme",
    "x-forwarded-proto",
    "x-forwarded-server",
    "x-forwarded-port",
    "x-host",
    "x-original-url",
    "x-rewrite-url",
    "x-forwarded-for",
)
_SENSITIVE_HEADER_NAMES = frozenset(
    {"authorization", "proxy-authorization", "cookie", "set-cookie", "x-api-key", "api-key"}
)
# URL path fragments that usually front user-specific content.
_SENSITIVE_PATH_RE = re.compile(
    r"(?:^|/)(account|accounts|profile|settings|billing|me|dashboard|wallet|orders)(?:/|$)"
    r"|/api/(?:me|user|account|profile)(?:/|$)",
    re.IGNORECASE,
)

_REF_RFC9111 = "https://www.rfc-editor.org/rfc/rfc9111"
_REF_RFC9211 = "https://www.rfc-editor.org/rfc/rfc9211"
_REF_VARY = "https://www.rfc-editor.org/rfc/rfc9111#section-4.1"
_REF_WCD = "https://owasp.org/www-community/attacks/Web_Cache_Deception"
_REF_POISON = "https://portswigger.net/web-security/web-cache-poisoning"


# --------------------------------------------------------------------------- #
# Header view
# --------------------------------------------------------------------------- #
def _iter_pairs(headers: Any) -> Iterable[Tuple[str, str]]:
    if headers is None:
        return
    if isinstance(headers, dict):
        items = headers.items()
    elif isinstance(headers, (list, tuple)):
        items = headers
    else:
        return
    for item in items:
        if isinstance(item, (list, tuple)) and len(item) == 2:
            name, value = item
        else:
            continue
        if isinstance(value, (list, tuple)):
            for v in value:
                yield str(name), str(v)
        else:
            yield str(name), str(value)


class _HeaderView:
    """Case-insensitive, multi-value, read-only view over captured headers."""

    __slots__ = ("_pairs",)

    def __init__(self, headers: Any) -> None:
        pairs = []
        for name, value in _iter_pairs(headers):
            pairs.append((name.strip().lower(), bound(value, 65_536)))
        self._pairs = tuple(pairs)

    def all(self, name: str) -> list:
        key = name.lower()
        return [v for n, v in self._pairs if n == key]

    def first(self, name: str) -> Optional[str]:
        values = self.all(name)
        return values[0] if values else None

    def joined(self, name: str) -> Optional[str]:
        values = self.all(name)
        return ", ".join(values) if values else None

    def has(self, name: str) -> bool:
        key = name.lower()
        return any(n == key for n, _ in self._pairs)


def _safe_value(name: str, value: str) -> str:
    """Clip a header value for evidence, redacting credential-bearing headers."""
    if name.lower() in _SENSITIVE_HEADER_NAMES:
        return redact(value)
    return clip(value, 120)


def _int_status(status: Any) -> int:
    try:
        return int(status)
    except (TypeError, ValueError):
        return 0


# --------------------------------------------------------------------------- #
# Cache-Control parsing
# --------------------------------------------------------------------------- #
def _split_directives(text: str) -> list:
    """Split a Cache-Control value on commas that are not inside a quoted string."""
    parts = []
    buf = []
    in_quote = False
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if in_quote and ch == "\\":
            buf.append(ch)
            escaped = True
            continue
        if ch == '"':
            in_quote = not in_quote
            buf.append(ch)
            continue
        if ch == "," and not in_quote:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    parts.append("".join(buf))
    return parts


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        inner = value[1:-1]
        out = []
        escaped = False
        for ch in inner:
            if escaped:
                out.append(ch)
                escaped = False
            elif ch == "\\":
                escaped = True
            else:
                out.append(ch)
        return "".join(out)
    return value


def _parse_delta(raw: str):
    """Return (value, error). ``value`` is a clamped non-negative int when valid."""
    digits = _unquote(raw).strip()
    if not digits or not digits.isdigit():
        return None, "non-integer delta-seconds argument"
    if len(digits) > 10:
        return _DELTA_MAX, None
    try:
        number = int(digits)
    except ValueError:  # pragma: no cover - guarded by isdigit + length
        return None, "non-integer delta-seconds argument"
    return (number if number < _DELTA_MAX else _DELTA_MAX), None


def parse_cache_control(value: Any) -> dict:
    """Parse an HTTP ``Cache-Control`` value into a structured dict.

    Returns ``{"directives": {...}, "duplicates": {...}, "invalid": [...]}``:

    * ``directives`` maps each directive name (lower-cased) to its parsed value:
      ``True`` for a flag directive, an ``int`` for a delta-seconds argument, or
      the unquoted string for a field-list / unknown argument. When a directive's
      argument is invalid the name maps to ``None``.
    * ``duplicates`` maps a directive name seen more than once to its occurrence
      count (last occurrence wins for ``directives``).
    * ``invalid`` lists ``{"directive", "value", "reason"}`` for malformed tokens.

    The input is bounded and the splitter respects double-quoted strings, so a
    quoted field list such as ``private="Set-Cookie"`` is kept intact.
    """
    text = bound(value if value is not None else "")
    directives: dict = {}
    counts: dict = {}
    invalid: list = []

    for raw in _split_directives(text):
        token = raw.strip()
        if not token:
            continue
        name, sep, val = token.partition("=")
        name = name.strip().lower()
        arg = val if sep else None

        if not name or not _TOKEN_RE.fullmatch(name):
            invalid.append(
                {
                    "directive": clip(name, 80),
                    "value": clip(arg or "", 120),
                    "reason": "invalid directive name",
                }
            )
            continue

        counts[name] = counts.get(name, 0) + 1

        if name in _INT_DIRECTIVES:
            if arg is None:
                if name == "max-stale":
                    directives[name] = True  # valueless max-stale: accept any staleness
                else:
                    invalid.append(
                        {"directive": name, "value": "", "reason": "missing delta-seconds argument"}
                    )
                    directives.setdefault(name, None)
                continue
            parsed, err = _parse_delta(arg)
            if err:
                invalid.append({"directive": name, "value": clip(arg, 120), "reason": err})
                directives.setdefault(name, None)
            else:
                directives[name] = parsed
            continue

        if arg is None:
            directives[name] = True
            continue

        # Flag directive carrying an argument (no-cache/private field lists) or an
        # unknown directive with a value: keep the unquoted string.
        directives[name] = _unquote(arg)

    duplicates = {name: c for name, c in counts.items() if c > 1}
    return {"directives": directives, "duplicates": duplicates, "invalid": invalid}


# --------------------------------------------------------------------------- #
# Cache state (was it served from a shared cache?)
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class CacheState:
    """What the response headers say about shared-cache handling.

    ``state`` is one of ``hit``, ``miss``, ``dynamic``, ``bypass`` or ``unknown``.
    ``vendor`` is a best-effort guess (e.g. ``cloudflare``) or ``None``.
    ``detail`` records every observation ("observed") separately from the single
    decision drawn from them ("inferred").
    """

    state: str = "unknown"
    vendor: Optional[str] = None
    age: Optional[int] = None
    confidence: float = 0.0
    markers: tuple = ()
    detail: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "state": self.state,
            "vendor": self.vendor,
            "age": self.age,
            "confidence": round(self.confidence, 3),
            "markers": list(self.markers),
            "detail": dict(self.detail),
        }


def _parse_age(view: _HeaderView):
    raw = view.first("age")
    if raw is None:
        return None
    digits = raw.strip()
    if digits.isdigit():
        number = int(digits) if len(digits) <= 12 else _DELTA_MAX
        return number if number < _DELTA_MAX else _DELTA_MAX
    return None


def _xcache_verdict(value: str):
    low = value.lower()
    hit_tokens = ("tcp_hit", "tcp_mem_hit", "tcp_ims_hit", "tcp_refresh_hit")
    miss_tokens = ("tcp_miss", "tcp_refresh_miss", "tcp_client_refresh_miss", "tcp_expired_miss")
    if any(tok in low for tok in hit_tokens):
        return "hit"
    if any(tok in low for tok in miss_tokens):
        return "miss"
    has_hit = "hit" in low
    has_miss = "miss" in low
    if has_hit and not has_miss:
        return "hit"
    if has_miss and not has_hit:
        return "miss"
    if has_hit and has_miss:
        return "hit"  # a chain with any hit means a cache served some layer
    return "unknown"


_CF_MAP = {
    "hit": "hit",
    "expired": "hit",
    "revalidated": "hit",
    "updating": "hit",
    "stale": "hit",
    "miss": "miss",
    "dynamic": "dynamic",
    "bypass": "bypass",
}
_VERCEL_MAP = {
    "hit": "hit",
    "stale": "hit",
    "prerender": "hit",
    "revalidated": "hit",
    "miss": "miss",
    "bypass": "bypass",
}


def _cache_status_verdict(value: str):
    """Parse RFC 9211 Cache-Status; return the client-facing entry's verdict."""
    verdict = "unknown"
    for raw_entry in _split_directives(value):  # reuse quote-aware comma split
        entry = raw_entry.strip()
        if not entry:
            continue
        params = [p.strip().lower() for p in entry.split(";")[1:]]
        names = {p.partition("=")[0].strip() for p in params}
        if "hit" in names:
            verdict = "hit"  # last (client-facing) entry wins
        elif "fwd" in names:
            verdict = "miss"
    return verdict


def _guess_vendor(view: _HeaderView) -> Optional[str]:
    server = (view.first("server") or "").lower()
    via = (view.joined("via") or "").lower()
    xcache = (view.joined("x-cache") or "").lower()
    if view.has("cf-cache-status") or view.has("cf-ray") or "cloudflare" in server:
        return "cloudflare"
    if view.has("x-amz-cf-pop") or view.has("x-amz-cf-id") or "cloudfront" in xcache or "cloudfront" in via:
        return "cloudfront"
    if view.has("x-vercel-cache") or view.has("x-vercel-id") or "vercel" in server:
        return "vercel"
    if view.has("x-served-by") or view.has("x-fastly-request-id") or "fastly" in via:
        return "fastly"
    if view.has("x-akamai-transformed") or "akamaighost" in server or "akamai" in via:
        return "akamai"
    if view.has("x-varnish") or "varnish" in via:
        return "varnish"
    if "gws" in server or "google" in via:
        return "google"
    if view.has("cache-status"):
        return "rfc9211-cache"
    return None


def cache_state(headers: Any) -> CacheState:
    """Infer whether a shared cache served the captured response.

    Reads ``Age``, ``X-Cache``, ``X-Cache-Hits``, ``CF-Cache-Status``,
    ``X-Served-By``, ``Via``, ``X-Vercel-Cache``, ``X-Amz-Cf-Pop``, Akamai/Fastly/
    Varnish markers and the RFC 9211 ``Cache-Status`` header. Vendor-specific
    status headers outrank generic ones; ``Age`` alone is only a weak hint.
    """
    view = _HeaderView(headers)
    observations: dict = {}
    markers: list = []

    def record(header: str, verdict: str, raw: str) -> None:
        observations[header] = {"verdict": verdict, "value": _safe_value(header, raw)}
        markers.append(header)

    # Ordered strongest-to-weakest. Each tuple: header, verdict, confidence.
    candidates: list = []

    cf = view.first("cf-cache-status")
    if cf is not None:
        v = _CF_MAP.get(cf.strip().lower(), "unknown")
        record("cf-cache-status", v, cf)
        candidates.append((v, 0.85))

    vercel = view.first("x-vercel-cache")
    if vercel is not None:
        v = _VERCEL_MAP.get(vercel.strip().lower(), "unknown")
        record("x-vercel-cache", v, vercel)
        candidates.append((v, 0.85))

    cstatus = view.joined("cache-status")
    if cstatus is not None:
        v = _cache_status_verdict(cstatus)
        record("cache-status", v, cstatus)
        candidates.append((v, 0.8))

    xcache = view.joined("x-cache")
    if xcache is not None:
        v = _xcache_verdict(xcache)
        record("x-cache", v, xcache)
        candidates.append((v, 0.7))

    xhits = view.first("x-cache-hits")
    if xhits is not None:
        nums = [int(t) for t in re.findall(r"\d{1,9}", xhits)]
        v = "hit" if any(n > 0 for n in nums) else ("miss" if nums else "unknown")
        record("x-cache-hits", v, xhits)
        candidates.append((v, 0.55))

    # Non-decisive vendor markers, recorded for context only.
    for header in ("x-served-by", "via", "x-amz-cf-pop", "x-varnish", "x-amz-cf-id"):
        raw = view.joined(header)
        if raw is not None:
            observations.setdefault(header, {"verdict": "context", "value": _safe_value(header, raw)})
            if header not in markers:
                markers.append(header)

    age = _parse_age(view)
    if age is not None:
        observations["age"] = {"verdict": "hit" if age > 0 else "unknown", "value": str(age)}
        if "age" not in markers:
            markers.append("age")
        candidates.append(("hit" if age > 0 else "unknown", 0.4 if age > 0 else 0.1))

    # Decide: first definitive verdict in precedence order wins.
    state = "unknown"
    confidence = 0.0
    for verdict, conf in candidates:
        if verdict != "unknown":
            state = verdict
            confidence = conf
            break

    vendor = _guess_vendor(view)
    detail = {
        "observed": observations,
        "inferred": {
            "state": state,
            "basis": "first definitive vendor/standard marker in precedence order"
            if state != "unknown"
            else "no definitive cache marker present",
        },
    }
    return CacheState(
        state=state,
        vendor=vendor,
        age=age,
        confidence=confidence,
        markers=tuple(markers),
        detail=detail,
    )


# --------------------------------------------------------------------------- #
# Storability by a shared cache (RFC 9111 heuristics)
# --------------------------------------------------------------------------- #
def is_cacheable_by_shared_cache(
    status: Any, headers: Any, method: str = "GET"
) -> Tuple[bool, list]:
    """Decide whether a shared cache is permitted to store the response.

    Implements the RFC 9111 section 3 heuristics that can be judged from the
    response alone: ``no-store`` and ``private`` forbid storage; ``Vary: *``
    forbids storage; ``s-maxage``/``max-age``/``public``/``Expires`` give explicit
    freshness; otherwise storage depends on a heuristically cacheable status code.
    ``no-cache`` does not prevent *storage* (it forces revalidation before use).

    The RFC 9111 section 3.5 Authorization rule depends on the *request* having
    carried ``Authorization``, which this signature does not receive, so it is not
    applied to the boolean here. Instead, ``reasons`` always states whether the
    response carries one of ``public``/``s-maxage``/``must-revalidate`` — the
    directives that would let a shared cache store an Authorization-bearing
    response. ``analyze_caching`` applies the full rule using request headers.

    Returns ``(cacheable, reasons)`` where ``reasons`` is a deterministic list of
    short factual strings.
    """
    view = _HeaderView(headers)
    code = _int_status(status)
    cc = parse_cache_control(view.joined("cache-control") or "")
    directives = cc["directives"]
    reasons: list = []

    meth = (method or "GET").strip().upper()
    explicit_fresh = any(
        d in directives and directives[d] is not None
        for d in ("s-maxage", "max-age", "public")
    ) or view.has("expires")

    if meth not in ("GET", "HEAD"):
        if "s-maxage" in directives or "public" in directives:
            reasons.append(f"method {meth} is cacheable only with explicit freshness, which is present")
        else:
            reasons.append(f"method {meth} is not cacheable by most shared caches without explicit freshness")
            return False, _finish_reasons(reasons, directives)

    if "no-store" in directives:
        reasons.append("Cache-Control: no-store forbids storage")
        return False, _finish_reasons(reasons, directives)

    if "private" in directives:
        reasons.append("Cache-Control: private forbids storage by a shared cache")
        return False, _finish_reasons(reasons, directives)

    vary = view.joined("vary") or ""
    if "*" in [v.strip() for v in vary.split(",")]:
        reasons.append("Vary: * forbids storage")
        return False, _finish_reasons(reasons, directives)

    if "no-cache" in directives:
        reasons.append("Cache-Control: no-cache allows storage but requires revalidation before reuse")

    cacheable = False
    if "s-maxage" in directives and directives["s-maxage"] is not None:
        reasons.append(f"s-maxage={directives['s-maxage']} gives explicit shared freshness")
        cacheable = True
    if "max-age" in directives and directives["max-age"] is not None:
        reasons.append(f"max-age={directives['max-age']} gives explicit freshness")
        cacheable = True
    if "public" in directives:
        reasons.append("Cache-Control: public marks the response cacheable")
        cacheable = True
    if view.has("expires") and not cacheable:
        reasons.append("Expires header gives legacy explicit freshness")
        cacheable = True

    if not cacheable:
        if code in HEURISTIC_CACHEABLE_STATUS:
            reasons.append(f"status {code} is heuristically cacheable without explicit freshness")
            cacheable = True
        else:
            reasons.append(f"status {code} is not heuristically cacheable and no explicit freshness is present")

    return cacheable, _finish_reasons(reasons, directives)


def _finish_reasons(reasons: list, directives: dict) -> list:
    has_override = any(d in directives for d in _AUTH_OVERRIDE)
    if has_override:
        present = [d for d in _AUTH_OVERRIDE if d in directives]
        reasons.append(
            "Authorization rule: response carries "
            + ", ".join(present)
            + ", so a shared cache may store it even for an Authorization-bearing request"
        )
    else:
        reasons.append(
            "Authorization rule: no public/s-maxage/must-revalidate, so a shared cache must not "
            "store it for an Authorization-bearing request"
        )
    return reasons


# --------------------------------------------------------------------------- #
# Web cache deception: path-confusion variants for manual review
# --------------------------------------------------------------------------- #
def deception_path_variants(url: str) -> list:
    """Return textual descriptions of path-confusion URLs for *manual* review.

    These are web cache deception test ideas (RFC-agnostic, proxy Repeater by
    hand). The module never sends them. The returned strings are candidate paths
    derived from the captured URL's own path; a reviewer fetches them manually and
    compares whether a shared cache stores a response that should be private.
    """
    raw = bound(url if url is not None else "", 8192)
    try:
        parts = urlsplit(raw)
        path = parts.path or "/"
    except ValueError:  # pragma: no cover - urlsplit rarely raises
        path = "/"
    if not path.startswith("/"):
        path = "/" + path
    base = path.rstrip("/") or ""
    # Keep a stable, bounded set of well-known path-confusion shapes.
    templates = [
        "{b}/x.css",
        "{b}/x.js",
        "{b};.css",
        "{b};.js",
        "{b}%2f..%2fstatic.css",
        "{b}/%2e%2e/static.js",
        "{b}.css",
        "{b}%00.css",
        "{b}/x.css?cachebuster=1",
        "{b}/..%2fx.js",
    ]
    out = []
    for tpl in templates:
        candidate = tpl.format(b=base)
        out.append(
            f"manual Repeater only: GET {clip(candidate, 160)} "
            "(does a shared cache store this user-specific response under a static-looking path?)"
        )
    return out


# --------------------------------------------------------------------------- #
# Full analysis
# --------------------------------------------------------------------------- #
def _content_type(view: _HeaderView) -> str:
    return (view.first("content-type") or "").split(";")[0].strip().lower()


def _reflected_unkeyed_headers(view: _HeaderView, request_headers: Any) -> list:
    req = _HeaderView(request_headers)
    # Build the response header text once (values only, lower-cased).
    resp_blob = "\n".join(v.lower() for v in _all_values(view))
    hits = []
    for name in _UNKEYED_HEADERS:
        rv = req.first(name)
        if not rv:
            continue
        needle = rv.strip().lower()
        if len(needle) < 4:
            continue  # too short to be a confident reflection
        if needle in resp_blob:
            hits.append((name, rv))
    return hits


def _all_values(view: _HeaderView) -> list:
    return [v for _, v in view._pairs]


def analyze_caching(
    url: str,
    status: Any,
    headers: Any,
    *,
    request_headers: Any = None,
    body_looks_personal: Optional[bool] = None,
    set_cookie: bool = False,
) -> list:
    """Produce passive caching review signals for one captured response.

    ``request_headers`` (if supplied) lets the analyzer apply the RFC 9111
    Authorization rule and detect unkeyed request-header reflection into response
    headers. ``body_looks_personal`` and ``set_cookie`` are caller hints about
    user-specific content (the analyzer cannot see the body). Returns a list of
    :class:`Signal`, highest review priority first.
    """
    view = _HeaderView(headers)
    req = _HeaderView(request_headers)
    code = _int_status(status)
    cc = parse_cache_control(view.joined("cache-control") or "")
    directives = cc["directives"]
    cacheable, reasons = is_cacheable_by_shared_cache(code, headers, "GET")
    state = cache_state(headers)
    ctype = _content_type(view)

    req_authed = req.has("authorization") or req.has("cookie")
    user_specific = bool(set_cookie) or bool(body_looks_personal) or req_authed
    is_hit = state.state == "hit"
    has_cc = view.has("cache-control")

    signals: list = []

    # 1) Web cache deception review candidate.
    if user_specific and (cacheable or is_hit):
        why = []
        if set_cookie:
            why.append("Set-Cookie present")
        if body_looks_personal:
            why.append("caller flagged the body as user-specific")
        if req.has("authorization"):
            why.append("request carried Authorization")
        if req.has("cookie"):
            why.append("request carried Cookie")
        auth_override = [d for d in _AUTH_OVERRIDE if d in directives]
        sev = "high" if (is_hit and user_specific) else "medium"
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache.deception-candidate",
                title="User-specific response appears storable or served by a shared cache",
                severity=sev,
                confidence=0.6 if is_hit else 0.45,
                evidence=clip("; ".join(why)),
                location=clip(url, 160),
                detail={
                    "observed": {
                        "user_specific_because": why,
                        "cache_state": state.state,
                        "cacheable_by_shared_cache": cacheable,
                        "authorization_override_directives": auth_override,
                    },
                    "inferred": "If a shared cache keys only on the URL, a static-looking "
                    "path variant could cause this private response to be cached and "
                    "served to other users (web cache deception).",
                    "manual_check": deception_path_variants(url),
                    "cacheability_reasons": reasons,
                },
                references=(_REF_WCD, _REF_RFC9111),
            )
        )

    # 2) Unkeyed request-header reflection (cache poisoning review lead).
    if request_headers is not None and cacheable:
        for name, value in _reflected_unkeyed_headers(view, request_headers):
            signals.append(
                Signal(
                    analyzer=ANALYZER,
                    kind="cache.unkeyed-header-reflection",
                    title=f"Cacheable response reflects request header {name}",
                    severity="medium",
                    confidence=0.4,
                    evidence=clip(f"{name}: {_safe_value(name, value)}"),
                    location=clip(url, 160),
                    detail={
                        "observed": {"reflected_header": name, "response_is_cacheable": True},
                        "inferred": "unkeyed header reflection candidate: if the shared cache "
                        "does not include this header in its cache key, a poisoned value could "
                        "be stored and served to other users.",
                        "manual_check": "replay with a benign marker value in "
                        f"{name} and confirm it is reflected and then served from cache.",
                    },
                    references=(_REF_POISON, _REF_RFC9111),
                )
            )

    # 3) Missing Vary where content negotiation is evident.
    vary = (view.joined("vary") or "").lower()
    vary_tokens = {v.strip() for v in vary.split(",") if v.strip()}
    if "*" not in vary_tokens:
        if view.has("content-encoding") and "accept-encoding" not in vary_tokens:
            enc = (view.first("content-encoding") or "").strip().lower()
            if enc and enc != "identity":
                signals.append(
                    _vary_signal(url, "Accept-Encoding", f"Content-Encoding: {enc}", cacheable)
                )
        if view.has("content-language") and "accept-language" not in vary_tokens:
            signals.append(
                _vary_signal(
                    url,
                    "Accept-Language",
                    f"Content-Language: {clip(view.first('content-language'), 60)}",
                    cacheable,
                )
            )

    # 4) Conflicting directives.
    conflicts = _conflicts(directives)
    if conflicts:
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache.conflicting-directives",
                title="Conflicting Cache-Control directives observed",
                severity="low",
                confidence=0.7,
                evidence=clip(view.joined("cache-control") or ""),
                location="header:cache-control",
                detail={
                    "observed": {"conflicts": conflicts, "directives": _jsonable(directives)},
                    "inferred": "caches resolve the contradiction differently; the effective "
                    "behaviour may not match intent.",
                },
                references=(_REF_RFC9111,),
            )
        )

    # 5) Very long max-age on HTML.
    effective = _effective_max_age(directives)
    if ctype == "text/html" and effective is not None and effective >= LONG_HTML_MAX_AGE:
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache.long-max-age-html",
                title="Very long max-age on an HTML response",
                severity="low",
                confidence=0.55,
                evidence=clip(view.joined("cache-control") or ""),
                location="header:cache-control",
                detail={
                    "observed": {
                        "content_type": ctype,
                        "effective_max_age_seconds": effective,
                        "threshold_seconds": LONG_HTML_MAX_AGE,
                    },
                    "inferred": "stale HTML (updated markup, logout state, CSRF tokens) can be "
                    "served for a long time; confirm the document is truly static.",
                },
                references=(_REF_RFC9111,),
            )
        )

    # 6) Missing Cache-Control on sensitive-looking paths.
    if not has_cc and _SENSITIVE_PATH_RE.search(_path_of(url)):
        heuristic = code in HEURISTIC_CACHEABLE_STATUS and not view.has("set-cookie")
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache.missing-cache-control-sensitive",
                title="No Cache-Control on a sensitive-looking path",
                severity="medium" if heuristic else "low",
                confidence=0.45,
                evidence=clip(_path_of(url), 120),
                location=clip(url, 160),
                detail={
                    "observed": {
                        "has_cache_control": False,
                        "status": code,
                        "heuristically_cacheable": heuristic,
                    },
                    "inferred": "without explicit no-store/private, a shared cache may apply "
                    "heuristic freshness to user-specific content.",
                },
                references=(_REF_RFC9111,),
            )
        )

    # 7) Legacy-only caching control (Pragma/Expires without Cache-Control).
    if not has_cc and (view.has("pragma") or view.has("expires")):
        legacy = []
        if view.has("pragma"):
            legacy.append(f"Pragma: {clip(view.first('pragma'), 40)}")
        if view.has("expires"):
            legacy.append(f"Expires: {clip(view.first('expires'), 40)}")
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache.legacy-only-control",
                title="Caching controlled only by legacy Pragma/Expires",
                severity="info",
                confidence=0.5,
                evidence=clip("; ".join(legacy)),
                location="header:cache-control",
                detail={
                    "observed": {"legacy_headers": legacy, "cache_control_present": False},
                    "inferred": "Pragma is a request directive and Expires is weaker than "
                    "Cache-Control; intermediaries may interpret freshness inconsistently.",
                },
                references=(_REF_RFC9111,),
            )
        )

    return sort_signals(signals)


def _vary_signal(url: str, needed: str, evidence: str, cacheable: bool) -> Signal:
    return Signal(
        analyzer=ANALYZER,
        kind="cache.missing-vary-negotiation",
        title=f"Content negotiation without Vary: {needed}",
        severity="low" if cacheable else "info",
        confidence=0.5,
        evidence=clip(evidence),
        location="header:vary",
        detail={
            "observed": {"negotiation_evidence": evidence, "vary_covers": needed.lower(), "cacheable": cacheable},
            "inferred": f"a shared cache may serve the wrong variant if it does not key on {needed}.",
        },
        references=(_REF_VARY,),
    )


def _effective_max_age(directives: dict):
    values = [
        directives[name]
        for name in ("s-maxage", "max-age")
        if isinstance(directives.get(name), int)
    ]
    return max(values) if values else None


def _conflicts(directives: dict) -> list:
    pairs = [
        ("public", "private"),
        ("no-store", "max-age"),
        ("no-store", "s-maxage"),
        ("no-store", "public"),
        ("no-cache", "immutable"),
    ]
    found = []
    for a, b in pairs:
        if a in directives and b in directives:
            found.append(f"{a} + {b}")
    return found


def _path_of(url: str) -> str:
    raw = bound(url if url is not None else "", 8192)
    try:
        return urlsplit(raw).path or "/"
    except ValueError:  # pragma: no cover
        return "/"


def _jsonable(directives: dict) -> dict:
    out = {}
    for key, value in directives.items():
        out[key] = value if isinstance(value, (int, bool)) or value is None else clip(str(value), 120)
    return out
