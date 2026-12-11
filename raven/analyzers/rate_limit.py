"""Passive rate-limit understanding from responses RAVEN has already captured.

The purpose is politeness and accurate notes: know what budget the target
advertises, notice when it throttles, and keep RAVEN's own request rate at or
below both. Nothing here sends a request, and nothing here helps to get around
a limit: there is no header rotation, no client-address header, no evasion
advice. Every recommendation is the same rate or a lower one, or a pause.

* :func:`parse_rate_headers` reads one response's headers into a
  :class:`RateInfo`: the IETF ``RateLimit`` / ``RateLimit-Policy`` fields
  (draft-ietf-httpapi-ratelimit-headers, both the combined form and the older
  ``RateLimit-Limit`` / ``-Remaining`` / ``-Reset`` triple), the ``X-RateLimit-*``
  and ``X-Rate-Limit-*`` families with their qualifier variants, a few vendor
  specific headers, and ``Retry-After``.
* :class:`RateTracker` ingests a time-ordered series of observations
  ``{ts, url, method, status, headers}`` and reports, per host and endpoint
  family, the limit, the remaining trend, an estimated window, throttling that
  was seen and after how many requests, and whether limits look per-route or
  shared. :meth:`RateTracker.recommended_rps` turns that into pacing.
* :func:`analyze_rate_limiting` returns review signals; :func:`pacing_plan`
  combines the observed budget with the programme's stated maximum rate and
  always takes the minimum.

Units
-----
A reset value is read by magnitude and the decision is written to ``notes``:
below 1e9 it is delta seconds, from 1e9 it is epoch seconds, from 1e11 it is
epoch milliseconds. Absolute resets (epoch, HTTP date, ISO 8601) are only
converted to "seconds from now" when ``now`` is supplied.

Limits
------
* Header conventions are hand-written from public vendor documentation and
  the IETF draft. They were not validated against live traffic from every
  vendor, vendors change them, and operators rename them (Azure API Management
  header names are operator-configured, so only names containing ``ratelimit``
  are recognised; Slack only signals through ``Retry-After``; AWS API Gateway
  is recognised by ``x-amzn-ErrorType`` on a throttled answer). ``vendor_hints``
  are hints from header names, not identification.
* The structured-field parsing is a tolerant subset, not a full RFC 8941 parser.
* Headers are target-controlled and can be wrong or misleading. Absence of
  rate-limit headers does not prove absence of rate limiting.
* The "per-route or global" result, the estimated window and the "soft block"
  flag are heuristics inferred from the supplied series and are labelled so.
  A series that starts mid-window under-counts "requests before the first 429".
* Pauses apply host-wide: a 429 on one endpoint family pauses advice for the
  whole host, because a shared limit cannot be ruled out from the outside.
  Once a tracker has seen throttling, the "half the rate that led to it" cap
  stays for the life of that tracker.
* Endpoint families are path templates: numeric, long or mixed segments become
  ``{id}``, short word-like segments are kept as they are.
* Block and challenge pages are classified by ``raven.analyzers.waf_detect``;
  this module only looks at status codes and headers.
* Observations without a usable ``ts`` or an absolute HTTP(S) ``url`` are
  skipped and counted. Input is bounded (``MAX_*`` constants below).
* Output carries numbers, header names and URL path templates only. Raw header
  values, query strings and opaque path segments never reach a result; labels
  taken from values are shortened or redacted.
"""
from __future__ import annotations

import math
import re
from bisect import bisect_right
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from itertools import islice
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

try:  # shared Retry-After semantics when the WAF module is importable
    from raven.analyzers.waf_detect import parse_retry_after as _waf_parse_retry_after
except Exception:  # pragma: no cover - optional sibling module
    _waf_parse_retry_after = None

__all__ = [
    "ANALYZER",
    "AUTH_WORDS",
    "DEFAULT_BUDGET_FRACTION",
    "FamilyReport",
    "MAX_HEADERS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_OBSERVATIONS",
    "Pacing",
    "RateBucket",
    "RateInfo",
    "RatePolicy",
    "RateTracker",
    "SCOPES",
    "analyze_rate_limiting",
    "endpoint_family",
    "pacing_plan",
    "parse_rate_headers",
]

ANALYZER = "rate_limit"

MAX_HEADERS = 200
MAX_HEADER_VALUE_CHARS = 1024
MAX_OBSERVATIONS = 20_000
MAX_HOSTS = 256
MAX_FAMILIES_PER_HOST = 256
MAX_SIGNALS_PER_KIND = 50

# recommended_rps() never exceeds this share of the budget the target advertises.
DEFAULT_BUDGET_FRACTION = 0.5

SCOPES = ("user", "ip", "route", "client", "tenant", "global", "unknown")

_MAX_NAME_CHARS = 96
_MAX_VALUES_PER_HEADER = 8
_MAX_RAW_HEADER_CHARS = 64_000
_MAX_BUCKETS = 16
_MAX_POLICIES = 16
_MAX_NOTES = 24
_MAX_URL_CHARS = 4096
_MAX_FAMILY_SEGMENTS = 5
_MAX_SECONDS = 366 * 86_400          # cap for any wait / reset / window
_EPOCH_SECONDS_FROM = 1_000_000_000  # 2001-09-09; a delta this large is implausible
_EPOCH_MILLIS_FROM = 100_000_000_000

_DEFAULT_429_PAUSE = 30
_DEFAULT_SOFT_BLOCK_PAUSE = 60
_MIN_PAUSE = 5
_MAX_PAUSE = 86_400
_THROTTLE_FACTOR = 0.5               # after a 429: half the rate that led to it
_RATE_LOOKBACK_SECONDS = 60.0
_MAX_SCOPE_SAMPLES = 200             # work bound for the per-route / shared inference

_REF_429 = "https://www.rfc-editor.org/rfc/rfc6585#section-4"
_REF_RETRY_AFTER = "https://www.rfc-editor.org/rfc/rfc9110#section-10.2.3"
_REF_DRAFT = "https://datatracker.ietf.org/doc/draft-ietf-httpapi-ratelimit-headers/"
_REF_API4 = "https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/"
_REF_BRUTE = "https://owasp.org/www-community/controls/Blocking_Brute_Force_Attacks"

_NAME_RE = re.compile(r"[a-z0-9_.-]{1,96}")
_NUMBER_RE = re.compile(r"(\d{1,18})(?:\.(\d{1,9}))?")
_SHOPIFY_RE = re.compile(r"(\d{1,9})\s?/\s?(\d{1,9})")
_DURATION_PART_RE = re.compile(r"(\d{1,9}(?:\.\d{1,6})?)(ms|us|d|h|m|s)")
_LABEL_RE = re.compile(r"[A-Za-z0-9_.:/-]{1,128}")
_LABEL_SPLIT_RE = re.compile(r"[-_.:/]")
_KEY_RE = re.compile(r"[a-z*][a-z0-9_.*-]{0,31}")

_WINDOW_WORDS = {
    "second": 1, "seconds": 1, "sec": 1,
    "minute": 60, "minutes": 60, "min": 60,
    "hour": 3600, "hours": 3600, "hourly": 3600,
    "day": 86_400, "days": 86_400, "daily": 86_400,
    "week": 604_800, "weekly": 604_800,
    "month": 2_592_000, "monthly": 2_592_000,
    "year": 31_536_000, "yearly": 31_536_000,
}
_SCOPE_WORDS = {
    "user": "user", "users": "user", "member": "user", "uid": "user",
    "ip": "ip", "addr": "ip", "address": "ip",
    "route": "route", "endpoint": "route", "path": "route", "method": "route", "uri": "route",
    "client": "client", "app": "client", "application": "client", "consumer": "client",
    "key": "client", "apikey": "client",
    "org": "tenant", "organization": "tenant", "tenant": "tenant", "subscription": "tenant",
    "account": "tenant", "shop": "tenant", "workspace": "tenant", "team": "tenant",
    "project": "tenant",
    "global": "global", "service": "global",
}
_WHOLE_WORDS = frozenset({"nearlimit", "resettime", "fillrate"})
_ROLE_SUFFIXES = ("remaining", "limit", "reset")
_META_ROLES = {
    "bucket": "bucket_id", "global": "global_flag", "scope": "scope_value",
    "resource": "label", "name": "label", "type": "label", "reason": "reason",
}
_TRUE_WORDS = frozenset({"true", "1", "yes"})

# Path words that mark an authentication-related endpoint family.
AUTH_WORDS = frozenset({
    "login", "signin", "logon", "authenticate", "auth", "oauth", "oauth2",
    "otp", "totp", "mfa", "2fa", "passcode",
    "password", "passwd", "forgot",
    "token", "tokens",
    "verify", "verification", "verifications",
})
_RESET_COMPANIONS = frozenset({"password", "passwd", "pwd", "pass", "credential", "credentials", "account"})

_VERSION_RE = re.compile(r"v\d{1,3}(?:\.\d{1,3})?|\d{4}-\d{2}(?:-\d{2})?")
_KEEP_SEGMENT_RE = re.compile(r"[a-z0-9][a-z0-9_.~-]{0,31}")
_WORD_SPLIT_RE = re.compile(r"[^a-z0-9]+")
_CAMEL_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


# --------------------------------------------------------------------------
# Result types
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class RatePolicy:
    """One quota policy a response advertised (``RateLimit-Policy`` or ``;w=`` items)."""

    name: str
    limit: int | None
    window_seconds: int | None
    unit: str = ""
    partitioned: bool = False     # a partition key was present; its value is never kept
    family: str = "ietf"

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "limit": self.limit,
            "window_seconds": self.window_seconds,
            "unit": self.unit,
            "partitioned": self.partitioned,
            "family": self.family,
        }


@dataclass(frozen=True)
class RateBucket:
    """One counter a response reported (a response can report several)."""

    family: str                       # "ietf", "x-ratelimit", "x-rate-limit", "shopify", "x-ms" ...
    name: str = ""                    # qualifier from the header name, e.g. "minute", "requests"
    limit: int | None = None
    remaining: int | None = None
    used: int | None = None
    reset_seconds: int | None = None  # seconds until the counter resets
    reset_epoch: int | None = None    # absolute reset time, epoch seconds
    window_seconds: int | None = None
    refill_per_window: int | None = None
    label: str = ""                   # resource / bucket label from a header value (shortened)
    sources: tuple = ()

    @property
    def exhausted(self) -> bool:
        return self.remaining == 0

    def sustainable_rps(self, *, window_seconds: int | None = None) -> float | None:
        """Steady request rate this counter allows, or ``None`` when not derivable.

        The lower of ``limit / window`` and ``remaining / seconds-to-reset``.
        Counters that are not in requests (for example tokens) return ``None``.
        """
        if "tokens" in self.name.split("-"):
            return None
        rates: list[float] = []
        window = self.window_seconds or window_seconds
        if self.limit is not None and window:
            per_window = self.limit
            if self.refill_per_window is not None:
                per_window = min(per_window, self.refill_per_window)
            rates.append(per_window / window)
        if self.remaining is not None and self.reset_seconds:
            rates.append(self.remaining / self.reset_seconds)
        return min(rates) if rates else None

    def to_dict(self) -> dict:
        return {
            "family": self.family,
            "name": self.name,
            "limit": self.limit,
            "remaining": self.remaining,
            "used": self.used,
            "reset_seconds": self.reset_seconds,
            "reset_epoch": self.reset_epoch,
            "window_seconds": self.window_seconds,
            "refill_per_window": self.refill_per_window,
            "label": self.label,
            "sources": list(self.sources),
        }


@dataclass(frozen=True)
class RateInfo:
    """What one response says about rate limiting.

    The top-level ``limit`` / ``remaining`` / ``reset_*`` / ``window_seconds``
    mirror the most constraining counter (lowest ``remaining``); every counter
    is in ``buckets``.
    """

    present: bool = False
    limit: int | None = None
    remaining: int | None = None
    used: int | None = None
    reset_seconds: int | None = None
    reset_epoch: int | None = None
    window_seconds: int | None = None
    retry_after_seconds: int | None = None
    scope: str = "unknown"            # one of SCOPES, only when a header says so
    scope_source: str = ""
    buckets: tuple = ()
    policies: tuple = ()
    hints: tuple = ()                 # throttle hints, e.g. "envoy-ratelimited", "aws-throttle"
    vendor_hints: tuple = ()
    sources: tuple = ()               # header names that contributed
    notes: tuple = ()

    @property
    def exhausted(self) -> bool:
        return any(bucket.exhausted for bucket in self.buckets)

    @property
    def primary(self) -> RateBucket | None:
        return self.buckets[0] if self.buckets else None

    def budget_rps(self) -> float | None:
        """Lowest sustainable rate across request counters, or ``None``."""
        rates = [rate for rate in (bucket.sustainable_rps() for bucket in self.buckets) if rate is not None]
        return min(rates) if rates else None

    def to_dict(self) -> dict:
        return {
            "present": self.present,
            "limit": self.limit,
            "remaining": self.remaining,
            "used": self.used,
            "reset_seconds": self.reset_seconds,
            "reset_epoch": self.reset_epoch,
            "window_seconds": self.window_seconds,
            "retry_after_seconds": self.retry_after_seconds,
            "exhausted": self.exhausted,
            "scope": self.scope,
            "scope_source": self.scope_source,
            "budget_rps": _round_rate(self.budget_rps()),
            "buckets": [bucket.to_dict() for bucket in self.buckets],
            "policies": [policy.to_dict() for policy in self.policies],
            "hints": list(self.hints),
            "vendor_hints": list(self.vendor_hints),
            "sources": list(self.sources),
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class FamilyReport:
    """Rate-limit behaviour observed for one host and endpoint family."""

    host: str
    family: str
    methods: tuple = ()
    requests: int = 0
    first_ts: float | None = None
    last_ts: float | None = None
    auth_related: bool = False
    responses_with_rate_headers: int = 0
    limit: int | None = None
    window_seconds: int | None = None
    window_basis: str = ""                    # "declared" | "inferred ..." | ""
    window_lower_bound_seconds: int | None = None
    remaining_last: int | None = None
    remaining_min: int | None = None
    remaining_trend: str = "unknown"          # decreasing | stable | increasing | sawtooth | unknown
    decrement_per_request: int | None = None
    declared_scope: str = "unknown"
    budget_rps: float | None = None           # limit / window when both are known
    throttled_responses: int = 0              # HTTP 429
    first_429_after_requests: int | None = None
    first_429_after_host_requests: int | None = None
    retry_after_missing_on_429: int = 0
    reset_hint_on_429_without_retry_after: int = 0
    retry_after_max_seconds: int | None = None
    soft_blocks: int = 0
    first_soft_block_after_requests: int | None = None
    vendor_hints: tuple = ()
    sources: tuple = ()
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "family": self.family,
            "methods": list(self.methods),
            "requests": self.requests,
            "first_ts": self.first_ts,
            "last_ts": self.last_ts,
            "auth_related": self.auth_related,
            "responses_with_rate_headers": self.responses_with_rate_headers,
            "limit": self.limit,
            "window_seconds": self.window_seconds,
            "window_basis": self.window_basis,
            "window_lower_bound_seconds": self.window_lower_bound_seconds,
            "remaining_last": self.remaining_last,
            "remaining_min": self.remaining_min,
            "remaining_trend": self.remaining_trend,
            "decrement_per_request": self.decrement_per_request,
            "declared_scope": self.declared_scope,
            "budget_rps": _round_rate(self.budget_rps),
            "throttled_responses": self.throttled_responses,
            "first_429_after_requests": self.first_429_after_requests,
            "first_429_after_host_requests": self.first_429_after_host_requests,
            "retry_after_missing_on_429": self.retry_after_missing_on_429,
            "reset_hint_on_429_without_retry_after": self.reset_hint_on_429_without_retry_after,
            "retry_after_max_seconds": self.retry_after_max_seconds,
            "soft_blocks": self.soft_blocks,
            "first_soft_block_after_requests": self.first_soft_block_after_requests,
            "vendor_hints": list(self.vendor_hints),
            "sources": list(self.sources),
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class Pacing:
    """A pacing recommendation. ``recommended_rps`` is ``0.0`` while pausing."""

    action: str                           # "continue" | "slow-down" | "pause" | "no-data"
    recommended_rps: float | None         # None only when nothing at all is known (pacing_plan)
    resume_rps: float | None              # rate to use once the pause is over
    current_rps: float | None             # the ceiling the caller supplied
    pause_seconds: int = 0
    resume_at: float | None = None        # epoch seconds
    observed_budget_rps: float | None = None
    budget_fraction: float = DEFAULT_BUDGET_FRACTION
    limiting_factor: str = "none"
    review: bool = False                  # a human should look before resuming
    host: str = ""
    family: str = ""
    basis: tuple = ()

    def __float__(self) -> float:
        return float(self.recommended_rps or 0.0)

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "recommended_rps": self.recommended_rps,
            "resume_rps": self.resume_rps,
            "current_rps": self.current_rps,
            "pause_seconds": self.pause_seconds,
            "resume_at": self.resume_at,
            "resume_at_utc": _iso(self.resume_at),
            "observed_budget_rps": _round_rate(self.observed_budget_rps),
            "budget_fraction": self.budget_fraction,
            "limiting_factor": self.limiting_factor,
            "review": self.review,
            "host": self.host,
            "family": self.family,
            "basis": list(self.basis),
        }


# --------------------------------------------------------------------------
# Small helpers
# --------------------------------------------------------------------------

def _round_rate(value: float | None) -> float | None:
    return None if value is None else round(value, 6)


def _floor_rate(value: float, ceiling: float | None) -> float:
    # Rounded down so a recommendation can never exceed the value it came from.
    rounded = math.floor(value * 1_000_000) / 1_000_000
    if rounded <= 0.0 < value or rounded > value:
        rounded = value
    return rounded if ceiling is None else min(rounded, ceiling)


def _iso(epoch: float | None) -> str:
    if epoch is None:
        return ""
    try:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def _epoch(value: Any) -> float | None:
    """Epoch seconds from a number, a ``datetime`` or a date string; ``None`` if unusable."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        moment = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        try:
            return moment.timestamp()
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return None
        if value < 0 or value > 1e15:
            return None
        number = float(value)
        return number / 1000.0 if number >= _EPOCH_MILLIS_FROM else number
    if isinstance(value, (str, bytes, bytearray)):
        text = bound(value, 64).strip()
        match = _NUMBER_RE.fullmatch(text)
        if match:
            return _epoch(float(text))
        return _date_epoch(text)
    return None


def _date_epoch(text: str) -> float | None:
    """Epoch seconds from an ISO 8601 or HTTP date (naive values are read as UTC)."""
    text = text.strip()
    if not 8 <= len(text) <= 48:
        return None
    moment = None
    if text[:4].isdigit():
        try:
            moment = datetime.fromisoformat(text)
        except ValueError:
            moment = None
    if moment is None:
        try:
            moment = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError, OverflowError):
            return None
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    try:
        stamp = moment.timestamp()
    except (OverflowError, OSError, ValueError):
        return None
    return stamp if stamp >= 0 else None


def _number(text: str) -> float | None:
    match = _NUMBER_RE.fullmatch(text.strip())
    if not match:
        return None
    return float(match.group(0))


def _duration_seconds(text: str) -> float | None:
    """Seconds from a Go-style duration such as ``6m0s`` or ``250ms``."""
    text = text.strip()
    if not 2 <= len(text) <= 32:
        return None
    position = 0
    total = 0.0
    parts = 0
    factors = {"us": 1e-6, "ms": 1e-3, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86_400.0}
    while position < len(text):
        match = _DURATION_PART_RE.match(text, position)
        if not match or parts >= 6:
            return None
        total += float(match.group(1)) * factors[match.group(2)]
        position = match.end()
        parts += 1
    return total if parts else None


def _cap_seconds(value: float) -> int:
    return int(min(max(math.ceil(value), 0), _MAX_SECONDS))


def _plain_word(word: str) -> bool:
    return (word.isalpha() and len(word) <= 16) or (word.isalnum() and len(word) <= 8)


def _safe_label(value: str) -> str:
    """A short label from a header value; long or odd values are redacted or dropped."""
    text = value.strip().strip('"')
    if not text or not _LABEL_RE.fullmatch(text):
        return ""
    # Kept verbatim only when it reads as short words ("core", "per-ip",
    # "throttle_authenticated_api"); anything token-shaped is redacted.
    words = [word for word in _LABEL_SPLIT_RE.split(text) if word]
    plain = len(text) <= 48 and bool(words) and all(_plain_word(word) for word in words)
    return text if plain else redact(text)


def _split_top(text: str, separator: str, limit: int) -> list[str]:
    """Split on ``separator`` outside double quotes; at most ``limit`` parts are kept."""
    parts: list[str] = []
    buffer: list[str] = []
    quoted = False
    escaped = False
    for char in text:
        if quoted:
            buffer.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
            buffer.append(char)
        elif char == separator:
            parts.append("".join(buffer).strip())
            buffer = []
            if len(parts) >= limit:
                return parts
        else:
            buffer.append(char)
    parts.append("".join(buffer).strip())
    return parts[:limit]


def _params(parts: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in parts:
        key, sep, value = part.partition("=")
        key = key.strip().lower()
        if sep and _KEY_RE.fullmatch(key) and key not in out:
            out[key] = value.strip()
    return out


def _int_param(params: Mapping[str, str], key: str) -> int | None:
    raw = params.get(key)
    if raw is None:
        return None
    number = _number(raw.strip('"'))
    return None if number is None else int(number)


class _Notes:
    """Ordered, de-duplicated, bounded note list."""

    def __init__(self) -> None:
        self._items: list[str] = []

    def add(self, text: str) -> None:
        if text not in self._items and len(self._items) < _MAX_NOTES:
            self._items.append(text)

    def items(self) -> tuple:
        return tuple(self._items)


# --------------------------------------------------------------------------
# Header collection and name classification
# --------------------------------------------------------------------------

def _text_values(value: Any) -> list[str]:
    if value is None or isinstance(value, bool):
        return []
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in islice(value, _MAX_VALUES_PER_HEADER):
            if isinstance(item, (str, bytes, bytearray, int, float)) and not isinstance(item, bool):
                out.append(bound(item, MAX_HEADER_VALUE_CHARS).strip())
        return out
    if isinstance(value, (str, bytes, bytearray, int, float)):
        return [bound(value, MAX_HEADER_VALUE_CHARS).strip()]
    return []


def _header_pairs(headers: Any) -> list[tuple[Any, Any]]:
    if headers is None:
        return []
    if isinstance(headers, (str, bytes, bytearray)):
        pairs = []
        for line in bound(headers, _MAX_RAW_HEADER_CHARS).splitlines()[: MAX_HEADERS * 2]:
            name, sep, value = line.partition(":")
            if sep and name.strip() and " " not in name.strip():
                pairs.append((name, value))
        return pairs[:MAX_HEADERS]
    if isinstance(headers, Mapping):
        try:
            return list(islice(headers.items(), MAX_HEADERS))
        except (TypeError, ValueError, RuntimeError):
            return []
    try:
        iterator = iter(headers)
    except TypeError:
        return []
    pairs = []
    try:
        for item in islice(iterator, MAX_HEADERS):
            if isinstance(item, (list, tuple)) and len(item) == 2:
                pairs.append((item[0], item[1]))
    except (TypeError, ValueError, RuntimeError):
        return pairs
    return pairs


def _collect(headers: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, value in _header_pairs(headers):
        if not isinstance(name, (str, bytes, bytearray)):
            continue
        key = bound(name, _MAX_NAME_CHARS + 1).strip().lower()
        if not _NAME_RE.fullmatch(key):
            continue
        bucket = out.setdefault(key, [])
        for text in _text_values(value):
            if len(bucket) < _MAX_VALUES_PER_HEADER:
                bucket.append(text)
    return out


def _name_tokens(rest: str) -> list[str]:
    out: list[str] = []
    for raw in rest.replace("_", "-").split("-")[:10]:
        if not raw:
            continue
        if raw in _WHOLE_WORDS:
            out.append(raw)
            continue
        for suffix in _ROLE_SUFFIXES:
            if raw.endswith(suffix) and len(raw) > len(suffix):
                out.append(raw[: -len(suffix)])
                out.append(suffix)
                break
        else:
            out.append(raw)
    return out


def _classify(name: str) -> tuple[str, str, list[str], list[str]] | None:
    """``(family, role, qualifiers, prefix tokens)`` for a rate-limit header name."""
    index = name.find("ratelimit")
    marker = "ratelimit"
    if index < 0:
        index = name.find("rate-limit")
        marker = "rate-limit"
    if index < 0:
        return None
    rest = name[index + len(marker):]
    if rest[:1].isalnum():          # "ratelimited", "ratelimiter" ... are not counters
        return None
    prefix = name[:index].strip("-_")
    prefix_tokens = [token for token in prefix.replace("_", "-").split("-") if token]
    name_parts = prefix_tokens + [token for token in rest.replace("_", "-").split("-") if token]
    if len(name_parts) > 10 or not all(_plain_word(token) for token in name_parts):
        return None                 # an unusual name is not echoed into results
    if not prefix:
        family = "ietf"
    elif prefix == "x":
        family = "x-" + marker
    else:
        family = prefix
    tokens = _name_tokens(rest)
    have = set(tokens)

    def without(*words: str) -> list[str]:
        return [token for token in tokens if token not in words]

    if "reset" in have and "after" in have:
        return family, "reset_after", without("reset", "after"), prefix_tokens
    if "resettime" in have or ("reset" in have and "time" in have):
        return family, "reset_time", without("resettime", "reset", "time"), prefix_tokens
    if "retry" in have and "after" in have:
        return family, "retry_after", without("retry", "after"), prefix_tokens
    if "nearlimit" in have:
        return family, "near_limit", without("nearlimit"), prefix_tokens
    if "fillrate" in have:
        return family, "fill_rate", without("fillrate"), prefix_tokens
    if "interval" in have:
        return family, "interval", without("interval", "seconds"), prefix_tokens
    for role in ("limit", "remaining", "reset"):
        if role in have:
            return family, role, without(role), prefix_tokens
    if "used" in have or "observed" in have:
        return family, "used", without("used", "observed"), prefix_tokens
    if tokens and tokens[-1] in _META_ROLES:
        return family, _META_ROLES[tokens[-1]], tokens[:-1], prefix_tokens
    return None


class _Builder:
    """Mutable counter while headers are read. Conflicting values keep the stricter one."""

    __slots__ = ("family", "name", "limit", "remaining", "used", "reset_seconds", "reset_epoch",
                 "window_seconds", "refill", "label", "sources")

    def __init__(self, family: str, name: str) -> None:
        self.family = family
        self.name = name
        self.limit: int | None = None
        self.remaining: int | None = None
        self.used: int | None = None
        self.reset_seconds: int | None = None
        self.reset_epoch: int | None = None
        self.window_seconds: int | None = None
        self.refill: int | None = None
        self.label = ""
        self.sources: list[str] = []

    def source(self, name: str) -> None:
        if name not in self.sources:
            self.sources.append(name)

    def set_min(self, field_name: str, value: int) -> None:
        current = getattr(self, field_name)
        setattr(self, field_name, value if current is None else min(current, value))

    def set_max(self, field_name: str, value: int) -> None:
        current = getattr(self, field_name)
        setattr(self, field_name, value if current is None else max(current, value))

    def freeze(self) -> RateBucket:
        return RateBucket(
            family=self.family, name=self.name, limit=self.limit, remaining=self.remaining,
            used=self.used, reset_seconds=self.reset_seconds, reset_epoch=self.reset_epoch,
            window_seconds=self.window_seconds, refill_per_window=self.refill, label=self.label,
            sources=tuple(sorted(self.sources)),
        )


class _Parse:
    """State for one parse_rate_headers() call."""

    def __init__(self, now_epoch: float | None) -> None:
        self.now = now_epoch
        self.notes = _Notes()
        self.builders: dict[tuple[str, str], _Builder] = {}
        self.policies: list[RatePolicy] = []
        self.hints: list[str] = []
        self.scopes: list[tuple[int, str, str]] = []   # (priority, source, scope)
        self.retry_after: int | None = None
        self.sources: list[str] = []

    def builder(self, family: str, name: str) -> _Builder | None:
        key = (family, name)
        found = self.builders.get(key)
        if found is None:
            if len(self.builders) >= _MAX_BUCKETS:
                self.notes.add("more counters than the parser keeps; the rest were ignored")
                return None
            found = self.builders[key] = _Builder(family, name)
        return found

    def hint(self, text: str) -> None:
        if text not in self.hints and len(self.hints) < 16:
            self.hints.append(text)

    def source(self, name: str) -> None:
        if name not in self.sources:
            self.sources.append(name)

    def scope(self, priority: int, source: str, scope: str) -> None:
        if len(self.scopes) < 32:
            self.scopes.append((priority, source, scope))

    def policy(self, policy: RatePolicy) -> None:
        if policy not in self.policies and len(self.policies) < _MAX_POLICIES:
            self.policies.append(policy)

    def wait(self, seconds: int) -> None:
        self.retry_after = seconds if self.retry_after is None else max(self.retry_after, seconds)


def _scope_from_words(words: Iterable[str]) -> str:
    for word in words:
        scope = _SCOPE_WORDS.get(word)
        if scope:
            return scope
    return ""


def _policy_name_scope(state: _Parse, name: str, source: str) -> None:
    if name:
        scope = _scope_from_words(_WORD_SPLIT_RE.split(name.lower())[:8])
        if scope:
            state.scope(1, f"{source} (policy name)", scope)


# --------------------------------------------------------------------------
# Value parsing
# --------------------------------------------------------------------------

def _retry_after_seconds(text: str, now_epoch: float | None) -> int | None:
    """Seconds to wait from a ``Retry-After`` value (delay seconds or a date)."""
    text = text.strip()[:64]
    if not text:
        return None
    if _waf_parse_retry_after is not None:
        moment = None
        if now_epoch is not None:
            try:
                moment = datetime.fromtimestamp(now_epoch, tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                moment = None
        try:
            shared = _waf_parse_retry_after(text, now=moment)
        except (TypeError, ValueError, OverflowError):
            shared = None
        if isinstance(shared, int) and not isinstance(shared, bool) and shared >= 0:
            return min(shared, _MAX_SECONDS)
    number = _number(text)
    if number is not None:
        return _cap_seconds(number)
    if now_epoch is None:
        return None
    when = _date_epoch(text)
    if when is None:
        return None
    return _cap_seconds(when - now_epoch)


def _resolve_reset(state: _Parse, name: str, text: str, *, millis: bool = False,
                   force: str = "") -> tuple[int | None, int | None]:
    """``(seconds until reset, reset epoch)`` with the unit decision written to notes."""
    number = _number(text)
    kind = force
    delta: float | None = None
    epoch: float | None = None
    if number is not None:
        if millis:
            number /= 1000.0
        if kind == "delta":
            delta = number
        elif number >= _EPOCH_MILLIS_FROM:
            epoch = number / 1000.0
            state.notes.add(f"{name}: read as epoch milliseconds (value >= 1e11)")
        elif number >= _EPOCH_SECONDS_FROM:
            epoch = number
            state.notes.add(f"{name}: read as epoch seconds (value >= 1e9)")
        else:
            delta = number
            state.notes.add(f"{name}: read as delta seconds (value < 1e9)")
    else:
        duration = _duration_seconds(text)
        if duration is not None:
            delta = duration
            state.notes.add(f"{name}: read as a duration")
        else:
            epoch = _date_epoch(text)
            if epoch is None:
                state.notes.add(f"{name}: value not understood")
                return None, None
            state.notes.add(f"{name}: read as an absolute date")
    if delta is not None:
        seconds = _cap_seconds(delta)
        if delta > _MAX_SECONDS:
            state.notes.add(f"{name}: reset is more than a year away; capped")
        absolute = None if state.now is None else int(math.ceil(state.now + seconds))
        return seconds, absolute
    if epoch is None:
        return None, None
    absolute = int(min(math.ceil(epoch), 10 ** 11))
    if state.now is None:
        state.notes.add(f"{name}: absolute reset time; pass now to get seconds until reset")
        return None, absolute
    remaining = epoch - state.now
    if remaining > _MAX_SECONDS:
        state.notes.add(f"{name}: reset is more than a year away; capped")
    elif remaining < -3600:
        state.notes.add(f"{name}: reset time is in the past relative to now")
    return _cap_seconds(remaining), absolute


def _parse_limit_list(state: _Parse, name: str, family: str, text: str) -> tuple[float | None, int | None]:
    """``(limit, window)`` from ``100`` or ``100, 100;w=60;name="x", 5000;w=3600``."""
    items = _split_top(text, ",", 8)
    limit: float | None = None
    window: int | None = None
    for position, item in enumerate(items):
        parts = _split_top(item, ";", 8)
        number = _number(parts[0]) if parts else None
        if number is None:
            if position == 0:
                return None, None
            continue
        params = _params(parts[1:])
        item_window = _int_param(params, "w")
        if item_window is not None:
            item_window = min(item_window, _MAX_SECONDS) or None
        if position == 0:
            limit = number
            window = item_window
            if item_window is None:
                continue
        policy_name = _safe_label(params.get("name", ""))
        state.policy(RatePolicy(name=policy_name, limit=int(number), window_seconds=item_window, family=family))
        _policy_name_scope(state, policy_name, name)
    return limit, window


def _parse_policy(state: _Parse, name: str, family: str, text: str) -> None:
    """``RateLimit-Policy``: ``100;w=60`` or ``"burst";q=100;w=60;qu="requests";pk=:...:``."""
    understood = False
    for item in _split_top(text, ",", _MAX_POLICIES):
        parts = _split_top(item, ";", 8)
        if not parts or not parts[0]:
            continue
        params = _params(parts[1:])
        head = parts[0]
        number = _number(head)
        if number is not None:
            limit: int | None = int(number)
            policy_name = _safe_label(params.get("name", ""))
        else:
            limit = _int_param(params, "q")
            policy_name = _safe_label(head)
            if limit is None and not policy_name:
                continue
        window = _int_param(params, "w")
        if window is not None:
            window = min(window, _MAX_SECONDS) or None
        unit = _safe_label(params.get("qu", ""))
        state.policy(RatePolicy(name=policy_name, limit=limit, window_seconds=window, unit=unit,
                                partitioned="pk" in params, family=family))
        _policy_name_scope(state, policy_name, name)
        understood = True
    if understood:
        state.source(name)
    else:
        state.notes.add(f"{name}: value not understood")


def _parse_combined(state: _Parse, name: str, text: str) -> None:
    """The combined IETF ``RateLimit`` field in either published shape."""
    understood = False
    members = _split_top(text, ",", 8)
    dictionary = _params(members)
    if any(key in dictionary for key in ("limit", "remaining", "reset")):
        # Earlier drafts: RateLimit: limit=100, remaining=50, reset=30
        builder = state.builder("ietf", "")
        if builder is None:
            return
        for key in ("limit", "remaining", "reset"):
            raw = dictionary.get(key)
            if raw is None:
                continue
            value = _split_top(raw, ";", 2)[0]
            if key == "reset":
                seconds, absolute = _resolve_reset(state, name, value)
                if seconds is not None:
                    builder.set_max("reset_seconds", seconds)
                if absolute is not None:
                    builder.set_max("reset_epoch", absolute)
                understood = understood or seconds is not None or absolute is not None
                continue
            number = _number(value)
            if number is not None:
                builder.set_min(key, int(number))
                understood = True
        if understood:
            builder.source(name)
            state.notes.add(f"{name}: combined field in the limit=/remaining=/reset= shape")
    else:
        # Later drafts: RateLimit: "default";r=50;t=30
        for member in members:
            parts = _split_top(member, ";", 8)
            if not parts or not parts[0]:
                continue
            params = _params(parts[1:])
            remaining = _int_param(params, "r")
            reset = params.get("t")
            if remaining is None and reset is None:
                continue
            builder = state.builder("ietf", _safe_label(parts[0]))
            if builder is None:
                return
            if remaining is not None:
                builder.set_min("remaining", remaining)
            if reset is not None:
                seconds, absolute = _resolve_reset(state, name, reset)
                if seconds is not None:
                    builder.set_max("reset_seconds", seconds)
                if absolute is not None:
                    builder.set_max("reset_epoch", absolute)
            builder.source(name)
            _policy_name_scope(state, builder.name, name)
            understood = True
        if understood:
            state.notes.add(f"{name}: combined field in the \"policy\";r=;t= shape")
    if understood:
        state.source(name)
    else:
        state.notes.add(f"{name}: value not understood")


def _apply_generic(state: _Parse, name: str, values: list[str],
                   classified: tuple[str, str, list[str], list[str]]) -> None:
    family, role, qualifiers, prefix_tokens = classified
    window: int | None = None
    millis = False
    kept: list[str] = []
    for qualifier in qualifiers[:6]:
        if qualifier in _WINDOW_WORDS and window is None:
            window = _WINDOW_WORDS[qualifier]
            kept.append(qualifier)
        elif qualifier == "ms":
            millis = True
        elif qualifier != "x":
            kept.append(qualifier[:24])
    bucket_name = "-".join(kept)[:48]
    scope = _scope_from_words(kept) or _scope_from_words(prefix_tokens)
    if scope:
        state.scope(0, f"{name} (header name)", scope)

    if role == "retry_after":
        for value in values:
            number = _number(value)
            if number is not None:
                state.wait(_cap_seconds(number / 1000.0 if millis else number))
                state.source(name)
        return
    if role == "near_limit":
        if any(value.lower() in _TRUE_WORDS for value in values):
            state.hint("near-limit")
            state.source(name)
        return
    if role == "global_flag":
        if any(value.lower() in _TRUE_WORDS for value in values):
            state.scope(2, f"{name} (header value)", "global")
            state.hint("global-limit-flag")
            state.source(name)
        return
    if role == "scope_value":
        for value in values:
            lowered = value.lower()
            if lowered in ("user", "global"):
                state.scope(2, f"{name} (header value)", lowered)
                state.source(name)
            elif lowered == "shared":
                state.notes.add(f"{name}: the limit is shared with other clients of the resource")
                state.source(name)
        return
    if role == "reason":
        for value in values:
            label = _safe_label(value)
            if not label:
                continue
            state.hint(f"reason:{label.lower()}")
            state.source(name)
            words = _WORD_SPLIT_RE.split(value.lower()[:64])
            reason_scope = _scope_from_words(
                word for word in words if word in ("global", "tenant", "endpoint", "route"))
            if reason_scope:
                state.scope(2, f"{name} (header value)", reason_scope)
        return

    builder = state.builder(family, bucket_name)
    if builder is None:
        return
    touched = False
    for value in values:
        if role == "limit":
            number, item_window = _parse_limit_list(state, name, family, value)
            if number is None:
                state.notes.add(f"{name}: value not understood")
                continue
            if "amzn" in prefix_tokens and not number.is_integer():
                # Amazon selling-partner convention: the value is requests per second.
                if number < 1:
                    builder.set_min("limit", 1)
                    builder.window_seconds = int(min(math.ceil(1 / number), _MAX_SECONDS))
                else:
                    builder.set_min("limit", int(number))
                    builder.window_seconds = 1
                state.notes.add(f"{name}: fractional limit read as requests per second")
            else:
                if not number.is_integer():
                    state.notes.add(f"{name}: fractional limit rounded down")
                builder.set_min("limit", int(number))
                if item_window is not None:
                    builder.window_seconds = item_window
        elif role == "remaining":
            number = _number(value)
            if number is None:
                state.notes.add(f"{name}: value not understood")
                continue
            builder.set_min("remaining", int(number))
        elif role == "used":
            number = _number(value)
            if number is None:
                state.notes.add(f"{name}: value not understood")
                continue
            builder.set_max("used", int(number))
        elif role in ("reset", "reset_after", "reset_time"):
            seconds, absolute = _resolve_reset(
                state, name, value, millis=millis, force="delta" if role == "reset_after" else "")
            if seconds is None and absolute is None:
                continue
            if seconds is not None:
                builder.set_max("reset_seconds", seconds)
            if absolute is not None:
                builder.set_max("reset_epoch", absolute)
        elif role == "interval":
            number = _number(value)
            if number is None or number < 1:
                state.notes.add(f"{name}: value not understood")
                continue
            builder.window_seconds = int(min(number, _MAX_SECONDS))
        elif role == "fill_rate":
            number = _number(value)
            if number is None:
                state.notes.add(f"{name}: value not understood")
                continue
            builder.set_min("refill", int(number))
            state.notes.add(f"{name}: tokens added per interval; the sustained rate uses it")
        elif role in ("label", "bucket_id"):
            label = _safe_label(value)
            if not label:
                continue
            if role == "bucket_id":
                state.notes.add(f"{name}: opaque bucket id present (shortened when token-shaped)")
            builder.label = builder.label or label
        touched = True
    if touched:
        builder.source(name)
        state.source(name)
        if window is not None and builder.window_seconds is None:
            builder.window_seconds = window
            if window >= 2_592_000:
                state.notes.add(f"{name}: calendar window approximated in seconds")


def _vendor_hints(names: Iterable[str], hints: Iterable[str]) -> tuple:
    have = set(names)
    hint_set = set(hints)
    out: set[str] = set()

    def any_prefix(prefix: str) -> bool:
        return any(name.startswith(prefix) for name in have)

    if "ratelimit" in have or "ratelimit-policy" in have:
        out.add("ietf-draft")
    if "x-ratelimit-resource" in have or "x-github-request-id" in have:
        out.add("github")
    if "x-ratelimit-bucket" in have or "x-ratelimit-reset-after" in have:
        out.add("discord")
    if any_prefix("x-rate-limit-"):
        out.add("twitter-style")
    if "x-shopify-shop-api-call-limit" in have:
        out.add("shopify")
    if "stripe-rate-limited-reason" in have:
        out.add("stripe")
    if "x-envoy-ratelimited" in have:
        out.add("envoy")
    if any_prefix("x-kong-") or any(
            name.startswith(("x-ratelimit-limit-", "x-ratelimit-remaining-")) and name.rsplit("-", 1)[-1] in
            ("second", "minute", "hour", "day", "month", "year") for name in have):
        out.add("kong-style")
    if "x-amz-apigw-id" in have or hint_set & {"aws-throttle", "aws-usage-plan-quota"}:
        out.add("aws-api-gateway")
    if any_prefix("x-amzn-ratelimit-"):
        out.add("amazon")
    if any_prefix("x-ms-ratelimit-") or "x-ms-retry-after-ms" in have:
        out.add("azure")
    if "x-ratelimit-nearlimit" in have or "x-ratelimit-fillrate" in have or any(
            hint.startswith("reason:jira") for hint in hint_set):
        out.add("atlassian")
    if have & {"ratelimit-observed", "ratelimit-resettime", "ratelimit-name"}:
        out.add("gitlab")
    if "cf-ray" in have or "cf-mitigated" in have:
        out.add("cloudflare")
    if "x-slack-req-id" in have:
        out.add("slack")
    if any(name.endswith(("-requests", "-tokens")) and "ratelimit" in name for name in have):
        out.add("openai-style")
    return tuple(sorted(out))


def _join_policies(state: _Parse) -> None:
    """Give counters the window (and limit) of the policy that describes them."""
    for builder in state.builders.values():
        candidates = [policy for policy in state.policies if policy.family == builder.family]
        if not candidates:
            continue
        chosen: RatePolicy | None = None
        named = [policy for policy in candidates if policy.name and policy.name == builder.name]
        if named:
            chosen = named[0]
        elif builder.limit is not None:
            windows = {policy.window_seconds for policy in candidates
                       if policy.limit == builder.limit and policy.window_seconds}
            if len(windows) == 1:
                chosen = next(policy for policy in candidates
                              if policy.limit == builder.limit and policy.window_seconds)
        elif len(candidates) == 1 and not builder.name:
            chosen = candidates[0]
        if chosen is None:
            continue
        if builder.window_seconds is None and chosen.window_seconds:
            builder.window_seconds = chosen.window_seconds
        if builder.limit is None and chosen.limit is not None:
            builder.limit = chosen.limit


def _bucket_order(bucket: RateBucket) -> tuple:
    known = sum(value is not None for value in (
        bucket.limit, bucket.remaining, bucket.reset_seconds, bucket.window_seconds))
    return (
        bucket.remaining is None,
        bucket.remaining if bucket.remaining is not None else 0,
        -known,
        bucket.limit if bucket.limit is not None else 10 ** 18,
        bucket.family,
        bucket.name,
    )


def parse_rate_headers(headers: Any, *, now: Any = None) -> RateInfo:
    """Read rate-limit information from one response's headers.

    ``headers`` may be a mapping, a list of ``(name, value)`` pairs or a raw
    header block. ``now`` (a ``datetime`` or epoch seconds) is needed to turn an
    absolute reset time or an HTTP-date ``Retry-After`` into seconds; without it
    those stay ``None`` and a note says so. Never raises on malformed input.
    """
    state = _Parse(_epoch(now))
    collected = _collect(headers)
    for name in sorted(collected):
        values = collected[name]
        if not values:
            continue
        if name in ("retry-after", "x-retry-after"):
            for value in values:
                seconds = _retry_after_seconds(value, state.now)
                if seconds is not None:
                    state.wait(seconds)
                    state.source(name)
                elif _date_epoch(value) is not None:
                    state.notes.add(f"{name}: HTTP date; pass now to get seconds to wait")
                else:
                    state.notes.add(f"{name}: value not understood")
        elif name in ("retry-after-ms", "x-ms-retry-after-ms"):
            for value in values:
                number = _number(value)
                if number is not None:
                    state.wait(_cap_seconds(number / 1000.0))
                    state.source(name)
        elif name == "ratelimit":
            for value in values:
                _parse_combined(state, name, value)
        elif name in ("ratelimit-policy", "x-ratelimit-policy"):
            family = "ietf" if name == "ratelimit-policy" else "x-ratelimit"
            for value in values:
                _parse_policy(state, name, family, value)
        elif name == "x-shopify-shop-api-call-limit":
            for value in values:
                match = _SHOPIFY_RE.fullmatch(value)
                builder = state.builder("shopify", "") if match else None
                if match is None or builder is None:
                    state.notes.add(f"{name}: value not understood")
                    continue
                used, limit = int(match.group(1)), int(match.group(2))
                builder.set_max("used", used)
                builder.set_min("limit", limit)
                builder.set_min("remaining", max(limit - used, 0))
                builder.source(name)
                state.source(name)
                state.scope(0, f"{name} (header name)", "tenant")
                state.notes.add(f"{name}: leaky bucket as used/limit; the refill rate is not in the header")
        elif name == "stripe-rate-limited-reason":
            for value in values:
                label = _safe_label(value)
                if not label:
                    continue
                lowered = label.lower()
                state.hint(f"stripe:{lowered}")
                state.source(name)
                if lowered.startswith("endpoint"):
                    state.scope(2, f"{name} (header value)", "route")
                elif lowered.startswith("global"):
                    state.scope(2, f"{name} (header value)", "global")
        elif name == "x-envoy-ratelimited":
            state.hint("envoy-ratelimited")
            state.source(name)
        elif name == "x-amzn-errortype":
            for value in values:
                lowered = value.lower()
                if lowered.startswith("toomanyrequests") or lowered.startswith("throttl"):
                    state.hint("aws-throttle")
                    state.source(name)
                    state.notes.add(f"{name}: throttling error type (request rate or burst)")
                elif lowered.startswith("limitexceeded"):
                    state.hint("aws-usage-plan-quota")
                    state.source(name)
                    state.notes.add(f"{name}: quota error type (usage-plan quota is a likely cause)")
        elif name == "cf-mitigated":
            state.hint("cf-mitigated")
            state.source(name)
        elif "limit" in name:
            classified = _classify(name)
            if classified is not None:
                _apply_generic(state, name, values, classified)

    _join_policies(state)
    for builder in state.builders.values():
        if builder.remaining is None and builder.limit is not None and builder.used is not None:
            builder.remaining = max(builder.limit - builder.used, 0)
    for builder in state.builders.values():
        # Gateways often send the same counter twice (plain and with a window
        # suffix); the plain one takes the window of its identical twin.
        if builder.window_seconds is not None or builder.limit is None:
            continue
        twins = {other.window_seconds for other in state.builders.values()
                 if other is not builder and other.window_seconds
                 and other.limit == builder.limit and other.remaining == builder.remaining}
        if len(twins) == 1:
            builder.window_seconds = twins.pop()
            state.notes.add("window taken from a second counter with identical limit and remaining")
    buckets = sorted(
        (builder.freeze() for builder in state.builders.values() if builder.sources),
        key=_bucket_order,
    )
    primary = buckets[0] if buckets else None

    scope = "unknown"
    scope_source = ""
    if state.scopes:
        ranked = sorted(state.scopes)
        _, scope_source, scope = ranked[0]
        others = sorted({item[2] for item in ranked} - {scope})
        if others:
            state.notes.add("other scope hints present: " + ", ".join(others))

    policies = tuple(sorted(state.policies, key=lambda p: (p.family, p.window_seconds or 0, p.limit or 0, p.name)))
    present = bool(buckets or policies or state.retry_after is not None or state.hints)
    return RateInfo(
        present=present,
        limit=primary.limit if primary else None,
        remaining=primary.remaining if primary else None,
        used=primary.used if primary else None,
        reset_seconds=primary.reset_seconds if primary else None,
        reset_epoch=primary.reset_epoch if primary else None,
        window_seconds=primary.window_seconds if primary else None,
        retry_after_seconds=state.retry_after,
        scope=scope,
        scope_source=scope_source,
        buckets=tuple(buckets),
        policies=policies,
        hints=tuple(sorted(state.hints)),
        vendor_hints=_vendor_hints(collected, state.hints) if present else (),
        sources=tuple(sorted(state.sources)),
        notes=state.notes.items(),
    )


# --------------------------------------------------------------------------
# Endpoint families
# --------------------------------------------------------------------------

def _segment(raw: str) -> str:
    """A path segment as it appears in a family template; opaque values become ``{id}``."""
    if _VERSION_RE.fullmatch(raw.lower()):
        return raw.lower()
    if len(raw) > 32 or not raw.isascii() or raw.isdigit():
        return "{id}"
    digits = sum(char.isdigit() for char in raw)
    if digits > 2 or (digits and raw != raw.lower() and raw != raw.upper()):
        return "{id}"
    lowered = raw.lower()
    if not _KEEP_SEGMENT_RE.fullmatch(lowered):
        return "{id}"
    if digits and len(lowered) >= 8 and all(char in "0123456789abcdef" for char in lowered):
        return "{id}"
    return lowered


def _split_url(url: Any) -> tuple[str, str, list[str]] | None:
    """``(host, family, raw kept segments)`` or ``None`` for an unusable URL."""
    if not isinstance(url, (str, bytes, bytearray)):
        return None
    text = bound(url, _MAX_URL_CHARS).strip()
    if any(ord(char) < 33 or ord(char) == 127 for char in text) or "\\" in text:
        return None
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host or len(host) > 253:
        return None
    if not all(char.isalnum() or char in "-.:_" for char in host) or not host.isascii():
        return None
    if ":" in host:
        host = f"[{host}]"
    if port is not None and port != (443 if scheme == "https" else 80):
        host = f"{host}:{port}"
    raw_segments = [segment for segment in parts.path.split("/")[:64] if segment]
    kept_raw: list[str] = []
    template: list[str] = []
    for raw in raw_segments[:_MAX_FAMILY_SEGMENTS]:
        shown = _segment(raw)
        template.append(shown)
        if shown != "{id}":
            kept_raw.append(raw)
    family = "/" + "/".join(template)
    if len(raw_segments) > _MAX_FAMILY_SEGMENTS:
        family += "/*"
    return host, family, kept_raw


def endpoint_family(url: Any) -> str:
    """Path template used to group requests, e.g. ``/api/v1/users/{id}``.

    Numeric, long, mixed or otherwise opaque segments become ``{id}``, the query
    string is dropped and only the first five segments are kept. Returns ``""``
    when ``url`` is not an absolute HTTP(S) URL.
    """
    split = _split_url(url)
    return split[1] if split else ""


def _path_words(raw_segments: Iterable[str]) -> set[str]:
    words: set[str] = set()
    for raw in raw_segments:
        for piece in _WORD_SPLIT_RE.split(_CAMEL_RE.sub("-", raw).lower()):
            if piece:
                words.add(piece)
    return words


def _is_auth(words: set[str]) -> bool:
    if words & AUTH_WORDS:
        return True
    if "sign" in words and "in" in words:
        return True
    return "reset" in words and bool(words & _RESET_COMPANIONS)


def _version_split(family: str) -> tuple[str, str]:
    """``(version, family with the version replaced)`` or ``("", family)``."""
    segments = family.split("/")
    for index, segment in enumerate(segments):
        if _VERSION_RE.fullmatch(segment):
            return segment, "/".join(segments[:index] + ["{version}"] + segments[index + 1:])
    return "", family


# --------------------------------------------------------------------------
# Tracker
# --------------------------------------------------------------------------

class _Row:
    __slots__ = ("seq", "ts", "host", "family", "method", "status", "info", "soft_block", "auth")

    def __init__(self, seq: int, ts: float, host: str, family: str, method: str, status: int,
                 info: RateInfo, soft_block: bool, auth: bool) -> None:
        self.seq = seq
        self.ts = ts
        self.host = host
        self.family = family
        self.method = method
        self.status = status
        self.info = info
        self.soft_block = soft_block
        self.auth = auth


def _status(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        code = value
    elif isinstance(value, (str, bytes, bytearray)):
        text = bound(value, 8).strip()
        if not (text.isascii() and text.isdigit()):
            return 0
        code = int(text)
    else:
        return 0
    return code if 100 <= code <= 599 else 0


def _method(value: Any) -> str:
    if not isinstance(value, (str, bytes, bytearray)):
        return ""
    text = bound(value, 16).strip().upper()
    return text if text.isascii() and text.isalpha() else ""


def _is_soft_block(status: int, info: RateInfo) -> bool:
    # A refusal that is not a 429 but carries a throttling hint. Heuristic.
    if status not in (403, 503):
        return False
    return (info.retry_after_seconds is not None or info.exhausted
            or bool(set(info.hints) & {"cf-mitigated", "envoy-ratelimited", "aws-throttle",
                                       "aws-usage-plan-quota"}))


def _valid_rate(value: Any, what: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{what} must be a finite, non-negative number")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{what} must be a finite, non-negative number")
    return number


class RateTracker:
    """Collects observations and reports rate-limit behaviour per host and endpoint family.

    An observation is a mapping ``{ts, url, method, status, headers}``. ``ts``
    is epoch seconds (a number from 1e11 is read as milliseconds), a
    ``datetime`` or an ISO 8601 string. Observations are ordered by ``ts``
    (ties by arrival). Nothing is ever requested.

    ``budget_fraction`` is the share of the advertised budget that
    :meth:`recommended_rps` will use at most (default one half).
    """

    def __init__(self, *, budget_fraction: float = DEFAULT_BUDGET_FRACTION) -> None:
        if (isinstance(budget_fraction, bool) or not isinstance(budget_fraction, (int, float))
                or not math.isfinite(budget_fraction) or not 0 < budget_fraction <= 1):
            raise ValueError("budget_fraction must be a number in (0, 1]")
        self._fraction = float(budget_fraction)
        self._rows: dict[str, list[_Row]] = {}
        self._families: dict[str, set[str]] = {}
        self._seq = 0
        self._sorted = True
        self._reports: dict[str, list[FamilyReport]] | None = None
        self.accepted = 0
        self.skipped = 0

    @property
    def budget_fraction(self) -> float:
        return self._fraction

    # -- ingest ------------------------------------------------------------

    def ingest(self, observation: Any) -> bool:
        """Add one observation. Returns ``False`` (and counts it as skipped) when unusable."""
        if not isinstance(observation, Mapping):
            self.skipped += 1
            return False
        try:
            ts = _epoch(observation.get("ts"))
            split = _split_url(observation.get("url"))
            status = _status(observation.get("status"))
            method = _method(observation.get("method"))
            headers = observation.get("headers")
        except (TypeError, ValueError, RuntimeError):
            self.skipped += 1
            return False
        if ts is None or split is None or self.accepted >= MAX_OBSERVATIONS:
            self.skipped += 1
            return False
        host, family, raw_segments = split
        if host not in self._rows and len(self._rows) >= MAX_HOSTS:
            self.skipped += 1
            return False
        families = self._families.setdefault(host, set())
        if family not in families and len(families) >= MAX_FAMILIES_PER_HOST:
            family = "(other)"
        families.add(family)
        info = parse_rate_headers(headers, now=ts)
        row = _Row(self._seq, ts, host, family, method, status, info,
                   _is_soft_block(status, info), _is_auth(_path_words(raw_segments)))
        self._seq += 1
        rows = self._rows.setdefault(host, [])
        if rows and ts < rows[-1].ts:
            self._sorted = False
        rows.append(row)
        self.accepted += 1
        self._reports = None
        return True

    def extend(self, observations: Any) -> int:
        """Add many observations; returns how many were accepted."""
        if observations is None or isinstance(observations, (str, bytes, bytearray, Mapping)):
            return 0
        try:
            iterator = iter(observations)
        except TypeError:
            return 0
        count = 0
        for observation in islice(iterator, MAX_OBSERVATIONS * 2):
            if self.ingest(observation):
                count += 1
        return count

    # -- views -------------------------------------------------------------

    def _host_rows(self, host: str) -> list[_Row]:
        if not self._sorted:
            for rows in self._rows.values():
                rows.sort(key=lambda row: (row.ts, row.seq))
            self._sorted = True
        return self._rows.get(host, [])

    def hosts(self) -> list[str]:
        return sorted(self._rows)

    def families(self, host: str) -> list[str]:
        return sorted(self._families.get(host, ()))

    def report(self, host: str | None = None) -> list[FamilyReport]:
        """One :class:`FamilyReport` per host and endpoint family, in stable order."""
        if self._reports is None:
            self._reports = {name: _build_reports(name, self._host_rows(name)) for name in self.hosts()}
        if host is not None:
            return list(self._reports.get(host, ()))
        return [item for name in sorted(self._reports) for item in self._reports[name]]

    def scope_inference(self, host: str) -> dict:
        """Whether limits on ``host`` look per-route or shared. Inferred, and labelled so."""
        return _infer_scope(self._host_rows(host))

    # -- pacing ------------------------------------------------------------

    def recommended_rps(self, current_rps: float, *, host: str | None = None,
                        family: str | None = None, now: Any = None) -> Pacing:
        """Pacing for ``host`` (and optionally one endpoint ``family``).

        The result is never above ``current_rps``, and never above
        ``budget_fraction`` times the budget the target advertised. After a 429,
        a ``Retry-After``, an exhausted counter or a soft block it is a pause
        with a resume time; ``resume_rps`` is the rate for afterwards, capped at
        half the rate that led to the 429. Pauses apply host-wide.

        ``now`` is epoch seconds or a ``datetime``; when omitted (or earlier
        than the capture), the time of the last captured response for the host
        is used (no wall clock is read). With no
        ``host`` and several hosts tracked, the most conservative result across
        hosts is returned. Raises ``ValueError`` for a bad ``current_rps``.
        """
        current = _valid_rate(current_rps, "current_rps")
        return self._advise([(current, "current-rate")], host, family, now)

    def _advise(self, ceilings: list[tuple[float, str]], host: str | None, family: str | None,
                now: Any) -> Pacing:
        if host is not None:
            return self._advise_host(ceilings, str(host), family, now)
        hosts = self.hosts()
        if len(hosts) == 1:
            return self._advise_host(ceilings, hosts[0], family, now)
        if not hosts:
            return self._advise_host(ceilings, "", family, now)
        results = [self._advise_host(ceilings, name, family, now) for name in hosts]

        def low(values: list[float | None]) -> float | None:
            known = [value for value in values if value is not None]
            return min(known) if known else None

        pausing = [item for item in results if item.action == "pause"]
        strictest = min(results, key=lambda item: (
            item.resume_rps if item.resume_rps is not None else math.inf, item.host))
        basis: list[str] = ["combined across hosts: lowest rate, longest pause"]
        for item in results:
            for line in item.basis:
                text = f"{item.host}: {line}"
                if text not in basis and len(basis) < 24:
                    basis.append(text)
        resume = low([item.resume_rps for item in results])
        if pausing:
            action = "pause"
            recommended: float | None = 0.0
        else:
            recommended = low([item.recommended_rps for item in results])
            action = "slow-down" if any(item.action == "slow-down" for item in results) else "continue"
        resume_times = [item.resume_at for item in pausing if item.resume_at is not None]
        return Pacing(
            action=action,
            recommended_rps=recommended,
            resume_rps=resume,
            current_rps=strictest.current_rps,
            pause_seconds=max((item.pause_seconds for item in pausing), default=0),
            resume_at=max(resume_times) if resume_times else None,
            observed_budget_rps=low([item.observed_budget_rps for item in results]),
            budget_fraction=self._fraction,
            limiting_factor=strictest.limiting_factor,
            review=any(item.review for item in results),
            host="",
            family=family or "",
            basis=tuple(basis),
        )

    def _advise_host(self, ceilings: list[tuple[float, str]], host: str, family: str | None,
                     now: Any) -> Pacing:
        rows = self._host_rows(host)
        basis: list[str] = []
        candidates: list[tuple[float, str]] = list(ceilings)
        ceiling = min((value for value, _ in ceilings), default=None)
        now_epoch = _epoch(now)
        if now_epoch is None and rows:
            now_epoch = rows[-1].ts
            basis.append("time of the last captured response used as now")
        elif now_epoch is not None and rows and now_epoch < rows[-1].ts:
            now_epoch = rows[-1].ts
            basis.append("now is earlier than the last captured response; that response's time used instead")
        if not rows:
            basis.append("no observations for this host")

        # Budget the target advertised.
        reports = self.report(host) if rows else []
        relevant = [item for item in reports if family is None or item.family == family]
        if family is not None and not any(item.budget_rps is not None for item in relevant) and reports:
            relevant = reports
            basis.append("no budget seen for this endpoint family; lowest budget on the host used")
        budgets = [item.budget_rps for item in relevant if item.budget_rps is not None]
        drain = _drain_rates(rows, {item.family for item in relevant}, now_epoch)
        budgets.extend(drain)
        observed = min(budgets) if budgets else None
        if observed is not None:
            candidates.append((observed * self._fraction, "observed-budget"))
            basis.append(f"observed budget {round(observed, 4)} requests/s; "
                         f"at most {self._fraction:g} of it is used")
        elif rows:
            basis.append("no usable budget in the captured headers")

        # Throttling that was seen.
        throttled = [row for row in rows if row.status == 429 or row.soft_block]
        if throttled:
            measured = _rate_before(rows, throttled[-1])
            if measured is not None:
                candidates.append((measured * _THROTTLE_FACTOR, "post-throttle"))
                basis.append(f"throttled at about {round(measured, 4)} requests/s; half of that is the cap")
            elif ceiling is not None:
                candidates.append((ceiling * _THROTTLE_FACTOR, "post-throttle"))
                basis.append("throttling seen but the rate before it is not measurable; current rate halved")
            else:
                basis.append("throttling seen but the rate before it is not measurable")

        if candidates:
            value, factor = min(candidates, key=lambda item: item[0])
            resume: float | None = _floor_rate(value, ceiling)
        else:
            resume, factor = None, "none"

        resume_at, review, pause_notes = _pause_until(rows, now_epoch)
        basis.extend(pause_notes)
        pause_seconds = 0
        if resume_at is not None and now_epoch is not None and resume_at > now_epoch:
            pause_seconds = int(math.ceil(resume_at - now_epoch))
        if pause_seconds > 0:
            action = "pause"
            recommended: float | None = 0.0
        else:
            resume_at = None
            recommended = resume
            if resume is None:
                action = "no-data"
            elif ceiling is not None and resume < ceiling:
                action = "slow-down"
            else:
                action = "continue"
        return Pacing(
            action=action,
            recommended_rps=recommended,
            resume_rps=resume,
            current_rps=ceiling,
            pause_seconds=pause_seconds,
            resume_at=resume_at,
            observed_budget_rps=observed,
            budget_fraction=self._fraction,
            limiting_factor=factor,
            review=review and pause_seconds > 0,
            host=host,
            family=family or "",
            basis=tuple(basis),
        )

    def to_dict(self) -> dict:
        return {
            "accepted": self.accepted,
            "skipped": self.skipped,
            "budget_fraction": self._fraction,
            "hosts": [
                {
                    "host": host,
                    "scope": self.scope_inference(host),
                    "families": [item.to_dict() for item in self.report(host)],
                }
                for host in self.hosts()
            ],
        }


def _drain_rates(rows: list[_Row], families: set[str], now_epoch: float | None) -> list[float]:
    """``remaining / time-to-reset`` for each family's latest counter that is still running."""
    if now_epoch is None:
        return []
    latest: dict[str, _Row] = {}
    for row in rows:
        if row.family in families and row.info.remaining is not None:
            latest[row.family] = row
    out: list[float] = []
    for name in sorted(latest):
        row = latest[name]
        info = row.info
        if info.reset_seconds is None or not info.remaining:
            continue
        if info.primary is not None and info.primary.sustainable_rps(window_seconds=1) is None:
            continue
        left = row.ts + info.reset_seconds - now_epoch
        if left > 0:
            out.append(info.remaining / left)
    return out


def _rate_before(rows: list[_Row], event: _Row) -> float | None:
    """Requests per second in the minute before ``event``; the event's family first, then the host."""
    for same_family in (True, False):
        stamps = [row.ts for row in rows
                  if event.ts - _RATE_LOOKBACK_SECONDS <= row.ts <= event.ts
                  and (row.seq <= event.seq or row.ts < event.ts)
                  and (not same_family or row.family == event.family)]
        if len(stamps) >= 3:
            span = max(stamps) - min(stamps)
            if span > 0:
                return (len(stamps) - 1) / span
    return None


def _pause_until(rows: list[_Row], now_epoch: float | None) -> tuple[float | None, bool, list[str]]:
    """Latest resume time any observation on the host asks for, with the reason."""
    best: float | None = None
    review = False
    reason = ""
    capped = False

    def consider(row: _Row, wait: float, why: str, needs_review: bool) -> None:
        nonlocal best, review, reason, capped
        was_capped = wait > _MAX_PAUSE
        until = row.ts + min(wait, _MAX_PAUSE)
        if now_epoch is not None and until <= now_epoch:
            return
        if best is None or until > best:
            best, reason, review, capped = until, why, needs_review or was_capped, was_capped

    latest_counter: dict[str, _Row] = {}
    for row in rows:
        info = row.info
        if info.remaining is not None:
            latest_counter[row.family] = row
        if row.status == 429:
            if info.retry_after_seconds is not None:
                consider(row, max(info.retry_after_seconds, _MIN_PAUSE),
                         f"HTTP 429 with Retry-After on {row.family}", False)
            elif info.reset_seconds is not None:
                consider(row, max(info.reset_seconds, _MIN_PAUSE),
                         f"HTTP 429 on {row.family}; waiting for the advertised reset", False)
            else:
                consider(row, _DEFAULT_429_PAUSE,
                         f"HTTP 429 without a wait hint on {row.family}; default pause", False)
        elif row.soft_block:
            wait = info.retry_after_seconds if info.retry_after_seconds is not None else 0
            consider(row, max(wait, _DEFAULT_SOFT_BLOCK_PAUSE),
                     f"possible soft block (HTTP {row.status}) on {row.family}; review before resuming", True)
        elif info.retry_after_seconds is not None:
            consider(row, max(info.retry_after_seconds, _MIN_PAUSE),
                     f"Retry-After on HTTP {row.status} from {row.family}", False)
    for name in sorted(latest_counter):
        row = latest_counter[name]
        if row.info.remaining == 0 and row.status != 429 and not row.soft_block:
            wait = row.info.reset_seconds if row.info.reset_seconds is not None else _DEFAULT_429_PAUSE
            consider(row, wait, f"advertised budget exhausted on {name}; waiting for the reset", False)
    notes: list[str] = []
    if best is not None:
        notes.append(reason)
        if capped:
            notes.append("requested wait exceeds one day; capped, review before resuming")
    return best, review, notes


def _estimate_window(rows: list[_Row]) -> tuple[int | None, str, int | None]:
    """``(window, basis, lower bound)`` for one family's series."""
    declared = [row.info.window_seconds for row in rows if row.info.window_seconds]
    lower = max((row.info.reset_seconds for row in rows if row.info.reset_seconds is not None), default=None)
    if declared:
        return declared[-1], "declared", lower
    # Fixed windows: the absolute reset time stays put inside a window and then steps.
    resets = [(row.ts, row.ts + row.info.reset_seconds) for row in rows if row.info.reset_seconds is not None]
    clusters: list[list[tuple[float, float]]] = []
    for item in resets:
        if clusters and abs(item[1] - clusters[-1][-1][1]) <= 2.0:
            clusters[-1].append(item)
        else:
            clusters.append([item])
    held = any(len(cluster) >= 2 and cluster[-1][0] - cluster[0][0] >= 2.0 for cluster in clusters)
    if held and len(clusters) >= 2:
        steps = [clusters[index + 1][0][1] - clusters[index][0][1] for index in range(len(clusters) - 1)]
        steps = [step for step in steps if step > 2.0]
        if steps:
            window = int(round(min(steps)))
            if lower is None or window >= lower - 2:
                return window, "inferred from steps in the reset time (fixed window assumed)", lower
    return None, "", lower


def _trend(values: list[int]) -> tuple[str, int | None]:
    if len(values) < 2:
        return "unknown", None
    drops = [earlier - later for earlier, later in zip(values, values[1:]) if later < earlier]
    rises = sum(1 for earlier, later in zip(values, values[1:]) if later > earlier)
    step = sorted(drops)[(len(drops) - 1) // 2] if drops else None
    if drops and rises:
        return "sawtooth", step
    if drops:
        return "decreasing", step
    if rises:
        return "increasing", step
    return "stable", step


def _build_reports(host: str, rows: list[_Row]) -> list[FamilyReport]:
    position = {row.seq: index for index, row in enumerate(rows)}
    grouped: dict[str, list[_Row]] = {}
    for row in rows:
        grouped.setdefault(row.family, []).append(row)
    reports: list[FamilyReport] = []
    for family in sorted(grouped):
        series = grouped[family]
        with_info = [row for row in series if row.info.buckets or row.info.policies]
        last_info = with_info[-1].info if with_info else None
        window, basis, lower = _estimate_window(series)
        limit = last_info.limit if last_info else None
        if limit is None and last_info is not None:
            limit = next((policy.limit for policy in last_info.policies if policy.limit is not None), None)
        remaining = [row.info.remaining for row in series if row.info.remaining is not None]
        trend, step = _trend(remaining)
        throttled = [row for row in series if row.status == 429]
        soft = [row for row in series if row.soft_block]
        missing = [row for row in throttled if row.info.retry_after_seconds is None]
        waits = [row.info.retry_after_seconds for row in series if row.info.retry_after_seconds is not None]
        # Steady-state budget only (limit / window); the time-dependent part is
        # worked out against "now" when pacing is asked for.
        steady_rates: list[float] = []
        for index, bucket in enumerate(last_info.buckets if last_info else ()):
            bucket_window = bucket.window_seconds or (window if index == 0 else None)
            if bucket.limit is None or not bucket_window:
                continue
            rate = RateBucket(family=bucket.family, name=bucket.name, limit=bucket.limit,
                              window_seconds=bucket_window,
                              refill_per_window=bucket.refill_per_window).sustainable_rps()
            if rate is not None:
                steady_rates.append(rate)
        budget = min(steady_rates) if steady_rates else None
        declared_scopes = sorted({row.info.scope for row in series if row.info.scope != "unknown"})
        notes: list[str] = []
        if throttled and position[throttled[0].seq] == 0:
            notes.append("the series starts with a 429, so requests before it are not in the capture")
        if len(declared_scopes) > 1:
            notes.append("headers name more than one scope: " + ", ".join(declared_scopes))
        if lower is not None and window is None:
            notes.append("window not stated; it is at least the largest reset delay seen")
        reports.append(FamilyReport(
            host=host,
            family=family,
            methods=tuple(sorted({row.method for row in series if row.method})),
            requests=len(series),
            first_ts=series[0].ts,
            last_ts=series[-1].ts,
            auth_related=any(row.auth for row in series),
            responses_with_rate_headers=len(with_info),
            limit=limit,
            window_seconds=window,
            window_basis=basis,
            window_lower_bound_seconds=lower,
            remaining_last=remaining[-1] if remaining else None,
            remaining_min=min(remaining) if remaining else None,
            remaining_trend=trend,
            decrement_per_request=step,
            declared_scope=declared_scopes[0] if len(declared_scopes) == 1 else "unknown",
            budget_rps=budget,
            throttled_responses=len(throttled),
            first_429_after_requests=series.index(throttled[0]) if throttled else None,
            first_429_after_host_requests=position[throttled[0].seq] if throttled else None,
            retry_after_missing_on_429=len(missing),
            reset_hint_on_429_without_retry_after=sum(
                1 for row in missing if row.info.reset_seconds is not None or row.info.reset_epoch is not None),
            retry_after_max_seconds=max(waits) if waits else None,
            soft_blocks=len(soft),
            first_soft_block_after_requests=series.index(soft[0]) if soft else None,
            vendor_hints=tuple(sorted({hint for row in series for hint in row.info.vendor_hints})),
            sources=tuple(sorted({name for row in series for name in row.info.sources}))[:24],
            notes=tuple(notes),
        ))
    return reports


def _infer_scope(rows: list[_Row]) -> dict:
    """Per-route or shared limits on one host, from the captured series only."""
    basis: list[str] = []
    route = False
    shared = False

    last_shape: dict[str, tuple] = {}
    for row in rows:
        if row.info.limit is not None:
            last_shape[row.family] = (row.info.limit, row.info.window_seconds)
    if len(last_shape) >= 2 and len(set(last_shape.values())) > 1:
        route = True
        basis.append("endpoint families report different limits")

    # A shared counter drops by one for every request on the host; separate
    # counters drop by one per request to their own family only.
    counted = [row for row in rows if row.info.remaining is not None and row.info.limit is not None]
    last_seen: dict[str, tuple[int, int]] = {}
    shared_votes = 0
    separate_votes = 0
    for index, row in enumerate(counted):
        previous = last_seen.get(row.family)
        last_seen[row.family] = (index, row.info.remaining)
        if previous is None:
            continue
        if index - previous[0] > _MAX_SCOPE_SAMPLES:
            continue
        others = sum(1 for other in counted[previous[0] + 1:index]
                     if other.family != row.family and other.info.limit == row.info.limit)
        drop = previous[1] - row.info.remaining
        if others < 1 or drop < 1:
            continue
        if drop == 1:
            separate_votes += 1
        elif drop == others + 1:
            shared_votes += 1
    if shared_votes > separate_votes:
        shared = True
        basis.append(f"remaining counts fall across endpoint families as one counter ({shared_votes} samples)")
    elif separate_votes > shared_votes:
        route = True
        basis.append(f"remaining counts fall independently per endpoint family ({separate_votes} samples)")

    stamps = [row.ts for row in rows]
    for row in [item for item in rows if item.status == 429][:_MAX_SCOPE_SAMPLES]:
        wait = row.info.retry_after_seconds or row.info.reset_seconds or _DEFAULT_429_PAUSE
        start = bisect_right(stamps, row.ts)
        stop = min(bisect_right(stamps, row.ts + max(wait, 1)), start + _MAX_SCOPE_SAMPLES)
        during = [other for other in rows[start:stop] if other.family != row.family]
        if any(other.status == 429 for other in during):
            if not shared:
                basis.append("another endpoint family was also throttled during the wait")
            shared = True
        elif any(200 <= other.status < 400 for other in during):
            if not route:
                basis.append("another endpoint family answered normally while one was throttled")
            route = True

    declared = sorted({row.info.scope for row in rows if row.info.scope != "unknown"})
    if route and shared:
        scope = "mixed"
    elif route:
        scope = "per-route"
    elif shared:
        scope = "global"
    else:
        scope = "unknown"
    return {
        "scope": scope,
        "inferred": True,
        "label": "inferred from the captured series; not confirmed by the target",
        "basis": basis,
        "declared_by_headers": declared,
    }


# --------------------------------------------------------------------------
# Signals and planning
# --------------------------------------------------------------------------

_NO_HEADER_CAVEATS = (
    "Absence of rate-limit headers does not prove absence of rate limiting; limits can be "
    "enforced without headers, per account, per address or after more attempts than were captured.",
    "Many programmes rate missing rate limiting as informational or out of scope; check the "
    "programme policy before spending time on it.",
    "Testing this requires staying within the programme's stated request limits and using "
    "only accounts you own.",
)


def _as_tracker(observations: Any) -> RateTracker:
    if isinstance(observations, RateTracker):
        return observations
    tracker = RateTracker()
    tracker.extend(observations)
    return tracker


def _limit_text(report: FamilyReport) -> str:
    if report.limit is None:
        return "rate-limit headers present, limit not stated"
    if report.window_seconds:
        suffix = "" if report.window_basis == "declared" else " (window inferred)"
        return f"{report.limit} requests per {report.window_seconds} s{suffix}"
    return f"{report.limit} requests, window not stated"


def _peak_per_minute(stamps: list[float]) -> int:
    best = 0
    start = 0
    for end, stamp in enumerate(stamps):
        while stamp - stamps[start] > 60.0:
            start += 1
        best = max(best, end - start + 1)
    return best


def analyze_rate_limiting(observations: Any, *, min_auth_responses: int = 20) -> list[Signal]:
    """Review signals about rate limiting in a captured series.

    ``observations`` is an iterable of ``{ts, url, method, status, headers}``
    mappings or a :class:`RateTracker`. The signals are an inventory plus a few
    low-priority review candidates; none is a finding. ``min_auth_responses``
    is how many responses an authentication-related endpoint family needs
    before "no rate-limit headers and no 429" is worth a look.
    """
    if isinstance(min_auth_responses, bool) or not isinstance(min_auth_responses, int) or min_auth_responses < 1:
        raise ValueError("min_auth_responses must be a positive integer")
    tracker = _as_tracker(observations)
    signals: list[Signal] = []
    counts: dict[str, int] = {}

    def emit(signal: Signal) -> None:
        if counts.get(signal.kind, 0) < MAX_SIGNALS_PER_KIND:
            counts[signal.kind] = counts.get(signal.kind, 0) + 1
            signals.append(signal)

    for host in tracker.hosts():
        reports = tracker.report(host)
        rows = tracker._host_rows(host)
        for report in reports:
            where = f"{host}{report.family}"
            if report.responses_with_rate_headers:
                emit(Signal(
                    analyzer=ANALYZER,
                    kind="rate_limit.inventory",
                    title=f"Rate limit advertised on {clip(where, 120)}: {_limit_text(report)}",
                    severity="info",
                    confidence=0.8 if report.limit is not None else 0.6,
                    evidence="headers: " + ", ".join(report.sources[:8]),
                    location=where,
                    detail=report.to_dict(),
                    references=(_REF_DRAFT,),
                ))
            if report.throttled_responses:
                emit(Signal(
                    analyzer=ANALYZER,
                    kind="rate_limit.throttled",
                    title=(f"HTTP 429 observed on {clip(where, 120)} after "
                           f"{report.first_429_after_requests} earlier request(s) in the capture"),
                    severity="info",
                    confidence=0.9,
                    evidence=(f"{report.throttled_responses} of {report.requests} responses were 429; "
                              + ("no Retry-After seen" if report.retry_after_max_seconds is None
                                 else f"longest Retry-After {report.retry_after_max_seconds} s")),
                    location=where,
                    detail=report.to_dict(),
                    references=(_REF_429, _REF_RETRY_AFTER),
                ))
            if report.soft_blocks:
                emit(Signal(
                    analyzer=ANALYZER,
                    kind="rate_limit.soft-block",
                    title=(f"Possible soft block observed on {clip(where, 120)} after "
                           f"{report.first_soft_block_after_requests} earlier request(s) in the capture"),
                    severity="info",
                    confidence=0.4,
                    evidence=f"{report.soft_blocks} refusals (403/503) carried a wait or throttling hint",
                    location=where,
                    detail=report.to_dict(),
                ))
            if report.retry_after_missing_on_429:
                emit(Signal(
                    analyzer=ANALYZER,
                    kind="rate_limit.retry-after-missing",
                    title=f"Retry-After is missing on HTTP 429 from {clip(where, 120)}",
                    severity="info",
                    confidence=0.9,
                    evidence=(f"{report.retry_after_missing_on_429} of {report.throttled_responses} 429 responses "
                              f"had no Retry-After; {report.reset_hint_on_429_without_retry_after} of those "
                              "carried a reset header instead"),
                    location=where,
                    detail={
                        "host": host,
                        "family": report.family,
                        "throttled_responses": report.throttled_responses,
                        "retry_after_missing": report.retry_after_missing_on_429,
                        "reset_header_instead": report.reset_hint_on_429_without_retry_after,
                        "note": "Without a wait hint RAVEN pauses for a default period before continuing.",
                    },
                    references=(_REF_429, _REF_RETRY_AFTER),
                ))
            if (report.auth_related and report.requests >= min_auth_responses
                    and not report.responses_with_rate_headers and not report.throttled_responses
                    and not report.soft_blocks and report.retry_after_max_seconds is None):
                stamps = [row.ts for row in rows if row.family == report.family]
                peak = _peak_per_minute(stamps)
                emit(Signal(
                    analyzer=ANALYZER,
                    kind="rate_limit.auth-no-limit-observed",
                    title=(f"No rate-limit headers and no 429 observed on authentication-related "
                           f"{clip(where, 120)} across {report.requests} responses"),
                    severity="low",
                    confidence=0.35 if peak >= 10 else 0.2,
                    evidence=(f"{report.requests} responses over {int(stamps[-1] - stamps[0])} s, "
                              f"at most {peak} in any minute; no rate-limit headers, no 429"),
                    location=where,
                    detail={
                        "host": host,
                        "family": report.family,
                        "responses": report.requests,
                        "span_seconds": int(stamps[-1] - stamps[0]),
                        "peak_requests_per_minute": peak,
                        "methods": list(report.methods),
                        "caveats": list(_NO_HEADER_CAVEATS),
                    },
                    references=(_REF_API4, _REF_BRUTE),
                ))

        inference = tracker.scope_inference(host)
        if inference["scope"] != "unknown":
            emit(Signal(
                analyzer=ANALYZER,
                kind="rate_limit.scope",
                title=f"Rate limits on {clip(host, 120)} appear {inference['scope']} (inferred)",
                severity="info",
                confidence=0.3,
                evidence="; ".join(inference["basis"]),
                location=host,
                detail=inference,
            ))

        for signal in _version_signals(host, reports):
            emit(signal)
    return sort_signals(signals)


def _version_signals(host: str, reports: list[FamilyReport]) -> list[Signal]:
    grouped: dict[str, dict[str, list[FamilyReport]]] = {}
    for report in reports:
        version, generic = _version_split(report.family)
        if version:
            grouped.setdefault(generic, {}).setdefault(version, []).append(report)
    signals: list[Signal] = []
    for generic in sorted(grouped):
        versions = grouped[generic]
        if len(versions) < 2:
            continue
        shapes: dict[str, dict] = {}
        for version in sorted(versions):
            items = versions[version]
            limited = [item for item in items if item.limit is not None]
            shapes[version] = {
                "limit": limited[0].limit if limited else None,
                "window_seconds": limited[0].window_seconds if limited else None,
                "responses": sum(item.requests for item in items),
                "responses_with_rate_headers": sum(item.responses_with_rate_headers for item in items),
                "throttled_responses": sum(item.throttled_responses for item in items),
            }
        stated = {version: (shape["limit"], shape["window_seconds"])
                  for version, shape in shapes.items() if shape["limit"] is not None}
        silent = [version for version, shape in shapes.items()
                  if shape["responses_with_rate_headers"] == 0 and shape["throttled_responses"] == 0
                  and shape["responses"] >= 5]
        where = f"{host}{generic}"
        if len(set(stated.values())) > 1:
            summary = "; ".join(
                f"{version}: {stated[version][0]} per {stated[version][1] or '?'} s" for version in sorted(stated))
            title = f"Advertised rate limits differ between API versions of {clip(where, 120)}"
            confidence = 0.6
        elif stated and silent:
            summary = ("limit headers on " + ", ".join(sorted(stated)) + "; none observed on "
                       + ", ".join(sorted(silent)))
            title = f"Rate-limit headers are present on some API versions of {clip(where, 120)} and absent on others"
            confidence = 0.4
        else:
            continue
        signals.append(Signal(
            analyzer=ANALYZER,
            kind="rate_limit.version-inconsistent",
            title=title,
            severity="low",
            confidence=confidence,
            evidence=summary,
            location=where,
            detail={
                "host": host,
                "family": generic,
                "versions": shapes,
                "note": ("Different headers do not prove different enforcement. Compare the versions "
                         "only within the programme's stated request limits."),
            },
            references=(_REF_API4,),
        ))
    return signals


def pacing_plan(tracker: RateTracker, *, program_max_rps: float | None = None,
                current_rps: float | None = None, now: Any = None) -> dict:
    """A per-host pacing plan that never exceeds the programme's stated rate.

    For every host the recommended rate is the minimum of: ``program_max_rps``
    (the maximum request rate the programme states, when supplied),
    ``current_rps`` (when supplied), ``budget_fraction`` of the observed budget,
    and half the rate that led to a 429. A host that asked for a wait gets a
    pause with a resume time. With nothing to go on the rate is ``None`` and a
    note says so; the plan never invents a rate. Raises ``TypeError`` for a
    non-tracker and ``ValueError`` for a bad rate.
    """
    if not isinstance(tracker, RateTracker):
        raise TypeError("tracker must be a RateTracker")
    ceilings: list[tuple[float, str]] = []
    if program_max_rps is not None:
        ceilings.append((_valid_rate(program_max_rps, "program_max_rps"), "program-max"))
    if current_rps is not None:
        ceilings.append((_valid_rate(current_rps, "current_rps"), "current-rate"))
    hosts = []
    for host in tracker.hosts():
        advice = tracker._advise(ceilings, host, None, now)
        entry = advice.to_dict()
        entry["scope"] = tracker.scope_inference(host)
        hosts.append(entry)
    notes: list[str] = []
    if program_max_rps is None:
        notes.append("No programme request-rate limit was supplied; check the programme policy and "
                     "pass program_max_rps so the plan can respect it.")
    if any(entry["recommended_rps"] is None for entry in hosts) or not hosts:
        notes.append("Where no budget was observed and no rate was supplied, no rate is recommended.")
    rates = [entry["recommended_rps"] for entry in hosts if entry["recommended_rps"] is not None]
    if not hosts and ceilings:
        rates = [min(value for value, _ in ceilings)]
    return {
        "program_max_rps": None if program_max_rps is None else float(program_max_rps),
        "current_rps": None if current_rps is None else float(current_rps),
        "budget_fraction": tracker.budget_fraction,
        "recommended_rps": min(rates) if rates else None,
        "paused_hosts": [entry["host"] for entry in hosts if entry["action"] == "pause"],
        "hosts": hosts,
        "notes": notes,
    }
