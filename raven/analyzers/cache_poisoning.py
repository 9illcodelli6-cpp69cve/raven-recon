"""Passive web-cache-poisoning *review surface* over captured request/response pairs.

The golden rule of this workbench holds here without exception: **signals are
review priorities, never verdicts.** Nothing in this module decides that a cache
can be poisoned; it only points a human reviewer at the request/response pairs
most worth replaying by hand. A fact the captured data does not establish is
left "to be confirmed".

This analyzer is a sibling to :mod:`raven.analyzers.cache_analysis`, which
reviews *caching correctness* (RFC 9111 storability, freshness, Vary hygiene).
This module instead maps the *cache-poisoning* review surface: it reads a
request the researcher already sent (its headers) together with the response
that came back (its headers and body) and flags four things a poisoning review
starts from:

* ``cache_poisoning.unkeyed-header-reflected`` — a value from a request header
  that shared caches frequently leave *out* of the cache key (``X-Forwarded-Host``,
  ``X-Forwarded-Scheme``, ``X-Forwarded-For``, ``X-Host``, ``X-Original-URL``,
  ``X-Rewrite-URL``, ``Forwarded`` …) appears reflected in the response headers
  or body, and the response also looks cacheable by a shared cache.
* ``cache_poisoning.cacheable-with-set-cookie`` — a response that looks cacheable
  by a shared cache also sets a cookie (a shared-cache review priority: a
  per-user ``Set-Cookie`` stored under a shared key is worth a manual check).
* ``cache_poisoning.vary-missing`` — a response reflects a request header but has
  no ``Vary`` entry that would make a shared cache key on that header.
* ``cache_poisoning.cache-hint`` — a cache ``HIT``/``Age``/CDN status header shows
  a shared cache is in front of the origin (context for the above).

It sends nothing, fetches nothing and crafts nothing. Every string shown in
``evidence`` is the researcher's OWN captured value, clipped and redacted — never
an injection, redirect or marker string the module invented. Reflection is judged
by looking for the captured request-header value *inside* the captured response;
the module does not propose a value to try.

Limits
------
* "Cacheable" is a heuristic read of ``Cache-Control``/``Expires`` plus live
  cache hints (``Age``, CDN ``HIT`` markers); it is the response's *own* claim,
  not proof a given shared cache stores it.
* Reflection is a substring match of the researcher's captured header value in the
  captured response; a short or empty value is ignored to avoid noise, and a match
  is a place to look, not an established reflection path.
* Credential-bearing headers and cookie *values* are redacted before they reach
  ``evidence`` or ``detail``.
* Input is bounded (responses, headers, header bytes, body bytes, signals);
  anything past a cap is dropped and recorded with ``cache_poisoning.input-truncated``
  (or ``cache_poisoning.input-ignored`` for an item that cannot be read).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Tuple

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "UNKEYED_HEADERS",
    "MAX_RESPONSES",
    "MAX_HEADERS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_BODY_CHARS",
    "MAX_URL_CHARS",
    "MAX_SIGNALS",
    "MIN_REFLECTION_CHARS",
    "analyze_cache_poisoning",
]

ANALYZER = "cache_poisoning"

KINDS = (
    "cache_poisoning.unkeyed-header-reflected",
    "cache_poisoning.cacheable-with-set-cookie",
    "cache_poisoning.vary-missing",
    "cache_poisoning.cache-hint",
    "cache_poisoning.input-truncated",
    "cache_poisoning.input-ignored",
)

# ------------------------------------------------------------------ input caps
MAX_RESPONSES = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_BODY_CHARS = 1_000_000
MAX_URL_CHARS = 16_384
MAX_SIGNALS = 500
# Short reflected values cause false positives; require a minimum length.
MIN_REFLECTION_CHARS = 4
EVIDENCE_CHARS = 140

# A full day already keeps HTML a long time; not used for a signal here but kept
# for parity of intent with the caching module's thresholds.
_DELTA_MAX = 2 ** 31

# Request headers shared caches frequently leave out of the cache key. The
# brief's core list plus a few close, well-known siblings.
UNKEYED_HEADERS = (
    "x-forwarded-host",
    "x-forwarded-scheme",
    "x-forwarded-proto",
    "x-forwarded-for",
    "x-forwarded-server",
    "x-forwarded-port",
    "x-host",
    "x-original-url",
    "x-rewrite-url",
    "x-original-host",
    "forwarded",
)

# Response headers that announce a shared cache sits in front of the origin.
_CACHE_HINT_HEADERS = (
    "x-cache",
    "cf-cache-status",
    "x-vercel-cache",
    "cache-status",
    "x-cache-status",
    "x-proxy-cache",
    "x-drupal-cache",
    "x-cache-hits",
    "x-served-by",
    "via",
    "x-varnish",
    "x-amz-cf-pop",
    "x-amz-cf-id",
    "age",
)
# Of the above, the ones whose value carries a hit/miss verdict.
_STATUS_HINT_HEADERS = (
    "x-cache",
    "cf-cache-status",
    "x-vercel-cache",
    "cache-status",
    "x-cache-status",
    "x-proxy-cache",
    "x-drupal-cache",
)

_SENSITIVE_HEADER_NAMES = SENSITIVE_HEADERS | frozenset({"api-key"})

_HIT_WORD = re.compile(r"\bhit\b", re.IGNORECASE)
_MISS_WORD = re.compile(r"\bmiss\b", re.IGNORECASE)

# References.
_REF_POISON = "https://portswigger.net/web-security/web-cache-poisoning"
_REF_OWASP = "https://owasp.org/www-community/attacks/Cache_Poisoning"
_REF_RFC9111 = "https://www.rfc-editor.org/rfc/rfc9111"
_REF_VARY = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary"
_REF_SETCOOKIE = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"
_REF_RFC9211 = "https://www.rfc-editor.org/rfc/rfc9211"


# --------------------------------------------------------------------------- #
# Captured input
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class CapturedResponse:
    """One captured request/response pair reduced to what this review reads.

    ``headers`` are the *request* headers the researcher sent. ``response_headers``
    and ``body`` are what came back. ``headers`` / ``response_headers`` may be a
    mapping, an iterable of ``(name, value)`` pairs, an iterable of
    ``{"name", "value"}`` dicts, or a pasted header block. ``body`` may be a string
    or bytes. Nothing here is sent anywhere.
    """

    url: Optional[str] = None
    method: str = "GET"
    headers: Any = None             # request headers sent
    response_headers: Any = None    # response headers received
    body: Any = None                # response body received


# --------------------------------------------------------------------------- #
# Header view
# --------------------------------------------------------------------------- #
def _iter_pairs(headers: Any) -> Iterable[Tuple[str, str]]:
    if headers is None:
        return
    if isinstance(headers, (str, bytes, bytearray)):
        block = bound(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 300))
        for line in block.split("\n")[: MAX_HEADERS * 2]:
            name, sep, value = line.partition(":")
            if not sep:
                continue
            name = name.strip()
            if not name or " " in name:
                continue
            yield name, value.strip()
        return
    if isinstance(headers, Mapping):
        items: Iterable = headers.items()
    elif isinstance(headers, (list, tuple)):
        items = headers
    else:
        return
    for item in items:
        if isinstance(item, Mapping) and "name" in item and "value" in item:
            name, value = item["name"], item["value"]
        elif isinstance(item, (list, tuple)) and len(item) == 2:
            name, value = item
        else:
            continue
        if isinstance(value, (list, tuple)):
            for v in value:
                yield str(name), str(v)
        else:
            yield str(name), str(value)


class _HeaderView:
    """Case-insensitive, multi-value, read-only, bounded view over headers."""

    __slots__ = ("_pairs",)

    def __init__(self, headers: Any) -> None:
        pairs = []
        for name, value in _iter_pairs(headers):
            if len(pairs) >= MAX_HEADERS:
                break
            key = bound(name, MAX_HEADER_NAME_CHARS).strip().lower()
            if not key:
                continue
            pairs.append((key, bound(value, MAX_HEADER_VALUE_CHARS)))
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

    def values_blob(self) -> str:
        return "\n".join(v for _, v in self._pairs)


def _safe_value(name: str, value: str) -> str:
    """Clip a header value for evidence, redacting credential-bearing headers."""
    if name.lower() in _SENSITIVE_HEADER_NAMES:
        return redact(value)
    return clip(value, 120)


def _parse_int(raw: Optional[str]) -> Optional[int]:
    if raw is None:
        return None
    digits = raw.strip()
    if not digits.isdigit():
        return None
    if len(digits) > 12:
        return _DELTA_MAX
    try:
        number = int(digits)
    except ValueError:  # pragma: no cover - guarded by isdigit + length
        return None
    return number if number < _DELTA_MAX else _DELTA_MAX


# --------------------------------------------------------------------------- #
# Cache-Control (compact, quote-aware)
# --------------------------------------------------------------------------- #
def _split_cc(text: str) -> list:
    parts, buf, in_quote, escaped = [], [], False, False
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


def _parse_cc(value: Optional[str]) -> dict:
    """Parse ``Cache-Control`` into ``{directive: int|True|str}`` (last wins)."""
    directives: dict = {}
    text = bound(value or "")
    for raw in _split_cc(text):
        token = raw.strip()
        if not token:
            continue
        name, sep, arg = token.partition("=")
        name = name.strip().lower()
        if not name:
            continue
        if not sep:
            directives[name] = True
            continue
        arg = arg.strip()
        if len(arg) >= 2 and arg[0] == '"' and arg[-1] == '"':
            arg = arg[1:-1]
        if arg.isdigit():
            directives[name] = _parse_int(arg)
        else:
            directives[name] = arg
    return directives


# --------------------------------------------------------------------------- #
# Cacheability + cache hint
# --------------------------------------------------------------------------- #
def _vary_tokens(view: _HeaderView) -> set:
    vary = (view.joined("vary") or "").lower()
    return {t.strip() for t in vary.split(",") if t.strip()}


def _assess_cacheability(view: _HeaderView) -> Tuple[bool, bool, list, dict]:
    """Return ``(cacheable, forbidden, reasons, directives)`` from headers alone."""
    directives = _parse_cc(view.joined("cache-control"))
    reasons: list = []

    if "no-store" in directives:
        return False, True, ["Cache-Control: no-store forbids storage"], directives
    if "private" in directives:
        return False, True, ["Cache-Control: private forbids shared storage"], directives
    if "*" in _vary_tokens(view):
        return False, True, ["Vary: * forbids shared storage"], directives

    cacheable = False
    for d in ("s-maxage", "max-age"):
        v = directives.get(d)
        if isinstance(v, int) and v > 0:
            reasons.append(f"{d}={v} gives explicit shared freshness")
            cacheable = True
    if "public" in directives:
        reasons.append("Cache-Control: public marks the response cacheable")
        cacheable = True
    if view.has("expires") and not cacheable:
        reasons.append("Expires header gives legacy explicit freshness")
        cacheable = True
    return cacheable, False, reasons, directives


def _cache_hint(view: _HeaderView) -> dict:
    """Read live shared-cache markers from the response headers."""
    markers: list = []
    observed: dict = {}
    is_hit = False

    for header in _CACHE_HINT_HEADERS:
        raw = view.joined(header)
        if raw is None:
            continue
        markers.append(header)
        observed[header] = _safe_value(header, raw)
        if header in _STATUS_HINT_HEADERS:
            if _HIT_WORD.search(raw) and not (
                _MISS_WORD.search(raw) and not _HIT_WORD.search(raw)
            ):
                is_hit = True
        if header == "x-cache-hits":
            nums = [int(t) for t in re.findall(r"\d{1,9}", raw)]
            if any(n > 0 for n in nums):
                is_hit = True

    age = _parse_int(view.first("age"))
    served_from_cache = is_hit or (age is not None and age > 0)
    return {
        "markers": markers,
        "observed": observed,
        "is_hit": is_hit,
        "age": age,
        "served_from_cache": served_from_cache,
        "present": bool(markers),
    }


# --------------------------------------------------------------------------- #
# Reflection
# --------------------------------------------------------------------------- #
@dataclass(frozen=True)
class _Reflection:
    header: str
    value: str
    where: str   # "response-header" | "body"


def _find_reflections(
    req: _HeaderView, resp: _HeaderView, body: str
) -> list:
    """Return captured request-header values reflected into the response."""
    resp_blob = resp.values_blob().lower()
    body_low = body.lower()
    out: list = []
    seen: set = set()
    for name in UNKEYED_HEADERS:
        for value in req.all(name):
            needle = value.strip()
            if len(needle) < MIN_REFLECTION_CHARS:
                continue
            low = needle.lower()
            where = None
            if low in resp_blob:
                where = "response-header"
            elif low in body_low:
                where = "body"
            if where is None:
                continue
            key = (name, low, where)
            if key in seen:
                continue
            seen.add(key)
            out.append(_Reflection(header=name, value=needle, where=where))
    return out


# --------------------------------------------------------------------------- #
# Set-Cookie (names only; values redacted)
# --------------------------------------------------------------------------- #
def _cookie_names(view: _HeaderView) -> list:
    names: list = []
    for raw in view.all("set-cookie"):
        first = raw.split(";", 1)[0]
        name = first.split("=", 1)[0].strip()
        if name:
            names.append(clip(name, 60))
    return names


# --------------------------------------------------------------------------- #
# Per-response analysis
# --------------------------------------------------------------------------- #
def _url_of(resp: CapturedResponse) -> str:
    text = bound(resp.url if resp.url is not None else "", MAX_URL_CHARS).strip()
    return clip(text or "(no url)", 200)


def _method_of(resp: CapturedResponse) -> str:
    return clip(str(resp.method or "GET"), 16).upper() or "GET"


def _analyze_one(index: int, resp: CapturedResponse) -> list:
    req_view = _HeaderView(resp.headers)
    resp_view = _HeaderView(resp.response_headers)
    body = bound(resp.body if resp.body is not None else "", MAX_BODY_CHARS)
    url = _url_of(resp)
    method = _method_of(resp)

    cacheable, forbidden, reasons, _directives = _assess_cacheability(resp_view)
    hint = _cache_hint(resp_view)
    looks_cacheable = (cacheable or hint["served_from_cache"]) and not forbidden
    cache_reasons = list(reasons)
    if hint["served_from_cache"] and not forbidden:
        if hint["is_hit"]:
            cache_reasons.append("a shared-cache hit marker is present")
        if hint["age"]:
            cache_reasons.append(f"Age={hint['age']} indicates the response was cached")

    vary = resp_view.joined("vary")
    vary_tokens = _vary_tokens(resp_view)
    reflections = _find_reflections(req_view, resp_view, body)

    signals: list = []

    # 1) Cache hint (context).
    if hint["present"]:
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache_poisoning.cache-hint",
                title="Shared-cache marker present on the captured response",
                severity="info",
                confidence=0.6 if hint["served_from_cache"] else 0.4,
                evidence=clip(
                    "; ".join(f"{h}: {hint['observed'][h]}" for h in hint["markers"]),
                    EVIDENCE_CHARS,
                ),
                location=clip(f"{method} {url}", 200),
                detail={
                    "observed": {
                        "markers": hint["markers"],
                        "values": hint["observed"],
                        "shared_cache_hit": hint["is_hit"],
                        "age_seconds": hint["age"],
                    },
                    "inferred": "a shared cache appears to sit in front of the origin; "
                    "responses here are the context in which the other review angles "
                    "matter. To be confirmed by the reviewer.",
                },
                references=(_REF_POISON, _REF_RFC9211),
            )
        )

    # 2) Unkeyed request-header value reflected + response looks cacheable.
    for ref in reflections:
        if not looks_cacheable:
            continue
        sev = "high" if hint["is_hit"] else "medium"
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache_poisoning.unkeyed-header-reflected",
                title=(
                    f"Cacheable response reflects a likely-unkeyed request header "
                    f"({ref.header})"
                ),
                severity=sev,
                confidence=0.55 if hint["is_hit"] else 0.45,
                evidence=clip(
                    f"{ref.header}: {_safe_value(ref.header, ref.value)} "
                    f"-> reflected in {ref.where}",
                    EVIDENCE_CHARS,
                ),
                location=clip(f"{method} {url} [req-header:{ref.header}]", 200),
                detail={
                    "observed": {
                        "request_header": ref.header,
                        "reflected_in": ref.where,
                        "response_looks_cacheable": True,
                        "cacheability_reasons": cache_reasons,
                        "shared_cache_hit": hint["is_hit"],
                        "vary_covers_header": ref.header in vary_tokens,
                    },
                    "inferred": "if a shared cache stores this response without keying on "
                    f"'{ref.header}', a value supplied in that request header could be "
                    "stored and served to other users. To be confirmed by the reviewer.",
                    "not_established": "whether the fronting cache actually omits this "
                    "header from its key, and whether the stored entry is served to "
                    "others; this signal is a review priority only.",
                    "manual_check": "replay this captured request by hand with a benign "
                    f"marker value in '{ref.header}', then confirm whether the marker is "
                    "both reflected and then served from the shared cache.",
                },
                references=(_REF_POISON, _REF_OWASP, _REF_RFC9111),
            )
        )

    # 3) Reflected request header with no matching Vary.
    for ref in reflections:
        if "*" in vary_tokens:
            continue
        if ref.header in vary_tokens:
            continue
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache_poisoning.vary-missing",
                title=(
                    f"Response reflects request header {ref.header} with no matching Vary"
                ),
                severity="medium" if looks_cacheable else "low",
                confidence=0.5 if looks_cacheable else 0.4,
                evidence=clip(
                    f"{ref.header} reflected in {ref.where}; "
                    f"Vary: {clip(vary, 60) if vary else '(absent)'}",
                    EVIDENCE_CHARS,
                ),
                location=clip(f"{method} {url} [vary:{ref.header}]", 200),
                detail={
                    "observed": {
                        "reflected_header": ref.header,
                        "reflected_in": ref.where,
                        "vary_present": vary is not None,
                        "vary_tokens": sorted(vary_tokens),
                        "response_looks_cacheable": looks_cacheable,
                    },
                    "inferred": "a shared cache that does not list this header in Vary keys "
                    f"only on the URL, so a reflected '{ref.header}' value would not change "
                    "the cache key. To be confirmed by the reviewer.",
                },
                references=(_REF_VARY, _REF_RFC9111),
            )
        )

    # 4) Cacheable response that also sets a cookie.
    if looks_cacheable:
        cookie_names = _cookie_names(resp_view)
        if cookie_names:
            signals.append(
                Signal(
                    analyzer=ANALYZER,
                    kind="cache_poisoning.cacheable-with-set-cookie",
                    title="Response looks cacheable by a shared cache and also sets a cookie",
                    severity="medium",
                    confidence=0.5,
                    evidence=clip(
                        "Set-Cookie: " + ", ".join(f"{n}=[redacted]" for n in cookie_names),
                        EVIDENCE_CHARS,
                    ),
                    location=clip(f"{method} {url} [set-cookie]", 200),
                    detail={
                        "observed": {
                            "cookie_names": cookie_names,
                            "response_looks_cacheable": True,
                            "cacheability_reasons": cache_reasons,
                            "shared_cache_hit": hint["is_hit"],
                        },
                        "inferred": "a cookie set on a response a shared cache may store could "
                        "be reused across users if the entry is served under a shared key. "
                        "To be confirmed by the reviewer.",
                        "manual_check": "confirm whether the cookie is per-user and whether a "
                        "shared cache stores and replays this response.",
                    },
                    references=(_REF_SETCOOKIE, _REF_RFC9111, _REF_POISON),
                )
            )

    return signals


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def _coerce_one(obj: Any) -> Optional[CapturedResponse]:
    if isinstance(obj, CapturedResponse):
        return obj
    if isinstance(obj, Mapping):
        return CapturedResponse(
            url=obj.get("url"),
            method=obj.get("method", "GET"),
            headers=obj.get("headers"),
            response_headers=obj.get("response_headers") or obj.get("resp_headers"),
            body=obj.get("body") if obj.get("body") is not None else obj.get("response_body"),
        )
    return None


def analyze_cache_poisoning(
    responses: "CapturedResponse | Iterable[CapturedResponse] | Mapping | None",
) -> list:
    """Map the web-cache-poisoning review surface of captured response pairs.

    Accepts one :class:`CapturedResponse` (or a coercible mapping) or an iterable
    of them. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`. Sends nothing, crafts nothing; evidence is the researcher's
    own captured value, clipped and redacted. Never raises on hostile content:
    uncoercible items are counted and reported with
    ``cache_poisoning.input-ignored``.
    """
    if responses is None:
        return []

    if isinstance(responses, CapturedResponse):
        items: Iterable = [responses]
    elif isinstance(responses, Mapping):
        items = [responses]
    elif isinstance(responses, (str, bytes, bytearray)):
        # A bare string/bytes is not a request/response pair.
        return sort_signals([_ignored_signal(1)])
    else:
        try:
            items = list(responses)
        except TypeError:
            return sort_signals([_ignored_signal(1)])

    signals: list = []
    dropped = 0
    ignored = 0
    capped = False

    for index, raw in enumerate(items):
        if index >= MAX_RESPONSES:
            dropped += 1
            continue
        resp = _coerce_one(raw)
        if resp is None:
            ignored += 1
            continue
        try:
            produced = _analyze_one(index, resp)
        except Exception:  # defensive: never raise on hostile content
            ignored += 1
            continue
        for sig in produced:
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)
        if capped:
            break

    if dropped or capped:
        parts = []
        if dropped:
            parts.append(f"{dropped} response(s) beyond the first {MAX_RESPONSES} were ignored")
        if capped:
            parts.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache_poisoning.input-truncated",
                title="Cache-poisoning surface map is incomplete: a cap was reached",
                severity="info",
                confidence=1.0,
                evidence=clip("; ".join(parts), EVIDENCE_CHARS),
                location="input",
                detail={"dropped_responses": dropped, "signal_cap_reached": capped},
            )
        )
    if ignored:
        signals.append(_ignored_signal(ignored))

    return sort_signals(signals)


def _ignored_signal(count: int) -> Signal:
    return Signal(
        analyzer=ANALYZER,
        kind="cache_poisoning.input-ignored",
        title="Some input could not be read as a captured response",
        severity="info",
        confidence=1.0,
        evidence=clip(f"{count} item(s) were not a CapturedResponse or coercible mapping", EVIDENCE_CHARS),
        location="input",
        detail={"ignored_items": count},
    )
