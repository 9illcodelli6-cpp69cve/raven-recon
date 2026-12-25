"""Passive web-cache-*deception* review surface over captured request/response pairs.

The golden rule of this workbench holds here without exception: **signals are
review priorities, never verdicts.** Nothing in this module decides that a cache
can be tricked into storing private content; it only points a human reviewer at
the captured request/response pairs most worth replaying by hand. A fact the
captured data does not establish is left "to be confirmed".

This analyzer is a sibling to two others and deliberately does not overlap them:

* :mod:`raven.analyzers.cache_analysis` reviews *caching correctness* (RFC 9111
  storability, freshness, Vary hygiene).
* :mod:`raven.analyzers.cache_poisoning` maps the *unkeyed-header reflection*
  surface (a request header a shared cache leaves out of its key, reflected back).

This module maps the *web cache deception* surface: an **authenticated** request
(one the researcher sent carrying a ``Cookie`` or ``Authorization`` header) whose
response is **personalized** yet looks **cacheable by a shared cache** — the shape
an attacker leans on when a static-looking path (``/account/x.css``, ``/me;.css``,
``/profile/..%2fstyle.js``) makes a shared cache store a per-user page under a
URL other users can fetch. The analyzer reads only what the researcher already
captured:

* ``cache_deception.static-looking-authed-path`` — the captured URL path ends in a
  static-looking extension or segment (``.css``/``.js``/``.jpg``/``.ico``,
  ``/static/`` …) or carries a path-confusion suffix (a matrix ``;``, an encoded
  ``%2e``/``%2f``/``%00``/newline, a double slash, a ``..``), *and* the request
  carried a session credential, *and* the response looks cacheable or was served
  from a shared cache — the classic cache-deception setup.
* ``cache_deception.cacheable-authed-response`` — a response to an authenticated
  request looks cacheable by a shared cache (``Cache-Control: public``/``max-age``,
  ``Expires``, or a live cache ``HIT``) — a review priority on its own.
* ``cache_deception.cache-hint`` (info) — a shared-cache marker (``Age``,
  ``X-Cache: HIT``, a CDN status header) is present; context for the above.

It sends nothing, fetches nothing and crafts nothing. Every string shown in
``evidence`` is the researcher's OWN captured value, clipped and redacted — never
a path or payload the module invented. Credential headers (``Cookie``,
``Authorization`` …) are reported by *presence only*; their values are redacted
and never echoed.

Limits
------
* "Authenticated" means the captured *request* carried ``Cookie`` or
  ``Authorization`` (or ``Proxy-Authorization``); it is the request's own content,
  not proof the response is user-specific.
* "Cacheable" is a heuristic read of ``Cache-Control``/``Expires`` plus live cache
  hints (``Age``, CDN ``HIT`` markers); it is the response's own claim, not proof a
  given shared cache stores it.
* The module cannot see whether the body is truly personalized; it infers
  "personalized" from the authenticated request and says so in ``detail``.
* Input is bounded (responses, headers, header bytes, body bytes, URL chars,
  signals); anything past a cap is dropped and recorded with
  ``cache_deception.input-truncated`` (or ``cache_deception.input-ignored`` for an
  item that cannot be read as a captured pair).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Tuple
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "STATIC_EXTENSIONS",
    "STATIC_SEGMENTS",
    "AUTH_HEADERS",
    "MAX_RESPONSES",
    "MAX_HEADERS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_BODY_CHARS",
    "MAX_URL_CHARS",
    "MAX_SIGNALS",
    "analyze_cache_deception",
]

ANALYZER = "cache_deception"

KINDS = (
    "cache_deception.static-looking-authed-path",
    "cache_deception.cacheable-authed-response",
    "cache_deception.cache-hint",
    "cache_deception.input-truncated",
    "cache_deception.input-ignored",
)

# ------------------------------------------------------------------ input caps
MAX_RESPONSES = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_BODY_CHARS = 1_000_000
MAX_URL_CHARS = 16_384
MAX_SIGNALS = 500
EVIDENCE_CHARS = 140
MAX_PATH_SEGMENTS = 60

# delta-seconds overflow clamp per RFC 9111 1.2.2.
_DELTA_MAX = 2 ** 31

# Request headers that mark the captured request as authenticated. Reported by
# presence only; values are redacted and never echoed.
AUTH_HEADERS = ("cookie", "authorization", "proxy-authorization")

# Extensions a shared cache commonly treats as cacheable static assets. A
# per-user page served under one of these paths is the deception hazard.
STATIC_EXTENSIONS = frozenset({
    "css", "js", "mjs", "cjs", "map",
    "jpg", "jpeg", "png", "gif", "ico", "svg", "webp", "bmp", "tif", "tiff",
    "avif", "apng",
    "woff", "woff2", "ttf", "eot", "otf",
    "mp3", "mp4", "webm", "ogg", "wav", "avi", "mov", "m4a",
    "swf", "class", "pdf", "txt",
})

# Path segments that commonly front a cacheable static-asset tree.
STATIC_SEGMENTS = frozenset({
    "static", "assets", "asset", "public", "resources", "resource", "cdn",
    "cdn-cgi", "dist", "build", "img", "images", "image", "css", "js",
    "fonts", "font", "media", "content", "download", "downloads",
})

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

# Path-confusion markers, read from the researcher's captured *raw* path. The
# module only recognises these shapes; it never constructs them.
_CONFUSION_PATTERNS = (
    (";", "matrix parameter (';')"),
    ("%2e", "encoded dot ('%2e')"),
    ("%2f", "encoded slash ('%2f')"),
    ("%5c", "encoded backslash ('%5c')"),
    ("%00", "encoded null ('%00')"),
    ("%0a", "encoded newline ('%0a')"),
    ("%0d", "encoded carriage return ('%0d')"),
    ("%09", "encoded tab ('%09')"),
    ("\\", "literal backslash"),
)

_EXT_RE = re.compile(r"\.([A-Za-z0-9]{1,8})$")

# References.
_REF_WCD_OWASP = "https://owasp.org/www-community/attacks/Web_Cache_Deception"
_REF_WCD_PS = "https://portswigger.net/web-security/web-cache-deception"
_REF_RFC9111 = "https://www.rfc-editor.org/rfc/rfc9111"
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
    or bytes. ``status`` is the captured response status code. Nothing here is
    sent anywhere.
    """

    url: Optional[str] = None
    method: str = "GET"
    headers: Any = None             # request headers sent
    response_headers: Any = None    # response headers received
    body: Any = None                # response body received
    status: Any = None              # response status code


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


def _vary_tokens(view: _HeaderView) -> set:
    vary = (view.joined("vary") or "").lower()
    return {t.strip() for t in vary.split(",") if t.strip()}


def _assess_cacheability(view: _HeaderView) -> Tuple[bool, bool, list]:
    """Return ``(cacheable, forbidden, reasons)`` from the response headers alone."""
    directives = _parse_cc(view.joined("cache-control"))
    reasons: list = []

    if "no-store" in directives:
        return False, True, ["Cache-Control: no-store forbids storage"]
    if "private" in directives:
        return False, True, ["Cache-Control: private forbids shared storage"]
    if "*" in _vary_tokens(view):
        return False, True, ["Vary: * forbids shared storage"]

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
    return cacheable, False, reasons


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
# Authentication (presence only; values redacted)
# --------------------------------------------------------------------------- #
def _auth_headers_present(view: _HeaderView) -> list:
    return [name for name in AUTH_HEADERS if view.has(name)]


# --------------------------------------------------------------------------- #
# Static-looking / path-confusion analysis of the captured path
# --------------------------------------------------------------------------- #
def _path_of(url: str) -> str:
    raw = bound(url if url is not None else "", MAX_URL_CHARS).strip()
    if not raw:
        return "/"
    try:
        path = urlsplit(raw).path or "/"
    except ValueError:  # pragma: no cover - urlsplit rarely raises
        path = raw.split("?", 1)[0].split("#", 1)[0] or "/"
    return path or "/"


def _last_segment(path: str) -> str:
    segments = [s for s in path.split("/") if s]
    return segments[-1] if segments else ""


def _analyze_path(path: str) -> dict:
    """Describe the static-looking / path-confusion shape of the captured path."""
    low = path.lower()
    segments = [s for s in path.split("/") if s][:MAX_PATH_SEGMENTS]
    last = _last_segment(path)

    ext = ""
    match = _EXT_RE.search(last)
    if match and match.group(1).lower() in STATIC_EXTENSIONS:
        ext = match.group(1).lower()

    static_seg = ""
    for seg in segments:
        head = seg.split(";", 1)[0].lower()
        if head in STATIC_SEGMENTS:
            static_seg = head
            break

    confusion: list = []
    for needle, label in _CONFUSION_PATTERNS:
        if needle in low:
            confusion.append(label)
    # A double slash *inside* the path (not the scheme separator) is a confusion
    # marker too; the leading "/" of a path never doubles here.
    if "//" in path.strip("/"):
        confusion.append("double slash ('//')")

    static_looking = bool(ext or static_seg or confusion)
    return {
        "static_looking": static_looking,
        "static_extension": ext,
        "static_segment": static_seg,
        "confusion": confusion,
        "last_segment": clip(last, 80),
    }


# --------------------------------------------------------------------------- #
# Per-response analysis
# --------------------------------------------------------------------------- #
def _url_of(resp: CapturedResponse) -> str:
    text = bound(resp.url if resp.url is not None else "", MAX_URL_CHARS).strip()
    return clip(text or "(no url)", 200)


def _method_of(resp: CapturedResponse) -> str:
    return clip(str(resp.method or "GET"), 16).upper() or "GET"


def _status_of(resp: CapturedResponse) -> Optional[int]:
    try:
        return int(resp.status)
    except (TypeError, ValueError):
        return None


def _analyze_one(resp: CapturedResponse) -> list:
    req_view = _HeaderView(resp.headers)
    resp_view = _HeaderView(resp.response_headers)
    # Body is bounded for safety though this review reads only path + headers.
    bound(resp.body if resp.body is not None else "", MAX_BODY_CHARS)
    url = _url_of(resp)
    method = _method_of(resp)
    status = _status_of(resp)
    path = _path_of(resp.url)

    auth_present = _auth_headers_present(req_view)
    authed = bool(auth_present)

    cacheable, forbidden, reasons = _assess_cacheability(resp_view)
    hint = _cache_hint(resp_view)
    looks_cacheable = (cacheable or hint["served_from_cache"]) and not forbidden

    cache_reasons = list(reasons)
    if hint["served_from_cache"] and not forbidden:
        if hint["is_hit"]:
            cache_reasons.append("a shared-cache hit marker is present")
        if hint["age"]:
            cache_reasons.append(f"Age={hint['age']} indicates the response was cached")
    if forbidden:
        cache_reasons = list(reasons)

    cc_value = resp_view.joined("cache-control")
    pathinfo = _analyze_path(path)

    signals: list = []

    # 1) Classic cache-deception setup: authed + static-looking path, and the
    #    response is not explicitly barred from shared caching (private/no-store/
    #    Vary:* is the correct, safe behaviour for a personalized page).
    if authed and pathinfo["static_looking"] and not forbidden:
        if hint["served_from_cache"]:
            sev, conf = "high", 0.6
        elif cacheable:
            sev, conf = "medium", 0.5
        else:
            sev, conf = "low", 0.4
        why = []
        if pathinfo["static_extension"]:
            why.append(f"path ends in a static-looking .{pathinfo['static_extension']} extension")
        if pathinfo["static_segment"]:
            why.append(f"path contains a static-asset segment '/{pathinfo['static_segment']}/'")
        if pathinfo["confusion"]:
            why.append("path carries a path-confusion suffix (" + ", ".join(pathinfo["confusion"]) + ")")
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache_deception.static-looking-authed-path",
                title=(
                    "Authenticated request to a static-looking path whose response "
                    "may be shared-cacheable"
                ),
                severity=sev,
                confidence=conf,
                evidence=clip(
                    f"path={clip(path, 80)}; auth={'+'.join(auth_present)}; "
                    f"Cache-Control: {clip(cc_value, 40) if cc_value else '(absent)'}",
                    EVIDENCE_CHARS,
                ),
                location=clip(f"{method} {url} [path]", 200),
                detail={
                    "observed": {
                        "path": clip(path, 160),
                        "request_authenticated_via": auth_present,
                        "static_extension": pathinfo["static_extension"] or None,
                        "static_segment": pathinfo["static_segment"] or None,
                        "path_confusion": pathinfo["confusion"],
                        "response_looks_cacheable": looks_cacheable,
                        "cacheability_reasons": cache_reasons,
                        "shared_cache_hit": hint["is_hit"],
                        "status": status,
                        "why_static_looking": why,
                    },
                    "inferred": "a shared cache that keys only on the URL could store this "
                    "authenticated, personalized response under a static-looking path and "
                    "serve it to other users (web cache deception). To be confirmed by the "
                    "reviewer.",
                    "not_established": "whether the fronting cache actually stores this path, "
                    "and whether the stored entry is served to other users; this signal is a "
                    "review priority only.",
                    "manual_check": "replay this captured request by hand, then fetch the same "
                    "path unauthenticated and check whether a shared cache returns the "
                    "personalized response.",
                },
                references=(_REF_WCD_OWASP, _REF_WCD_PS, _REF_RFC9111),
            )
        )

    # 2) Authenticated request with a shared-cacheable response (review priority).
    if authed and looks_cacheable:
        sev = "high" if hint["is_hit"] else "medium"
        conf = 0.55 if hint["is_hit"] else 0.45
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache_deception.cacheable-authed-response",
                title="Response to an authenticated request looks cacheable by a shared cache",
                severity=sev,
                confidence=conf,
                evidence=clip(
                    f"auth={'+'.join(auth_present)}; "
                    f"Cache-Control: {clip(cc_value, 40) if cc_value else '(absent)'}; "
                    + (
                        "cache markers: " + ", ".join(hint["markers"])
                        if hint["markers"]
                        else "no live cache marker"
                    ),
                    EVIDENCE_CHARS,
                ),
                location=clip(f"{method} {url} [cacheable-authed]", 200),
                detail={
                    "observed": {
                        "request_authenticated_via": auth_present,
                        "response_looks_cacheable": True,
                        "cacheability_reasons": cache_reasons,
                        "shared_cache_hit": hint["is_hit"],
                        "age_seconds": hint["age"],
                        "status": status,
                    },
                    "inferred": "a personalized response that a shared cache may store is the "
                    "precondition for web cache deception; a static-looking path variant could "
                    "then cause it to be cached under a key other users reach. To be confirmed "
                    "by the reviewer.",
                    "not_established": "whether the response body is genuinely user-specific, "
                    "and whether a shared cache stores and replays it; this signal is a review "
                    "priority only.",
                    "manual_check": "confirm by hand whether the body is per-user and whether a "
                    "shared cache stores this response.",
                },
                references=(_REF_WCD_OWASP, _REF_WCD_PS, _REF_RFC9111),
            )
        )

    # 3) Shared-cache marker present (context).
    if hint["present"]:
        signals.append(
            Signal(
                analyzer=ANALYZER,
                kind="cache_deception.cache-hint",
                title="Shared-cache marker present on the captured response",
                severity="info",
                confidence=0.6 if hint["served_from_cache"] else 0.4,
                evidence=clip(
                    "; ".join(f"{h}: {hint['observed'][h]}" for h in hint["markers"]),
                    EVIDENCE_CHARS,
                ),
                location=clip(f"{method} {url} [cache-hint]", 200),
                detail={
                    "observed": {
                        "markers": hint["markers"],
                        "values": hint["observed"],
                        "shared_cache_hit": hint["is_hit"],
                        "age_seconds": hint["age"],
                        "request_authenticated_via": auth_present,
                    },
                    "inferred": "a shared cache appears to sit in front of the origin; this is "
                    "the context in which the deception angles above matter. To be confirmed "
                    "by the reviewer.",
                },
                references=(_REF_WCD_PS, _REF_RFC9211),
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
            status=obj.get("status") if obj.get("status") is not None else obj.get("response_status"),
        )
    return None


def analyze_cache_deception(
    responses: "CapturedResponse | Iterable[CapturedResponse] | Mapping | None",
) -> list:
    """Map the web-cache-deception review surface of captured response pairs.

    Accepts one :class:`CapturedResponse` (or a coercible mapping) or an iterable
    of them. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`. Sends nothing, crafts nothing; evidence is the researcher's
    own captured value, clipped and redacted. Never raises on hostile content:
    uncoercible items are counted and reported with
    ``cache_deception.input-ignored``.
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
            produced = _analyze_one(resp)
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
                kind="cache_deception.input-truncated",
                title="Cache-deception surface map is incomplete: a cap was reached",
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
        kind="cache_deception.input-ignored",
        title="Some input could not be read as a captured response",
        severity="info",
        confidence=1.0,
        evidence=clip(f"{count} item(s) were not a CapturedResponse or coercible mapping", EVIDENCE_CHARS),
        location="input",
        detail={"ignored_items": count},
    )
