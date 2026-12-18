"""Passive TOCTOU / race-condition review map from captured requests.

A reviewer looking for time-of-check-to-time-of-use and concurrent-submission
flaws (double-spend of a coupon, two withdrawals from one balance, replayed
votes) first wants one answer from the traffic they already captured: *which
endpoints change state and carry nothing that would stop the same operation
being submitted twice at once?* This module answers that from a set of
captured requests. It is offline and pure: it sends nothing, builds no
request, opens no connection and proposes no concurrent-submission tooling.

``analyze_races(captures)`` takes one :class:`CapturedRequest` or an iterable
of them (method, path or URL, headers, an optional body summary) and returns a
list of :class:`~raven.analyzers.base.Signal`. Requests are grouped per
endpoint (method + path template, with numeric / UUID / hex / token-shaped
segments collapsed to ``{id}``). For each state-changing cluster worth a
hand-run parallel-submission review it emits one signal describing, as review
priorities:

* repeated state-changing requests to the same endpoint (the same operation
  was captured more than once);
* the absence of an idempotency key or nonce on a state-changing request;
* single-use-looking operations (coupon, redeem, withdraw, transfer, vote,
  claim and the like) whose effect could be replayed;
* the absence of a server-side sequencing hint (``If-Match`` / ``If-Unmodified-
  Since`` or a version / sequence field that would make an optimistic-
  concurrency check possible).

**Signals are review priorities, never verdicts.** Each signal is a place to
look, never a statement that a race exists or is exploitable; a human confirms
the behaviour (for example by replaying the request by hand, in parallel, from
their own authorised test account) before it becomes a finding. ``detail``
separates ``observed`` facts from ``inferred`` reasoning and lists what is
``not_established``.

Limits
------
* Grouping is by method and path template; query string and host are dropped
  and never echoed. Requests about different objects of one resource merge.
* A guard is recognised only by the presence of a well-known header or field
  *name*; whether the server actually enforces it is never observed and is left
  to manual review. A CSRF token is noted but not treated as a replay guard,
  because it is normally reused across a user's requests.
* "State-changing" is inferred from the HTTP method alone (anything other than
  GET / HEAD / OPTIONS / TRACE). A safe method that changes state server-side
  is only flagged when its path ends in an action verb.
* Nothing is decided from request values; only names (headers, path segments,
  field names) are read. Values are never placed in evidence, and credential-
  looking header values are redacted.
* Work is bounded: at most ``MAX_CAPTURES`` requests, ``MAX_HEADERS`` headers
  each, ``MAX_BODY_CHARS`` body characters, ``MAX_SEGMENTS`` path segments and
  ``MAX_FIELDS`` field names per request. What was cut is reported.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import parse_qsl, urlsplit

from raven.analyzers.base import Signal, bound, clip, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "MAX_BODY_CHARS",
    "MAX_CAPTURES",
    "MAX_FIELDS",
    "MAX_HEADERS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_SEGMENTS",
    "MAX_SIGNALS",
    "SAFE_METHODS",
    "SINGLE_USE_OPERATIONS",
    "analyze_races",
    "endpoint_template",
]

ANALYZER = "race_conditions"

MAX_CAPTURES = 5000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 4096
MAX_PATH_CHARS = 8192
MAX_BODY_CHARS = 200_000
MAX_SEGMENTS = 40
MAX_FIELDS = 500
MAX_SIGNALS = 500
_MAX_PAIRS = 500
_MAX_JSON_NODES = 5000
_MAX_JSON_DEPTH = 32
_MAX_LISTED = 8
_SHOW_CHARS = 120

# Methods that are safe by convention: they are not expected to change state.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE"})

_REFERENCES = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/11-Client-side_Testing/",
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Transaction_Authorization_Cheat_Sheet.html",
    "https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-idempotency-key-header",
)

# ---------------------------------------------------------------- guard names

# Header names that, when present, indicate a client-supplied idempotency guard.
_IDEMPOTENCY_HEADERS = frozenset({
    "idempotency-key", "idempotency-token", "x-idempotency-key", "x-idempotency-token",
    "x-idempotency", "x-request-idempotency-key",
})
# Weaker: a per-request id that is usually for tracing, not uniqueness enforcement.
_REQUEST_ID_HEADERS = frozenset({
    "x-request-id", "x-correlation-id", "x-trace-id", "request-id", "x-amzn-requestid",
})
# Request headers that let the server reject a stale write (optimistic concurrency).
_SEQUENCING_HEADERS = frozenset({"if-match", "if-unmodified-since", "if-none-match"})
# CSRF-token header names: noted, but not a replay guard.
_CSRF_HEADERS = frozenset({"x-csrf-token", "x-xsrf-token", "csrf-token", "x-csrftoken"})

# Field / parameter names that act as an idempotency or nonce guard.
_IDEMPOTENCY_FIELDS = frozenset({
    "idempotency_key", "idempotencykey", "idempotency", "idempotency_token",
    "nonce", "request_nonce", "client_nonce", "one_time_token", "onetimetoken",
    "dedupe_key", "deduplication_key", "request_id", "requestid", "client_token",
    "clienttoken", "unique_key", "uniquekey",
})
# Field names that give the server a sequencing / version check.
_SEQUENCING_FIELDS = frozenset({
    "version", "_version", "rev", "revision", "seq", "sequence", "seq_no", "seqno",
    "etag", "expected_version", "expectedversion", "if_match", "last_modified",
    "updated_at_version", "row_version", "rowversion", "lock_version", "lockversion",
    "concurrency_token", "concurrencystamp", "concurrency_stamp",
})
_CSRF_FIELDS = frozenset({
    "csrf", "csrf_token", "csrftoken", "_csrf", "xsrf", "xsrf_token", "authenticity_token",
    "_token", "anti_forgery_token", "antiforgerytoken",
})

# -------------------------------------------------- single-use operation names

# Keyword -> neutral operation category. Matched against path segments and field
# names only (never values). The category names the kind of operation a reviewer
# would want to replay by hand; it is not a claim that the operation is unsafe.
SINGLE_USE_OPERATIONS = {
    "coupon": "coupon", "coupons": "coupon", "couponcode": "coupon", "coupon_code": "coupon",
    "redeem": "redeem", "redemption": "redeem", "redemptions": "redeem",
    "voucher": "voucher", "vouchers": "voucher",
    "promo": "promo", "promocode": "promo", "promo_code": "promo", "promotion": "promo",
    "giftcard": "gift-card", "gift_card": "gift-card", "giftcards": "gift-card",
    "withdraw": "withdraw", "withdrawal": "withdraw", "withdrawals": "withdraw",
    "cashout": "withdraw", "cash_out": "withdraw",
    "payout": "payout", "payouts": "payout",
    "transfer": "transfer", "transfers": "transfer", "remittance": "transfer",
    "vote": "vote", "votes": "vote", "upvote": "vote", "downvote": "vote",
    "claim": "claim", "claims": "claim",
    "refund": "refund", "refunds": "refund", "chargeback": "refund",
    "reward": "reward", "rewards": "reward", "referral": "referral", "referrals": "referral",
    "bonus": "bonus", "points": "points",
    "topup": "top-up", "top_up": "top-up", "deposit": "deposit", "deposits": "deposit",
    "mint": "mint", "stake": "stake", "unstake": "unstake", "bid": "bid", "bids": "bid",
    "checkout": "checkout", "purchase": "purchase", "purchases": "purchase",
    "subscribe": "subscribe", "enroll": "enroll", "enrollment": "enroll",
    "activate": "activate", "activation": "activate",
}
# A trailing path verb strong enough to flag even on a nominally safe method.
_ACTION_VERBS = frozenset({
    "redeem", "redemption", "withdraw", "withdrawal", "cashout", "transfer", "claim",
    "vote", "upvote", "downvote", "apply", "payout", "refund", "topup", "checkout",
    "confirm", "activate", "cancel", "approve", "finalize", "finalise", "mint",
    "stake", "unstake", "purchase", "subscribe", "enroll",
})

_WORD_SPLIT = re.compile(r"[^a-z0-9]+")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")


def _canon(name: str) -> str:
    """Lower-case name with every non-alphanumeric character removed."""
    return _NON_ALNUM.sub("", name.lower())


# Canonical (punctuation-free) forms, so idempotency-key / idempotency_key match alike.
_IDEMPOTENCY_FIELDS_C = frozenset(_canon(x) for x in _IDEMPOTENCY_FIELDS)
_SEQUENCING_FIELDS_C = frozenset(_canon(x) for x in _SEQUENCING_FIELDS)
_CSRF_FIELDS_C = frozenset(_canon(x) for x in _CSRF_FIELDS)
_NUMERIC = re.compile(r"\A[0-9]{1,40}\Z")
_UUID = re.compile(
    r"\A[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z")
_HEX = re.compile(r"\A[0-9a-fA-F]{8,64}\Z")
_LONG_TOKEN = re.compile(r"\A[A-Za-z0-9_\-+=.~]{20,512}\Z")

_NOT_ESTABLISHED = (
    "Whether a race or replay is possible is not established; this signal is a review "
    "priority only."
)
_NO_ENFORCEMENT = (
    "Whether the server enforces the guard (rejects a duplicate key or a stale version) "
    "was not observed; only the name is present in the capture."
)
_REVIEW_HINT = (
    "Replay this request by hand in parallel from your own authorised test account "
    "(for example two concurrent submissions) and compare the outcomes. This analyzer "
    "sends nothing and submits nothing."
)


# --------------------------------------------------------------- public input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request, reduced to what a race review needs.

    ``path`` may be a path (``/wallet/withdraw``) or a full URL; the host and
    query string are dropped for grouping. ``headers`` may be a mapping (a value
    may be a string or a list of strings) or an iterable of ``(name, value)``
    pairs. ``body`` may be a string, bytes, or already-parsed JSON (a mapping or
    list) — only its field *names* are read. ``count`` lets one entry stand for
    several identical captures.
    """

    method: str
    path: str
    headers: Any = None
    body: Any = None
    content_type: str | None = None
    count: int = 1

    def to_dict(self) -> dict:
        """Serialisable view: path template only, header values redacted, no body values."""
        digest = _digest(0, self)
        return {
            "method": digest.method,
            "endpoint": digest.template,
            "count": digest.count,
            "idempotency_guard": digest.has_idempotency,
            "sequencing_guard": digest.has_sequencing,
            "single_use_operations": sorted(digest.operations),
        }


# ------------------------------------------------------- hostile-input helpers

def _method(value: Any) -> str:
    text = clip(bound(value, 32), 16).strip().upper() if value is not None else ""
    return text or "GET"


def _count(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        return 1
    return value if 1 <= value <= MAX_CAPTURES else (MAX_CAPTURES if value > MAX_CAPTURES else 1)


def _normalise_headers(raw: Any) -> dict[str, tuple[str, ...]]:
    """Lower-cased header names mapped to bounded values, in arrival order."""
    if raw is None:
        return {}
    if isinstance(raw, Mapping):
        pairs: Iterable[Any] = raw.items()
    elif isinstance(raw, (str, bytes, bytearray)):
        raise TypeError("headers must be a mapping or an iterable of (name, value) pairs")
    else:
        try:
            pairs = iter(raw)
        except TypeError:
            raise TypeError(
                "headers must be a mapping or an iterable of (name, value) pairs"
            ) from None
    out: dict[str, list[str]] = {}
    seen = 0
    for scanned, pair in enumerate(pairs):
        if seen >= MAX_HEADERS or scanned >= MAX_HEADERS * 4:
            break
        if isinstance(pair, (str, bytes, bytearray)):
            continue
        try:
            name, value = pair
        except (TypeError, ValueError):
            continue
        key = bound(name, MAX_HEADER_NAME_CHARS).strip().lower()
        if not key:
            continue
        values = value if isinstance(value, (list, tuple)) else (value,)
        for item in values:
            if seen >= MAX_HEADERS:
                break
            seen += 1
            if item is None:
                continue
            out.setdefault(key, []).append(bound(item, MAX_HEADER_VALUE_CHARS).strip())
    return {name: tuple(values) for name, values in out.items()}


def _words(name: str) -> set[str]:
    """Lower-case word tokens of a name, plus the whole lower-case name."""
    low = name.lower()
    tokens = {part for part in _WORD_SPLIT.split(low) if part}
    tokens.add(low)
    joined = low.replace("-", "").replace("_", "")
    if joined:
        tokens.add(joined)
    return tokens


def _is_id_segment(segment: str) -> bool:
    return bool(
        _NUMERIC.match(segment) or _UUID.match(segment) or _HEX.match(segment)
        or _LONG_TOKEN.match(segment)
    )


def _split_path(path: Any) -> tuple[list[str], str]:
    """Return (path segments, query string) from a path or URL. Bounded."""
    text = bound(path, MAX_PATH_CHARS + 1).strip() if path is not None else ""
    if not text or len(text) > MAX_PATH_CHARS:
        return [], ""
    try:
        parts = urlsplit(text)
    except ValueError:
        return [], ""
    raw_path = parts.path if (parts.scheme or parts.netloc) else text.split("?", 1)[0].split("#", 1)[0]
    query = parts.query
    segments = [seg for seg in raw_path.split("/", MAX_SEGMENTS + 1) if seg]
    return segments[:MAX_SEGMENTS], query


def endpoint_template(path: Any, method: Any = None) -> str:
    """Path template with id-shaped segments collapsed to ``{id}``; host and query dropped.

    With ``method`` the result is ``METHOD /a/{id}/b``; without it, just the path.
    Never raises: an unusable path yields ``(no path)``.
    """
    segments, _ = _split_path(path)
    templated = "/" + "/".join("{id}" if _is_id_segment(seg) else clip(seg, 60) for seg in segments)
    templated = clip(templated, 300) if segments else "(no path)"
    if method is None:
        return templated
    return f"{_method(method)} {templated}"


def _flatten_field_names(doc: Any, out: set[str]) -> bool:
    """Collect up to MAX_FIELDS lower-case field names from parsed JSON. Bounded."""
    stack: list[tuple[Any, int]] = [(doc, 0)]
    visited = 0
    truncated = False
    while stack:
        node, depth = stack.pop()
        visited += 1
        if visited > _MAX_JSON_NODES or len(out) >= MAX_FIELDS:
            truncated = True
            break
        if isinstance(node, Mapping):
            if depth >= _MAX_JSON_DEPTH:
                truncated = True
                continue
            for key in list(node)[:_MAX_JSON_NODES]:
                if isinstance(key, str):
                    out.add(key[:128].lower())
                stack.append((node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= _MAX_JSON_DEPTH:
                truncated = True
                continue
            for item in list(node)[:_MAX_JSON_NODES]:
                stack.append((item, depth + 1))
    return truncated


def _field_names(body: Any, query: str, content_type: str) -> tuple[set[str], bool]:
    """Lower-case field names from the query string and the body summary. Bounded."""
    names: set[str] = set()
    truncated = False
    for key, _ in parse_qsl(query[: _MAX_PAIRS * 256], keep_blank_values=True)[:_MAX_PAIRS]:
        names.add(key[:128].lower())
    if body is None:
        return names, truncated
    if isinstance(body, (Mapping, list, tuple)):
        truncated = _flatten_field_names(body, names)
        return names, truncated
    text = bound(body, MAX_BODY_CHARS)
    stripped = text.strip()
    if not stripped:
        return names, truncated
    ctype = content_type.lower()
    looks_json = stripped[0] in "{["
    if "json" in ctype or looks_json:
        try:
            truncated = _flatten_field_names(json.loads(stripped), names)
            return names, truncated
        except (ValueError, RecursionError):
            pass
    if "x-www-form-urlencoded" in ctype or ("=" in stripped and "\n" not in stripped
                                            and "<" not in stripped[:200]):
        for key, _ in parse_qsl(stripped[: _MAX_PAIRS * 256], keep_blank_values=True)[:_MAX_PAIRS]:
            names.add(key[:128].lower())
    return names, truncated


def _operations(segments: list[str], field_names: set[str]) -> dict[str, str]:
    """Single-use operation categories matched in path segments and field names."""
    found: dict[str, str] = {}
    for segment in segments:
        for token in _words(segment):
            category = SINGLE_USE_OPERATIONS.get(token)
            if category:
                found.setdefault(token, category)
    for name in field_names:
        for token in _words(name):
            category = SINGLE_USE_OPERATIONS.get(token)
            if category:
                found.setdefault(token, category)
    return found


# --------------------------------------------------------- one request digest

@dataclass(frozen=True)
class _Digest:
    index: int
    method: str
    template: str
    count: int
    segments: tuple
    has_idempotency: bool
    has_request_id: bool
    has_sequencing: bool
    has_csrf: bool
    operations: dict
    trailing_action: str
    truncated: bool


def _digest(index: int, req: CapturedRequest) -> _Digest:
    method = _method(req.method)
    segments, query = _split_path(req.path)
    headers = _normalise_headers(req.headers)
    ctype = req.content_type
    if ctype is None:
        ct_values = headers.get("content-type", ())
        ctype = ct_values[0] if ct_values else ""
    field_names, body_cut = _field_names(req.body, query, bound(ctype or "", 256))

    header_keys = set(headers)
    field_canon = {_canon(n) for n in field_names}
    has_idempotency = bool(header_keys & _IDEMPOTENCY_HEADERS) or bool(field_canon & _IDEMPOTENCY_FIELDS_C)
    has_request_id = bool(header_keys & _REQUEST_ID_HEADERS)
    has_sequencing = bool(header_keys & _SEQUENCING_HEADERS) or bool(field_canon & _SEQUENCING_FIELDS_C)
    has_csrf = bool(header_keys & _CSRF_HEADERS) or bool(field_canon & _CSRF_FIELDS_C)
    operations = _operations(segments, field_names)
    trailing = ""
    for seg in reversed(segments):
        if not _is_id_segment(seg):
            if seg.lower() in _ACTION_VERBS or any(w in _ACTION_VERBS for w in _words(seg)):
                trailing = seg.lower()
            break
    template = endpoint_template(req.path)
    return _Digest(
        index=index, method=method, template=template, count=_count(req.count),
        segments=tuple(segments), has_idempotency=has_idempotency, has_request_id=has_request_id,
        has_sequencing=has_sequencing, has_csrf=has_csrf, operations=operations,
        trailing_action=trailing, truncated=body_cut,
    )


# --------------------------------------------------------------- one cluster

@dataclass
class _Cluster:
    method: str
    template: str
    digests: list
    total: int = 0
    operations: dict = None  # type: ignore[assignment]
    any_idempotency: bool = False
    all_idempotency: bool = True
    any_request_id: bool = False
    any_sequencing: bool = False
    all_sequencing: bool = True
    any_csrf: bool = False
    truncated: bool = False

    @property
    def order(self) -> tuple:
        return (self.method, self.template)


def _build_cluster(method: str, template: str, digests: list[_Digest]) -> _Cluster:
    cluster = _Cluster(method=method, template=template, digests=digests, operations={})
    for d in digests:
        cluster.total += d.count
        cluster.any_idempotency |= d.has_idempotency
        cluster.all_idempotency &= d.has_idempotency
        cluster.any_request_id |= d.has_request_id
        cluster.any_sequencing |= d.has_sequencing
        cluster.all_sequencing &= d.has_sequencing
        cluster.any_csrf |= d.has_csrf
        cluster.truncated |= d.truncated
        for token, category in d.operations.items():
            cluster.operations.setdefault(token, category)
    return cluster


# --------------------------------------------------------------- signal build

def _guard_phrase(present: bool, absent_text: str, present_text: str) -> str:
    return present_text if present else absent_text


def _evidence(cluster: _Cluster) -> str:
    parts = [f"{cluster.method} {cluster.template}", f"captured x{cluster.total}"]
    parts.append("Idempotency-Key: " + ("present" if cluster.any_idempotency else "absent"))
    parts.append("If-Match/version: " + ("present" if cluster.any_sequencing else "absent"))
    if cluster.operations:
        parts.append("operation: " + ", ".join(sorted(set(cluster.operations.values()))[:_MAX_LISTED]))
    return clip(" | ".join(parts), 280)


def _detail(cluster: _Cluster, observed: list[str], inferred: list[str],
            not_established: list[str], next_steps: list[str], **extra: Any) -> dict:
    detail = {
        "endpoint": cluster.template,
        "method": cluster.method,
        "observation_count": cluster.total,
        "distinct_captures": len(cluster.digests),
        "observed": observed,
        "inferred": inferred,
        "not_established": not_established,
        "next_steps": next_steps,
        "single_use_operations": sorted(set(cluster.operations.values())),
        "has_idempotency_key": cluster.any_idempotency,
        "has_request_id_header": cluster.any_request_id,
        "has_sequencing_hint": cluster.any_sequencing,
        "has_csrf_token": cluster.any_csrf,
    }
    detail.update(extra)
    return detail


def _signal(kind: str, title: str, severity: str, confidence: float,
            cluster: _Cluster, detail: dict) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title, severity=severity, confidence=confidence,
        evidence=_evidence(cluster), location=f"{cluster.method} {cluster.template}",
        detail=detail, references=_REFERENCES,
    )


def _guard_lines(cluster: _Cluster, observed: list[str], not_established: list[str]) -> None:
    if cluster.any_idempotency:
        observed.append("An idempotency-key or nonce name was present on the captured request(s).")
        not_established.append(_NO_ENFORCEMENT)
    else:
        observed.append("No idempotency-key header or nonce field was seen on the captured request(s).")
    if cluster.any_sequencing:
        observed.append("A sequencing hint (If-Match / If-Unmodified-Since or a version/sequence "
                        "field) was present, which allows an optimistic-concurrency check.")
        not_established.append(_NO_ENFORCEMENT)
    else:
        observed.append("No sequencing hint (If-Match / If-Unmodified-Since or a version/sequence "
                        "field) was seen, so an optimistic-concurrency check is not visible.")
    if cluster.any_request_id and not cluster.any_idempotency:
        observed.append("A per-request id header was present, but request-id headers are usually "
                        "for tracing and do not by themselves prevent a replay.")
    if cluster.any_csrf:
        observed.append("A CSRF-token name was present; a CSRF token guards against cross-site "
                        "requests, not against a replay by the same client, so it is not a race guard.")


def _state_changing_signal(cluster: _Cluster) -> Signal | None:
    repeated = cluster.total >= 2
    guard = cluster.any_idempotency or cluster.any_sequencing
    observed: list[str] = []
    inferred: list[str] = []
    not_established = [_NOT_ESTABLISHED]
    next_steps = [_REVIEW_HINT]
    _guard_lines(cluster, observed, not_established)

    if cluster.operations:
        categories = sorted(set(cluster.operations.values()))
        observed.insert(0, "The endpoint path or a field name names a single-use-looking operation: "
                        + ", ".join(categories) + ".")
        inferred.append("An operation of this kind is often meant to run once per request; if the "
                        "server checks a condition and then acts without locking, two concurrent "
                        "submissions could both pass the check (time-of-check-to-time-of-use).")
        if not guard:
            inferred.append("No idempotency key or sequencing hint was seen, so nothing in the "
                            "capture would stop a second concurrent submission being processed.")
        severity = "medium" if not guard else "low"
        confidence = 0.75 if not guard else 0.6
        return _signal(
            "race_conditions.single-use-operation",
            "A single-use-looking state-changing operation has no visible replay guard"
            if not guard else "A single-use-looking state-changing operation (a guard name is present)",
            severity, confidence, cluster,
            _detail(cluster, observed, inferred, not_established, next_steps,
                    operation_tokens=sorted(cluster.operations), repeated=repeated))

    if repeated:
        observed.insert(0, f"The same state-changing endpoint was captured {cluster.total} time(s).")
        inferred.append("A state-changing operation that a client issues more than once is a natural "
                        "candidate for a parallel-submission review.")
        severity = "low" if not guard else "info"
        confidence = 0.6 if not guard else 0.45
        return _signal(
            "race_conditions.repeated-state-change",
            "A state-changing endpoint was submitted more than once"
            + ("" if not guard else " (a guard name is present)"),
            severity, confidence, cluster,
            _detail(cluster, observed, inferred, not_established, next_steps, repeated=True))

    if not guard:
        observed.insert(0, "A state-changing request carried neither an idempotency key nor a "
                        "sequencing hint.")
        inferred.append("If this operation has a single-use effect, nothing in the capture would "
                        "stop a concurrent duplicate; confirm whether the operation is idempotent "
                        "server-side.")
        return _signal(
            "race_conditions.no-idempotency-guard",
            "A state-changing request has no visible idempotency key or sequencing hint",
            "info", 0.5, cluster,
            _detail(cluster, observed, inferred, not_established, next_steps, repeated=False))
    return None


def _safe_method_signal(cluster: _Cluster) -> Signal | None:
    trailing = next((d.trailing_action for d in cluster.digests if d.trailing_action), "")
    if not trailing:
        return None
    observed = [
        f"A {cluster.method} request targets a path ending in an action verb ('{clip(trailing, 40)}'), "
        "although the method is nominally safe.",
    ]
    inferred = [
        "A safe method whose path reads like an action may change state server-side; if it does, "
        "it carries no body and is trivial to replay or issue concurrently.",
    ]
    not_established = [
        _NOT_ESTABLISHED,
        "Whether this request actually changes state server-side (it may only read or list).",
    ]
    return _signal(
        "race_conditions.safe-method-action",
        "A nominally safe method targets an action-verb path (confirm whether it changes state)",
        "info", 0.4, cluster,
        _detail(cluster, observed, inferred, not_established, [_REVIEW_HINT],
                trailing_action=clip(trailing, 40)))


def _cluster_signal(cluster: _Cluster) -> Signal | None:
    if cluster.method not in SAFE_METHODS:
        return _state_changing_signal(cluster)
    return _safe_method_signal(cluster)


# --------------------------------------------------------------- public API

def analyze_races(captures: CapturedRequest | Iterable[CapturedRequest] | None) -> list[Signal]:
    """Review signals for TOCTOU / race-condition priorities in captured requests.

    Accepts one :class:`CapturedRequest` or an iterable of them. Requests are
    grouped per endpoint (method + path template) and one signal is emitted per
    cluster worth a hand-run parallel-submission review. Sends nothing.

    Raises ``TypeError`` when an item is not a ``CapturedRequest`` or when its
    ``headers`` is not a mapping / iterable of pairs. Hostile *content*
    (oversized, malformed or binary values) never raises.
    """
    if captures is None:
        return []
    if isinstance(captures, CapturedRequest):
        captures = [captures]
    elif isinstance(captures, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_races expects CapturedRequest instances")
    try:
        iterator = iter(captures)
    except TypeError:
        raise TypeError("analyze_races expects CapturedRequest instances") from None

    groups: dict[tuple[str, str], list[_Digest]] = {}
    dropped = 0
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_races expects CapturedRequest instances")
        if index >= MAX_CAPTURES:
            dropped += 1
            continue
        digest = _digest(index, req)
        groups.setdefault((digest.method, digest.template), []).append(digest)

    signals: list[Signal] = []
    for key in sorted(groups):
        cluster = _build_cluster(key[0], key[1], groups[key])
        signal = _cluster_signal(cluster)
        if signal is not None:
            signals.append(signal)
            if len(signals) >= MAX_SIGNALS:
                break

    if dropped:
        signals.append(Signal(
            analyzer=ANALYZER, kind="race_conditions.input-truncated",
            title="Some captured requests were not analysed",
            severity="info", confidence=1.0,
            evidence=f"{dropped} request(s) beyond the first {MAX_CAPTURES} were ignored",
            location="input", detail={"analysed": MAX_CAPTURES, "ignored": dropped}))

    # Full pre-sort so the result does not depend on the order requests arrived in.
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
