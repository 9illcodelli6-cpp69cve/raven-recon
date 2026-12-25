"""Passive webhook-receiver review surface from captured requests.

This analyzer reads inbound requests the operator has ALREADY captured against
an authorized target and points out the webhook-receiver endpoints a reviewer
should look at first when checking how (if at all) the server authenticates and
replay-protects the webhooks it accepts. It looks at two things only: whether a
request's URL *path* looks like a webhook receiver (``webhook`` / ``hook`` /
``callback`` / ``notify`` / ``events`` and a few known provider path tokens),
and which signature / timestamp / nonce *headers* the captured request carries.

It sends nothing, verifies no signature and replays no request.
Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured requests so a human can confirm by hand whether the
endpoint verifies a signature and rejects replays. It never invents a signature,
a payload or a forged webhook body, and it never prints a signature value — a
signed request is reported by naming the header, never its contents.

What is reported
----------------
* ``webhook_security.no-signature-header`` — a webhook-looking request carries no
  recognised signature header (an unauthenticated-webhook review priority).
* ``webhook_security.signature-present`` (info) — a signature header is present;
  the signal names which header(s), never the value.
* ``webhook_security.webhook-endpoint`` (info) — the endpoint looks like a webhook
  receiver worth reviewing for signature verification and replay protection.
* ``webhook_security.timestamp-missing`` — a signed webhook with no timestamp or
  nonce header (and whose signature scheme is not known to embed a timestamp):
  a replay-review priority.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability. A
  missing signature header does not establish that the endpoint accepts an
  unsigned body, and a present one does not establish that the server verifies
  it; both are places to look, confirmed only by a manual replay.
* Endpoint and header classification is a small name-based heuristic over a short
  built-in keyword list; it is not exhaustive and never reads a header value.
* No header value is ever emitted, so a signature or token is never disclosed.
* Input is bounded (requests, headers, name/value bytes); anything past a cap is
  dropped and recorded with a ``webhook_security.input-truncated`` signal, and a
  non-request item is skipped and recorded with ``webhook_security.input-ignored``.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals  # noqa: F401

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "MAX_HEADERS",
    "MAX_HEADER_NAME_CHARS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "MAX_URL_CHARS",
    "SIGNATURE_HEADERS",
    "WEBHOOK_PATH_KEYWORDS",
    "analyze_webhook_security",
]

ANALYZER = "webhook_security"

KINDS = (
    "webhook_security.no-signature-header",
    "webhook_security.signature-present",
    "webhook_security.webhook-endpoint",
    "webhook_security.timestamp-missing",
    "webhook_security.input-truncated",
    "webhook_security.input-ignored",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 5_000
MAX_HEADERS = 300
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_SIGNALS = 1_000
EVIDENCE_CHARS = 160

# ----------------------------------------------------- webhook endpoint names
# A request path containing one of these (case-insensitive substring) is treated
# as a webhook-receiver candidate. The operator captured the path; nothing here
# is crafted.
WEBHOOK_PATH_KEYWORDS = (
    "webhook", "web-hook", "hook", "callback", "call-back", "notify",
    "notification", "events", "event", "ipn", "postback", "post-back",
    "pubsub", "sns", "inbound",
)

# ----------------------------------------------------------- header name lists
# Recognised webhook *signature* headers (presence => the request is signed).
# Lower-case exact names; a value is NEVER read or emitted for any of these.
SIGNATURE_HEADERS = frozenset({
    "x-hub-signature", "x-hub-signature-256",
    "x-signature", "x-signature-256", "x-signature-sha256",
    "x-signature-ed25519",
    "stripe-signature",
    "x-webhook-signature", "webhook-signature", "x-wh-signature",
    "x-shopify-hmac-sha256",
    "x-slack-signature",
    "x-twilio-signature", "x-twilio-email-event-webhook-signature",
    "x-line-signature",
    "paypal-transmission-sig",
    "svix-signature",
    "x-event-signature", "x-hook-signature",
    "x-gitlab-token", "x-sg-signature", "x-mandrill-signature",
    "x-messagebird-signature", "x-pagerduty-signature",
    "verification-signature",
})

# Signature schemes that carry their own timestamp inside the header value, so a
# separate timestamp header is not expected (does not make replay impossible —
# just removes the "no timestamp header" review cue).
_EMBEDS_TIMESTAMP = frozenset({"stripe-signature"})

# Recognised *timestamp / nonce* headers (presence lowers the replay cue).
_TIMESTAMP_NONCE_HEADERS = frozenset({
    "x-signature-timestamp", "x-slack-request-timestamp",
    "svix-timestamp", "svix-id",
    "webhook-timestamp", "webhook-id",
    "x-request-timestamp", "x-timestamp", "x-webhook-timestamp",
    "x-hub-timestamp", "x-event-timestamp", "x-wh-timestamp",
    "x-nonce", "x-request-nonce", "x-webhook-nonce",
    "paypal-transmission-time", "paypal-transmission-id",
    "x-twilio-idempotency-token",
})


def _is_timestamp_nonce(name: str) -> bool:
    low = name.strip().lower()
    if low in _TIMESTAMP_NONCE_HEADERS:
        return True
    return "timestamp" in low or "nonce" in low


def _is_signature(name: str) -> bool:
    low = name.strip().lower()
    if _is_timestamp_nonce(low):
        return False
    if low in SIGNATURE_HEADERS:
        return True
    return "signature" in low or "hmac" in low or low.endswith("-sig")


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured inbound request reduced to what the webhook map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``headers``
    may be a mapping, an iterable of ``(name, value)`` pairs, an iterable of
    ``{"name": ..., "value": ...}`` mappings, or a pasted header block. ``body``
    and ``content_type`` are accepted for a uniform shape but are never read for
    their contents here. Nothing in this object is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


# --------------------------------------------------------------- normalisation

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _coerce(item: Any) -> CapturedRequest | None:
    """Best-effort coercion of a captured item to a CapturedRequest, or None."""
    if isinstance(item, CapturedRequest):
        return item
    if isinstance(item, Mapping):
        get = lambda *keys: next(  # noqa: E731
            (item[k] for k in keys if k in item), None)
        return CapturedRequest(
            url=get("url", "uri", "path", "target"),
            method=get("method", "verb") or "GET",
            headers=get("headers", "header"),
            body=get("body", "data", "postData", "content"),
            content_type=get("content_type", "contentType", "content-type"),
        )
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedRequest(url=_as_text(item, MAX_URL_CHARS))
    return None


def _header_names(headers: Any) -> list[str]:
    """Normalise header input to a bounded, order-stable list of names only.

    Values are intentionally never collected: a signature header must be
    reported without ever touching its value.
    """
    names: list[str] = []

    def push(name: Any) -> bool:
        if len(names) >= MAX_HEADERS:
            return False
        key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
        if key and " " not in key:
            names.append(key)
        return True

    if headers is None:
        return names
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_HEADERS * (MAX_HEADER_NAME_CHARS + 64))
        for line in block.split("\n", MAX_HEADERS * 2)[:MAX_HEADERS * 2]:
            nm = line.partition(":")[0]
            if nm.strip() and " " not in nm.strip():
                if not push(nm):
                    break
        return names
    if isinstance(headers, Mapping):
        for name in headers:
            if not push(name):
                break
        return names
    if isinstance(headers, (list, tuple)):
        for entry in headers:
            if isinstance(entry, Mapping) and "name" in entry:
                ok = push(entry["name"])
            elif isinstance(entry, (list, tuple)) and len(entry) >= 1:
                ok = push(entry[0])
            elif isinstance(entry, str):
                ok = push(entry.partition(":")[0])
            else:
                continue
            if not ok:
                break
        return names
    return names


def _target(url: Any, _method: str) -> str:
    """A compact, query-stripped endpoint string for the location field."""
    if url is None:
        return "(no url)"
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return "(no url)"
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = parts.port
        scheme = parts.scheme.lower()
    except ValueError:
        parts, host, port, scheme = None, "", None, ""
    if parts is not None and scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{parts.path or '/'}", 200)
    path = text.split("?", 1)[0].split("#", 1)[0]
    return clip(path or "/", 200) or "/"


def _path_keywords(url: Any) -> list[str]:
    """Webhook keywords found in the request path/host (order-stable, unique)."""
    if url is None:
        return []
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return []
    try:
        parts = urlsplit(text)
        hay = f"{parts.hostname or ''}{parts.path or ''}".lower()
    except ValueError:
        hay = text.split("?", 1)[0].split("#", 1)[0].lower()
    if not hay:
        hay = text.split("?", 1)[0].lower()
    hits: list[str] = []
    for kw in WEBHOOK_PATH_KEYWORDS:
        if kw in hay and kw not in hits:
            hits.append(kw)
    return hits


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the endpoint actually verifies a webhook signature, and whether it "
    "rejects a replayed request, is not established by captured headers alone; "
    "this signal is a review priority only."
)
_NEXT_CONFIRM = (
    "Confirm by hand how the endpoint authenticates the webhooks it receives; "
    "the headers named here are from your own capture, not a verdict."
)
_REFS_SIGNING = (
    "https://datatracker.ietf.org/doc/html/rfc9421",
    "https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html",
)
_REFS_ENDPOINT = (
    "https://cheatsheetseries.owasp.org/cheatsheets/REST_Security_Cheat_Sheet.html",
)


def _make(kind: str, severity: str, confidence: float, title: str,
          evidence: str, location: str, detail: dict, refs: tuple) -> Signal:
    base = {
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_CONFIRM],
    }
    base.update(detail)
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.{kind}", title=clip(title, 200),
        severity=severity, confidence=confidence,
        evidence=clip(evidence, EVIDENCE_CHARS), location=clip(location, 300),
        detail=base, references=refs,
    )


def _signals_for(index: int, req: CapturedRequest) -> list[Signal]:
    names = _header_names(req.headers)
    lowered = [n.lower() for n in names]
    path_kw = _path_keywords(req.url)

    sig_names = [n for n in names if _is_signature(n)]
    ts_names = [n for n in names if _is_timestamp_nonce(n)]
    is_webhook = bool(path_kw) or bool(sig_names)
    if not is_webhook:
        return []

    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    loc = f"{method} {target}"
    out: list[Signal] = []

    # Context: this endpoint looks like a webhook receiver.
    reason = (f"path matches webhook keyword(s): {', '.join(path_kw)}"
              if path_kw else
              "a webhook signature header indicates a receiver")
    out.append(_make(
        "webhook-endpoint", "info", 0.5,
        f"Webhook-receiver review candidate: {target}",
        f"{method} {target} — {reason}", loc,
        {"method": method, "target": target,
         "path_keywords": path_kw, "header_count": len(names),
         "observed": [
             f"{method} {target} looks like a webhook receiver "
             f"({reason}).",
             "It is worth reviewing for signature verification and replay "
             "protection."],
         "inferred": [
             "A reviewer should check, by hand, whether the server verifies a "
             "signature on the webhooks it accepts and rejects replays."]},
        _REFS_ENDPOINT))

    if sig_names:
        # A signature header is present — report WHICH, never the value.
        out.append(_make(
            "signature-present", "info", 0.8,
            f"Webhook request carries a signature header: {target}",
            f"{method} {target} — signature header(s) present: "
            f"{', '.join(sorted(n.lower() for n in sig_names))}", loc,
            {"method": method, "target": target,
             "signature_headers": sorted(n.lower() for n in sig_names),
             "observed": [
                 f"{method} {target} includes "
                 f"{len(sig_names)} recognised webhook signature header(s): "
                 f"{', '.join(sorted(n.lower() for n in sig_names))}.",
                 "The header value is not read or shown."],
             "inferred": [
                 "The webhook appears to be signed; a reviewer still confirms "
                 "the server actually verifies the signature it receives."]},
            _REFS_SIGNING))

        embeds_ts = any(n.lower() in _EMBEDS_TIMESTAMP for n in sig_names)
        if not ts_names and not embeds_ts:
            out.append(_make(
                "timestamp-missing", "low", 0.5,
                f"Signed webhook has no timestamp/nonce header: {target}",
                f"{method} {target} — signed "
                f"({', '.join(sorted(n.lower() for n in sig_names))}) with no "
                f"timestamp or nonce header", loc,
                {"method": method, "target": target,
                 "signature_headers": sorted(n.lower() for n in sig_names),
                 "timestamp_headers": [],
                 "observed": [
                     f"{method} {target} carries a signature header but no "
                     "recognised timestamp or nonce header.",
                     "A signed request with no freshness marker is a "
                     "replay-review priority."],
                 "inferred": [
                     "Without a timestamp or nonce a captured signed request "
                     "could be re-sent unchanged; whether the server accepts a "
                     "replay is to be confirmed by hand."]},
                _REFS_SIGNING))
    else:
        # No signature header on a webhook-looking endpoint.
        out.append(_make(
            "no-signature-header", "medium", 0.6,
            f"Webhook endpoint has no signature header: {target}",
            f"{method} {target} — no recognised signature header among "
            f"{len(names)} request header(s)", loc,
            {"method": method, "target": target,
             "path_keywords": path_kw, "header_count": len(names),
             "timestamp_headers": sorted(n.lower() for n in ts_names),
             "observed": [
                 f"{method} {target} looks like a webhook receiver but the "
                 "captured request carries no recognised signature header.",
                 "An unauthenticated webhook receiver is a high-priority place "
                 "to review."],
             "inferred": [
                 "If the endpoint accepts unsigned bodies, a reviewer can check "
                 "whether a webhook can be forged; whether it does is to be "
                 "confirmed, not assumed."]},
            _REFS_SIGNING))
    return out


def analyze_webhook_security(
    requests: "CapturedRequest | Iterable[Any] | Mapping | str | None",
) -> list[Signal]:
    """Map the webhook-receiver review surface of captured requests.

    Sends nothing and reads no header value. Accepts one
    :class:`CapturedRequest`, a mapping or string describing one, or an iterable
    of those. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`. Never raises on bad input: a non-request item is skipped and
    recorded with a ``webhook_security.input-ignored`` signal, and caps overflow
    is recorded with ``webhook_security.input-truncated``.
    """
    if requests is None:
        return []
    if isinstance(requests, (CapturedRequest, Mapping, str, bytes, bytearray)):
        items: Iterable[Any] = [requests]
    else:
        try:
            items = list(requests)
        except TypeError:
            single = _coerce(requests)
            items = [single] if single is not None else []
            if single is None:
                return sort_signals([_make(
                    "input-ignored", "info", 1.0,
                    "Webhook surface map skipped input it could not read",
                    "1 item was not a request and was skipped", "input",
                    {"ignored_items": 1}, ())])

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    ignored = 0
    capped = False
    processed = 0
    for item in items:
        req = _coerce(item)
        if req is None:
            ignored += 1
            continue
        if processed >= MAX_REQUESTS:
            dropped += 1
            continue
        processed += 1
        for sig in _signals_for(processed - 1, req):
            key = (sig.kind, sig.location, sig.evidence)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)
        if capped:
            break

    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(
                f"{dropped} request(s) beyond the first {MAX_REQUESTS} "
                "were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(_make(
            "input-truncated", "info", 1.0,
            "Webhook surface map is incomplete: a cap was reached",
            "; ".join(reasons), "input",
            {"dropped_requests": dropped, "signal_cap_reached": capped}, ()))
    if ignored:
        signals.append(_make(
            "input-ignored", "info", 1.0,
            "Webhook surface map skipped input it could not read",
            f"{ignored} item(s) were not requests and were skipped", "input",
            {"ignored_items": ignored}, ()))
    return sort_signals(signals)
