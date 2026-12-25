"""Passive username / account-enumeration review surface from captured responses.

This analyzer reads authentication responses the researcher has ALREADY captured
against an authorized target — a login, registration, password-reset or
forgot-password response: a status, a header set, a body, and an optional
researcher tag such as ``"valid-user"`` / ``"invalid-user"``. It points a human
at the responses worth comparing by hand when checking whether an endpoint lets
an outsider tell a *registered* account apart from an *unknown* one.

It sends nothing, submits nothing and guesses nothing.
Signals are review priorities, never verdicts: the analyzer only groups and
compares the operator's OWN captured responses and reports *what differs*
(status, body length, or an account-existence-revealing message) so a reviewer
can decide by hand whether the endpoint is an enumeration oracle. It never
decides that an account exists, never invents a username, e-mail or probe
string, and makes no timing claim unless a timing value is already in the data.
Every value shown in ``evidence`` is the researcher's own captured response,
clipped and credential-redacted — never a crafted string the module produced.

What is reported
----------------
* ``user_enumeration.distinct-response`` — two captured responses to the same
  endpoint path differ in status, in body length (beyond a small threshold), or
  in whether / which account-existence-revealing message they carry; the pair a
  reviewer should look at first.
* ``user_enumeration.enumeration-message`` — a single captured response body
  carries an account-existence-revealing message by phrase shape (for example a
  "no such user", "already registered" or delivery-confirmation phrase).
* ``user_enumeration.auth-endpoint`` (info) — a captured URL path looks like a
  login / register / reset / forgot endpoint worth reviewing for enumeration.
* ``user_enumeration.input-truncated`` — a cap was reached; some input was
  dropped or some comparison was not made.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability. A pair
  that differs, or a revealing phrase, is a place to look — not a proven flaw. A
  single generic "invalid username or password" that reveals nothing is not
  flagged.
* Message detection is a small built-in phrase-shape heuristic; it is neither
  exhaustive nor a guarantee, and a matched phrase is "to be confirmed".
* Responses are grouped by URL path only; comparison is pairwise within a group.
* No timing side channel is analysed here; this module reads status, length and
  message text only.
* Credential-shaped values in a body (tokens, keys, bearer headers) are redacted
  before anything is placed in ``evidence`` or ``detail``.
* All input is bounded (responses, body bytes, pairwise comparisons, signals);
  anything past a cap is dropped and recorded with an
  ``user_enumeration.input-truncated`` signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from itertools import combinations
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedResponse",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_GROUP_RESPONSES",
    "MAX_PAIRS",
    "MAX_RESPONSES",
    "MAX_SIGNALS",
    "MIN_BODY_DELTA",
    "analyze_user_enumeration",
]

ANALYZER = "user_enumeration"

KINDS = (
    "user_enumeration.distinct-response",
    "user_enumeration.enumeration-message",
    "user_enumeration.auth-endpoint",
    "user_enumeration.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_RESPONSES = 2_000
MAX_BODY_CHARS = 200_000
MAX_GROUP_RESPONSES = 60
MAX_PAIRS = 3_000
MAX_SIGNALS = 500
MAX_JSON_NODES = 5_000
MAX_LABEL_CHARS = 64
MAX_URL_CHARS = 16_384
MIN_BODY_DELTA = 16          # body-length delta below this is treated as noise
EVIDENCE_CHARS = 160

# ----------------------------------------------------------- references
_REFS = (
    "https://cwe.mitre.org/data/definitions/203.html",
    "https://cwe.mitre.org/data/definitions/204.html",
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/03-Identity_Management_Testing/"
    "04-Testing_for_Account_Enumeration_and_Guessable_User_Account",
    "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html",
)

# ------------------------------------------------- auth-endpoint path keywords
# Whole word (after splitting a path on non-alphanumerics and camelCase).
_AUTH_WORDS = frozenset({
    "login", "signin", "logon", "authenticate", "authentication", "auth",
    "register", "registration", "signup", "join", "enroll", "enrollment",
    "reset", "forgot", "forgotten", "recover", "recovery", "password",
    "passwd", "credential", "credentials", "otp", "verify", "verification",
    "activate", "activation", "resend", "exists", "availability", "available",
})

# ------------------------------------------------- account-existence messages
# Each pattern matches a phrase SHAPE in the researcher's own captured body that
# would tell a registered account apart from an unknown one. These are detection
# phrases, not crafted inputs; nothing here is sent anywhere. The generic,
# non-revealing "invalid username or password" is deliberately NOT matched.
_MESSAGE_PATTERNS: tuple[tuple[str, "re.Pattern[str]"], ...] = (
    ("nonexistence", re.compile(
        r"(?i)\b(?:no\s+such\s+(?:user|account|email)"
        r"|(?:user|account|email|username)\s+(?:not\s+found|does(?:n['’]t|\s+not)\s+exist)"
        r"|(?:no|there\s+is\s+no)\s+account\s+(?:found|with|associated|linked|registered)"
        r"|(?:is\s+)?not\s+registered"
        r"|isn['’]t\s+registered"
        r"|unknown\s+(?:user|email|account|username)"
        r"|we\s+(?:could\s*n['’]?t|can['’]?t|cannot|could\s+not)\s+find\s+(?:an?|your|that|the)\s+account"
        r"|email\s+(?:address\s+)?(?:is\s+)?not\s+(?:found|registered|recognised|recognized))\b")),
    ("existence", re.compile(
        r"(?i)\b(?:already\s+(?:registered|taken|in\s+use|exists|associated)"
        r"|(?:email|username|user|account|address)\s+(?:is\s+)?(?:already\s+)?(?:taken|registered|in\s+use)"
        r"|(?:this|that)\s+(?:email|username|account)\s+(?:is\s+)?(?:already\s+)?(?:taken|exists|registered)"
        r"|account\s+(?:already\s+)?exists"
        r"|user\s+already\s+exists"
        r"|account\s+(?:is\s+)?(?:locked|disabled|suspended|deactivated|blocked))\b")),
    ("credential", re.compile(
        r"(?i)\b(?:incorrect\s+password"
        r"|wrong\s+password"
        r"|invalid\s+password"
        r"|password\s+(?:is\s+)?(?:incorrect|wrong|invalid)"
        r"|password\s+does(?:n['’]t|\s+not)\s+match)\b")),
    ("delivery", re.compile(
        r"(?i)\b(?:(?:reset|recovery|verification)\s+(?:link|email|e-mail|instructions)\s+(?:has\s+been\s+)?sent"
        r"|we(?:['’]ve|\s+have)\s+sent\s+(?:you\s+)?(?:an?\s+)?(?:e-?mail|link)"
        r"|(?:an?\s+)?e-?mail\s+(?:has\s+been\s+)?sent"
        r"|check\s+your\s+(?:e-?mail|inbox))\b")),
)
# Phrase categories strong enough to flag from a SINGLE body (clear oracle).
_SINGLE_BODY_STRONG = frozenset({"nonexistence", "existence", "credential"})

_CATEGORY_WORDS = {
    "nonexistence": "a message that an account does not exist",
    "existence": "a message that an account already exists",
    "credential": "a password-specific message (distinct from a generic sign-in error)",
    "delivery": "a delivery-confirmation message (an oracle only when the "
                "unknown-account response differs)",
}
_CATEGORY_SEVERITY = {
    "nonexistence": ("medium", 0.6),
    "existence": ("medium", 0.6),
    "credential": ("medium", 0.55),
    "delivery": ("low", 0.4),
}

# ----------------------------------------------------------- credential redaction
# Built from fragments so no real-looking secret literal appears in source.
_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}")
_SECRET_PREFIX = re.compile(
    r"\b(?:" + "|".join((
        "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA",
        "AS" + "IA", "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_",
        "xox" + "b-", "xox" + "p-", "AI" + "za",
    )) + r")[A-Za-z0-9_\-]{6,}")
_BEARER = re.compile(r"(?i)\b(bearer|basic|digest)\s+[A-Za-z0-9._\-=/+]{8,}")
_LONG_BLOB = re.compile(r"\b[A-Za-z0-9+/_\-]{40,}={0,2}\b")


def _redact_text(text: str) -> str:
    """Mask credential-shaped tokens inside a captured fragment."""
    text = _JWT.sub("[redacted-jwt]", text)
    text = _SECRET_PREFIX.sub("[redacted-token]", text)
    text = _BEARER.sub(lambda m: m.group(1) + " [redacted]", text)
    text = _LONG_BLOB.sub("[redacted]", text)
    return text


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedResponse:
    """One captured authentication response reduced to what this map reads.

    ``url`` may be an absolute URL or just a path; it is used only to group and
    label. ``status`` is the HTTP status code (int or string). ``headers`` may
    be a mapping or an iterable of ``(name, value)`` pairs (read for context
    only). ``body`` may be text, bytes or already-parsed JSON (mapping / list).
    ``label`` is an optional researcher tag such as ``"valid-user"`` /
    ``"invalid-user"``. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    status: Any = None
    label: Any = None


@dataclass(frozen=True)
class _Resp:
    ordinal: int           # position within its endpoint group (input order)
    method: str
    target: str
    status: int | None
    label: str
    body_len: int
    categories: tuple      # ordered message categories found in the body
    first_snippet: str     # redacted evidence snippet for the first message
    cat_snippets: dict     # category -> redacted snippet


# --------------------------------------------------------------- coercion

def _as_text(value: Any, cap: int) -> tuple[str, bool]:
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
        return raw[:cap].decode("utf-8", "replace"), len(raw) > cap
    if isinstance(value, str):
        return value[:cap], len(value) > cap
    return "", False


def _collect_strings(node: Any, cap: int) -> tuple[str, bool]:
    """Join the string leaves of a parsed JSON body (bounded)."""
    out: list[str] = []
    total = 0
    visited = 0
    truncated = False
    stack: list[Any] = [node]
    while stack and visited < MAX_JSON_NODES:
        cur = stack.pop()
        visited += 1
        if isinstance(cur, str):
            out.append(cur)
            total += len(cur)
            if total >= cap:
                truncated = True
                break
        elif isinstance(cur, Mapping):
            for key in reversed(list(cur)[:MAX_JSON_NODES]):
                k = cur[key]
                stack.append(k)
                if isinstance(key, str):
                    out.append(key)
        elif isinstance(cur, (list, tuple)):
            for item in reversed(list(cur)[:MAX_JSON_NODES]):
                stack.append(item)
    if visited >= MAX_JSON_NODES or stack:
        truncated = True
    return " ".join(out)[:cap], truncated


def _body_text(body: Any) -> tuple[str, bool]:
    if body is None:
        return "", False
    if isinstance(body, (str, bytes, bytearray)):
        return _as_text(body, MAX_BODY_CHARS)
    if isinstance(body, (Mapping, list, tuple)):
        return _collect_strings(body, MAX_BODY_CHARS)
    try:
        s = str(body)
    except Exception:
        return "", False
    return s[:MAX_BODY_CHARS], len(s) > MAX_BODY_CHARS


def _coerce_status(status: Any) -> int | None:
    if isinstance(status, bool):
        return None
    if isinstance(status, int):
        return status
    if isinstance(status, float) and status.is_integer():
        return int(status)
    if isinstance(status, (str, bytes, bytearray)):
        text = _as_text(status, 16)[0].strip()
        m = re.match(r"\s*(\d{3})", text)
        if m:
            return int(m.group(1))
    return None


def _coerce_response(item: Any) -> CapturedResponse | None:
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, Mapping):
        return CapturedResponse(
            url=item.get("url"),
            method=item.get("method", "GET"),
            headers=item.get("headers"),
            body=item.get("body"),
            status=item.get("status"),
            label=item.get("label"),
        )
    if isinstance(item, (str, bytes, bytearray)):
        # A bare body the researcher pasted; no url/status.
        return CapturedResponse(body=item)
    return None


def _label(label: Any) -> str:
    if label is None:
        return ""
    text = str(label).strip()
    return clip(text, MAX_LABEL_CHARS) if text else ""


def _endpoint(url: Any, method: str) -> tuple[str, str]:
    """Return (display target, grouping path key)."""
    if url is None:
        return "(no url)", "(no url)"
    text, _ = _as_text(url, MAX_URL_CHARS)
    text = text.strip()
    if not text:
        return "(no url)", "(no url)"
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        scheme = parts.scheme.lower()
        path = parts.path or "/"
    except ValueError:
        path = text.split("?", 1)[0].split("#", 1)[0] or "/"
        host, scheme = "", ""
    path = path or "/"
    key = path.rstrip("/").lower() or "/"
    if scheme in ("http", "https") and host:
        display = clip(f"{scheme}://{host}{path}", 200)
    else:
        display = clip(path, 200)
    return display, key


def _path_words(path: str) -> list[str]:
    words: list[str] = []
    cur = ""
    for ch in path[:512]:
        if ch.isalnum():
            if cur and ch.isupper() and not cur[-1].isupper():
                words.append(cur)
                cur = ch
            else:
                cur += ch
        elif cur:
            words.append(cur)
            cur = ""
    if cur:
        words.append(cur)
    return [w.lower() for w in words]


def _auth_keywords(path: str) -> list[str]:
    hits: list[str] = []
    for word in _path_words(path):
        if word in _AUTH_WORDS and word not in hits:
            hits.append(word)
    return hits


def _snippet(text: str, match: "re.Match[str]") -> str:
    start = max(0, match.start() - 24)
    end = min(len(text), match.end() + 48)
    return clip(_redact_text(text[start:end]), EVIDENCE_CHARS)


def _scan_messages(text: str) -> tuple[tuple, dict]:
    cats: list[str] = []
    snippets: dict = {}
    for category, pattern in _MESSAGE_PATTERNS:
        m = pattern.search(text)
        if m:
            cats.append(category)
            snippets[category] = _snippet(text, m)
    return tuple(cats), snippets


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether this difference is driven by the submitted account existing, and "
    "whether an outsider can rely on it to enumerate accounts; this signal is a "
    "review priority only, not a confirmed oracle."
)
_NEXT_COMPARE = (
    "Replay both captured requests by hand, changing only the account "
    "identifier between a known and an unknown value, and confirm whether the "
    "response difference tracks account existence."
)
_NEXT_NORMALISE = (
    "If it does, the fix is to return an identical response (status, body and "
    "timing) for both the known and the unknown case."
)


def _distinct_signal(path_display: str, a: _Resp, b: _Resp) -> Signal | None:
    diffs: list[str] = []
    detail_diffs: dict = {}
    if a.status is not None and b.status is not None and a.status != b.status:
        diffs.append(f"status {a.status} vs {b.status}")
        detail_diffs["status"] = [a.status, b.status]
    delta = abs(a.body_len - b.body_len)
    if delta >= MIN_BODY_DELTA:
        diffs.append(f"body length {a.body_len} vs {b.body_len} (delta {delta})")
        detail_diffs["body_length"] = [a.body_len, b.body_len, delta]
    if set(a.categories) != set(b.categories):
        left = ", ".join(a.categories) or "none"
        right = ", ".join(b.categories) or "none"
        diffs.append(f"message: [{left}] vs [{right}]")
        detail_diffs["message_categories"] = [list(a.categories), list(b.categories)]
    if not diffs:
        return None

    def who(r: _Resp) -> str:
        return f"'{r.label}'" if r.label else f"response #{r.ordinal}"

    labelled = bool(a.label) and bool(b.label) and a.label != b.label
    confidence = 0.7 if labelled else 0.6
    title = clip(
        f"Account-enumeration review candidate: two responses to '{path_display}' "
        f"differ ({who(a)} vs {who(b)})", 200)
    evidence = clip("; ".join(diffs), EVIDENCE_CHARS)
    observed = [
        f"{who(a).capitalize()} and {who(b)} were captured against the same "
        f"endpoint path and differ in: {', '.join(diffs)}.",
    ]
    for r in (a, b):
        if r.first_snippet:
            observed.append(f"{who(r).capitalize()} message excerpt: {r.first_snippet}")
    inferred = [
        "A difference that tracks whether the submitted account exists lets an "
        "outsider enumerate accounts; this is a place to review, not an "
        "established finding.",
    ]
    detail = {
        "endpoint": path_display,
        "left": {"ordinal": a.ordinal, "label": a.label, "method": a.method,
                 "status": a.status, "body_length": a.body_len,
                 "message_categories": list(a.categories)},
        "right": {"ordinal": b.ordinal, "label": b.label, "method": b.method,
                  "status": b.status, "body_length": b.body_len,
                  "message_categories": list(b.categories)},
        "differs_in": detail_diffs,
        "both_labelled": labelled,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_COMPARE, _NEXT_NORMALISE],
    }
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.distinct-response", title=title,
        severity="medium", confidence=confidence, evidence=evidence,
        location=clip(f"{a.method}/{b.method} {path_display}", 300),
        detail=detail, references=_REFS)


def _message_signal(path_display: str, category: str, snippet: str,
                    responses: list[_Resp]) -> Signal:
    severity, confidence = _CATEGORY_SEVERITY[category]
    labels = [r.label for r in responses if r.label]
    title = clip(
        f"Account-enumeration review candidate: response at '{path_display}' "
        f"carries {_CATEGORY_WORDS[category]}", 200)
    observed = [
        f"A captured response body at this endpoint matches the shape of "
        f"{_CATEGORY_WORDS[category]}.",
        f"Excerpt: {snippet}" if snippet else "",
    ]
    observed = [o for o in observed if o]
    inferred = [
        "If the application returns this message only for a particular account "
        "state, it distinguishes known from unknown accounts; confirm by hand.",
    ]
    detail = {
        "endpoint": path_display,
        "message_category": category,
        "matched_in_responses": len(responses),
        "labels": labels,
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_COMPARE, _NEXT_NORMALISE],
    }
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.enumeration-message", title=title,
        severity=severity, confidence=confidence,
        evidence=snippet or clip(category, EVIDENCE_CHARS),
        location=clip(path_display, 300), detail=detail, references=_REFS)


def _auth_endpoint_signal(path_display: str, keywords: list[str],
                          count: int) -> Signal:
    title = clip(
        f"Enumeration review surface: '{path_display}' looks like an "
        f"authentication endpoint (matched: {', '.join(keywords)})", 200)
    detail = {
        "endpoint": path_display,
        "matched_keywords": keywords,
        "captured_responses": count,
        "observed": [
            f"The captured path matches authentication keywords "
            f"({', '.join(keywords)}); {count} response(s) captured here.",
        ],
        "inferred": [
            "Authentication and account-recovery endpoints are the usual place "
            "for username enumeration; worth capturing a known and an unknown "
            "account response to compare.",
        ],
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_COMPARE],
    }
    return Signal(
        analyzer=ANALYZER, kind=f"{ANALYZER}.auth-endpoint", title=title,
        severity="info", confidence=0.4,
        evidence=clip(", ".join(keywords), EVIDENCE_CHARS),
        location=clip(path_display, 300), detail=detail, references=_REFS)


# --------------------------------------------------------------- entry point

def analyze_user_enumeration(
    responses: "CapturedResponse | Iterable[Any] | Mapping | str | bytes | None",
) -> list[Signal]:
    """Map the account-enumeration review surface of captured responses.

    Accepts one :class:`CapturedResponse` (or a dict / str / bytes coerced into
    one), or an iterable of them. Groups responses by URL path and compares them
    pairwise, reporting status / length / message differences, single-body
    account-existence messages, and auth-looking endpoints. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`. Sends
    nothing; never raises on bad input — returns what it can plus an
    ``input-truncated`` signal recording what was dropped or skipped.
    """
    if responses is None:
        return []
    if isinstance(responses, (CapturedResponse, Mapping, str, bytes, bytearray)):
        items: Iterable[Any] = [responses]
    else:
        try:
            items = list(responses)
        except TypeError:
            items = [responses]

    dropped = 0
    ignored = 0
    body_truncated = 0
    # endpoint key -> (display, list[_Resp])
    groups: dict[str, tuple[str, list[_Resp]]] = {}
    group_order: list[str] = []
    per_group_capped = 0

    for item in items:
        processed = ignored + dropped + sum(len(g[1]) for g in groups.values()) \
            + per_group_capped
        if processed >= MAX_RESPONSES:
            dropped += 1
            continue
        resp = _coerce_response(item)
        if resp is None:
            ignored += 1
            continue
        method = clip(str(resp.method or "GET"), 16).upper() or "GET"
        display, key = _endpoint(resp.url, method)
        text, trunc = _body_text(resp.body)
        if trunc:
            body_truncated += 1
        categories, snippets = _scan_messages(text)
        first_snip = snippets[categories[0]] if categories else ""
        if key not in groups:
            groups[key] = (display, [])
            group_order.append(key)
        bucket = groups[key][1]
        if len(bucket) >= MAX_GROUP_RESPONSES:
            per_group_capped += 1
            continue
        bucket.append(_Resp(
            ordinal=len(bucket) + 1, method=method, target=display,
            status=_coerce_status(resp.status), label=_label(resp.label),
            body_len=len(text), categories=categories,
            first_snippet=first_snip, cat_snippets=snippets))

    signals: list[Signal] = []
    pairs_capped = False
    total_pairs = 0

    for key in group_order:
        display, bucket = groups[key]
        # Canonical, input-order-independent ordering within an endpoint group.
        bucket.sort(key=lambda r: (
            r.status is None, r.status if r.status is not None else -1,
            r.body_len, r.categories, r.label, r.first_snippet))
        bucket = [replace(r, ordinal=i + 1) for i, r in enumerate(bucket)]
        keywords = _auth_keywords(key)
        if keywords:
            signals.append(_auth_endpoint_signal(display, keywords, len(bucket)))

        # single-body account-existence messages, deduped per (category, label)
        seen_msg: set = set()
        cat_to_resps: dict = {}
        for r in bucket:
            for category in r.categories:
                if category in _SINGLE_BODY_STRONG or category == "delivery":
                    cat_to_resps.setdefault(category, []).append(r)
        for category, _ in _MESSAGE_PATTERNS:
            resps = cat_to_resps.get(category)
            if not resps:
                continue
            # one signal per category per endpoint; first snippet, all labels
            snippet = next((r.cat_snippets.get(category) for r in resps
                            if r.cat_snippets.get(category)), "")
            dkey = (key, category)
            if dkey in seen_msg:
                continue
            seen_msg.add(dkey)
            signals.append(_message_signal(display, category, snippet, resps))

        # pairwise distinct-response, deduped by fingerprint pair
        seen_pairs: set = set()
        for a, b in combinations(bucket, 2):
            if total_pairs >= MAX_PAIRS:
                pairs_capped = True
                break
            total_pairs += 1
            fa = (a.status, a.body_len, a.categories, a.label)
            fb = (b.status, b.body_len, b.categories, b.label)
            pair_key = (key, min(fa, fb, key=repr), max(fa, fb, key=repr))
            if pair_key in seen_pairs:
                continue
            seen_pairs.add(pair_key)
            sig = _distinct_signal(display, a, b)
            if sig is not None:
                signals.append(sig)
        if pairs_capped:
            break

    # signal cap
    capped = False
    if len(signals) > MAX_SIGNALS:
        signals = signals[:MAX_SIGNALS]
        capped = True

    if dropped or ignored or body_truncated or per_group_capped or pairs_capped or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} response(s) beyond the first {MAX_RESPONSES} were ignored")
        if ignored:
            reasons.append(f"{ignored} input item(s) could not be read as a response and were skipped")
        if body_truncated:
            reasons.append(f"{body_truncated} body/bodies were clipped to {MAX_BODY_CHARS} chars")
        if per_group_capped:
            reasons.append(f"{per_group_capped} response(s) beyond {MAX_GROUP_RESPONSES} per endpoint were not compared")
        if pairs_capped:
            reasons.append(f"the pairwise comparison cap of {MAX_PAIRS} was reached")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Account-enumeration review is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence=clip("; ".join(reasons), EVIDENCE_CHARS),
            location="input",
            detail={"dropped_responses": dropped, "ignored_items": ignored,
                    "bodies_truncated": body_truncated,
                    "per_group_capped": per_group_capped,
                    "pairs_capped": pairs_capped, "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
