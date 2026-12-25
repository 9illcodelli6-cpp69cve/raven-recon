"""Permissions-Policy / Feature-Policy posture review for a captured response.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads the
feature-permission controls a response already carries and points a human at the
ones worth a closer look; it never claims a feature can be abused, only that the
captured header leaves the question open "to be confirmed".

Scope
-----
Only the feature-permission posture is examined, so this module deliberately does
*not* repeat the general header review in ``security_headers.py``. It reads
exactly the two feature-permission headers (plus ``Content-Type``, used only to
tell whether a "missing policy" note applies to an HTML document):

* ``Permissions-Policy`` (the current structured-field header), and
* ``Feature-Policy`` (its deprecated predecessor).

From those it emits:

* ``permissions_policy.powerful-feature-broad`` — a ``Permissions-Policy``
  directive grants a powerful feature (camera, microphone, geolocation, payment,
  usb, display-capture, fullscreen, accelerometer, ...) to ``*`` or to a broad
  list of origins.
* ``permissions_policy.missing-policy`` — neither ``Permissions-Policy`` nor the
  legacy ``Feature-Policy`` is present on an HTML response (an informational
  hardening review note).
* ``permissions_policy.legacy-feature-policy`` — the deprecated ``Feature-Policy``
  header is in use (migration to ``Permissions-Policy`` is the modern control).
* ``permissions_policy.malformed-directive`` — a directive that browsers would
  ignore because its allowlist syntax is not valid structured-field form.

Limits
------
* Offline and pure: the function only transforms the data it is given; Python
  standard library plus the ``raven`` package only.
* Detection-only: every ``evidence`` string is the researcher's own captured
  header value, clipped and credential-masked. No payload is ever generated, and
  no "example" directive is invented.
* The response body is not an input, and ``Content-Type`` only tells HTML apart
  for the "missing policy" note; the status code (when supplied) lowers the
  priority of that note on redirects and errors.
* A feature the policy does not mention falls back to the browser default and is
  never flagged; only an *explicit* broad grant is reported.
* All input is bounded; anything past a cap is dropped and recorded with a
  ``permissions_policy.input-truncated`` signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "POWERFUL_FEATURES",
    "analyze_permissions_policy",
]

ANALYZER = "permissions_policy"

#: Every ``permissions_policy.*`` kind this analyzer can emit.
KINDS = (
    "permissions_policy.powerful-feature-broad",
    "permissions_policy.missing-policy",
    "permissions_policy.legacy-feature-policy",
    "permissions_policy.malformed-directive",
    "permissions_policy.input-truncated",
    "permissions_policy.input-ignored",
)

# Input bounds. Captured data is target-controlled, so all work is capped.
MAX_RESPONSES = 2000
MAX_HEADER_PAIRS = 20_000
MAX_VALUE_CHARS = 8_192
MAX_VALUES_PER_HEADER = 20
MAX_POLICY_CHARS = 16_384
MAX_MEMBERS = 256
MAX_ALLOWLIST_ITEMS = 64
MAX_URL_CHARS = 4096
MAX_SIGNALS = 500

#: Granting one of these to a broad origin set is worth a manual look.
POWERFUL_FEATURES = frozenset({
    "accelerometer", "ambient-light-sensor", "autoplay", "battery", "bluetooth",
    "camera", "clipboard-read", "clipboard-write", "display-capture",
    "document-domain", "encrypted-media", "fullscreen", "gamepad", "geolocation",
    "gyroscope", "hid", "identity-credentials-get", "idle-detection",
    "local-fonts", "magnetometer", "microphone", "midi", "otp-credentials",
    "payment", "picture-in-picture", "publickey-credentials-create",
    "publickey-credentials-get", "screen-wake-lock", "serial",
    "speaker-selection", "storage-access", "usb", "web-share",
    "window-management", "xr-spatial-tracking",
})

# An explicit origin allowlist with at least this many distinct third-party
# origins is treated as "broad" (lower priority than a bare ``*``).
BROAD_ORIGIN_THRESHOLD = 3

_TRACKED = frozenset({"permissions-policy", "feature-policy", "content-type"})
_HTML_MEDIA = frozenset({"text/html", "application/xhtml+xml"})
_DIGITS = frozenset("0123456789")

_MDN_PP = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"
_MDN_FP = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Feature-Policy"
_W3C_PP = "https://www.w3.org/TR/permissions-policy-1/"
_OWASP = "https://owasp.org/www-project-secure-headers/#permissions-policy"
_OWASP_PROJECT = "https://owasp.org/www-project-secure-headers/"

# Credential masking: these are the researcher's own captured values, but an
# origin could carry userinfo or a token-shaped query, so mask before showing.
_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|pwd|secret|"
    r"sig|signature|token|session|sid)\s{0,2}[=:]\s{0,2})([^\s&;,\"'<>)]+)"
)
_USERINFO_RE = re.compile(r"(://)([^/@\s]+)@")

_MALFORMED_TITLES = {
    "empty-feature": "Permissions-Policy has a directive with no feature name (browsers ignore it)",
    "feature-policy-syntax": "Permissions-Policy directive uses Feature-Policy syntax and is "
                             "ignored (use feature=(allowlist))",
    "unterminated-list": "Permissions-Policy directive has an unterminated allowlist and is ignored",
    "unrecognised-allowlist": "Permissions-Policy directive has allowlist entries browsers do not "
                              "recognise",
}


# --------------------------------------------------------------------------- input model

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    ``headers`` is a mapping or an iterable of ``(name, value)`` pairs; header
    names are case-insensitive and a repeated header may be a list/tuple value.
    ``url`` labels the signal; ``status`` lowers the priority of the "missing
    policy" note on redirects and errors. All fields are optional so a partial
    capture can still be analysed.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()


# --------------------------------------------------------------------------- masking

def _mask(value: Any) -> str:
    text = bound(value, MAX_VALUE_CHARS)
    text = _USERINFO_RE.sub(lambda m: m.group(1) + redact(m.group(2), keep=0) + "@", text)
    return _SECRET_PARAM_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)


def _show(value: Any, limit: int = 160) -> str:
    return clip(_mask(value), limit)


# --------------------------------------------------------------------------- normalisation

def _norm_name(name: Any) -> str:
    if isinstance(name, (bytes, bytearray)):
        name = bytes(name[:256]).decode("latin-1")
    if not isinstance(name, str):
        return ""
    return name.strip().lower()


def _norm_value(value: Any) -> str | None:
    """One header value as bounded single-line text, or ``None`` for unusable types."""
    if value is None:
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, bytes, bytearray, int, float)):
        return None
    text = bound(value, MAX_VALUE_CHARS)
    return "".join(c if c >= " " and c != "\x7f" else " " for c in text).strip()


def _collect_headers(headers: Any) -> tuple[dict[str, list[str]], bool, bool]:
    """Group the tracked headers by lower-case name.

    Returns ``(values by name, truncated flag, usable flag)``. ``usable`` is
    ``False`` only when ``headers`` is a type that cannot be read as a header
    collection (so the "missing policy" note is suppressed rather than guessed).
    """
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    elif headers is None or isinstance(headers, (str, bytes, bytearray, int, float, bool)):
        return {}, False, False
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            return {}, False, False
    store: dict[str, list[str]] = {}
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
        if key not in _TRACKED:
            continue
        values = value if isinstance(value, (list, tuple)) else (value,)
        if len(values) > MAX_VALUES_PER_HEADER:
            truncated = True
        bucket = store.setdefault(key, [])
        for raw in values[:MAX_VALUES_PER_HEADER]:
            if len(bucket) >= MAX_VALUES_PER_HEADER:
                truncated = True
                break
            if isinstance(raw, (str, bytes, bytearray)) and len(raw) > MAX_VALUE_CHARS:
                truncated = True
            text = _norm_value(raw)
            if text is not None:
                bucket.append(text)
    return {k: v for k, v in store.items() if v}, truncated, True


def _coerce_status(status: Any) -> int | None:
    if isinstance(status, bool):
        return None
    if isinstance(status, int):
        return status
    if isinstance(status, float) and status.is_integer():
        return int(status)
    if isinstance(status, (str, bytes, bytearray)):
        text = bound(status, 16).strip()
        if text and all(c in _DIGITS for c in text):
            return int(text)
    return None


def _infer_html(store: dict[str, list[str]]) -> bool | None:
    values = store.get("content-type")
    if not values:
        return None
    media = values[0].split(";", 1)[0].strip().lower()
    return media in _HTML_MEDIA


# --------------------------------------------------------------------------- Permissions-Policy parse

@dataclass(frozen=True)
class _Member:
    key: str          # feature name as written (clipped)
    reason: str       # "" if well-formed, else a malformed reason
    entries: tuple    # tuple of (classification, text) for the allowlist
    raw: str          # the directive text, for evidence


def _split_top(text: str, maxmembers: int) -> list[str]:
    """Comma-separated members, ignoring commas inside quotes or parentheses."""
    members: list[str] = []
    cur: list[str] = []
    depth = 0
    quote = ""
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch == "(":
            depth += 1
            cur.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == "," and depth == 0:
            members.append("".join(cur))
            cur = []
            if len(members) >= maxmembers:
                return members
        else:
            cur.append(ch)
    if cur and len(members) < maxmembers:
        members.append("".join(cur))
    return members


def _split_inner(text: str, maxitems: int) -> list[str]:
    """Whitespace-separated allowlist items, ignoring whitespace inside quotes."""
    toks: list[str] = []
    cur: list[str] = []
    quote = ""
    for ch in text:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = ""
            continue
        if ch in "\"'":
            quote = ch
            cur.append(ch)
        elif ch.isspace():
            if cur:
                toks.append("".join(cur))
                cur = []
                if len(toks) >= maxitems:
                    return toks
        else:
            cur.append(ch)
    if cur and len(toks) < maxitems:
        toks.append("".join(cur))
    return toks


def _classify_entry(tok: str) -> tuple[str, str]:
    """Classify one allowlist item as wildcard / self / src / origin / ignored."""
    t = tok.strip()
    if not t:
        return "ignored", t
    if t == "*":
        return "wildcard", t
    if t == "self":
        return "self", t
    if t == "src":
        return "src", t
    if len(t) >= 2 and t[0] == '"' and t[-1] == '"':
        inner = t[1:-1]
        if "://" in inner:
            return "origin", inner
        return "ignored", t          # quoted but not an origin
    # Bare words other than the keywords, single-quoted keywords ('self'),
    # and unquoted origins are all ignored by browsers.
    return "ignored", t


def _parse_permissions_policy(values: list[str]) -> tuple[list[_Member], bool]:
    """Parse the ``Permissions-Policy`` value(s); never raises."""
    joined = ", ".join(values)
    truncated = len(joined) > MAX_POLICY_CHARS
    joined = joined[:MAX_POLICY_CHARS]
    raw_members = _split_top(joined, MAX_MEMBERS + 1)
    if len(raw_members) > MAX_MEMBERS:
        raw_members = raw_members[:MAX_MEMBERS]
        truncated = True
    members: list[_Member] = []
    for raw in raw_members:
        m = raw.strip()
        if not m:
            continue
        key, eq, val = m.partition("=")
        key = key.strip()
        val = val.strip()
        reason = ""
        entries: list[tuple[str, str]] = []
        if not key:
            reason = "empty-feature"
        elif any(ch.isspace() for ch in key):
            reason = "feature-policy-syntax"
        elif not eq:
            entries = []             # bare feature name: empty allowlist, nothing to flag
        elif val.startswith("("):
            if len(val) < 2 or not val.endswith(")"):
                reason = "unterminated-list"
            else:
                toks = _split_inner(val[1:-1].strip(), MAX_ALLOWLIST_ITEMS + 1)
                if len(toks) > MAX_ALLOWLIST_ITEMS:
                    toks = toks[:MAX_ALLOWLIST_ITEMS]
                    truncated = True
                entries = [_classify_entry(t) for t in toks]
        else:
            entries = [_classify_entry(val)]
        if not reason and any(cls == "ignored" for cls, _ in entries):
            reason = "unrecognised-allowlist"
        members.append(_Member(clip(key, 120), reason, tuple(entries), m))
    return members, truncated


def _parse_feature_policy(values: list[str]) -> tuple[list[str], list[str]]:
    """Legacy ``Feature-Policy``: the feature names and any powerful broad grants."""
    joined = "; ".join(values)[:MAX_POLICY_CHARS]
    feats: list[str] = []
    broad_powerful: list[str] = []
    for directive in joined.split(";", MAX_MEMBERS)[:MAX_MEMBERS]:
        parts = directive.split()
        if not parts:
            continue
        name = parts[0].lower()[:120]
        if name not in feats:
            feats.append(name)
        if name in POWERFUL_FEATURES and "*" in parts[1:]:
            if name not in broad_powerful:
                broad_powerful.append(name)
    return feats, broad_powerful


# --------------------------------------------------------------------------- per-response

def _loc_base(url: Any, index: int) -> str:
    if isinstance(url, (bytes, bytearray)):
        url = bound(url, MAX_URL_CHARS)
    if isinstance(url, str) and url.strip():
        return _show(url, 160)
    return f"response[{index}]"


def _sig(kind: str, title: str, severity: str, confidence: float, *,
         location: str, evidence: str, detail: dict, refs: tuple) -> Signal:
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title, severity=severity, confidence=confidence,
        evidence=evidence, location=location, detail=detail, references=refs,
    )


def _analyze_one(resp: CapturedResponse, index: int) -> tuple[list[Signal], bool]:
    store, truncated, usable = _collect_headers(resp.headers)
    pp_values = store.get("permissions-policy", [])
    fp_values = store.get("feature-policy", [])
    status = _coerce_status(resp.status)
    is_html = _infer_html(store)
    base = _loc_base(resp.url, index)
    url_show = _show(resp.url, 200) if isinstance(resp.url, (str, bytes, bytearray)) and resp.url else ""
    out: list[Signal] = []

    # 1. Permissions-Policy directives: broad powerful grants and malformed syntax.
    if pp_values:
        members, pp_trunc = _parse_permissions_policy(pp_values)
        truncated = truncated or pp_trunc
        seen_broad: set[str] = set()
        seen_bad: set[tuple[str, str]] = set()
        for member in members:
            feat = member.key.lower()
            if member.reason:
                key = (feat, member.reason)
                if key in seen_bad:
                    continue
                seen_bad.add(key)
                out.append(_sig(
                    "permissions_policy.malformed-directive",
                    _MALFORMED_TITLES[member.reason], "low", 0.8,
                    location=f"{base} header:Permissions-Policy",
                    evidence=f"Permissions-Policy: {_show(member.raw, 160)}",
                    detail={
                        "feature": _show(member.key, 80), "reason": member.reason,
                        "directive": _show(member.raw, 160), "url": url_show, "status": status,
                        "note": "a directive browsers ignore leaves the feature at its default; "
                                "allowlists are self, src, * or double-quoted \"scheme://host\"",
                    },
                    refs=(_MDN_PP, _W3C_PP, _OWASP),
                ))
                continue
            if feat not in POWERFUL_FEATURES or feat in seen_broad:
                continue
            classes = [cls for cls, _ in member.entries]
            origins = {text for cls, text in member.entries if cls == "origin"}
            if "wildcard" in classes:
                reason, severity, confidence = "wildcard", "medium", 0.8
            elif len(origins) >= BROAD_ORIGIN_THRESHOLD:
                reason, severity, confidence = "many-origins", "low", 0.7
            else:
                continue
            seen_broad.add(feat)
            out.append(_sig(
                "permissions_policy.powerful-feature-broad",
                "Permissions-Policy grants a powerful feature to a broad set of origins "
                "(to be confirmed)",
                severity, confidence,
                location=f"{base} header:Permissions-Policy",
                evidence=f"Permissions-Policy: {_show(member.raw, 160)}",
                detail={
                    "feature": _show(member.key, 80), "reason": reason,
                    "allowlist": [_show(text, 120) for _, text in member.entries][:MAX_ALLOWLIST_ITEMS],
                    "origin_count": len(origins), "directive": _show(member.raw, 160),
                    "url": url_show, "status": status,
                    "note": "a powerful feature granted to every origin (*) or to many origins is "
                            "worth reviewing; confirm the grant is intended",
                },
                refs=(_MDN_PP, _W3C_PP, _OWASP),
            ))

    # 2. Legacy Feature-Policy header in use.
    if fp_values:
        feats, broad_powerful = _parse_feature_policy(fp_values)
        severity = "info" if pp_values else "low"
        out.append(_sig(
            "permissions_policy.legacy-feature-policy",
            "Deprecated Feature-Policy header observed (superseded by Permissions-Policy)",
            severity, 0.85,
            location=f"{base} header:Feature-Policy",
            evidence=f"Feature-Policy: {_show('; '.join(fp_values), 160)}",
            detail={
                "features": [_show(f, 80) for f in feats][:MAX_MEMBERS],
                "powerful_broad_grants": [_show(f, 80) for f in broad_powerful][:MAX_MEMBERS],
                "permissions_policy_present": bool(pp_values),
                "url": url_show, "status": status,
                "note": "current browsers read Permissions-Policy; Feature-Policy is ignored where "
                        "both are present and should be migrated",
            },
            refs=(_MDN_FP, _MDN_PP, _OWASP),
        ))

    # 3. No feature-permission policy at all, on an HTML (or unknown) response.
    if usable and not pp_values and not fp_values and is_html is not False:
        if is_html is True:
            confidence = 0.5 if (status is not None and not 200 <= status <= 299) else 0.6
        else:
            confidence = 0.4           # Content-Type absent: HTML not confirmed
        out.append(_sig(
            "permissions_policy.missing-policy",
            "No Permissions-Policy (or legacy Feature-Policy) is set (informational hardening review)",
            "info", confidence,
            location=base, evidence="",
            detail={
                "url": url_show, "status": status,
                "is_html": is_html,
                "note": "without an explicit policy, powerful features fall back to the browser "
                        "default; setting a restrictive Permissions-Policy is a hardening step"
                        + ("" if is_html is True
                           else "; Content-Type did not confirm this is an HTML document"),
            },
            refs=(_MDN_PP, _OWASP),
        ))

    return out, truncated


# --------------------------------------------------------------------------- entry point

def _as_items(responses: Any) -> tuple[list[Any], bool]:
    """Normalise the argument to a bounded list of candidate responses."""
    if responses is None:
        return [], False
    if isinstance(responses, (CapturedResponse, Mapping, str, bytes, bytearray)):
        return [responses], False
    try:
        iterator = iter(responses)
    except TypeError:
        return [responses], False
    items: list[Any] = []
    truncated = False
    for count, item in enumerate(iterator):
        if count >= MAX_RESPONSES:
            truncated = True
            break
        items.append(item)
    return items, truncated


def _coerce(item: Any) -> CapturedResponse | None:
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, Mapping):
        low: dict[str, Any] = {}
        for key, value in item.items():
            name = key.lower() if isinstance(key, str) else key
            if name in ("url", "status", "headers"):
                low[name] = value
        if low:
            return CapturedResponse(**low)
        return CapturedResponse(headers=item)
    return None


def analyze_permissions_policy(responses: Any) -> list[Signal]:
    """Review the Permissions-Policy / Feature-Policy posture of captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or a
    bare headers mapping), or an iterable of those. Malformed items are skipped
    and reported with a ``permissions_policy.input-ignored`` signal; this function
    never raises on bad input. Returns signals sorted by review priority. Only the
    ``Permissions-Policy`` and ``Feature-Policy`` header values are parsed; nothing
    is sent and no directive is ever invented.
    """
    items, truncated = _as_items(responses)
    signals: list[Signal] = []
    ignored = 0
    capped = False
    for index, item in enumerate(items):
        resp = _coerce(item)
        if resp is None:
            ignored += 1
            continue
        try:
            produced, item_truncated = _analyze_one(resp, index)
        except Exception:
            ignored += 1
            continue
        truncated = truncated or item_truncated
        for sig in produced:
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)
        if capped:
            break

    if ignored:
        signals.append(Signal(
            analyzer=ANALYZER, kind="permissions_policy.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            detail={"ignored_items": ignored},
            references=(_OWASP_PROJECT,),
        ))
    if truncated or capped:
        signals.append(Signal(
            analyzer=ANALYZER, kind="permissions_policy.input-truncated",
            title="Some input was dropped because an analysis bound was reached",
            severity="info", confidence=0.9, location="input",
            detail={
                "max_responses": MAX_RESPONSES,
                "max_header_pairs": MAX_HEADER_PAIRS,
                "max_value_chars": MAX_VALUE_CHARS,
                "max_values_per_header": MAX_VALUES_PER_HEADER,
                "max_members": MAX_MEMBERS,
                "max_allowlist_items": MAX_ALLOWLIST_ITEMS,
                "signal_cap_reached": capped,
            },
            references=(_OWASP_PROJECT,),
        ))
    return sort_signals(signals)
