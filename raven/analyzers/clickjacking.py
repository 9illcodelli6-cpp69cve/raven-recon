"""Framing / clickjacking posture review for a captured HTTP response.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads the framing
controls a response already carries and points a human at the ones worth a
closer look; it never claims a page can be framed or clickjacked, only that the
captured headers leave the question open "to be confirmed".

Scope
-----
Only the framing posture is examined, so this module deliberately does *not*
repeat the general header review in ``security_headers.py``. It reads exactly
two controls:

* ``X-Frame-Options`` (DENY / SAMEORIGIN, the deprecated ALLOW-FROM form, the
  non-standard ALLOWALL value and anything else browsers ignore),
* the ``frame-ancestors`` directive of an *enforced* ``Content-Security-Policy``
  (report-only policies enforce nothing, so they are not read here).

From those it emits:

* ``clickjacking.no-framing-protection`` — neither control is present.
* ``clickjacking.weak-xfo`` — ``X-Frame-Options`` uses a deprecated or
  ineffective value that current browsers ignore.
* ``clickjacking.permissive-frame-ancestors`` — ``frame-ancestors`` allows a
  broad set of origins (``*``, a bare scheme, or a top-level wildcard host).
* ``clickjacking.xfo-csp-conflict`` — ``X-Frame-Options`` and ``frame-ancestors``
  disagree on who may frame the page.

Limits
------
* Offline and pure: the function only transforms the data it is given; stdlib
  plus the ``raven`` package only.
* Detection-only: every ``evidence`` string is the researcher's own captured
  header value, clipped and credential-masked. No payload is ever generated.
* The response body and ``Content-Type`` are not inputs, so "no framing
  protection" cannot confirm the response is a framable HTML document; the
  status code (when supplied) only lowers the priority on redirects and errors.
* Host wildcards are judged structurally (``*`` or ``*.tld``); there is no
  public-suffix list, so ``*.co.uk`` is not treated as top-level-broad.
* All input is bounded; anything past a cap is dropped and recorded with a
  ``clickjacking.input-truncated`` signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "analyze_clickjacking",
]

ANALYZER = "clickjacking"

#: Every ``clickjacking.*`` kind this analyzer can emit.
KINDS = (
    "clickjacking.no-framing-protection",
    "clickjacking.weak-xfo",
    "clickjacking.permissive-frame-ancestors",
    "clickjacking.xfo-csp-conflict",
    "clickjacking.input-truncated",
    "clickjacking.input-ignored",
)

# Input bounds. Captured data is target-controlled, so all work is capped.
MAX_RESPONSES = 2000
MAX_HEADER_PAIRS = 20_000
MAX_VALUE_CHARS = 8_192
MAX_VALUES_PER_HEADER = 20
MAX_FA_SOURCES = 64
MAX_LIST_ITEMS = 64
MAX_URL_CHARS = 4096

_MDN_XFO = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"
_MDN_FA = (
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
    "Content-Security-Policy/frame-ancestors"
)
_OWASP_CJ = "https://cheatsheetseries.owasp.org/cheatsheets/Clickjacking_Defense_Cheat_Sheet.html"
_OWASP_WSTG = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/11-Client-side_Testing/09-Testing_for_Clickjacking"
)

_TRACKED = frozenset({"x-frame-options", "content-security-policy"})
_BROAD_SCHEMES = frozenset({"http:", "https:", "ws:", "wss:"})
_DIGITS = frozenset("0123456789")

# Coarse "who may frame" level for each framing stance (lower = more restrictive).
# nobody(0) -> same-origin(1) -> cross-origin(2).
_LEVEL = {"deny": 0, "none": 0, "self": 1, "custom": 2, "broad": 2, "allow": 2}

_WEAK_XFO_TITLES = {
    "allow-from": "X-Frame-Options uses the deprecated ALLOW-FROM directive, which current "
                  "browsers ignore",
    "allowall": "X-Frame-Options uses the non-standard ALLOWALL value, which browsers ignore",
    "invalid": "X-Frame-Options value is not DENY or SAMEORIGIN and is likely ignored",
    "conflicting-values": "X-Frame-Options carries several different values (browser handling "
                          "differs)",
}

# Credential masking: these are the researcher's own captured values, but an
# ALLOW-FROM URL could carry userinfo or a token, so mask before showing.
_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|pwd|secret|"
    r"sig|signature|token|session|sid)\s{0,2}[=:]\s{0,2})([^\s&;,\"'<>)]+)"
)
_USERINFO_RE = re.compile(r"(://)([^/@\s]+)@")


# --------------------------------------------------------------------------- input model

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    ``headers`` is a mapping or an iterable of ``(name, value)`` pairs; header
    names are case-insensitive and a repeated header may be a list/tuple value.
    ``url`` tells HTTPS from HTTP and labels the signal; ``status`` lowers the
    priority of "missing" signals on redirects and errors. All fields are
    optional so a partial capture can still be analysed.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()


# --------------------------------------------------------------------------- masking

def _mask(value: Any) -> str:
    text = bound(value, MAX_VALUE_CHARS)
    text = _USERINFO_RE.sub(lambda m: m.group(1) + redact(m.group(2), keep=0) + "@", text)
    return _SECRET_PARAM_RE.sub(lambda m: m.group(1) + redact(m.group(2)), text)


def _show(value: Any, limit: int = 120) -> str:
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
    collection (so "missing" signals are suppressed rather than guessed).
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


# --------------------------------------------------------------------------- X-Frame-Options

def _xfo_tokens(values: list[str]) -> list[str]:
    """Distinct, lower-cased X-Frame-Options tokens (commas separate; spaces do not)."""
    tokens: list[str] = []
    for value in values:
        for part in value.split(",", MAX_LIST_ITEMS)[:MAX_LIST_ITEMS]:
            token = part.strip().lower()
            if token and token not in tokens:
                tokens.append(token)
    return tokens


def _classify_xfo(tokens: list[str]) -> tuple[str, str]:
    """Return ``(stance, weak_reason)``; ``weak_reason`` is "" when the value is sound."""
    if len(tokens) > 1:
        return "allow", "conflicting-values"
    token = tokens[0] if tokens else ""
    if token == "deny":
        return "deny", ""
    if token == "sameorigin":
        return "self", ""
    if token.startswith("allow-from"):
        return "allow", "allow-from"
    if token == "allowall":
        return "allow", "allowall"
    return "allow", "invalid"


# --------------------------------------------------------------------------- frame-ancestors

def _frame_ancestors(csp_values: list[str]) -> tuple[list[list[str]], bool]:
    """Source lists of every enforced ``frame-ancestors`` directive (one per policy)."""
    found: list[list[str]] = []
    truncated = False
    for value in csp_values:
        for policy in value.split(",", MAX_LIST_ITEMS)[:MAX_LIST_ITEMS]:
            for directive in policy.split(";", MAX_LIST_ITEMS)[:MAX_LIST_ITEMS]:
                parts = directive.split()
                if parts and parts[0].lower() == "frame-ancestors":
                    sources = parts[1:]
                    if len(sources) > MAX_FA_SOURCES:
                        sources = sources[:MAX_FA_SOURCES]
                        truncated = True
                    found.append(sources)
                    break  # the first frame-ancestors in a policy wins
    return found, truncated


def _is_broad_fa(source: str) -> bool:
    if source == "*" or source in _BROAD_SCHEMES:
        return True
    if source.startswith("*."):
        suffix = source[2:].rstrip(".")
        return bool(suffix) and "." not in suffix
    return False


def _classify_fa(sources: list[str]) -> str:
    low = [s.lower() for s in sources if s]
    if not low or low == ["'none'"]:
        return "none"
    if any(_is_broad_fa(s) for s in low):
        return "broad"
    if all(s == "'self'" for s in low):
        return "self"
    return "custom"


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
    xfo_values = store.get("x-frame-options", [])
    csp_values = store.get("content-security-policy", [])
    fa_lists, fa_trunc = _frame_ancestors(csp_values)
    truncated = truncated or fa_trunc

    has_xfo = bool(xfo_values)
    has_fa = bool(fa_lists)
    url = resp.url if isinstance(resp.url, (str, bytes, bytearray)) else ""
    status = _coerce_status(resp.status)
    base = _loc_base(url, index)
    url_show = _show(url, 200) if url else ""
    out: list[Signal] = []

    # 1. No framing protection at all.
    if usable and not has_xfo and not has_fa:
        severity, confidence = "low", 0.5
        if status is not None and not (200 <= status <= 299):
            severity, confidence = "info", 0.4
        elif status is not None:
            confidence = 0.6
        out.append(_sig(
            "clickjacking.no-framing-protection",
            "No framing protection: neither X-Frame-Options nor CSP frame-ancestors is present",
            severity, confidence,
            location=base, evidence="",
            detail={
                "url": url_show, "status": status,
                "x_frame_options": False, "frame_ancestors": False,
                "csp_present": bool(csp_values),
                "note": "a framable HTML document served this way can be loaded in a frame; "
                        "confirm the response is actually a framable document",
            },
            refs=(_MDN_XFO, _MDN_FA, _OWASP_CJ, _OWASP_WSTG),
        ))

    # 2. X-Frame-Options that browsers ignore.
    xfo_stance = ""
    if has_xfo:
        tokens = _xfo_tokens(xfo_values)
        xfo_stance, reason = _classify_xfo(tokens)
        shown = _show(", ".join(xfo_values))
        if reason:
            out.append(_sig(
                "clickjacking.weak-xfo", _WEAK_XFO_TITLES[reason], "low", 0.85,
                location=f"{base} header:X-Frame-Options",
                evidence=f"X-Frame-Options: {shown}",
                detail={
                    "value": shown, "reason": reason, "effective_stance": xfo_stance,
                    "url": url_show, "status": status,
                    "note": "an ignored X-Frame-Options leaves framing to CSP frame-ancestors "
                            "or, if that is also absent, to the browser default",
                },
                refs=(_MDN_XFO, _OWASP_CJ),
            ))

    # 3. frame-ancestors that allows a broad set of origins (effective across policies).
    fa_stances = [_classify_fa(src) for src in fa_lists]
    fa_level = min((_LEVEL[s] for s in fa_stances), default=None)
    if has_fa and fa_stances and all(s == "broad" for s in fa_stances):
        low_sources = [s.lower() for src in fa_lists for s in src]
        if "*" in low_sources:
            reason, severity = "wildcard", "medium"
        elif any(s in _BROAD_SCHEMES for s in low_sources):
            reason, severity = "scheme", "medium"
        else:
            reason, severity = "top-level-wildcard", "low"
        shown = _show("; ".join("frame-ancestors " + " ".join(src) for src in fa_lists))
        out.append(_sig(
            "clickjacking.permissive-frame-ancestors",
            "CSP frame-ancestors allows framing by a broad set of origins (to be confirmed)",
            severity, 0.8,
            location=f"{base} header:Content-Security-Policy",
            evidence=f"Content-Security-Policy: {shown}",
            detail={
                "frame_ancestors": [_show(" ".join(src)) for src in fa_lists],
                "reason": reason, "url": url_show, "status": status,
                "note": "a broad frame-ancestors source lets other origins frame the page; "
                        "confirm whether cross-origin framing is intended",
            },
            refs=(_MDN_FA, _OWASP_CJ, _OWASP_WSTG),
        ))

    # 4. X-Frame-Options and frame-ancestors disagree.
    if has_xfo and has_fa and fa_level is not None and _LEVEL[xfo_stance] != fa_level:
        fa_effective = min(fa_stances, key=lambda s: (_LEVEL[s], s))
        out.append(_sig(
            "clickjacking.xfo-csp-conflict",
            "X-Frame-Options and CSP frame-ancestors disagree on who may frame the page",
            "low", 0.8,
            location=base,
            evidence=(
                f"X-Frame-Options: {_show(', '.join(xfo_values))} | frame-ancestors "
                f"{_show('; '.join(' '.join(src) for src in fa_lists))}"
            ),
            detail={
                "x_frame_options_stance": xfo_stance,
                "frame_ancestors_stance": fa_effective,
                "frame_ancestors_stances": fa_stances,
                "url": url_show, "status": status,
                "note": "CSP frame-ancestors takes precedence in browsers that support it; "
                        "X-Frame-Options is the fallback for older ones",
            },
            refs=(_MDN_XFO, _MDN_FA, _OWASP_CJ),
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


def analyze_clickjacking(responses: Any) -> list[Signal]:
    """Review the framing / clickjacking posture of one or more captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or a
    bare headers mapping), or an iterable of those. Malformed items are skipped
    and reported with a ``clickjacking.input-ignored`` signal; never raises on
    bad input. Returns signals sorted by review priority.
    """
    items, truncated = _as_items(responses)
    signals: list[Signal] = []
    ignored = 0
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
        signals.extend(produced)
        truncated = truncated or item_truncated

    if ignored:
        signals.append(Signal(
            analyzer=ANALYZER, kind="clickjacking.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            detail={"ignored_items": ignored},
            references=(_OWASP_CJ,),
        ))
    if truncated:
        signals.append(Signal(
            analyzer=ANALYZER, kind="clickjacking.input-truncated",
            title="Some input was dropped because an analysis bound was reached",
            severity="info", confidence=0.9, location="input",
            detail={
                "max_responses": MAX_RESPONSES,
                "max_header_pairs": MAX_HEADER_PAIRS,
                "max_value_chars": MAX_VALUE_CHARS,
                "max_values_per_header": MAX_VALUES_PER_HEADER,
                "max_frame_ancestors_sources": MAX_FA_SOURCES,
            },
            references=(_OWASP_CJ,),
        ))
    return sort_signals(signals)
