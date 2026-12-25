"""ETag-based tracking ("ETag supercookie") posture review for captured responses.

Golden rule
-----------
Signals are review priorities, never verdicts. This module reads how a captured
response shapes its ``ETag`` response header and points a human reviewer at the
ETag values worth a closer look for *tracking* potential; it never claims a site
tracks users, that an ETag is a supercookie, or that anything is exploitable —
only that the captured data leaves the question open "to be confirmed".

Scope
-----
This module looks *narrowly* at the ``ETag`` response-validator header and its
privacy posture. An ETag is an opaque entity-tag a server stores client-side via
``If-None-Match``; a long, high-entropy opaque ETag combined with a response that
forbids caching is the shape the "ETag supercookie" tracking technique leans on.

This analyzer is DISTINCT from the cache-keying analyzers and lives in its own
``etag_tracking.*`` kind namespace:

* :mod:`raven.analyzers.cache_deception` / ``cache_poisoning`` reason about what a
  shared cache *keys on and stores*. This module never reasons about cache keys —
  it reads the ETag purely as a client-side *identifier* and its persistence
  posture (``Cache-Control: no-store``/``private``), which is a privacy question,
  not a cache-correctness one.

What is reported
----------------
* ``etag_tracking.high-entropy-token`` — an ETag whose value looks like a long,
  high-diversity opaque token (not a short/normal content hash): a per-user
  tracking-value review hint (medium).
* ``etag_tracking.persists-despite-no-store`` — an ETag present together with
  ``Cache-Control: no-store`` or ``private`` (an identifier kept client-side even
  though the body is marked non-cacheable — the supercookie pattern) (medium).
* ``etag_tracking.cross-path-stable-value`` — the SAME ETag value seen across
  DIFFERENT url paths in the captured set (a stable cross-resource identifier)
  (medium/low).
* ``etag_tracking.weak-validator`` — a weak-validator ETag (``W/"..."``) note
  (informational).

Limits
------
* Offline and pure: the function only transforms the data it is given; stdlib
  (``re``, ``json``, ``urllib.parse`` string parsing) plus the ``raven`` package
  only. Nothing is fetched, resolved or run.
* Detection-only: the ETag value is **redacted** everywhere — evidence and detail
  report only its length and a coarse shape note (weak flag, character class,
  distinct-character count), NEVER the raw value. No payload or crafted tag is
  ever generated.
* "High-entropy" is a heuristic read of the value's length and character
  diversity; it cannot tell a tracking token from a legitimate content hash, so
  the signal says so and is a review priority only.
* The "same ETag across paths" view groups the researcher's OWN captured values;
  it cannot know whether the value is truly per-user or merely a shared asset
  revision — that is left "to be confirmed".
* All input is bounded (responses, header pairs, header-value bytes, values per
  header, signals); anything past a cap is dropped and recorded with an
  ``etag_tracking.input-truncated`` signal, and an item that cannot be read as a
  response is recorded with ``etag_tracking.input-ignored``.
"""
from __future__ import annotations

import json  # noqa: F401  (stdlib data transform kept available per analyzer contract)
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedResponse",
    "MAX_INPUT_CHARS",
    "MAX_RESPONSES",
    "MAX_HEADER_PAIRS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_VALUES_PER_HEADER",
    "MAX_SIGNALS",
    "MIN_TOKEN_LEN",
    "MIN_DISTINCT_CHARS",
    "analyze_etag_tracking",
]

ANALYZER = "etag_tracking"

#: Every ``etag_tracking.*`` kind this analyzer can emit (distinct namespace,
#: separate from the cache-keying analyzers).
KINDS = (
    "etag_tracking.high-entropy-token",
    "etag_tracking.persists-despite-no-store",
    "etag_tracking.cross-path-stable-value",
    "etag_tracking.weak-validator",
    "etag_tracking.input-truncated",
    "etag_tracking.input-ignored",
)

# Input bounds. Captured data is target-controlled, so all work is capped.
MAX_RESPONSES = 2000
MAX_HEADER_PAIRS = 20_000
MAX_HEADER_VALUE_CHARS = 8_192
MAX_VALUES_PER_HEADER = 20
MAX_URL_CHARS = 4096
MAX_SIGNALS = 1000
MAX_PATHS_LISTED = 8
EVIDENCE_CHARS = 160

#: A review threshold only: an inner ETag value at least this long is treated as
#: a candidate opaque tracking token rather than a short/normal content hash.
MIN_TOKEN_LEN = 32
#: And it must carry at least this many distinct characters, so a long but
#: low-diversity value (e.g. a repeated run) is not mistaken for a token.
MIN_DISTINCT_CHARS = 12

_MDN_ETAG = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/ETag"
_RFC_9110_ETAG = "https://www.rfc-editor.org/rfc/rfc9110#name-etag"
_MDN_CACHE_CONTROL = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cache-Control"
_RFC_9111 = "https://www.rfc-editor.org/rfc/rfc9111"
_MDN_TRACKING = "https://developer.mozilla.org/en-US/docs/Web/Privacy"

_ETAG_HEADER = "etag"
_CACHE_CONTROL_HEADER = "cache-control"
_DIGITS = frozenset("0123456789")
_HEXDIGITS = frozenset("0123456789abcdefABCDEF")
_BASE64URL = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_+/="
)

# ``Cache-Control`` directive detection (word-bounded, case-insensitive).
_NO_STORE_RE = re.compile(r"(?i)(?:^|[,;\s])no-store(?:\s*[,;]|\s*$)")
_PRIVATE_RE = re.compile(r"(?i)(?:^|[,;\s])private(?:\s*[,;=]|\s*$)")

# Credential masking for junk header text (an ETag should never carry a secret,
# but a malformed/junk header could echo one back; values are never shown raw
# anyway, this guards any incidental echo in detail).
_SECRET_PARAM_RE = re.compile(
    r"(?i)\b((?:access[_-]?token|api[_-]?key|apikey|auth|key|password|passwd|pwd|secret|"
    r"sig|signature|token|session|sid|bearer)\s{0,2}[=:]\s{0,2})([^\s&;,\"'<>)]+)"
)
_USERINFO_RE = re.compile(r"(://)([^/@\s]+)@")


# --------------------------------------------------------------------------- input model

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response, as the researcher already recorded it.

    Same shape as the other response analyzers: ``url`` labels the signal and (via
    ``urllib.parse``) supplies the path used by the cross-path view; ``status`` is
    recorded for context; ``headers`` is a mapping or an iterable of
    ``(name, value)`` pairs (names case-insensitive, a repeated header may be a
    list/tuple value); ``body`` is unused by this header-posture analyzer but
    accepted so a full capture can be passed unchanged. All fields are optional.
    Nothing here is sent anywhere.
    """

    url: str = ""
    status: Any = None
    headers: Any = ()
    body: Any = None


# --------------------------------------------------------------------------- masking

def _mask(value: Any) -> str:
    text = bound(value, MAX_HEADER_VALUE_CHARS)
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
    text = bound(value, MAX_HEADER_VALUE_CHARS)
    return "".join(c if c >= " " and c != "\x7f" else " " for c in text).strip()


def _collect(headers: Any, target: str) -> tuple[list[str], bool, bool]:
    """Group the values of one header name.

    Returns ``(values, truncated flag, usable flag)``. ``usable`` is ``False`` only
    when ``headers`` is a type that cannot be read as a header collection.
    """
    if isinstance(headers, Mapping):
        pairs: Iterable = headers.items()
    elif headers is None or isinstance(headers, (str, bytes, bytearray, int, float, bool)):
        return [], False, False
    else:
        try:
            pairs = iter(headers)
        except TypeError:
            return [], False, False
    values: list[str] = []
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
        if _norm_name(name) != target:
            continue
        raw_values = value if isinstance(value, (list, tuple)) else (value,)
        if len(raw_values) > MAX_VALUES_PER_HEADER:
            truncated = True
        for raw in raw_values[:MAX_VALUES_PER_HEADER]:
            if len(values) >= MAX_VALUES_PER_HEADER:
                truncated = True
                break
            if isinstance(raw, (str, bytes, bytearray)) and len(raw) > MAX_HEADER_VALUE_CHARS:
                truncated = True
            text = _norm_value(raw)
            if text is not None:
                values.append(text)
    return values, truncated, True


def _path_of(url: Any) -> str | None:
    """The url path via ``urllib.parse`` (``None`` when there is no usable url)."""
    if isinstance(url, (bytes, bytearray)):
        url = bound(url, MAX_URL_CHARS)
    if not isinstance(url, str):
        return None
    text = url.strip()[:MAX_URL_CHARS]
    if not text:
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    path = parts.path or "/"
    host = parts.netloc.split("@")[-1] if parts.netloc else ""
    return (host + path) if host else path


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


# --------------------------------------------------------------------------- ETag shape

@dataclass(frozen=True)
class _Tag:
    weak: bool
    inner: str          # the opaque value with W/ and surrounding quotes removed
    norm: str           # the normalised full header value (for cross-path grouping)


def _parse_tag(value: str) -> _Tag:
    raw = value.strip()
    weak = raw[:2].upper() == "W/"
    rest = raw[2:].strip() if weak else raw
    inner = rest
    if len(inner) >= 2 and inner[0] == '"' and inner[-1] == '"':
        inner = inner[1:-1]
    else:
        inner = inner.strip('"')
    return _Tag(weak=weak, inner=inner, norm=raw)


def _charset(inner: str) -> str:
    """A coarse character-class label for the value (never the value itself)."""
    if not inner:
        return "empty"
    chars = set(inner)
    if chars <= _DIGITS:
        return "digits"
    if chars <= _HEXDIGITS:
        return "hex"
    if chars <= _BASE64URL:
        return "base64-like"
    if all(c.isalnum() for c in inner):
        return "alphanumeric"
    return "mixed"


def _shape(tag: _Tag) -> dict:
    """A redacted shape descriptor: length + class + diversity, no raw value."""
    inner = tag.inner
    return {
        "length": len(inner),
        "weak_validator": tag.weak,
        "charset": _charset(inner),
        "distinct_chars": len(set(inner)),
    }


def _redacted_evidence(tag: _Tag, shape: dict) -> str:
    """An evidence line that states the value's shape but never its characters."""
    prefix = "W/" if tag.weak else ""
    placeholder = redact(tag.inner, keep=0) or "(empty)"
    return clip(
        f'ETag: {prefix}"<{placeholder}; {shape["length"]} chars; {shape["charset"]}>"',
        EVIDENCE_CHARS,
    )


def _looks_like_token(shape: dict) -> bool:
    return shape["length"] >= MIN_TOKEN_LEN and shape["distinct_chars"] >= MIN_DISTINCT_CHARS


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


_NOTE_CONFIRM = (
    "Review priority only. Confirm by hand whether the value is per-user (compare "
    "captures from different sessions/users) before treating this as a finding."
)


def _cache_posture(headers: Any) -> tuple[bool, bool]:
    """Whether the response declares ``Cache-Control: no-store`` / ``private``."""
    values, _trunc, _usable = _collect(headers, _CACHE_CONTROL_HEADER)
    joined = " , ".join(values)
    return bool(_NO_STORE_RE.search(joined)), bool(_PRIVATE_RE.search(joined))


def _analyze_one(resp: CapturedResponse, index: int) -> tuple[list[Signal], bool, tuple | None]:
    """Signals for one response, its truncation flag, and a cross-path record."""
    values, truncated, usable = _collect(resp.headers, _ETAG_HEADER)
    status = _coerce_status(resp.status)
    base = _loc_base(resp.url if isinstance(resp.url, (str, bytes, bytearray)) else "", index)
    url_show = _show(resp.url, 200) if isinstance(resp.url, (str, bytes, bytearray)) and resp.url else ""
    loc = f"{base} header:ETag"
    out: list[Signal] = []

    if not usable or not values:
        return out, truncated, None

    tag = _parse_tag(values[0])
    shape = _shape(tag)
    no_store, private = _cache_posture(resp.headers)
    evidence = _redacted_evidence(tag, shape)
    common = {
        "url": url_show, "status": status,
        "etag_shape": shape,
        "cache_control_no_store": no_store,
        "cache_control_private": private,
    }

    # 1) Weak-validator note (informational, independent of length).
    if tag.weak:
        out.append(_sig(
            "etag_tracking.weak-validator",
            "ETag is a weak validator (W/\"...\") (informational)",
            "info", 0.4,
            location=loc,
            evidence=evidence,
            detail={**common,
                    "note": "a weak validator (W/ prefix) marks a loosely-equivalent entity; "
                            "noted for context as it may still carry a stable value. "
                            + _NOTE_CONFIRM},
            refs=(_MDN_ETAG, _RFC_9110_ETAG),
        ))

    # 2) Long, high-diversity opaque value: a per-user tracking-value review hint.
    if _looks_like_token(shape):
        out.append(_sig(
            "etag_tracking.high-entropy-token",
            "ETag value looks like a long, high-diversity opaque token (to be confirmed)",
            "medium", 0.5,
            location=loc,
            evidence=evidence,
            detail={**common,
                    "min_token_len": MIN_TOKEN_LEN,
                    "min_distinct_chars": MIN_DISTINCT_CHARS,
                    "inferred": "a long opaque ETag can serve as a client-stored identifier "
                                "(the 'ETag supercookie' tracking shape); it may equally be a "
                                "legitimate content hash.",
                    "not_established": "whether the value is per-user or a shared content hash; "
                                       "this signal is a review priority only.",
                    "note": "value redacted: only its length and character shape are reported. "
                            + _NOTE_CONFIRM},
            refs=(_MDN_ETAG, _MDN_TRACKING, _RFC_9110_ETAG),
        ))

    # 3) ETag kept client-side despite a non-cacheable response: supercookie shape.
    if no_store or private:
        directive = "no-store" if no_store else "private"
        out.append(_sig(
            "etag_tracking.persists-despite-no-store",
            "ETag present while Cache-Control marks the response non-cacheable (to be confirmed)",
            "medium", 0.55,
            location=loc,
            evidence=clip(f"{evidence}; Cache-Control: {directive}", EVIDENCE_CHARS),
            detail={**common,
                    "cache_control_directive": directive,
                    "inferred": "an ETag is still returned even though the body is marked "
                                f"'{directive}'; a browser may echo it via If-None-Match, which "
                                "is the client-side-identifier (supercookie) persistence shape.",
                    "not_established": "whether the ETag is actually used to re-identify the "
                                       "client across visits; this signal is a review priority only.",
                    "note": _NOTE_CONFIRM},
            refs=(_MDN_ETAG, _MDN_CACHE_CONTROL, _RFC_9111),
        ))

    record = None
    path = _path_of(resp.url)
    if path is not None and tag.inner:
        record = (tag.norm, path, shape, loc, url_show, status)
    return out, truncated, record


# --------------------------------------------------------------------------- cross-path

def _cross_path_signals(records: list[tuple]) -> list[Signal]:
    """Flag any single ETag value seen on two or more DIFFERENT paths."""
    by_value: dict[str, dict[str, tuple]] = {}
    for norm, path, shape, loc, url_show, status in records:
        by_value.setdefault(norm, {})
        # first occurrence per distinct path wins (keeps evidence deterministic)
        by_value[norm].setdefault(path, (shape, loc, url_show, status))

    out: list[Signal] = []
    for norm in sorted(by_value):
        paths = by_value[norm]
        if len(paths) < 2:
            continue
        tag = _parse_tag(norm)
        shape = _shape(tag)
        path_list = sorted(paths)[:MAX_PATHS_LISTED]
        shown_paths = [clip(_mask(p), 120) for p in path_list]
        token_like = _looks_like_token(shape)
        severity, confidence = ("medium", 0.55) if token_like else ("low", 0.4)
        out.append(_sig(
            "etag_tracking.cross-path-stable-value",
            "The same ETag value appears across different url paths (to be confirmed)",
            severity, confidence,
            location="input [cross-path]",
            evidence=_redacted_evidence(tag, shape),
            detail={
                "etag_shape": shape,
                "distinct_paths": len(paths),
                "paths": shown_paths,
                "value_looks_like_token": token_like,
                "inferred": "one stable ETag shared across unrelated paths can act as a "
                            "cross-resource client identifier; it may equally be a shared "
                            "static asset served under several paths.",
                "not_established": "whether the shared value is per-user or a common asset "
                                   "revision; this signal is a review priority only.",
                "note": "value redacted: only its length and character shape are reported. "
                        + _NOTE_CONFIRM,
            },
            refs=(_MDN_ETAG, _MDN_TRACKING, _RFC_9110_ETAG),
        ))
    return out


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
            if name in ("url", "status", "headers", "body"):
                low[name] = value
        if low:
            return CapturedResponse(**low)
        return CapturedResponse(headers=item)
    return None


def analyze_etag_tracking(responses: Any) -> list[Signal]:
    """Review the ETag-tracking ("ETag supercookie") posture of captured responses.

    ``responses`` is a :class:`CapturedResponse`, a mapping (a response spec, or a
    bare headers mapping), or an iterable of those. Malformed items are skipped and
    reported with an ``etag_tracking.input-ignored`` signal; the function never
    raises on bad input. Returns signals sorted by review priority. The ETag value
    is redacted everywhere — evidence and detail carry only its length and a shape
    note, never the raw value. No payload or crafted tag is ever produced.
    """
    items, truncated = _as_items(responses)
    signals: list[Signal] = []
    records: list[tuple] = []
    ignored = 0
    capped = False
    for index, item in enumerate(items):
        resp = _coerce(item)
        if resp is None:
            ignored += 1
            continue
        try:
            produced, item_truncated, record = _analyze_one(resp, index)
        except Exception:
            ignored += 1
            continue
        for sig in produced:
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)
        if record is not None:
            records.append(record)
        truncated = truncated or item_truncated
        if capped:
            break

    if not capped:
        for sig in _cross_path_signals(records):
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)

    if ignored:
        signals.append(Signal(
            analyzer=ANALYZER, kind="etag_tracking.input-ignored",
            title="Some supplied items could not be read as responses and were skipped",
            severity="info", confidence=1.0, location="input",
            detail={"ignored_items": ignored},
            references=(_MDN_ETAG,),
        ))
    if truncated or capped:
        signals.append(Signal(
            analyzer=ANALYZER, kind="etag_tracking.input-truncated",
            title="Some input was dropped because an analysis bound was reached",
            severity="info", confidence=0.9, location="input",
            detail={
                "max_responses": MAX_RESPONSES,
                "max_header_pairs": MAX_HEADER_PAIRS,
                "max_header_value_chars": MAX_HEADER_VALUE_CHARS,
                "max_values_per_header": MAX_VALUES_PER_HEADER,
                "max_signals": MAX_SIGNALS,
                "signal_cap_reached": capped,
            },
            references=(_MDN_ETAG,),
        ))
    return sort_signals(signals)
