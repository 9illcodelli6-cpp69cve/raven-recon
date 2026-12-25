"""Passive URL-path-confusion / normalization review surface from captured requests.

This analyzer reads the *path* of requests the operator has ALREADY captured and
points out the paths a reviewer should look at first when checking whether two
layers (a reverse proxy, a CDN cache, an application router, an access-control
filter) might normalise the same path differently and so let a request reach a
route or a cache key it should not. It is NOT a file-read / LFI analyzer: it does
not care whether a value escapes a directory on disk (that is
``raven.analyzers.path_traversal``); it cares about *routing / cache / access-control*
confusion between components that each parse the path in their own way.

It reads nothing from disk, opens nothing, resolves nothing and executes nothing.
Signals are review priorities, never vulnerability verdicts: the analyzer only
flags shapes already present in the researcher's own captured URL so a human can
replay the request by hand and compare how each layer treats it. It recognises
SHAPES only and NEVER invents a bypass string — a value shown in ``evidence`` is
the operator's own capture, clipped and redacted, not a crafted attack string.

What is reported
----------------
* ``path_confusion.encoded-slash-or-dot`` — the captured path carries an encoded
  separator (``%2f`` / ``%5c``) or a double-encoded dot / slash / backslash
  (``%252f`` / ``%252e`` / ``%255c``); layers often decode these at different
  times (highest review priority here).
* ``path_confusion.dot-segment`` — the path contains a single- or double-dot
  segment, literal or ``%2e``-encoded, that different normalisers may collapse
  differently.
* ``path_confusion.double-slash`` — the path contains an empty segment (``//``)
  that one layer may keep and another may fold away.
* ``path_confusion.trailing-variant`` — a trailing dot, a matrix / path
  parameter (``;``), a fake-extension shape or a trailing slash on a file-like
  last segment that can shift a cache key or a route match.
* ``path_confusion.case-variant`` (info) — a mixed-case path segment, worth a
  look only if the route is served case-insensitively while an access rule is
  case-sensitive.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that any two layers actually disagree. A flagged shape
  may be entirely normal for the application.
* Shape recognition is a small string heuristic over the captured path; it is
  not a URL normaliser and does not reproduce how any particular server decodes
  a path.
* Only the request path (from the URL and from a curated set of path-carrying
  request headers) is read; query strings and bodies are out of scope here.
* Credential-shaped values and user-info parts of a URL are redacted before any
  text is emitted.
* Input is bounded (requests, headers, path length, segment count); anything
  past a cap is dropped and recorded with a ``path_confusion.input-truncated``
  signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "MAX_HEADERS",
    "MAX_PATH_CHARS",
    "MAX_PATH_SEGMENTS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "PATH_HEADERS",
    "analyze_path_confusion",
]

ANALYZER = "path_confusion"

KINDS = (
    "path_confusion.encoded-slash-or-dot",
    "path_confusion.dot-segment",
    "path_confusion.double-slash",
    "path_confusion.trailing-variant",
    "path_confusion.case-variant",
    "path_confusion.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_PATH_CHARS = 8_192
MAX_PATH_SEGMENTS = 60
MAX_SIGNALS = 500
EVIDENCE_CHARS = 160

_REFERENCES = (
    "https://www.rfc-editor.org/rfc/rfc3986#section-6",
    "https://url.spec.whatwg.org/#path-state",
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "11.1-Testing_Directory_Traversal_File_Include",
)

# Request headers that commonly carry a path a front-end may route or cache on.
PATH_HEADERS = frozenset({
    "destination", "x-original-url", "x-rewrite-url", "x-forwarded-path",
})

# --------------------------------------------------------- shape -> kind map
_SHAPE_KIND = {
    "double-encoded": "encoded-slash-or-dot",
    "encoded-separator": "encoded-slash-or-dot",
    "dot-segment": "dot-segment",
    "encoded-dot-segment": "dot-segment",
    "double-slash": "double-slash",
    "matrix-param": "trailing-variant",
    "fake-extension": "trailing-variant",
    "trailing-dot": "trailing-variant",
    "trailing-slash-on-file": "trailing-variant",
    "mixed-case": "case-variant",
}
# Highest review priority first.
_KIND_ORDER = (
    "encoded-slash-or-dot",
    "dot-segment",
    "double-slash",
    "trailing-variant",
    "case-variant",
)
_KIND_META = {
    "encoded-slash-or-dot": ("medium", 0.6),
    "dot-segment": ("medium", 0.55),
    "double-slash": ("low", 0.45),
    "trailing-variant": ("low", 0.4),
    "case-variant": ("info", 0.3),
}

_DOUBLE_ENC = ("%252f", "%252e", "%255c")
_ENC_SEP = ("%2f", "%5c")
_FAKE_EXT = re.compile(r";[^/]*\.[A-Za-z0-9]{1,8}")

# --------------------------------------------------------------- credentials
_SENSITIVE_PARTS = ("token", "passw", "secret", "session", "sessid",
                    "credential", "apikey", "bearer", "signature", "passphrase",
                    "passcode", "csrf", "xsrf")
_SENSITIVE_WORDS = frozenset({
    "key", "keys", "pass", "pwd", "auth", "authorization", "cookie", "cookies",
    "jwt", "sid", "otp", "sig",
})
_SECRET_VALUE_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_", "github_" + "pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "-----" + "BEGIN",
)
_SECRET_QUERY_KEY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|"
    r"apikey|secret|session(?:id)?|sig|signature|password|passwd|pwd|auth|"
    r"code|jwt|key)=[^&#\s]+"
)


def _name_words(name: str) -> list[str]:
    words: list[str] = []
    cur = ""
    for ch in str(name)[:128]:
        if ch.isalnum():
            cur += ch
        elif cur:
            words.append(cur)
            cur = ""
    if cur:
        words.append(cur)
    return [w.lower() for w in words]


def _is_sensitive_name(name: str) -> bool:
    if str(name).strip().lower() in SENSITIVE_HEADERS:
        return True
    for word in _name_words(name):
        if word in _SENSITIVE_WORDS:
            return True
        if any(part in word for part in _SENSITIVE_PARTS):
            return True
    return False


def _looks_credential_value(value: str) -> bool:
    text = value.strip()
    if text.startswith("eyJ") and text.count(".") >= 2 and len(text) >= 20:
        return True
    if text.startswith(_SECRET_VALUE_PREFIXES):
        return True
    return text[:8].lower().startswith(("bearer ", "basic ", "digest "))


def _safe_name(name: Any) -> str:
    text = str(name)
    return redact(text) if _looks_credential_value(text) else clip(text, 60)


# --------------------------------------------------------- shape detection

def _detect(path: str) -> tuple[str, ...]:
    """Path-confusion shapes already present in a captured path (ordered)."""
    if not path:
        return ()
    raw = path[:MAX_PATH_CHARS]
    low = raw.lower()
    shapes: list[str] = []

    if any(m in low for m in _DOUBLE_ENC):
        shapes.append("double-encoded")
    if any(m in low for m in _ENC_SEP):
        shapes.append("encoded-separator")

    segments = raw.split("/", MAX_PATH_SEGMENTS + 2)[:MAX_PATH_SEGMENTS + 1]
    nonempty = [s for s in segments if s]
    dot = enc_dot = False
    for seg in segments:
        if not seg:
            continue
        head = seg.split(";", 1)[0]
        if head in (".", ".."):
            dot = True
        else:
            norm = head.lower().replace("%2e", ".")
            if norm in (".", ".."):
                enc_dot = True
    if dot:
        shapes.append("dot-segment")
    if enc_dot:
        shapes.append("encoded-dot-segment")

    if "//" in raw:
        shapes.append("double-slash")

    if ";" in raw:
        shapes.append("matrix-param")
        if _FAKE_EXT.search(raw):
            shapes.append("fake-extension")

    last_head = nonempty[-1].split(";", 1)[0] if nonempty else ""
    last_norm = last_head.lower().replace("%2e", ".")
    if (raw.endswith(".") and last_head.endswith(".")
            and last_head not in (".", "..") and last_norm not in (".", "..")):
        shapes.append("trailing-dot")
    if (raw.endswith("/") and raw != "/" and "." in last_head
            and last_head not in (".", "..")):
        shapes.append("trailing-slash-on-file")

    for seg in segments:
        if not seg:
            continue
        core = seg.split(";", 1)[0].replace("-", "").replace("_", "").replace(".", "")
        if (2 <= len(core) <= 40 and core.isascii() and core.isalpha()
                and any(c.isupper() for c in core)
                and any(c.islower() for c in core)):
            shapes.append("mixed-case")
            break
    return tuple(shapes)


def _choose_kind(shapes: tuple[str, ...]) -> str | None:
    kinds = {_SHAPE_KIND[s] for s in shapes if s in _SHAPE_KIND}
    for kind in _KIND_ORDER:
        if kind in kinds:
            return kind
    return None


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the path-confusion map reads.

    ``url`` may be an absolute URL or just a path (with an optional query that is
    ignored here). ``headers`` may be a mapping, an iterable of ``(name, value)``
    pairs or a pasted header block. ``content_type`` is accepted for symmetry
    with the other analyzers and is not used. Nothing here is read from disk or
    sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Field:
    index: int
    method: str
    target: str
    source: str        # url | header
    name: str
    path: str
    is_header: bool = False


# --------------------------------------------------------------- collection

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    """Normalise a header mapping / pair list / pasted block; bounded."""
    pairs: list[tuple[str, str]] = []

    def push(name: Any, value: Any) -> bool:
        if len(pairs) >= MAX_HEADERS:
            return False
        if isinstance(value, (list, tuple)):
            for item in value:
                if not push(name, item):
                    return False
            return True
        key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
        if not key or " " in key:
            return True
        pairs.append((key, _as_text(value, MAX_HEADER_VALUE_CHARS).strip()))
        return True

    if headers is None:
        return pairs
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 300))
        for line in block.split("\n", MAX_HEADERS * 2)[:MAX_HEADERS * 2]:
            nm, sep, val = line.partition(":")
            if not sep or not nm.strip() or " " in nm.strip():
                continue
            if not push(nm, val.strip()):
                break
        return pairs
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if not push(name, value):
                break
        return pairs
    if isinstance(headers, (list, tuple)):
        for item in headers:
            if isinstance(item, Mapping) and "name" in item and "value" in item:
                ok = push(item["name"], item["value"])
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                ok = push(item[0], item[1])
            else:
                continue
            if not ok:
                break
        return pairs
    return pairs


def _url_path(url: Any) -> str:
    if url is None:
        return ""
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return ""
    try:
        return urlsplit(text).path
    except ValueError:
        return text.split("#", 1)[0].split("?", 1)[0]


def _header_path(value: str) -> str:
    v = value.strip()
    if "://" in v:
        try:
            return urlsplit(v).path
        except ValueError:
            pass
    return v.split("#", 1)[0].split("?", 1)[0]


def _target(url: Any, path: str) -> str:
    if url is None:
        return clip(path or "/", 200) or "/"
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return clip(path or "/", 200) or "/"
    try:
        parts = urlsplit(text)
        host = parts.hostname or ""
        port = parts.port
        scheme = parts.scheme.lower()
    except ValueError:
        host, port, scheme = "", None, ""
    if scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{path or '/'}", 200)
    return clip(path or "/", 200) or "/"


def _collect_fields(index: int, req: CapturedRequest) -> list[_Field]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    fields: list[_Field] = []

    url_path = _url_path(req.url)
    if url_path:
        fields.append(_Field(index, method, _target(req.url, url_path),
                             "url", "(path)", url_path, False))

    for name, value in _header_pairs(req.headers):
        if len(fields) >= MAX_HEADERS:
            break
        if name.lower() not in PATH_HEADERS:
            continue
        value = _as_text(value, MAX_HEADER_VALUE_CHARS)
        if _is_sensitive_name(name) or _looks_credential_value(value):
            continue
        hpath = _header_path(value)
        if not hpath:
            continue
        fields.append(_Field(index, method, _target(req.url, url_path or "/"),
                             "header", name, hpath, True))
    return fields


# ------------------------------------------------------------------ evidence

def _mask_userinfo(text: str) -> str:
    head, sep, rest = text.partition("://")
    if not sep:
        return text
    end = len(rest)
    for mark in "/?#":
        pos = rest.find(mark)
        if pos != -1:
            end = min(end, pos)
    authority = rest[:end]
    if "@" not in authority:
        return text
    userinfo, _, hostpart = authority.rpartition("@")
    return f"{head}://{redact(userinfo, 0)}@{hostpart}{rest[end:]}"


def _redact_display(text: str) -> str:
    v = text.strip()
    if _looks_credential_value(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        v,
    )
    return v


def _evidence(fld: _Field) -> str:
    if fld.is_header:
        body = f"header {_safe_name(fld.name)} path: {_redact_display(fld.path)}"
    else:
        body = f"url path: {_redact_display(fld.target)}"
    return clip(body, EVIDENCE_CHARS)


# ------------------------------------------------------------------- signals

_SHAPE_WORDS = {
    "double-encoded": "a double-encoded dot, slash or backslash",
    "encoded-separator": "an encoded path separator",
    "dot-segment": "a single- or double-dot path segment",
    "encoded-dot-segment": "an encoded single- or double-dot path segment",
    "double-slash": "an empty path segment (a doubled separator)",
    "matrix-param": "a matrix / path parameter",
    "fake-extension": "a fake-extension shape appended to a segment",
    "trailing-dot": "a trailing dot on the last segment",
    "trailing-slash-on-file": "a trailing slash on a file-like last segment",
    "mixed-case": "a mixed-case path segment",
}
_TITLE_WORDS = {
    "encoded-slash-or-dot": "carries an encoded or double-encoded separator / dot",
    "dot-segment": "contains a dot path segment",
    "double-slash": "contains an empty path segment",
    "trailing-variant": "carries a trailing or matrix-parameter path variant",
    "case-variant": "uses a mixed-case path segment",
}

_NOT_ESTABLISHED = (
    "Whether any two layers in front of the application actually normalise this "
    "path differently, and whether that reaches a route, cache key or access rule "
    "it should not; this signal is a review priority only."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand and compare how the front-end proxy, "
    "the cache and the application each resolve the path; the value shown is your "
    "own captured input, not a verdict."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether the authorization check and the router agree on the "
    "resolved path before treating this as a finding."
)


def _describe(fld: _Field, shapes: tuple[str, ...], kind: str) -> tuple[list[str], list[str]]:
    where = (f"Request header '{_safe_name(fld.name)}'" if fld.is_header
             else "The captured request path")
    phrases = [_SHAPE_WORDS[s] for s in shapes if s in _SHAPE_WORDS]
    observed = [f"{where} already contains {', and '.join(phrases)}."] if phrases else [
        f"{where} is flagged for a path-normalisation review."]
    inferred = [
        "Different components may each resolve this path in their own way; a "
        "reviewer can check by hand whether that disagreement changes which route, "
        "cache entry or access rule applies. This is a place to look, not an "
        "established finding."
    ]
    if kind == "encoded-slash-or-dot":
        inferred.append("An encoded or double-encoded separator is a common source "
                        "of layer-to-layer normalisation disagreement and is worth "
                        "reviewing first.")
    elif kind == "case-variant":
        inferred.append("A mixed-case segment matters only if the route is served "
                        "case-insensitively while an access rule is case-sensitive.")
    return observed, inferred


def _make_signal(fld: _Field, shapes: tuple[str, ...], kind: str) -> Signal:
    severity, confidence = _KIND_META[kind]
    observed, inferred = _describe(fld, shapes, kind)
    location = clip(
        f"{fld.method} {fld.target} [{fld.source}: {', '.join(shapes)}]", 300)
    subject = (f"header '{_safe_name(fld.name)}'" if fld.is_header
               else "request path")
    title = clip(
        f"Path-confusion review candidate: {subject} {_TITLE_WORDS[kind]}", 200)
    detail = {
        "source": fld.source,
        "field": _safe_name(fld.name),
        "method": fld.method,
        "target": fld.target,
        "shapes": list(shapes),
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_REPLAY, _NEXT_CONFIRM],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{kind}",
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=_evidence(fld),
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def analyze_path_confusion(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the URL-path-confusion / normalization review surface of captures.

    Reads only the request path (from the URL and curated path-carrying headers),
    sends nothing and reads nothing from disk. Accepts one :class:`CapturedRequest`
    or an iterable of them. Returns a deterministic, review-priority-sorted list of
    :class:`Signal`, one per captured path worth a normalisation review. Evidence
    is the operator's own captured path, redacted; no bypass string is ever
    produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_path_confusion expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_path_confusion expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_path_confusion expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        for fld in _collect_fields(index, req):
            shapes = _detect(fld.path)
            kind = _choose_kind(shapes)
            if kind is None:
                continue
            key = (kind, fld.source, _safe_name(fld.name), shapes, fld.target,
                   fld.is_header)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_signal(fld, shapes, kind))
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break
    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Path-confusion surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
