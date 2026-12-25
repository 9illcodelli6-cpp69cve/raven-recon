"""Passive Unicode-spoofing / normalization review surface from captured input.

This analyzer reads identifiers the operator has ALREADY captured (a URL, a body,
a header set) and points out the tokens a reviewer should look at first when
checking for Unicode confusable / homoglyph spoofing and normalization
collisions: hostnames, usernames, e-mail addresses, path segments and field
names / values whose characters mix scripts, impersonate ASCII letters, use IDNA
``xn--`` punycode, change under ``NFKC``/casefold, or hide combining marks,
zero-width or bidirectional-control characters.

It reads nothing from the network, resolves no host and decodes no punycode.
Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured input, redacted, so a human can inspect the exact code
points by hand and decide whether two identifiers could collide or whether a
name is impersonating another. It deliberately does NOT invent a spoofed
hostname, a look-alike username or any other crafted string to try -- a value
shown in ``evidence`` is one the operator already captured, with invisible or
combining characters rendered as ``U+XXXX`` so nothing hidden is emitted raw.

What is reported
----------------
* ``unicode_normalization.mixed-script`` -- one token mixes characters from more
  than one script (for example Latin and Cyrillic), a homoglyph-spoofing review
  priority.
* ``unicode_normalization.confusable-homoglyph`` -- a token contains characters
  confusable with ASCII (by a small built-in confusable table).
* ``unicode_normalization.idn-punycode`` -- a host label uses ``xn--`` punycode;
  the reviewer should compare the displayed host with the real one.
* ``unicode_normalization.normalization-collision`` -- a value changes under
  ``NFKC`` or special casefolding, so it could collide with another identifier
  after normalization.
* ``unicode_normalization.combining-or-invisible`` -- combining marks, zero-width
  characters or bidirectional-control characters are present.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that an identifier is malicious or that a collision is
  reachable.
* Script and confusable classification is a small built-in heuristic over
  :mod:`unicodedata`; it is not the full Unicode confusables data and is not
  exhaustive.
* Credential-named fields and credential-shaped values are never emitted.
* Input is bounded (requests, headers, body, token count, bytes per token);
  anything past a cap is dropped and recorded with an
  ``unicode_normalization.input-truncated`` signal.
"""
from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote, unquote_plus, urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "MAX_TOKEN_CHARS",
    "analyze_unicode_normalization",
]

ANALYZER = "unicode_normalization"

KINDS = (
    "unicode_normalization.mixed-script",
    "unicode_normalization.confusable-homoglyph",
    "unicode_normalization.idn-punycode",
    "unicode_normalization.normalization-collision",
    "unicode_normalization.combining-or-invisible",
    "unicode_normalization.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_TOKEN_CHARS = 4_096
MAX_FIELDS = 500
MAX_SIGNALS = 500
MAX_PAIRS = 500
MAX_PATH_SEGMENTS = 40
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
MAX_CODEPOINTS = 40
EVIDENCE_CHARS = 160

_REFERENCES = (
    "https://www.unicode.org/reports/tr39/",   # Unicode Security Mechanisms
    "https://www.unicode.org/reports/tr36/",   # Unicode Security Considerations
    "https://datatracker.ietf.org/doc/html/rfc3492",  # Punycode
    "https://datatracker.ietf.org/doc/html/rfc5890",  # IDNA definitions
    "https://owasp.org/www-community/attacks/Unicode_Encoding",
)

# ---------------------------------------------------------- confusable table
# Small built-in set of non-ASCII characters commonly confusable with an ASCII
# letter. Keyed by code point so this source file embeds no ambiguous literal.
_CONFUSABLE_CODEPOINTS = {
    # Cyrillic (lower)
    0x0430: "a", 0x0435: "e", 0x043E: "o", 0x0440: "p", 0x0441: "c",
    0x0443: "y", 0x0445: "x", 0x0456: "i", 0x0458: "j", 0x0455: "s",
    0x04BB: "h", 0x0501: "d", 0x051B: "q", 0x051D: "w", 0x0491: "r",
    # Cyrillic (upper)
    0x0410: "A", 0x0412: "B", 0x0415: "E", 0x041A: "K", 0x041C: "M",
    0x041D: "H", 0x041E: "O", 0x0420: "P", 0x0421: "C", 0x0422: "T",
    0x0423: "Y", 0x0425: "X", 0x0405: "S", 0x0406: "I", 0x0408: "J",
    # Greek (lower)
    0x03B1: "a", 0x03B5: "e", 0x03B9: "i", 0x03BA: "k", 0x03BD: "v",
    0x03BF: "o", 0x03C1: "p", 0x03C4: "t", 0x03C5: "u", 0x03C7: "x",
    # Greek (upper)
    0x0391: "A", 0x0392: "B", 0x0395: "E", 0x0396: "Z", 0x0397: "H",
    0x0399: "I", 0x039A: "K", 0x039C: "M", 0x039D: "N", 0x039F: "O",
    0x03A1: "P", 0x03A4: "T", 0x03A5: "Y", 0x03A7: "X",
    # Armenian / Latin-IPA look-alikes
    0x0585: "o", 0x0578: "n", 0x057D: "u", 0x0261: "g", 0x0251: "a",
}
_CONFUSABLE = {chr(cp): asc for cp, asc in _CONFUSABLE_CODEPOINTS.items()}

# Invisible / bidi code points that unicodedata.category alone does not always
# single out as noteworthy for an identifier review.
_ZERO_WIDTH = frozenset({0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E})
_BIDI = frozenset({
    0x200E, 0x200F, 0x061C, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2066, 0x2067, 0x2068, 0x2069,
})

# Script-group detection via the character's Unicode name (small heuristic).
_SCRIPT_KEYS = (
    ("LATIN", "latin"), ("CYRILLIC", "cyrillic"), ("GREEK", "greek"),
    ("ARABIC", "arabic"), ("HEBREW", "hebrew"), ("HANGUL", "hangul"),
    ("HIRAGANA", "han"), ("KATAKANA", "han"), ("CJK", "han"),
    ("BOPOMOFO", "han"), ("DEVANAGARI", "devanagari"),
    ("ARMENIAN", "armenian"), ("GEORGIAN", "georgian"),
    ("THAI", "thai"), ("CHEROKEE", "cherokee"),
)

# Request headers worth reading for identifiers. Values of any non-sensitive
# header are scanned too, but these are always considered.
_HEADER_SCANNED = frozenset({
    "host", "referer", "referrer", "origin", "from", "x-forwarded-host",
    "x-forwarded-for", "x-original-url", "x-rewrite-url", "x-user",
    "x-username", "x-forwarded-user",
})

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
_BARE_HOST = re.compile(r"[a-z0-9._\-]+", re.IGNORECASE)


def _name_words(name: str) -> list[str]:
    words: list[str] = []
    cur = ""
    for ch in str(name)[:128]:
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


# --------------------------------------------------------- character analysis

def _is_combining_or_invisible(ch: str) -> bool:
    cp = ord(ch)
    if cp in _ZERO_WIDTH or cp in _BIDI:
        return True
    category = unicodedata.category(ch)
    return category[0] == "M" or category in ("Cf", "Cc", "Co", "Cs")


def _script_of(ch: str) -> str | None:
    """Coarse script group for a letter, or ``None`` for a non-letter."""
    if not ch.isalpha():
        return None
    if ch.isascii():
        return "latin"
    try:
        name = unicodedata.name(ch)
    except ValueError:
        return "other"
    for key, group in _SCRIPT_KEYS:
        if key in name:
            return group
    return "other"


def _render(token: str) -> str:
    """Printable token with invisible/combining chars shown as ``<U+XXXX>``."""
    out: list[str] = []
    for ch in token:
        if _is_combining_or_invisible(ch) or not ch.isprintable():
            out.append(f"<U+{ord(ch):04X}>")
        else:
            out.append(ch)
    return "".join(out)


def _safe_token(token: str) -> str:
    if _looks_credential_value(token):
        return redact(token, 0)
    return clip(_render(token), EVIDENCE_CHARS)


def _codepoints(chars: Iterable[str]) -> list[str]:
    seen: list[str] = []
    for ch in chars:
        tag = f"U+{ord(ch):04X}"
        if tag not in seen:
            seen.append(tag)
        if len(seen) >= MAX_CODEPOINTS:
            break
    return seen


def _interesting(token: str) -> bool:
    return (not token.isascii()) or ("xn--" in token.lower())


@dataclass(frozen=True)
class _Finding:
    kind: str
    severity: str
    confidence: float
    extra: dict


def _findings_for_token(token: str) -> list[_Finding]:
    """All Unicode review findings a single token triggers (deterministic)."""
    findings: list[_Finding] = []

    invisible = [ch for ch in token if _is_combining_or_invisible(ch)]
    if invisible:
        findings.append(_Finding(
            "combining-or-invisible", "medium", 0.7,
            {"code_points": _codepoints(invisible),
             "count": len(invisible)}))

    scripts = set()
    for ch in token:
        group = _script_of(ch)
        if group:
            scripts.add(group)
    if len(scripts) >= 2:
        findings.append(_Finding(
            "mixed-script", "medium", 0.65,
            {"scripts": sorted(scripts)}))

    confusable = {}
    for ch in token:
        ascii_like = _CONFUSABLE.get(ch)
        if ascii_like and f"U+{ord(ch):04X}" not in confusable:
            confusable[f"U+{ord(ch):04X}"] = ascii_like
        if len(confusable) >= MAX_CODEPOINTS:
            break
    if confusable:
        findings.append(_Finding(
            "confusable-homoglyph", "medium", 0.6,
            {"confusable_with": confusable}))

    puny = [lab for lab in token.replace("@", ".").split(".")
            if lab.lower().startswith("xn--")][:MAX_CODEPOINTS]
    if puny:
        findings.append(_Finding(
            "idn-punycode", "low", 0.5,
            {"punycode_labels": [clip(lab, 80) for lab in puny]}))

    collision = _collision(token)
    if collision is not None:
        findings.append(_Finding(
            "normalization-collision", "low", 0.5,
            {"normalized": clip(_render(collision), EVIDENCE_CHARS)}))

    return findings


def _collision(token: str) -> str | None:
    """The NFKC / special-casefold form if it differs (non-ASCII only)."""
    if token.isascii():
        return None
    nfkc = unicodedata.normalize("NFKC", token)
    if nfkc != token:
        return nfkc
    folded = token.casefold()
    if folded != token and folded != token.lower():
        return folded
    return None


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the Unicode-surface map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    may be a mapping, an iterable of ``(name, value)`` pairs or a pasted header
    block. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Token:
    method: str
    target: str
    source: str        # url-host | path | query | form | json | header | *-name
    name: str
    value: str


# --------------------------------------------------------------- collection

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _header_pairs(headers: Any) -> list[tuple[str, str]]:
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


def _target(url: Any, method: str) -> str:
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


def _add_pairs(out: list[tuple[str, str]], source: str, encoded: str) -> None:
    for part in encoded.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        if sep:
            out.append((unquote_plus(key), unquote_plus(value)))
        else:
            out.append((f"{source}[bare]", unquote_plus(part)))


def _flatten_json(doc: Any) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES:
        path, node, depth = stack.pop()
        visited += 1
        if isinstance(node, str):
            out.append((path or "$", node))
        elif isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in reversed(list(node)[:MAX_JSON_NODES]):
                label = str(key)[:64]
                stack.append((f"{path}.{label}" if path else label,
                              node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
    return out


def _raw_fields(req: CapturedRequest, pairs: list[tuple[str, str]],
                ctype: str) -> list[tuple[str, str, str]]:
    raw: list[tuple[str, str, str]] = []   # (source, name, value)

    # --- URL: host, path segments, matrix params, query ---
    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            parts = urlsplit(text)
            path, query = parts.path, parts.query
            host = (parts.hostname or "").rstrip(".")
        except ValueError:
            path, query, host = "", text.partition("#")[0].partition("?")[2], ""
        if host:
            raw.append(("url-host", "host", host))
        segments = [s for s in path.split("/", MAX_PATH_SEGMENTS + 1) if s]
        for i, segment in enumerate(segments[:MAX_PATH_SEGMENTS]):
            head, sep, matrix = segment.partition(";")
            if head:
                raw.append(("path", f"path[{i}]", unquote(head)))
            if sep:
                for param in matrix.split(";", 8)[:8]:
                    key, eq, value = param.partition("=")
                    if eq:
                        raw.append(("path-param", unquote(key), unquote(value)))
        if query:
            pool: list[tuple[str, str]] = []
            _add_pairs(pool, "query", query)
            raw.extend(("query", k, v) for k, v in pool)

    # --- body: form or JSON ---
    body = req.body
    if body is not None:
        if isinstance(body, (Mapping, list, tuple)):
            raw.extend(("json", k, v) for k, v in _flatten_json(body))
        else:
            text = _as_text(body, MAX_BODY_CHARS).strip()
            if text:
                looks_json = text[:1] in "{["
                if "multipart/" in ctype:
                    pass
                elif "x-www-form-urlencoded" in ctype or (
                        "json" not in ctype and not looks_json and "=" in text
                        and "\n" not in text and "<" not in text[:200]):
                    pool = []
                    _add_pairs(pool, "form", text)
                    raw.extend(("form", k, v) for k, v in pool)
                elif "json" in ctype or looks_json:
                    try:
                        doc = json.loads(text)
                    except (ValueError, RecursionError):
                        doc = None
                    if doc is not None:
                        raw.extend(("json", k, v) for k, v in _flatten_json(doc))

    # --- headers (curated set plus any header with a non-ASCII value) ---
    for name, value in pairs:
        low = name.lower()
        if low not in _HEADER_SCANNED and value.isascii():
            continue
        raw.append(("header", name, value))
    return raw


def _collect_tokens(req: CapturedRequest) -> tuple[list[_Token], bool]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    pairs = _header_pairs(req.headers)
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    ctype = _as_text(ctype, 256).lower()

    tokens: list[_Token] = []
    capped = False
    for source, name, value in _raw_fields(req, pairs, ctype):
        name = str(name)[:256]
        value = _as_text(value, MAX_TOKEN_CHARS)
        if _is_sensitive_name(name) or _looks_credential_value(value):
            continue
        # The field name is an identifier too; scan it when non-ASCII.
        if _interesting(name):
            if len(tokens) >= MAX_FIELDS:
                capped = True
                break
            tokens.append(_Token(method, target, f"{source}-name", name, name))
        if _interesting(value):
            if len(tokens) >= MAX_FIELDS:
                capped = True
                break
            tokens.append(_Token(method, target, source, name, value))
    return tokens, capped


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether this token actually collides with, or impersonates, another "
    "identifier the application trusts; this signal is a review priority only."
)
_NEXT_INSPECT = (
    "Inspect the exact code points of this captured token by hand and compare "
    "it with the identifier it resembles; the value shown is your own captured "
    "input, not a verdict."
)
_NEXT_CONFIRM = (
    "Confirm by hand how the application normalises and compares this field "
    "before treating any collision as real."
)

_PHRASE = {
    "mixed-script": "mixes characters from more than one script",
    "confusable-homoglyph": "contains characters confusable with ASCII",
    "idn-punycode": "uses an xn-- punycode label",
    "normalization-collision": "changes under Unicode normalization",
    "combining-or-invisible": "contains combining, zero-width or bidi characters",
}


def _describe(tok: _Token, find: _Finding) -> tuple[list[str], list[str]]:
    safe = _safe_token(tok.name)
    where = (f"Request header '{safe}'" if tok.source == "header"
             else f"{tok.source.replace('-', ' ').capitalize()} token '{safe}'")
    observed = [f"{where} {_PHRASE[find.kind]}."]
    if find.kind == "mixed-script":
        observed.append("Scripts present: " + ", ".join(find.extra["scripts"]) + ".")
    elif find.kind == "confusable-homoglyph":
        observed.append("Confusable code points: "
                        + ", ".join(sorted(find.extra["confusable_with"])) + ".")
    elif find.kind == "idn-punycode":
        observed.append("Punycode label(s): "
                        + ", ".join(find.extra["punycode_labels"]) + ".")
    elif find.kind == "normalization-collision":
        observed.append("After normalization it becomes: "
                        f"{find.extra['normalized']}.")
    elif find.kind == "combining-or-invisible":
        observed.append("Code point(s): " + ", ".join(find.extra["code_points"]) + ".")
    inferred = [
        "A reviewer should check whether this token could be confused with, or "
        "normalise to, another identifier; this is a place to look, not an "
        "established finding."
    ]
    return observed, inferred


def _make_signal(tok: _Token, find: _Finding) -> Signal:
    safe_name = _safe_token(tok.name)
    observed, inferred = _describe(tok, find)
    location = clip(f"{tok.method} {tok.target} [{tok.source}:{safe_name}]", 300)
    title = clip(
        f"Unicode review candidate: {tok.source} token '{safe_name}' "
        f"{_PHRASE[find.kind]}", 200)
    detail = {
        "source": tok.source,
        "field": safe_name,
        "method": tok.method,
        "target": tok.target,
        "token": _safe_token(tok.value),
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_INSPECT, _NEXT_CONFIRM],
    }
    detail.update(find.extra)
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{find.kind}",
        title=title,
        severity=find.severity,
        confidence=find.confidence,
        evidence=_safe_token(tok.value),
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def _coerce(item: Any) -> CapturedRequest | None:
    if isinstance(item, CapturedRequest):
        return item
    if isinstance(item, Mapping):
        return CapturedRequest(
            url=item.get("url"),
            method=item.get("method", "GET") or "GET",
            headers=item.get("headers"),
            body=item.get("body"),
            content_type=item.get("content_type") or item.get("contentType"))
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedRequest(url=_as_text(item, MAX_URL_CHARS))
    return None


def analyze_unicode_normalization(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the Unicode-spoofing review surface of captured input. Sends nothing.

    Accepts one :class:`CapturedRequest`, a dict / string that can be coerced to
    one, or an iterable of these. Returns a deterministic, review-priority-sorted
    list of :class:`Signal`, one per captured identifier worth a Unicode
    confusable / normalization review. Evidence is redacted, invisible and
    combining characters are rendered as ``U+XXXX``, and no spoofed string is
    ever produced. Never raises on bad input: junk items are counted and
    reported with an ``input-truncated`` signal.
    """
    if requests is None:
        return []
    if isinstance(requests, (CapturedRequest, str, bytes, bytearray, Mapping)):
        seq: Iterable[Any] = [requests]
    else:
        try:
            seq = iter(requests)
        except TypeError:
            seq = [requests]

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = ignored = field_caps = 0
    capped = False
    for index, item in enumerate(seq):
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        req = _coerce(item)
        if req is None:
            ignored += 1
            continue
        tokens, hit_cap = _collect_tokens(req)
        if hit_cap:
            field_caps += 1
        for tok in tokens:
            for find in _findings_for_token(tok.value):
                key = (find.kind, tok.source, _safe_token(tok.name),
                       _safe_token(tok.value), tok.target)
                if key in seen:
                    continue
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                    break
                signals.append(_make_signal(tok, find))
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break

    if dropped or ignored or field_caps or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if ignored:
            reasons.append(f"{ignored} non-request item(s) could not be read and were ignored")
        if field_caps:
            reasons.append(f"{field_caps} request(s) had more than {MAX_FIELDS} tokens")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Unicode surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "ignored_items": ignored,
                    "token_caps_hit": field_caps, "signal_cap_reached": capped},
            references=_REFERENCES))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
