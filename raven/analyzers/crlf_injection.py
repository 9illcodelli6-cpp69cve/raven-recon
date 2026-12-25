"""Passive CRLF / HTTP-response-splitting review-surface map from captured requests.

This analyzer reads request/response pairs the operator has ALREADY captured
(a URL, a body, a header set, and the response's headers) and points out the
inputs a reviewer should look at first when checking for CR/LF (carriage-return /
line-feed) injection and HTTP response splitting — the case where a value flows
unneutralised into a response header and the CR/LF boundary between header and
body can be influenced:

* a captured request value that ALREADY carries a CR/LF shape — a raw carriage
  return or line feed, a percent-encoded ``%0d`` / ``%0a``, a double-encoded
  ``%250d`` / ``%250a``, an IIS ``%u000d`` / ``%u000a`` escape, a Unicode line /
  paragraph separator, or an overlong-UTF-8 CR/LF bypass shape;
* a captured request value that is REFLECTED into a response header value (read
  from ``response_headers``), e.g. a ``Location`` or ``Set-Cookie`` whose content
  carries attacker-influenced input; and
* a parameter whose *name* reads like a response-header sink (``url``,
  ``location``, ``redirect``, ``lang``, ``cookie``, ``header`` …), worth reviewing
  as a value that may reach a response header even when its captured value is
  plain.

It sends nothing, follows nothing and splits nothing.
Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can read the server code by hand and
confirm whether (if anywhere) a CR/LF shape survives into a response header. It
recognises CR/LF *shapes* only and deliberately does NOT invent, mutate or
suggest a header-splitting string — a value shown in ``evidence`` is one the
operator already captured, clipped and redacted, never a crafted attack string.

What is reported
----------------
* ``crlf_injection.crlf-in-input`` — a captured request parameter / field value
  already contains a CR/LF shape (raw, encoded, double-encoded, Unicode or
  overlong). The CR/LF characters are the researcher's own captured data,
  reported for a manual look — never presented as a payload.
* ``crlf_injection.input-reflected-in-header`` — a captured request input value
  is present inside a captured response header value (e.g. ``Location`` /
  ``Set-Cookie``); only the input field and the header *name* are shown, never
  the header value. A reflection that also carries a CR/LF shape is the higher
  response-splitting review priority.
* ``crlf_injection.header-named-sink`` — a parameter / field name reads like a
  response-header sink, so it is worth reviewing even when its captured value is
  an ordinary literal with no CR/LF shape.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a value reaches a response header, that a CR/LF
  survives neutralisation, or that any splitting occurs. Absent facts are "to be
  confirmed". A CR/LF shape or a reflection may be the application's normal
  behaviour; it is flagged because it is worth a manual look.
* Recognition is a string / name heuristic; reflection is a plain substring test
  over the researcher's own captured values and never resolves or fetches.
* Credential-named fields and credential-shaped values are never emitted, and
  user-info / token parts of a URL value are redacted; a response header value
  is never printed (only its name), so a ``Set-Cookie`` secret cannot leak.
* Input is bounded (requests, headers, body, field counts, bytes per value);
  anything past a cap is dropped and recorded with a
  ``crlf_injection.input-truncated`` signal.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote, unquote_plus, urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "HEADER_SINK_NAME_KEYWORDS",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_HEADERS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "MAX_VALUE_CHARS",
    "MIN_REFLECT_CHARS",
    "analyze_crlf_injection",
]

ANALYZER = "crlf_injection"

KINDS = (
    "crlf_injection.crlf-in-input",
    "crlf_injection.input-reflected-in-header",
    "crlf_injection.header-named-sink",
    "crlf_injection.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_VALUE_CHARS = 4_096
MAX_FIELDS = 500
MAX_SIGNALS = 500
MAX_PAIRS = 500
MAX_PATH_SEGMENTS = 40
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
MAX_REFLECT_HEADERS = 20
MIN_REFLECT_CHARS = 6          # shorter inputs match too much header text to mean anything
EVIDENCE_CHARS = 120

_REFERENCES = (
    "https://owasp.org/www-community/attacks/HTTP_Response_Splitting",
    "https://cwe.mitre.org/data/definitions/113.html",
    "https://cwe.mitre.org/data/definitions/93.html",
    "https://www.rfc-editor.org/rfc/rfc9110#name-field-values",
)

# --------------------------------------------------------- name-keyword lists
# Whole-word (camelCase / snake / kebab aware) matches. The brief's core list
# plus a tight set of close synonyms that plausibly reach a RESPONSE HEADER.
# (Pure redirect-target names like "next"/"goto"/"dest" are left to the
# open-redirect analyzer; this list is header-sink flavoured on purpose.)
HEADER_SINK_NAME_KEYWORDS = frozenset({
    # brief core
    "url", "location", "redirect", "lang", "cookie", "header",
    # close synonyms with a response-header meaning
    "uri", "redir", "language", "locale", "charset", "encoding", "setcookie",
    "referer", "referrer", "origin", "host", "filename", "download",
    "disposition", "contenttype", "contentdisposition", "link", "refresh",
    "jsonp", "callback",
})
# Only long, unambiguous keywords are matched as substrings of a glued name
# (so a short word like "url" never matches inside "curl").
_SUBSTRING_KEYWORDS = (
    "location", "redirect", "language", "setcookie", "referer", "referrer",
    "contenttype", "contentdisposition", "disposition", "filename", "refresh",
    "callback",
)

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

# Note: "cookie" is a header-sink keyword above AND a sensitive word below. A
# field literally named a credential (e.g. "cookie") is dropped as sensitive
# BEFORE name keywords are consulted, so it never produces a signal.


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


def _name_keywords(name: str) -> list[str]:
    """Header-sink-suggestive keywords found in a field name (order-stable)."""
    words = _name_words(name)
    hits: list[str] = []
    for word in words:
        if word in HEADER_SINK_NAME_KEYWORDS and word not in hits:
            hits.append(word)
    joined = "".join(words)
    for keyword in _SUBSTRING_KEYWORDS:
        if keyword in joined and keyword not in hits:
            hits.append(keyword)
    return hits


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


# ----------------------------------------------------- CR/LF shape recognition

def _crlf_shapes(raw: str, decoded: str) -> tuple[str, ...]:
    """Neutral labels of the CR/LF shapes already present in a captured value.

    Recognition is by plain substring test over the researcher's OWN captured
    value (its raw, pre-decode form and its URL-decoded form); nothing is built,
    decoded further or emitted. The labels name character shapes, not an attack.
    """
    dec = decoded[:MAX_VALUE_CHARS]
    raw_low = raw[:MAX_VALUE_CHARS].lower()
    labels: list[str] = []

    def add(label: str) -> None:
        if label not in labels:
            labels.append(label)

    # --- raw control characters in the decoded value (compound first) ---
    if "\r\n" in dec:
        add("raw-crlf")
    if "\r" in dec and "\r\n" not in dec:
        add("raw-cr")
    if "\n" in dec and "\r\n" not in dec:
        add("raw-lf")

    # --- percent-encoded forms in the raw, pre-decode value ---
    if "%0d%0a" in raw_low:
        add("encoded-crlf")
    if "%0d" in raw_low and "%0d%0a" not in raw_low:
        add("encoded-cr")
    if "%0a" in raw_low and "%0d%0a" not in raw_low:
        add("encoded-lf")

    # --- double-encoded forms ---
    if "%250d" in raw_low:
        add("double-encoded-cr")
    if "%250a" in raw_low:
        add("double-encoded-lf")

    # --- IIS-style %u00xx escapes ---
    if "%u000d" in raw_low:
        add("unicode-escaped-cr")
    if "%u000a" in raw_low:
        add("unicode-escaped-lf")

    # --- Unicode line / paragraph separators (raw or still-percent-encoded) ---
    if "\u2028" in dec or "%e2%80%a8" in raw_low:
        add("unicode-line-separator")
    if "\u2029" in dec or "%e2%80%a9" in raw_low:
        add("unicode-paragraph-separator")

    # --- overlong-UTF-8 CR/LF bypass shapes (U+560A / U+560D) ---
    if "\u560a" in dec or "%e5%98%8a" in raw_low:
        add("overlong-utf8-lf")
    if "\u560d" in dec or "%e5%98%8d" in raw_low:
        add("overlong-utf8-cr")

    return tuple(labels)


# ------------------------------------------------------------- the decisions

@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    shapes: tuple
    name_keywords: tuple
    response_header: str


def _decisions_for_field(fld: "_Field", reflected: list[str]) -> list[_Decision]:
    """Zero or more review decisions for one captured field.

    ``reflected`` is the list of response-header names whose captured value
    contains this field's value. A ``synthetic`` name (a positional path
    segment) carries no real parameter name, so its name keywords are ignored
    and only the value's own shape / reflection can produce a signal.
    """
    shapes = _crlf_shapes(fld.raw, fld.value)
    name_kw = () if fld.synthetic_name else tuple(_name_keywords(fld.name))
    commanded = bool(name_kw)
    out: list[_Decision] = []

    if shapes:
        if commanded:
            out.append(_Decision("crlf-in-input", "medium", 0.6, shapes, name_kw, ""))
        else:
            out.append(_Decision("crlf-in-input", "low", 0.5, shapes, name_kw, ""))
    elif commanded:
        out.append(_Decision("header-named-sink", "info", 0.4, (), name_kw, ""))

    for hname in reflected[:MAX_REFLECT_HEADERS]:
        if shapes:
            out.append(_Decision("input-reflected-in-header", "high", 0.65,
                                 shapes, name_kw, hname))
        else:
            out.append(_Decision("input-reflected-in-header", "medium", 0.6,
                                 (), name_kw, hname))
    return out


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request / response pair reduced to its CRLF review surface.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    and ``response_headers`` may each be a mapping, an iterable of
    ``(name, value)`` pairs or a pasted header block. ``response_status`` is an
    optional integer. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None
    response_headers: Any = None
    response_status: Any = None


@dataclass(frozen=True)
class _Field:
    index: int
    method: str
    target: str
    source: str        # query | path | path-param | form | json
    name: str
    value: str         # decoded captured value
    raw: str           # pre-decode captured value (for encoded-CRLF detection)
    synthetic_name: bool = False   # positional name, not a real key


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


def _add_pairs(out: list[tuple[str, str, str]], encoded: str) -> None:
    """Append (name, raw_value, decoded_value) triples from a query/form string."""
    for part in encoded.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        if sep:
            out.append((unquote_plus(key), value, unquote_plus(value)))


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


def _collect_fields(index: int, req: CapturedRequest) -> list[_Field]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    pairs = _header_pairs(req.headers)
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    ctype = _as_text(ctype, 256).lower()

    raw: list[tuple[str, str, str, str]] = []   # (source, name, raw_value, decoded)

    # --- URL: path segments, matrix params, query ---
    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            parts = urlsplit(text)
            path, query = parts.path, parts.query
        except ValueError:
            path, query = "", text.partition("#")[0].partition("?")[2]
        segments = [s for s in path.split("/", MAX_PATH_SEGMENTS + 1) if s]
        for i, segment in enumerate(segments[:MAX_PATH_SEGMENTS]):
            head, sep, matrix = segment.partition(";")
            if head:
                raw.append(("path", f"path[{i}]", head, unquote(head)))
            if sep:
                for param in matrix.split(";", 8)[:8]:
                    key, eq, value = param.partition("=")
                    if eq:
                        raw.append(("path-param", unquote(key), value, unquote(value)))
        if query:
            pool: list[tuple[str, str, str]] = []
            _add_pairs(pool, query)
            raw.extend(("query", k, rv, dv) for k, rv, dv in pool)

    # --- body: form or JSON ---
    body = req.body
    if body is not None:
        if isinstance(body, (Mapping, list, tuple)):
            raw.extend(("json", k, v, v) for k, v in _flatten_json(body))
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
                    _add_pairs(pool, text)
                    raw.extend(("form", k, rv, dv) for k, rv, dv in pool)
                elif "json" in ctype or looks_json:
                    try:
                        doc = json.loads(text)
                    except (ValueError, RecursionError):
                        doc = None
                    if doc is not None:
                        raw.extend(("json", k, v, v) for k, v in _flatten_json(doc))

    fields: list[_Field] = []
    for source, name, raw_value, decoded in raw:
        if len(fields) >= MAX_FIELDS:
            break
        name = str(name)[:256]
        raw_value = _as_text(raw_value, MAX_VALUE_CHARS)
        decoded = _as_text(decoded, MAX_VALUE_CHARS)
        if _is_sensitive_name(name) or _looks_credential_value(decoded):
            continue
        synthetic = source == "path"
        fields.append(_Field(index, method, target, source, name, decoded,
                             raw_value, synthetic))
    return fields


def _reflected_into(value: str, resp_pairs: list[tuple[str, str]]) -> list[str]:
    """Response-header names whose captured value contains this input value.

    Plain substring test over the operator's OWN captured response; nothing is
    resolved or emitted, and the header value itself is never returned (only its
    name), so a credential-bearing header value cannot leak.
    """
    needle = value.strip()
    if len(needle) < MIN_REFLECT_CHARS:
        return []
    names: list[str] = []
    for name, hval in resp_pairs:
        if needle in hval and name not in names:
            names.append(name)
            if len(names) >= MAX_REFLECT_HEADERS:
                break
    return names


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


def _redact_value(value: str) -> str:
    v = value.strip()
    if _looks_credential_value(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        v,
    )
    return v


def _evidence(fld: _Field, dec: _Decision) -> str:
    base = f"{fld.source} {_safe_name(fld.name)} = {_redact_value(fld.value)}"
    if dec.response_header:
        base += f" -> response header {clip(dec.response_header, 60)}"
    return clip(base, EVIDENCE_CHARS)


# ------------------------------------------------------------------- signals

_SHAPE_WORDS = {
    "raw-crlf": "a raw CR+LF pair",
    "raw-cr": "a raw carriage return",
    "raw-lf": "a raw line feed",
    "encoded-crlf": "a percent-encoded CR+LF (%0d%0a)",
    "encoded-cr": "a percent-encoded carriage return (%0d)",
    "encoded-lf": "a percent-encoded line feed (%0a)",
    "double-encoded-cr": "a double-encoded carriage return (%250d)",
    "double-encoded-lf": "a double-encoded line feed (%250a)",
    "unicode-escaped-cr": "an IIS-style unicode carriage return (%u000d)",
    "unicode-escaped-lf": "an IIS-style unicode line feed (%u000a)",
    "unicode-line-separator": "a Unicode line separator (U+2028)",
    "unicode-paragraph-separator": "a Unicode paragraph separator (U+2029)",
    "overlong-utf8-lf": "an overlong-UTF-8 line-feed shape (U+560A)",
    "overlong-utf8-cr": "an overlong-UTF-8 carriage-return shape (U+560D)",
}

_TITLE_PHRASE = {
    "crlf-in-input": "carries a CR/LF (response-splitting) shape",
    "input-reflected-in-header": "is reflected into a response header",
    "header-named-sink": "is named like a response-header sink",
}

_NOT_ESTABLISHED = (
    "Whether the application copies this field into a response header, and "
    "whether any CR/LF shape survives neutralisation there; this signal is a "
    "review priority only."
)
_NEXT_REVIEW = (
    "Read the server-side code that builds the response header from this field "
    "by hand and confirm how the captured input is handled; the value shown is "
    "your own captured input, not a verdict."
)
_NEXT_TRACE = (
    "Trace this field from where it enters the application to any "
    "response-header-writing sink, sending nothing new."
)


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    observed: list[str] = []
    where = f"{fld.source.capitalize()} field '{_safe_name(fld.name)}'"
    if dec.name_keywords:
        observed.append(
            f"{where} has a name that reads like a response-header sink "
            f"(matched: {', '.join(dec.name_keywords)}).")
    else:
        observed.append(f"{where} is flagged for a CR/LF review.")
    if dec.shapes:
        words = ", ".join(_SHAPE_WORDS.get(s, s) for s in dec.shapes)
        observed.append(
            f"Its captured value already contains a CR/LF shape ({words}).")
    if dec.response_header:
        observed.append(
            f"Its captured value is present inside the response header "
            f"'{clip(dec.response_header, 60)}' (substring match on your own "
            f"captured response; the header value itself is not shown).")
    inferred = [
        "If the server writes this field into a response header without "
        "neutralising CR/LF, a reviewer should examine how the captured input "
        "is handled; this is a place to look, not an established finding."
    ]
    return observed, inferred


def _make_signal(fld: _Field, dec: _Decision) -> Signal:
    observed, inferred = _describe(fld, dec)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{_safe_name(fld.name)}]", 300)
    title = clip(
        f"CRLF / response-splitting review candidate: {fld.source} input "
        f"'{_safe_name(fld.name)}' {_TITLE_PHRASE[dec.kind]}",
        200)
    detail = {
        "source": fld.source,
        "field": _safe_name(fld.name),
        "method": fld.method,
        "target": fld.target,
        "shapes": list(dec.shapes),
        "name_keywords": list(dec.name_keywords),
        "response_header": clip(dec.response_header, 60),
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_REVIEW, _NEXT_TRACE],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{dec.kind}",
        title=title,
        severity=dec.severity,
        confidence=dec.confidence,
        evidence=_evidence(fld, dec),
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def analyze_crlf_injection(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the CRLF / response-splitting review surface of captured requests.

    Sends nothing, follows nothing and splits nothing. Accepts one
    :class:`CapturedRequest` or an iterable of them. Returns a deterministic,
    review-priority-sorted list of :class:`Signal`, one per captured input worth
    a CR/LF / header-injection review. Evidence is the researcher's own redacted
    capture; no header-splitting string is ever built, and a response header
    value is never printed.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_crlf_injection expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError(
            "analyze_crlf_injection expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_crlf_injection expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        resp_pairs = _header_pairs(req.response_headers)
        stop = False
        for fld in _collect_fields(index, req):
            reflected = _reflected_into(fld.value, resp_pairs) if resp_pairs else []
            for dec in _decisions_for_field(fld, reflected):
                key = (dec.kind, fld.source, _safe_name(fld.name), dec.shapes,
                       dec.name_keywords, dec.response_header, fld.target,
                       _redact_value(fld.value))
                if key in seen:
                    continue
                seen.add(key)
                if len(signals) >= MAX_SIGNALS:
                    capped = True
                    stop = True
                    break
                signals.append(_make_signal(fld, dec))
            if stop:
                break
        if stop:
            break

    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="CRLF surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
