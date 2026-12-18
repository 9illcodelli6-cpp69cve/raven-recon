"""Passive path-traversal / LFI review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL, a body,
a header set) and points out the inputs a reviewer should look at first when
checking for path traversal or local-file inclusion: parameters and path
segments whose *name* suggests a filesystem path or an include target (``file``,
``path``, ``dir``, ``template``, ``page``, ``include``, ``doc``, ``download``,
``attachment``, ``img``, ``load``, ``view`` and close synonyms), and *values*
that already carry a traversal or absolute-path shape the researcher captured:

* ``../`` and ``..\\`` dot-dot sequences, and their ``%2e`` / ``%252e`` and
  over-long encodings;
* a leading ``/`` absolute path, a ``C:\\`` drive letter or a ``\\\\host\\share``
  UNC path;
* a ``php://`` / ``file://`` (and similar) stream-wrapper prefix;
* a null-byte marker (``%00``, ``%2500``, an actual NUL, ``\\x00`` …).

It reads nothing from disk, opens nothing and executes nothing.
Signals are review priorities, never vulnerability verdicts: the analyzer only
flags the researcher's own captured inputs so a human can replay them by hand and
confirm whether the server returns a file outside the intended directory. It
FLAGS shapes already present in a captured value; it NEVER generates a traversal
string, an absolute path or an LFI wrapper to try — a value shown in ``evidence``
is one the operator already captured, redacted, not a crafted attack string.

What is reported
----------------
* ``path_traversal.null-byte`` — a captured value carries a null-byte marker in a
  path-like context (truncation bypass; highest review priority).
* ``path_traversal.stream-wrapper`` — a captured value uses a ``php://`` /
  ``file://`` / ``phar://`` (and similar) stream wrapper.
* ``path_traversal.traversal-sequence`` — a captured value contains a literal
  ``../`` or ``..\\`` dot-dot sequence.
* ``path_traversal.encoded-traversal`` — a captured value contains a percent- or
  double-percent-encoded (or over-long) dot-dot / separator sequence.
* ``path_traversal.absolute-path`` — a captured value is an absolute filesystem
  path (``/…``, a drive letter or a UNC path) in a path-suggestive input.
* ``path_traversal.path-named-field`` — the input name suggests a filesystem path
  or include target although the captured value carries no traversal shape.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the server reads a file with the value. A captured
  dot-dot or absolute path may simply be the application's normal behaviour.
* Shape recognition is a small string/byte heuristic; it is not a decoder and
  does not normalise a value the way a particular server would.
* Credential-named fields and credential-shaped values are never emitted, and
  user-info / token query parameters inside a value are redacted.
* A curated set of path-carrying request headers (``Destination``,
  ``X-Original-URL``, ``X-Rewrite-URL``, ``X-Forwarded-Path``) is scanned for
  value shapes only, never for a name match.
* Input is bounded (requests, headers, body, field counts); anything past a cap
  is dropped and recorded with a ``path_traversal.input-truncated`` signal.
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
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_HEADERS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "PATH_NAME_KEYWORDS",
    "analyze_path_traversal",
]

ANALYZER = "path_traversal"

KINDS = (
    "path_traversal.null-byte",
    "path_traversal.stream-wrapper",
    "path_traversal.traversal-sequence",
    "path_traversal.encoded-traversal",
    "path_traversal.absolute-path",
    "path_traversal.path-named-field",
    "path_traversal.input-truncated",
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
EVIDENCE_CHARS = 120

_REFERENCES = (
    "https://owasp.org/www-community/attacks/Path_Traversal",
    "https://cwe.mitre.org/data/definitions/22.html",
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "11.1-Testing_Directory_Traversal_File_Include",
)

# --------------------------------------------------------- name-keyword lists
# Whole-word (camelCase / snake / kebab aware) matches. The brief's core list
# plus a tight set of close synonyms with clear filesystem-path / include
# meaning. Kept lower-case and alphanumeric.
PATH_NAME_KEYWORDS = frozenset({
    # brief core
    "file", "path", "dir", "template", "page", "include", "doc", "download",
    "attachment", "img", "load", "view",
    # close synonyms
    "files", "filename", "filepath", "pathname", "paths", "dirs", "dirname",
    "directory", "folder", "tpl", "tmpl", "templates", "theme", "skin",
    "layout", "module", "modules", "pages", "views", "includes", "inc",
    "docs", "document", "documents", "pdf", "image", "images", "photo",
    "avatar", "icon", "logo", "thumb", "thumbnail", "media", "attachments",
    "upload", "lang", "locale",
})
# Only long, unambiguous keywords are matched as substrings of a glued name
# (so short words like "dir" never match inside "redirect").
_SUBSTRING_KEYWORDS = (
    "filename", "filepath", "pathname", "template", "attachment", "download",
    "directory", "thumbnail", "includefile",
)

# Request headers that commonly carry a path / URL worth a traversal review.
_PATH_HEADERS = frozenset({
    "destination", "x-original-url", "x-rewrite-url", "x-forwarded-path",
})

# ------------------------------------------------------------- shape patterns
# Literal dot-dot sequences (checked against the value as captured).
_DOTDOT_LITERAL = ("../", "..\\", "/..", "\\..")
# Percent / double-percent / over-long encodings of dot-dot and separators.
_ENCODED_MARKERS = (
    "%2e%2e", "%2e%2f", "%2e%5c", "..%2f", "..%5c",
    "%2e%2e%2f", "%2e%2e%5c", "%2e%2e/", "%2e%2e\\",
    "%252e", "%252f", "%255c", "%252e%252e",
    "%c0%ae", "%c0%af", "%c1%9c", "%c0%2e", "..%c0%af", "%uff0e",
)
# Null-byte markers (lower-cased search; an actual NUL char is checked directly).
_NULL_MARKERS = ("%00", "%2500", "\\x00", "\\u0000", "%c0%80", "%u0000")
# Stream / LFI wrapper prefixes and substrings.
_WRAPPERS = (
    "php://", "file://", "phar://", "data://", "expect://", "zip://",
    "glob://", "zlib://", "compress.zlib://", "compress.bzip2://", "ogg://",
    "rar://", "ssh2://", "netdoc://",
)
_WRAPPER_SUBSTR = (
    "php://", "file://", "phar://", "expect://", "data://", "zip://", "glob://",
)
_DRIVE = re.compile(r"(?i)^[a-z]:[\\/]")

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


def _path_name_keywords(name: str) -> list[str]:
    """Path/include-suggestive keywords found in a field name (order-stable)."""
    words = _name_words(name)
    hits: list[str] = []
    for word in words:
        if word in PATH_NAME_KEYWORDS and word not in hits:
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


# --------------------------------------------------------- shape detection

def _detect(value: str) -> tuple[str, ...]:
    """Traversal/LFI shapes already present in a captured value (ordered)."""
    if not value:
        return ()
    stripped = value.strip()
    if not stripped:
        return ()
    low = stripped.lower()
    search = value.lower()
    shapes: list[str] = []
    if "\x00" in value or any(m in search for m in _NULL_MARKERS):
        shapes.append("null-byte")
    if low.startswith(_WRAPPERS) or any(m in low for m in _WRAPPER_SUBSTR):
        shapes.append("stream-wrapper")
    if stripped == ".." or any(m in value for m in _DOTDOT_LITERAL):
        shapes.append("dot-dot")
    if any(m in search for m in _ENCODED_MARKERS):
        shapes.append("encoded-traversal")
    if _DRIVE.match(stripped) or stripped.startswith("\\\\"):
        shapes.append("windows-absolute")
    elif stripped.startswith("/") and not stripped.startswith("//"):
        shapes.append("posix-absolute")
    return tuple(shapes)


# ----------------------------------------------------------- the one decision

@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    shapes: tuple
    name_keywords: tuple


def _decide(name: str, value: str, source: str, is_header: bool) -> _Decision | None:
    """Review decision for one captured input, or ``None`` when nothing applies."""
    shapes = _detect(value)
    # A URL path segment is positional: its synthetic name ("path[i]") carries no
    # researcher-chosen keyword, so it is flagged on value shape only, never on a
    # name match. Named matrix params ("path-param") keep their real name.
    name_kw = () if source == "path" else tuple(_path_name_keywords(name))
    if "null-byte" in shapes:
        kind, sev, conf = "null-byte", "high", 0.8
    elif "stream-wrapper" in shapes:
        kind, sev, conf = "stream-wrapper", "high", 0.8
    elif "dot-dot" in shapes:
        kind, sev, conf = "traversal-sequence", "high", 0.75
    elif "encoded-traversal" in shapes:
        kind, sev, conf = "encoded-traversal", "medium", 0.7
    elif "windows-absolute" in shapes:
        kind, sev, conf = "absolute-path", "medium", 0.6
    elif "posix-absolute" in shapes and name_kw:
        kind, sev, conf = "absolute-path", "medium", 0.55
    elif name_kw and not is_header:
        kind, sev, conf = "path-named-field", "info", 0.4
    else:
        return None
    return _Decision(kind, sev, conf, shapes, name_kw)


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the path-traversal map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    may be a mapping, an iterable of ``(name, value)`` pairs or a pasted header
    block. Nothing here is read from disk or sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Field:
    index: int
    method: str
    target: str
    source: str        # query | path | path-param | form | json | header
    name: str
    value: str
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


def _collect_fields(index: int, req: CapturedRequest) -> list[_Field]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    pairs = _header_pairs(req.headers)
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    ctype = _as_text(ctype, 256).lower()

    raw: list[tuple[str, str, str]] = []   # (source, name, value)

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

    fields: list[_Field] = []
    for source, name, value in raw:
        if len(fields) >= MAX_FIELDS:
            break
        name = str(name)[:256]
        value = _as_text(value, MAX_VALUE_CHARS)
        if _is_sensitive_name(name) or _looks_credential_value(value):
            continue
        fields.append(_Field(index, method, target, source, name, value, False))

    # --- headers (curated path-carrying set only) ---
    for name, value in pairs:
        if len(fields) >= MAX_FIELDS:
            break
        if name.lower() not in _PATH_HEADERS:
            continue
        value = _as_text(value, MAX_VALUE_CHARS)
        if _looks_credential_value(value):
            continue
        fields.append(_Field(index, method, target, "header", name, value, True))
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


def _evidence(fld: _Field) -> str:
    return clip(f"{fld.source} {_safe_name(fld.name)} = {_redact_value(fld.value)}",
                EVIDENCE_CHARS)


# ------------------------------------------------------------------- signals

_SHAPE_WORDS = {
    "null-byte": "a null-byte marker (a classic path-truncation shape)",
    "stream-wrapper": "a stream-wrapper prefix (for example php:// or file://)",
    "dot-dot": "a literal ../ or ..\\ dot-dot sequence",
    "encoded-traversal": "a percent-encoded, double-encoded or over-long dot-dot "
                         "or separator sequence",
    "windows-absolute": "a Windows drive-letter or UNC absolute path",
    "posix-absolute": "a leading-slash absolute filesystem path",
}
_TITLE_WORDS = {
    "null-byte": "carries a null-byte marker",
    "stream-wrapper": "carries a stream-wrapper prefix",
    "traversal-sequence": "carries a ../ dot-dot sequence",
    "encoded-traversal": "carries an encoded dot-dot sequence",
    "absolute-path": "carries an absolute filesystem path",
    "path-named-field": "is named like a filesystem path or include target",
}

_NOT_ESTABLISHED = (
    "Whether the server actually uses this value to open or include a file, and "
    "whether a file outside the intended directory could be reached; this signal "
    "is a review priority only."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand, changing only this field, and watch "
    "whether the response returns contents from outside the intended directory; "
    "the value shown is your own captured input, not a verdict."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether the field is used to build a filesystem path or an "
    "include target before treating this as a finding."
)


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    observed: list[str] = []
    where = (f"Request header '{_safe_name(fld.name)}'" if fld.is_header
             else f"{fld.source.capitalize()} field '{_safe_name(fld.name)}'")
    if dec.name_keywords:
        observed.append(
            f"{where} has a name that suggests a filesystem path or include "
            f"target (matched: {', '.join(dec.name_keywords)}).")
    shape_phrases = [_SHAPE_WORDS[s] for s in dec.shapes if s in _SHAPE_WORDS]
    if shape_phrases:
        observed.append(
            f"Its captured value already contains {', and '.join(shape_phrases)}.")
    elif not dec.name_keywords:
        observed.append("Its captured value is flagged for a traversal / LFI review.")
    inferred = [
        "If the server maps this value onto a filesystem path, a reviewer can "
        "check by hand whether it escapes the intended directory; this is a "
        "place to look, not an established finding."
    ]
    if "null-byte" in dec.shapes:
        inferred.append("A null byte in a path-like input is a classic truncation "
                        "shape and is worth reviewing first.")
    elif "stream-wrapper" in dec.shapes:
        inferred.append("A stream-wrapper prefix can turn a file read into inclusion "
                        "of an operator-chosen source and is worth reviewing first.")
    return observed, inferred


def _make_signal(fld: _Field, dec: _Decision) -> Signal:
    observed, inferred = _describe(fld, dec)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{_safe_name(fld.name)}]", 300)
    title = clip(
        f"Path-traversal / LFI review candidate: {fld.source} input "
        f"'{_safe_name(fld.name)}' {_TITLE_WORDS[dec.kind]}",
        200)
    detail = {
        "source": fld.source,
        "field": _safe_name(fld.name),
        "method": fld.method,
        "target": fld.target,
        "shapes": list(dec.shapes),
        "name_keywords": list(dec.name_keywords),
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": [_NEXT_REPLAY, _NEXT_CONFIRM],
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{dec.kind}",
        title=title,
        severity=dec.severity,
        confidence=dec.confidence,
        evidence=_evidence(fld),
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def analyze_path_traversal(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the path-traversal / LFI review surface of captured requests.

    Reads nothing from disk and sends nothing. Accepts one
    :class:`CapturedRequest` or an iterable of them. Returns a deterministic,
    review-priority-sorted list of :class:`Signal`, one per captured input worth
    a path-traversal / local-file-inclusion review. Evidence is redacted and no
    traversal string, absolute path or wrapper to try is ever produced — a value
    shown is the operator's own capture.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_path_traversal expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_path_traversal expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_path_traversal expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        for fld in _collect_fields(index, req):
            dec = _decide(fld.name, fld.value, fld.source, fld.is_header)
            if dec is None:
                continue
            key = (dec.kind, fld.source, _safe_name(fld.name), dec.shapes,
                   fld.target, fld.is_header)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_signal(fld, dec))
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
            title="Path-traversal surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
