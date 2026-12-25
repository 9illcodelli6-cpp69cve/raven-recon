"""Passive application / terminal LOG-FORGING review-surface map.

This analyzer reads requests the operator has ALREADY captured (a URL with a
query string, a form or JSON body, and a request header set) and points out the
inputs a reviewer should look at first when checking for LOG FORGING — the case
where a user-controlled value flows unescaped into a line the application writes
to its own logs (a file log, a stdout/stderr log, or a terminal that renders
them), so that a newline could split one log entry into two, or an ANSI escape
could repaint terminal-log output:

* a value in a header that is commonly logged verbatim (``User-Agent``,
  ``Referer`` / ``Referrer``, ``X-Forwarded-For`` and close client-IP / forwarded
  synonyms); and
* a value in a query / body parameter whose *name* reads like something an
  application tends to log (``user`` / ``username``, ``search`` / ``q``,
  ``email``, ``path`` and close synonyms).

For each such value the analyzer recognises, by SHAPE only, three things worth a
manual look:

* the value already contains a raw carriage return or line feed, so a newline
  could split the log line it is written to;
* the value contains an ANSI escape sequence (an ``ESC [`` control-sequence
  introducer), which could forge or repaint terminal-log output; and
* after a newline, the value contains a fake-log-line shape — a line that begins
  with a bracketed level token (``[INFO]`` / ``[WARN]`` / ``[ERROR]`` …), a bare
  level token followed by a separator, or an ISO-timestamp-like prefix — a
  log-forging review hint that a forged entry may have been appended.

It sends nothing, writes nothing and logs nothing. JSON is only parsed with
:func:`json.loads` to RECOGNISE a shape, never to act on it.

Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can read the server-side logging code
by hand and confirm whether (if anywhere) a newline, an ANSI escape or a forged
line survives into a log sink. It recognises CONTROL-CHARACTER / line SHAPES only
and deliberately does NOT invent, mutate or suggest a log-forging string — a value
shown in ``evidence`` is one the operator already captured, redacted via the base
``redact`` helper and with any control characters escaped so the output stays
printable, never a crafted attack string.

This is DISTINCT from the CRLF / response-splitting analyzer, which targets
user input that reaches a RESPONSE HEADER. Log forging is about input that reaches
the application's own LOG output. The two keep separate kind namespaces and share
no kind strings.

What is reported
----------------
* ``log_injection.forged-log-line-shape`` — a logged-style value contains, after a
  newline, a line shaped like a forged log entry (bracketed level token, bare
  level token, or ISO-timestamp-like prefix); the highest review priority. The
  newline and the shape are the researcher's own captured data, reported for a
  manual look, never a payload.
* ``log_injection.ansi-escape-in-logged-value`` — a logged-style value contains an
  ANSI escape sequence (an ``ESC [`` control-sequence introducer, or a bare ESC
  control character) that could forge or repaint terminal-log output.
* ``log_injection.raw-newline-in-logged-value`` — a logged-style value already
  contains a raw CR or LF, so a newline could split the log line.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the input reaches a log, nor that the application
  logs at all, nor that any forging occurs. Absent facts are "to be confirmed".
* Recognition is a control-character / line-shape heuristic over a built-in list
  of commonly-logged header names and log-flavoured parameter names; it is not
  exhaustive, and an ordinary client that happens to send such a value will be
  flagged too (worth a manual look, not wrong).
* Credential-named fields and credential-shaped values are never emitted; the
  user-info / token parts of a URL value are redacted, and the surrounding value
  is masked via the base ``redact`` helper before any control character is
  escaped for display — no raw newline or ESC character reaches the output.
* Input is bounded (requests, headers, body, field counts, JSON nodes / depth,
  bytes per value, lines scanned); anything past a cap is dropped and recorded
  with a ``log_injection.input-truncated`` signal.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote_plus, urlsplit

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "LOG_HEADER_NAMES",
    "LOG_PARAM_KEYWORDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_LINES",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "MAX_VALUE_CHARS",
    "analyze_log_injection",
]

ANALYZER = "log_injection"

KINDS = (
    "log_injection.forged-log-line-shape",
    "log_injection.ansi-escape-in-logged-value",
    "log_injection.raw-newline-in-logged-value",
    "log_injection.input-truncated",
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
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
MAX_LINES = 2_000
EVIDENCE_CHARS = 120

_REFERENCES = (
    "https://owasp.org/www-community/attacks/Log_Injection",
    "https://cwe.mitre.org/data/definitions/117.html",
    "https://cwe.mitre.org/data/definitions/93.html",
)

# -------------------------------------------------- commonly-logged header names
# Request headers an application tends to write to its logs verbatim. Matched by
# exact (lower-cased) header name, not by word fragments.
LOG_HEADER_NAMES = frozenset({
    # brief core
    "user-agent", "referer", "x-forwarded-for",
    # close synonyms with the same "logged client metadata" meaning
    "referrer", "x-forwarded-host", "x-real-ip", "x-client-ip",
    "true-client-ip", "forwarded", "x-forwarded",
})

# -------------------------------------------------- log-flavoured parameter names
# Query / body parameter names an application tends to echo into a log line.
# Whole-word (camelCase / snake / kebab aware) matches, plus a short list of
# long, unambiguous keywords matched as a substring of a glued name. This is a
# name list for triage, not a payload list.
LOG_PARAM_KEYWORDS = frozenset({
    # brief core
    "user", "username", "search", "q", "email", "path",
    # close synonyms
    "uname", "userid", "login", "query", "term", "keyword", "mail",
    "filepath", "filename", "searchterm", "searchquery", "account",
})
# Only long, unambiguous keywords are matched as substrings of a glued name
# (so the short words "q" / "user" / "path" / "mail" never match inside a bigger
# word such as "aqua" or "sympathy").
_SUBSTRING_KEYWORDS = (
    "username", "userid", "searchterm", "searchquery", "filepath", "filename",
    "keyword",
)

# --------------------------------------------------------------- credentials
_SENSITIVE_HEADER_NAMES = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "authentication", "x-api-key", "x-auth-token", "x-csrf-token",
})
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
    r"jwt|key)=[^&#\s]+"
)

# -------------------------------------------------- log-line SHAPE recognition
# A line that reads like a log entry. Recognition is anchored at the start of a
# line that FOLLOWS a newline; it names a shape, never an input to send.
_LEVEL = (r"INFO|WARN|WARNING|ERROR|ERR|DEBUG|TRACE|FATAL|CRITICAL|CRIT|"
          r"NOTICE|SEVERE|ALERT|EMERG")
_FAKE_LOG_LINE = re.compile(
    r"(?i)^\s{0,8}(?:"
    r"\[\s{0,4}(?:" + _LEVEL + r")\s{0,4}\]"              # [INFO]
    r"|(?:" + _LEVEL + r")\s{0,4}[:\-]"                   # ERROR:  /  WARN -
    r"|\d{4}-\d{2}-\d{2}[ tT]\d{2}:\d{2}(?::\d{2})?"      # 2026-01-02T03:04:05
    r")"
)


# --------------------------------------------------------------- name helpers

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


def _param_keywords(name: str) -> list[str]:
    """Log-suggestive keywords found in a parameter name (order-stable)."""
    words = _name_words(name)
    hits: list[str] = []
    for word in words:
        if word in LOG_PARAM_KEYWORDS and word not in hits:
            hits.append(word)
    joined = "".join(words)
    for keyword in _SUBSTRING_KEYWORDS:
        if keyword in joined and keyword not in hits:
            hits.append(keyword)
    return hits


def _is_sensitive_name(name: str) -> bool:
    if str(name).strip().lower() in _SENSITIVE_HEADER_NAMES:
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


# ----------------------------------------------------------- control escaping

def _escape_controls(text: Any) -> str:
    """Return ``text`` with every control character replaced by a printable
    escape (``\\r``, ``\\n``, ``\\t``, ``\\x1b``, ``\\xNN`` / ``\\uNNNN``), so a
    raw newline or ESC can never reach the serialised output."""
    out: list[str] = []
    for ch in str(text):
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\x1b":
            out.append("\\x1b")
        elif ch.isprintable():
            out.append(ch)
        else:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 256 else f"\\u{code:04x}")
    return "".join(out)


def _safe_name(name: Any) -> str:
    """A field / header name, credential-masked, control-escaped and clipped."""
    text = str(name)
    masked = redact(text, 0) if _looks_credential_value(text) else text
    return clip(_escape_controls(masked), 60)


def _redact_value(value: Any) -> str:
    """Mask the surrounding value via the base ``redact`` helper, keeping only a
    few leading characters, then escape any control characters that survive."""
    masked = redact(str(value), 4)
    return _escape_controls(masked)


# ---------------------------------------------------------- SHAPE recognition

def _log_shapes(value: str) -> tuple[str, ...]:
    """Neutral labels of the log-forging shapes already present in a value.

    Recognition is by plain substring / anchored-line test over the researcher's
    OWN captured value; nothing is built, decoded further or emitted. The labels
    name character / line shapes, not an attack.
    """
    v = value[:MAX_VALUE_CHARS]
    labels: list[str] = []

    def add(label: str) -> None:
        if label not in labels:
            labels.append(label)

    # --- raw newline characters (compound CR+LF first) ---
    if "\r\n" in v:
        add("raw-crlf")
    if "\r" in v and "\r\n" not in v:
        add("raw-cr")
    if "\n" in v and "\r\n" not in v:
        add("raw-lf")

    # --- ANSI escape (control-sequence introducer, else a bare ESC) ---
    if "\x1b[" in v:
        add("ansi-csi")
    elif "\x1b" in v:
        add("ansi-escape")

    # --- a forged-log-line shape on a line that follows a newline ---
    if _forged_after_newline(v):
        add("forged-log-line")

    return tuple(labels)


def _forged_after_newline(value: str) -> bool:
    parts = re.split(r"\r\n|\r|\n", value[:MAX_VALUE_CHARS], maxsplit=MAX_LINES)
    for segment in parts[1:MAX_LINES + 1]:
        if _FAKE_LOG_LINE.match(segment):
            return True
    return False


_RAW_NEWLINE = frozenset({"raw-crlf", "raw-cr", "raw-lf"})
_ANSI = frozenset({"ansi-csi", "ansi-escape"})


# -------------------------------------------------------------- the decision

@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    shapes: tuple


def _decide(shapes: tuple[str, ...]) -> _Decision | None:
    """Pick the primary review kind for the shapes found in one value.

    A value may carry several shapes; the strongest log-forging hint names the
    kind, and every shape found is carried in ``shapes`` for the reviewer.
    """
    if not shapes:
        return None
    if "forged-log-line" in shapes:
        return _Decision("forged-log-line-shape", "medium", 0.6, shapes)
    if _ANSI & set(shapes):
        return _Decision("ansi-escape-in-logged-value", "medium", 0.55, shapes)
    if _RAW_NEWLINE & set(shapes):
        return _Decision("raw-newline-in-logged-value", "low", 0.5, shapes)
    return None


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the log-forging map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    may be a mapping, an iterable of ``(name, value)`` pairs or a pasted header
    block; it is read both for commonly-logged header values and to recover a
    ``Content-Type`` when ``content_type`` is not given. Nothing here is sent or
    written to a log.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


@dataclass(frozen=True)
class _Field:
    method: str
    target: str
    source: str        # header | query | form | json
    name: str
    value: str


# --------------------------------------------------------------- collection

def _as_text(value: Any, limit: int = MAX_INPUT_CHARS) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if headers is None:
        return pairs
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_HEADERS * (MAX_HEADER_VALUE_CHARS + 300))
        for line in block.split("\n", MAX_HEADERS * 2)[:MAX_HEADERS * 2]:
            name, sep, value = line.partition(":")
            if not sep or not name.strip() or " " in name.strip():
                continue
            if len(pairs) >= MAX_HEADERS:
                break
            pairs.append((name.strip()[:MAX_HEADER_NAME_CHARS], value.strip()))
        return pairs
    if isinstance(headers, Mapping):
        for name, value in headers.items():
            if len(pairs) >= MAX_HEADERS:
                break
            key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
            if key and " " not in key:
                pairs.append((key, _as_text(value, MAX_HEADER_VALUE_CHARS).strip()))
        return pairs
    if isinstance(headers, (list, tuple)):
        for item in headers:
            if len(pairs) >= MAX_HEADERS:
                break
            if isinstance(item, Mapping) and "name" in item and "value" in item:
                name, value = item["name"], item["value"]
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                name, value = item
            else:
                continue
            key = _as_text(name, MAX_HEADER_NAME_CHARS).strip()
            if key and " " not in key:
                pairs.append((key, _as_text(value, MAX_HEADER_VALUE_CHARS).strip()))
        return pairs
    return pairs


def _content_type(req: CapturedRequest, pairs: list[tuple[str, str]]) -> str:
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    return _as_text(ctype or "", 256).lower()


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


def _split_pairs(encoded: str) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for part in encoded.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key, sep, value = part.partition("=")
        out.append((unquote_plus(key), unquote_plus(value) if sep else ""))
    return out


def _scalar_str(node: Any) -> str:
    if node is None:
        return ""
    if isinstance(node, bool):
        return "true" if node else "false"
    if isinstance(node, (int, float)):
        return str(node)
    return _as_text(node, MAX_VALUE_CHARS)


def _flatten_json(doc: Any) -> list[tuple[str, str]]:
    """Walk already-parsed JSON and collect (path, scalar-value). Runs nothing."""
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES and len(out) < MAX_FIELDS:
        path, node, depth = stack.pop()
        visited += 1
        if isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in reversed(list(node)[:MAX_JSON_NODES]):
                label = str(key)[:64]
                child = f"{path}.{label}" if path else label
                stack.append((child, node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for idx in range(min(len(node), MAX_JSON_NODES) - 1, -1, -1):
                stack.append((f"{path}[{idx}]", node[idx], depth + 1))
        else:
            out.append((path or "$", _scalar_str(node)))
    return out


def _collect(req: CapturedRequest) -> list[_Field]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    pairs = _header_pairs(req.headers)
    target = _target(req.url, method)
    ctype = _content_type(req, pairs)

    raw: list[tuple[str, str, str]] = []   # (source, name, value)

    # --- commonly-logged request headers ---
    for name, value in pairs:
        if name.lower() in LOG_HEADER_NAMES:
            raw.append(("header", name, value))

    # --- query parameters ---
    # Extract the query by hand (not via urlsplit, which strips raw CR/LF/TAB):
    # a captured value may already carry a raw control character.
    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS)
        query = text.partition("#")[0].partition("?")[2]
        if query:
            raw.extend(("query", k, v) for k, v in _split_pairs(query))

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
                    raw.extend(("form", k, v) for k, v in _split_pairs(text))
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
        # headers are selected by header-name membership; parameters must have a
        # log-flavoured name to be considered a logged value.
        if source != "header" and not _param_keywords(name):
            continue
        fields.append(_Field(method, target, source, name, value))
    return fields


# ------------------------------------------------------------------- evidence

def _evidence(fld: _Field, dec: _Decision) -> str:
    base = (f"{fld.source} {_safe_name(fld.name)} = {_redact_value(fld.value)} "
            f"[shapes: {', '.join(dec.shapes)}]")
    return clip(_escape_controls(base), EVIDENCE_CHARS)


# ------------------------------------------------------------------- signals

_SHAPE_WORDS = {
    "raw-crlf": "a raw carriage-return + line-feed pair",
    "raw-cr": "a raw carriage return",
    "raw-lf": "a raw line feed",
    "ansi-csi": "an ANSI escape sequence (ESC-[ control-sequence introducer)",
    "ansi-escape": "a raw ANSI escape control character",
    "forged-log-line": "a fake-log-line shape after a newline",
}

_TITLE_PHRASE = {
    "forged-log-line-shape": "carries a forged-log-line shape after a newline",
    "ansi-escape-in-logged-value": "carries an ANSI escape sequence",
    "raw-newline-in-logged-value": "carries a raw newline",
}

_NOT_ESTABLISHED = (
    "Whether the application writes this input to a log, and whether the logging "
    "layer treats a newline, an ANSI escape or a fake-log-line shape as literal "
    "text rather than log structure; this signal is a review priority only."
)
_NEXT_REVIEW = (
    "Read the server-side logging code that records this field by hand and "
    "confirm how a newline or control character is handled; the value shown is "
    "your own captured input, not an established finding."
)
_NEXT_TRACE = (
    "Trace this field from where it enters the application to any log-writing "
    "sink, sending nothing new."
)


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    if fld.source == "header":
        where = f"Request header '{_safe_name(fld.name)}'"
        why = "is a header an application commonly writes to its logs verbatim"
    else:
        kind_word = "parameter" if fld.source in ("query", "form") else "field"
        matched = ", ".join(_param_keywords(fld.name))
        where = f"{fld.source.capitalize()} {kind_word} '{_safe_name(fld.name)}'"
        why = f"has a name an application tends to log (matched: {matched})"
    observed: list[str] = [f"{where} {why}."]
    words = ", ".join(_SHAPE_WORDS.get(s, s) for s in dec.shapes)
    observed.append(
        "Its captured value already contains a log-forging shape "
        f"({words}) — reported as the researcher's own captured data for a "
        "manual look, not as an input to send.")
    inferred = [
        "If the server writes this field to a log without neutralising control "
        "characters, a reviewer should check whether a newline, an ANSI escape "
        "or a fake-log-line shape lets a forged entry be appended or terminal "
        "output be repainted; this is a place to look, not an established finding."
    ]
    return observed, inferred


def _make_signal(fld: _Field, dec: _Decision) -> Signal:
    observed, inferred = _describe(fld, dec)
    safe_name = _safe_name(fld.name)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{safe_name}]", 300)
    title = clip(
        f"Log-forging review candidate: {fld.source} input "
        f"'{safe_name}' {_TITLE_PHRASE[dec.kind]}",
        200)
    detail = {
        "source": fld.source,
        "field": safe_name,
        "method": fld.method,
        "target": fld.target,
        "shapes": list(dec.shapes),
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


def analyze_log_injection(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the application / terminal log-forging review surface of captured requests.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    logged-style value (a commonly-logged header, or a log-flavoured query / body
    parameter) that carries a raw newline, an ANSI escape sequence, or a
    fake-log-line shape after a newline. Evidence is the researcher's own captured
    input, masked via the base ``redact`` helper and with control characters
    escaped so the output stays printable; no log-forging string or payload is
    ever produced. Sends and writes nothing.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_log_injection expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError(
            "analyze_log_injection expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_log_injection expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        for fld in _collect(req):
            dec = _decide(_log_shapes(fld.value))
            if dec is None:
                continue
            key = (dec.kind, fld.source, _safe_name(fld.name), dec.shapes,
                   fld.target)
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
            title="Log-forging surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
