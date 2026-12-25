"""Passive email-header-injection / SMTP-injection review-surface map.

This analyzer reads requests the operator has ALREADY captured (a URL with a
query string, a form body, a JSON body) and points out the inputs a reviewer
should look at first when checking for email header injection — the case where
a user-controlled value flows unescaped into the headers of an email the
application composes and sends (``To``, ``From``, ``Cc``, ``Bcc``, ``Subject``,
``Reply-To``, ``Sender`` and the display name beside them):

* a parameter or JSON field whose *name* reads like an email composition field
  (``email``, ``from``, ``to``, ``cc``, ``bcc``, ``subject``, ``name``,
  ``replyto``, ``sender`` and close synonyms), worth reviewing when the request
  looks like a contact / mail endpoint; and
* a captured *value* in such a field that already contains a carriage return or
  line feed — raw or percent-encoded (``%0d`` / ``%0a``) — or that begins with
  an email-header token shape (a leading ``bcc:`` / ``content-type:`` / ``to:``
  sequence), flagged so a human can review the researcher's own captured data by
  hand.

It sends nothing, composes nothing and mails nothing. JSON is only parsed with
:func:`json.loads` to RECOGNISE a shape, never to act on it.

Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can replay them by hand and compare
how the application answers a line break or a header token versus a plain
literal value. It deliberately does NOT invent an email-injection payload or
craft a header string to try — a value shown in ``evidence`` is one the operator
already captured, clipped and redacted (line breaks are neutralised by the base
``clip`` helper), not an attack string the module made up. Only the SHAPE of a
CR/LF or a leading header token is recognised; no crafted header line is emitted.

What is reported
----------------
* ``email_injection.crlf-in-mail-field`` — a captured value in an email / name /
  subject / sender-style field already contains a CR or LF (raw or encoded
  ``%0d`` / ``%0a``); the highest review priority. (The break is the
  researcher's own captured data, reported for a manual look, never a payload.)
* ``email_injection.mail-header-token`` — such a field's value begins with an
  email-header token shape (e.g. a leading ``bcc:`` / ``content-type:`` / ``to:``
  sequence), recognised by shape only.
* ``email_injection.mail-field`` — an email-style field worth reviewing because
  the request looks like a contact / mail endpoint, even when its captured value
  is an ordinary literal (informational).

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the input reaches an email header, nor that the
  application composes mail at all. Absent facts are "to be confirmed".
* Recognition is a string / name heuristic over a built-in list of mail field
  names, CR/LF shapes and header-name tokens; it is not exhaustive and an
  ordinary client that happens to send such a name or character will be flagged
  too (worth a manual look, not wrong).
* Credential-named fields and credential-shaped values are never emitted; the
  user-info / token parts of a URL value are redacted.
* Input is bounded (requests, body, field counts, JSON nodes / depth); anything
  past a cap is dropped and recorded with an
  ``email_injection.input-truncated`` signal.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote_plus, urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "MAIL_FIELDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "analyze_email_injection",
]

ANALYZER = "email_injection"

KINDS = (
    "email_injection.crlf-in-mail-field",
    "email_injection.mail-header-token",
    "email_injection.mail-field",
    "email_injection.input-truncated",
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
EVIDENCE_CHARS = 120

_REFERENCES = (
    "https://owasp.org/www-community/attacks/Email_Injection",
    "https://owasp.org/www-community/vulnerabilities/CRLF_Injection",
    "https://www.rfc-editor.org/rfc/rfc5322",  # Internet Message Format headers
)

# ----------------------------------------------------------- mail field names
# Names that read like an email composition field. Whole-word (camelCase / snake
# / kebab aware) matches, plus a short list of long, unambiguous keywords matched
# as a substring of a glued, separator-free name. This is a name list for triage,
# not a payload list.
MAIL_FIELDS = frozenset({
    # brief core
    "email", "from", "to", "cc", "bcc", "subject", "name", "replyto", "sender",
    # close synonyms with clear mail meaning
    "mail", "emails", "recipient", "recipients", "fromname", "toname",
    "fullname", "firstname", "lastname", "nickname", "displayname",
    "emailaddress", "mailaddress", "useremail", "contactemail", "contactname",
    "senderemail", "senderaddress", "fromaddress", "fromaddr", "toaddress",
    "replyaddress", "returnpath", "mailfrom", "mailto", "rcpt",
})
# Only long, unambiguous keywords are matched as substrings of a glued name
# (so the short words "to" / "cc" / "bcc" / "name" never match inside a bigger
# word such as "account" or "category").
_SUBSTRING_FIELDS = (
    "replyto", "emailaddress", "mailaddress", "useremail", "contactemail",
    "senderemail", "senderaddress", "fromaddress", "toaddress", "replyaddress",
    "returnpath", "fullname", "firstname", "lastname", "displayname",
    "nickname", "recipient", "contactname", "fromname",
)
# Field-name keywords distinctive of composing an email (not merely an address
# box). Used only to decide whether a request looks like a mail endpoint.
_COMPOSE_FIELDS = frozenset({
    "from", "to", "cc", "bcc", "subject", "replyto", "sender", "recipient",
    "recipients", "returnpath", "senderemail", "senderaddress", "fromaddress",
    "fromaddr", "toaddress", "replyaddress", "mailfrom", "mailto", "rcpt",
    "fromname", "toname",
})
# Path fragments that suggest a contact / mail endpoint ("mail" also covers
# "email"). Substring match on the request target, lower-cased.
_MAIL_PATH_HINTS = (
    "contact", "feedback", "subscribe", "newsletter", "invite", "mail",
    "enquir", "inquir", "notify", "support", "message", "share", "abuse",
    "signup", "register", "forgot",
)

# ---------------------------------------------------------- CR/LF & header shapes
# An email address shape, used only to judge whether a request looks like a mail
# endpoint. It is a recognition pattern, never an input to send.
_EMAIL_RE = re.compile(r"[^\s@<>()\[\]:;,\"]+@[^\s@<>()\[\]:;,\"]+\.[^\s@<>()\[\]:;,\"]{2,}")
# Email-header name tokens. A value that BEGINS with one of these followed by a
# colon has the shape of an injected header line. This recognises a shape only;
# it is not an example header to emit.
_HEADER_NAMES = (
    r"bcc|cc|to|from|reply-to|sender|subject|mime-version|message-id|"
    r"return-path|content-type|content-transfer-encoding|content-disposition|"
    r"date|x-[a-z][a-z0-9-]*"
)
_LEADING_HEADER_TOKEN = re.compile(r"(?i)^\s*(" + _HEADER_NAMES + r")\s*:")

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
    r"jwt|key)=[^&#\s]+"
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


def _mail_keywords(name: str) -> list[str]:
    """Mail-suggestive keywords found in a field name (order-stable)."""
    words = _name_words(name)
    hits: list[str] = []
    for word in words:
        if word in MAIL_FIELDS and word not in hits:
            hits.append(word)
    joined = "".join(words)
    for keyword in _SUBSTRING_FIELDS:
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


def _redact_value(value: Any) -> str:
    v = str(value).strip()
    if _looks_credential_value(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        v,
    )
    return v


def _safe_value(value: Any) -> str:
    """Redact a captured value: known credential shapes are masked, and a long
    opaque token is masked even when it matches no known prefix. Ordinary values
    (an email address, a name, a subject, even a captured line break) are kept,
    only clipped — the base ``clip`` helper neutralises any control character."""
    redacted = _redact_value(value)
    if len(redacted) >= 20 and " " not in redacted and sum(
            c.isalnum() or c in "-_" for c in redacted) >= len(redacted) - 3:
        return redact(str(value), 0)
    return clip(redacted, 60)


# ---------------------------------------------------------- CR/LF recognition

def _crlf_markers(value: str) -> list[str]:
    """Names of the CR/LF shapes present in a value (never the characters).

    Returns marker *names* only, order-stable and deduplicated, so a reviewer
    sees what shape was captured without the module emitting a header string.
    """
    v = value[:MAX_VALUE_CHARS]
    markers: list[str] = []
    if "\r\n" in v:
        markers.append("crlf")
    else:
        if "\r" in v:
            markers.append("cr")
        if "\n" in v:
            markers.append("lf")
    low = v.lower()
    if "%0d%0a" in low:
        markers.append("encoded-crlf")
    else:
        if "%0d" in low:
            markers.append("encoded-cr")
        if "%0a" in low:
            markers.append("encoded-lf")
    return markers


_RAW_CRLF = frozenset({"cr", "lf", "crlf"})
_ENCODED_CRLF = frozenset({"encoded-cr", "encoded-lf", "encoded-crlf"})


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the email-injection map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``body``
    may be a string, bytes or already-parsed JSON (mapping / list). ``headers``
    is read only to recover a ``Content-Type`` when ``content_type`` is not
    given. Nothing here is sent or composed into an email.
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
    source: str        # query | form | json
    name: str
    value: str
    keywords: tuple = ()


@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    crlf_markers: tuple
    header_token: str
    keywords: tuple


# --------------------------------------------------------------- collection

def _as_text(value: Any, limit: int) -> str:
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


def _content_type(req: CapturedRequest) -> str:
    ctype = req.content_type
    if ctype is None and req.headers is not None:
        for name, value in _header_pairs(req.headers):
            if name.lower() == "content-type":
                ctype = value
                break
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
    return clip(_mask_userinfo(path) or "/", 200) or "/"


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
    target = _target(req.url, method)
    ctype = _content_type(req)
    raw: list[tuple[str, str, str]] = []   # (source, name, value)

    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            query = urlsplit(text).query
        except ValueError:
            query = text.partition("#")[0].partition("?")[2]
        if query:
            raw.extend(("query", k, v) for k, v in _split_pairs(query))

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
        fields.append(_Field(method, target, source, name, value,
                             tuple(_mail_keywords(name))))
    return fields


# --------------------------------------------------------- endpoint heuristics

def _endpoint_looks_mail(target: str, fields: list[_Field]) -> bool:
    low = target.lower()
    if any(hint in low for hint in _MAIL_PATH_HINTS):
        return True
    compose = {kw for fld in fields for kw in fld.keywords if kw in _COMPOSE_FIELDS}
    if len(compose) >= 2:
        return True
    return any(_EMAIL_RE.search(fld.value) for fld in fields)


# ----------------------------------------------------------------- decision

def _decide(fld: _Field, endpoint_mail: bool) -> _Decision | None:
    if not fld.keywords:
        return None
    crlf = tuple(_crlf_markers(fld.value))
    if crlf:
        marks = set(crlf)
        if marks & _RAW_CRLF:
            severity, confidence = "high", 0.7
        else:
            severity, confidence = "medium", 0.6
        return _Decision("crlf-in-mail-field", severity, confidence, crlf, "",
                         fld.keywords)
    token = _LEADING_HEADER_TOKEN.match(fld.value.lstrip())
    if token:
        return _Decision("mail-header-token", "medium", 0.6, (),
                         token.group(1).lower(), fld.keywords)
    if endpoint_mail:
        return _Decision("mail-field", "info", 0.4, (), "", fld.keywords)
    return None


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the server places this input into an email header, and whether the "
    "mail layer treats a line break or a header token as syntax rather than "
    "literal text; this signal is a review priority only."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand, changing only this field, and compare "
    "how the application answers a line break or a header token versus a plain "
    "literal value."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether this input reaches an email header the application "
    "composes, and whether the mail layer escapes the break; the value shown is "
    "your own captured input, not a verdict."
)

_CRLF_WORDS = {
    "crlf": "a carriage-return + line-feed break",
    "cr": "a carriage return",
    "lf": "a line feed",
    "encoded-crlf": "a percent-encoded CR+LF break",
    "encoded-cr": "a percent-encoded carriage return",
    "encoded-lf": "a percent-encoded line feed",
}

_TITLE_PHRASE = {
    "crlf-in-mail-field": "carries a line break",
    "mail-header-token": "begins with an email-header token",
    "mail-field": "is named like an email composition field",
}


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    kind_word = "parameter" if fld.source in ("query", "form") else "field"
    where = f"{fld.source.capitalize()} {kind_word} '{clip(fld.name, 80)}'"
    observed: list[str] = [
        f"{where} has a name that reads like an email composition field "
        f"(matched: {', '.join(dec.keywords)})."
    ]
    if dec.kind == "crlf-in-mail-field":
        words = [_CRLF_WORDS.get(m, m) for m in dec.crlf_markers]
        observed.append(
            "Its captured value already contains a line break, namely "
            + (", ".join(words) if words else "a CR/LF")
            + " — reported as the researcher's own captured data for a manual "
            "look, not as an input to send.")
    elif dec.kind == "mail-header-token":
        observed.append(
            f"Its captured value begins with the shape of an email-header line "
            f"(a leading '{clip(dec.header_token, 40)}:' token), recognised by "
            "shape only — this is the researcher's own captured data, not a "
            "crafted header.")
    else:
        observed.append("The request looks like a contact / mail endpoint, so "
                        "this email-style field is worth a review even though "
                        "its captured value is an ordinary literal.")
    inferred = [
        "If the server builds an email header from this input without stripping "
        "line breaks, a reviewer should check whether a CR/LF or a header token "
        "lets extra headers or a body be added; this is a place to look, not an "
        "established finding."
    ]
    if dec.crlf_markers:
        inferred.append("The captured value already carries a line break, so it "
                        "is worth reviewing first.")
    return observed, inferred


def _make_signal(fld: _Field, dec: _Decision) -> Signal:
    observed, inferred = _describe(fld, dec)
    safe_name = clip(fld.name, 80)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{clip(fld.name, 120)}]", 300)
    title = clip(f"Email-injection review candidate: {fld.source} input "
                 f"'{safe_name}' {_TITLE_PHRASE[dec.kind]}", 200)
    evidence = clip(f"{fld.source} {safe_name} = {_safe_value(fld.value)}", EVIDENCE_CHARS)
    detail = {
        "source": fld.source,
        "field": clip(fld.name, 120),
        "method": fld.method,
        "target": fld.target,
        "mail_keywords": list(dec.keywords),
        "crlf_markers": list(dec.crlf_markers),
        "header_token": dec.header_token,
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
        evidence=evidence,
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def analyze_email_injection(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the email-header-injection review surface of captured requests.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    mail-style field carrying a line break, a leading header token, or (on a
    contact / mail-looking endpoint) simply named like an email composition
    field. Evidence is the researcher's own captured input, clipped and redacted;
    no header string or payload to try is ever produced. Sends and composes
    nothing.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_email_injection expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_email_injection expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_email_injection expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        fields = _collect(req)
        endpoint_mail = _endpoint_looks_mail(
            fields[0].target if fields else _target(req.url, "GET"), fields)
        for fld in fields:
            dec = _decide(fld, endpoint_mail)
            if dec is None:
                continue
            key = (dec.kind, fld.source, clip(fld.name, 120),
                   tuple(sorted(dec.crlf_markers)), dec.header_token, fld.target)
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
            title="Email-injection surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
