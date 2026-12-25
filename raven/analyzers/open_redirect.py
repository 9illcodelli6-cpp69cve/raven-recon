"""Passive open-redirect review-surface map from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL, a body,
a header set, and optionally the response's ``Location`` header) and points out
the redirect-shaped inputs a reviewer should look at first when checking for an
unvalidated redirect / forward: parameters named like a redirect target whose
captured value is a URL, a bare host or a path; response ``Location`` headers
that already point off-site; and redirect values whose shape (protocol-relative
prefixes, encoded slashes, ``@`` / backslash / unicode host tricks) is the kind
that commonly slips past a naive host allowlist.

It sends nothing, resolves nothing and follows nothing.
Signals are review priorities, never verdicts: the analyzer only flags the
researcher's own captured inputs so a human can replay them by hand and watch
where (if anywhere) the application finally redirects. It deliberately does NOT
invent redirect payloads or example off-site URLs to try — a value shown in
``evidence`` is one the operator already captured, redacted, not a crafted
attack string.

What is reported
----------------
* ``open_redirect.redirect-param`` — a query / body / matrix parameter whose
  *name* looks like a redirect target (``next``, ``url``, ``return``,
  ``redirect``, ``dest``, ``continue``, ``goto``, ``callback`` …) and whose
  captured value is a URL, a bare host or a path.
* ``open_redirect.offsite-location`` — a captured response ``Location`` header
  points to a host different from the request host.
* ``open_redirect.protocol-relative`` — a captured redirect value starts with
  ``//``, ``/\\``, ``\\/`` or ``\\\\`` (a protocol-relative shape).
* ``open_redirect.encoded-redirect`` — a captured redirect value contains
  encoded or double-encoded slashes / backslashes worth decoding and reviewing.
* ``open_redirect.host-confusion`` — a captured redirect value's host part
  contains ``@``, a backslash or a non-ASCII / ambiguous-dot character that can
  confuse an allowlist check.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the application actually redirects to the value.
* A redirect parameter or an off-site ``Location`` may be the application's
  normal behaviour; it is flagged because it is worth a manual look.
* Host comparison and parsing use :mod:`urllib.parse` string parsing only;
  nothing is resolved or fetched.
* Credential-named fields and credential-shaped values are never emitted, and
  user-info / token parts inside a URL value are redacted.
* Input is bounded (requests, headers, body, field counts); anything past a cap
  is dropped and recorded with an ``open_redirect.input-truncated`` signal.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote, unquote_plus, urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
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
    "REDIRECT_NAME_KEYWORDS",
    "analyze_open_redirect",
]

ANALYZER = "open_redirect"

KINDS = (
    "open_redirect.redirect-param",
    "open_redirect.offsite-location",
    "open_redirect.protocol-relative",
    "open_redirect.encoded-redirect",
    "open_redirect.host-confusion",
    "open_redirect.input-truncated",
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

# --------------------------------------------------------- name-keyword lists
# Whole-word (camelCase / snake / kebab aware) matches. The brief's core list
# plus a tight set of close synonyms with a clear redirect-target meaning.
REDIRECT_NAME_KEYWORDS = frozenset({
    # brief core
    "next", "url", "uri", "return", "returnto", "redirect", "dest",
    "destination", "continue", "goto", "callback", "forward", "out", "u",
    "link",
    # close synonyms with an unambiguous redirect-target meaning
    "redir", "returnurl", "returnpath", "redirecturl", "redirecturi",
    "callbackurl", "rurl", "successurl", "backurl", "target",
})
# Only long, unambiguous keywords are matched as substrings of a glued name
# (so "output" never matches the short word "out", "github" never "goto").
_SUBSTRING_KEYWORDS = (
    "redirect", "callback", "destination", "returnurl", "returnto", "continue",
)

# ------------------------------------------------------------- shape prefixes
# Protocol-relative / backslash-confusion leading shapes (two characters).
_PROTO_PREFIXES = ("//", "/\\", "\\/", "\\\\")

# Encoded / double-encoded slash and backslash markers worth decoding.
_ENCODED_MARKERS = (
    "%2f%2f", "%2f/", "/%2f", "%5c", "%5c%5c", "%2f%5c", "%5c%2f",
    "%252f", "%255c", "%252e", "%25%32", "%25%35",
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
_SCHEME_AUTHORITY = re.compile(r"(?i)^[a-z][a-z0-9+.\-]*://")
_SCHEME_ONLY = re.compile(r"(?i)^([a-z][a-z0-9+.\-]*):(?![0-9/])")
_BARE_HOST = re.compile(r"[a-z0-9._\-]+")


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
    """Redirect-suggestive keywords found in a field name (order-stable)."""
    words = _name_words(name)
    hits: list[str] = []
    for word in words:
        if word in REDIRECT_NAME_KEYWORDS and word not in hits:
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


# ------------------------------------------------------------------ host help

def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _bare_host(value: str) -> str:
    """Host of a bare ``host`` / ``host:port`` / ``[ipv6]`` value, or ''."""
    v = value.strip()
    for sep in ("/", "\\", "?", "#", " ", "\t"):
        v = v.split(sep, 1)[0]
    if not v:
        return ""
    if v.startswith("["):
        end = v.find("]")
        return v[1:end].lower() if end > 1 else ""
    if "@" in v:
        v = v.rsplit("@", 1)[1]
    if v.count(":") == 1:
        head, _, port = v.partition(":")
        if port.isdigit():
            v = head
    h = v.rstrip(".").lower()
    if not h:
        return ""
    if _is_ip(h):
        return h
    if _BARE_HOST.fullmatch(h) and ("." in h or h == "localhost"
                                    or h.endswith(".localhost")):
        return h
    return ""


def _lstrip_control(text: str) -> str:
    i = 0
    n = len(text)
    while i < n and (text[i].isspace() or ord(text[i]) < 0x20):
        i += 1
    return text[i:]


def _value_kind(value: str) -> str:
    """Classify a captured redirect value: url | protocol-relative | host | path | none."""
    s = _lstrip_control(value).strip()
    if not s:
        return "none"
    if s[:2] in _PROTO_PREFIXES:
        return "protocol-relative"
    if _SCHEME_AUTHORITY.match(s):
        return "url"
    if _SCHEME_ONLY.match(s):
        # data:, mailto:, javascript: and similar non-authority schemes carry no
        # redirect host; those belong to other analyzers, not here.
        return "none"
    if _bare_host(s):
        return "host"
    if s.startswith("/") or "/" in s or "\\" in s:
        return "path"
    return "none"


def _value_host(value: str) -> str:
    """Host part of a captured redirect value (string parsing only), or ''."""
    s = _lstrip_control(value).strip()
    if not s:
        return ""
    try:
        if s[:2] in _PROTO_PREFIXES:
            host = urlsplit("//" + s[2:]).hostname or ""
        elif _SCHEME_AUTHORITY.match(s):
            host = urlsplit(s).hostname or ""
        else:
            host = _bare_host(s)
    except ValueError:
        host = ""
    return (host or "").rstrip(".").lower()


def _value_scheme(value: str) -> str:
    s = _lstrip_control(value).strip()
    if _SCHEME_AUTHORITY.match(s):
        try:
            return (urlsplit(s).scheme or "").lower()
        except ValueError:
            return ""
    return ""


def _authority_part(value: str) -> str:
    """Raw authority substring (up to first / ? #), unparsed, for host tricks."""
    s = _lstrip_control(value).strip()
    if not s:
        return ""
    if s[:2] in _PROTO_PREFIXES:
        rest = s[2:]
    else:
        m = _SCHEME_AUTHORITY.match(s)
        if m:
            rest = s[m.end():]
        elif _SCHEME_ONLY.match(s) or s.startswith("/"):
            return ""
        else:
            rest = s
    end = len(rest)
    for mark in ("/", "?", "#"):
        pos = rest.find(mark)
        if pos != -1:
            end = min(end, pos)
    return rest[:end]


# ------------------------------------------------------------- shape detectors

def _is_protocol_relative(value: str) -> bool:
    return _lstrip_control(value)[:2] in _PROTO_PREFIXES


def _has_encoded_redirect(raw: str) -> bool:
    low = raw.lower()
    return any(marker in low for marker in _ENCODED_MARKERS)


def _has_host_confusion(value: str) -> bool:
    authority = _authority_part(value)
    if not authority:
        return False
    if "@" in authority or "\\" in authority:
        return True
    return any(ord(ch) > 127 for ch in authority)


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request / response pair reduced to its redirect surface.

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
    req_host: str
    source: str        # query | path-param | form | json | response-header
    name: str
    value: str         # decoded captured value
    raw: str           # pre-decode captured value (for encoded-slash detection)
    is_location: bool = False


@dataclass(frozen=True)
class _Decision:
    kind: str
    severity: str
    confidence: float
    value_kind: str
    host: str
    scheme: str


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


def _req_host(url: Any) -> str:
    if url is None:
        return ""
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return ""
    try:
        host = urlsplit(text).hostname or ""
    except ValueError:
        host = ""
    return host.rstrip(".").lower()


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


def _location_value(response_headers: Any) -> str:
    for name, value in _header_pairs(response_headers):
        if name.strip().lower() == "location":
            return value
    return ""


def _collect_fields(index: int, req: CapturedRequest) -> list[_Field]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    target = _target(req.url, method)
    req_host = _req_host(req.url)
    pairs = _header_pairs(req.headers)
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    ctype = _as_text(ctype, 256).lower()

    raw: list[tuple[str, str, str, str]] = []   # (source, name, raw_value, decoded)

    # --- URL: matrix params and query (named inputs only) ---
    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS).strip()
        try:
            parts = urlsplit(text)
            path, query = parts.path, parts.query
        except ValueError:
            path, query = "", text.partition("#")[0].partition("?")[2]
        segments = [s for s in path.split("/", MAX_PATH_SEGMENTS + 1) if s]
        for segment in segments[:MAX_PATH_SEGMENTS]:
            _, sep, matrix = segment.partition(";")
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
        if not _name_keywords(name):
            continue
        if _is_sensitive_name(name) or _looks_credential_value(decoded):
            continue
        fields.append(_Field(index, method, target, req_host, source, name,
                             decoded, raw_value, False))

    # --- response Location header (always considered) ---
    loc = _as_text(_location_value(req.response_headers), MAX_VALUE_CHARS)
    if loc and len(fields) < MAX_FIELDS and not _looks_credential_value(loc):
        fields.append(_Field(index, method, target, req_host, "response-header",
                             "Location", loc, loc, True))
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


# ------------------------------------------------------------------- decisions

def _decisions_for_field(fld: _Field) -> list[_Decision]:
    value_kind = _value_kind(fld.value)
    host = _value_host(fld.value)
    scheme = _value_scheme(fld.value)
    out: list[_Decision] = []

    if fld.is_location:
        # offsite is established only when both hosts are known and differ.
        if fld.req_host and host and host != fld.req_host:
            out.append(_Decision("offsite-location", "medium", 0.6,
                                 value_kind, host, scheme))
    else:
        if value_kind in ("url", "host", "protocol-relative"):
            out.append(_Decision("redirect-param", "low", 0.5,
                                 value_kind, host, scheme))
        elif value_kind == "path":
            out.append(_Decision("redirect-param", "info", 0.4,
                                 value_kind, host, scheme))

    # Shape refinements apply to every redirect-context value.
    if _is_protocol_relative(fld.value):
        out.append(_Decision("protocol-relative", "medium", 0.6,
                             value_kind, host, scheme))
    if _has_encoded_redirect(fld.raw):
        out.append(_Decision("encoded-redirect", "low", 0.5,
                             value_kind, host, scheme))
    if _has_host_confusion(fld.value):
        out.append(_Decision("host-confusion", "medium", 0.6,
                             value_kind, host, scheme))
    return out


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether the application actually redirects to this value, and whether the "
    "destination lies outside an intended allowlist; this signal is a review "
    "priority only."
)
_NEXT_REPLAY = (
    "Replay this captured request by hand, changing only this field, and observe "
    "where the application's redirect (its response Location) finally points."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether the value is reflected into a redirect without being "
    "restricted to an allowed host; the value shown is your own captured input, "
    "not a verdict."
)

_REFERENCES = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html",
    "https://cwe.mitre.org/data/definitions/601.html",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Location",
    "https://www.rfc-editor.org/rfc/rfc7231#section-7.1.2",
)

_TITLE_PHRASE = {
    "redirect-param": "is named like a redirect target and carries a redirect value",
    "offsite-location": "redirects off-site to a host different from the request host",
    "protocol-relative": "carries a protocol-relative redirect value",
    "encoded-redirect": "carries an encoded redirect value worth decoding",
    "host-confusion": "carries a redirect value whose host part uses an allowlist-confusing form",
}

_KIND_WORDS = {
    "redirect-param": "A parameter named like a redirect target carries a captured "
                      "value that is a URL, a bare host or a path.",
    "offsite-location": "The captured response Location header points to a host that "
                        "differs from the request host.",
    "protocol-relative": "The captured value begins with a protocol-relative shape "
                         "(a doubled slash or backslash).",
    "encoded-redirect": "The captured value contains encoded or double-encoded "
                        "slashes or backslashes that a reviewer should decode.",
    "host-confusion": "The captured value's host part contains an '@', a backslash "
                      "or a non-ASCII character that can confuse a host allowlist.",
}


def _describe(fld: _Field, dec: _Decision) -> tuple[list[str], list[str]]:
    where = ("Request parameter" if not fld.is_location
             else "Response header")
    observed = [f"{where} '{_safe_name(fld.name)}' ({fld.source}): "
                + _KIND_WORDS[dec.kind]]
    name_kw = _name_keywords(fld.name)
    if name_kw and not fld.is_location:
        observed.append("Its name matches redirect-target keyword(s): "
                        + ", ".join(name_kw) + ".")
    if dec.host:
        observed.append(f"The host parsed from the captured value is "
                        f"'{clip(dec.host, 120)}' (string parsing only, not resolved).")
    inferred = [
        "If the application reflects this value into a redirect, a reviewer can "
        "check by hand whether it accepts an off-allowlist destination; this is a "
        "place to look, not an established finding."
    ]
    return observed, inferred


def _make_signal(fld: _Field, dec: _Decision) -> Signal:
    observed, inferred = _describe(fld, dec)
    location = clip(f"{fld.method} {fld.target} [{fld.source}:{_safe_name(fld.name)}]", 300)
    title = clip(
        f"Open-redirect review candidate: {fld.source} input "
        f"'{_safe_name(fld.name)}' {_TITLE_PHRASE[dec.kind]}",
        200)
    detail = {
        "source": fld.source,
        "field": _safe_name(fld.name),
        "method": fld.method,
        "target": fld.target,
        "request_host": clip(fld.req_host, 120),
        "value_kind": dec.value_kind,
        "scheme": clip(dec.scheme, 24),
        "host": clip(dec.host, 120),
        "name_keywords": _name_keywords(fld.name),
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


def analyze_open_redirect(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the open-redirect review surface of captured requests. Sends nothing.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    redirect-shaped input worth an unvalidated-redirect review. Evidence is
    redacted and no payload or off-site URL to try is ever produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_open_redirect expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_open_redirect expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_open_redirect expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        stop = False
        for fld in _collect_fields(index, req):
            for dec in _decisions_for_field(fld):
                key = (dec.kind, fld.source, _safe_name(fld.name), fld.target,
                       dec.host, dec.value_kind, _redact_value(fld.value))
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
            title="Open-redirect surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
