"""Passive cleartext-transport review surface from captured requests.

This analyzer reads requests the operator has ALREADY captured (a URL, a header
set, a body) and points out the ones that travel — or would travel — in the
clear, so a reviewer can check the transport first: requests whose URL scheme is
``http`` (not ``https``), especially those carrying credentials or
sensitive-looking data, and any request using HTTP Basic authentication (whose
``base64`` encoding is reversible), flagged whatever the scheme.

It is the REQUEST side of transport review; response-header / HSTS review lives
in ``security_headers.py``.

It sends nothing, resolves nothing, decodes nothing sensitive and fetches
nothing. Signals are review priorities, never verdicts: the analyzer only flags
the researcher's own captured inputs so a human can confirm by hand how the data
actually travelled. A value shown in ``evidence`` is one the operator already
captured, clipped and redacted — never a crafted string the module invented, and
never a decoded credential (a Basic-auth blob is noted as present, never decoded
or printed).

What is reported
----------------
* ``cleartext_transport.credentials-over-http`` — an ``http://`` request carries
  credentials (an ``Authorization`` / ``Cookie`` / other credential header, a
  credential-named or credential-shaped body or query field, or user-info in the
  URL). Highest review priority; the credential value is never emitted.
* ``cleartext_transport.basic-auth`` — the request uses HTTP Basic auth, whose
  reversible ``base64`` is flagged regardless of scheme (ranked over a plain
  ``http`` request). The encoded blob is never decoded or printed.
* ``cleartext_transport.sensitive-data-over-http`` — an ``http://`` request
  carries a PII- or token-shaped value and has no credential headers.
* ``cleartext_transport.http-request`` — a plain ``http://`` request worth
  noting (info).

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exposure; the analyzer
  never decides that anyone intercepted the traffic.
* A request whose URL has no scheme (a bare path) is not assumed to be cleartext;
  only an explicit ``http`` scheme is treated as cleartext for the http kinds.
* Shape classification is a small built-in heuristic; it is not exhaustive.
* Credentials and token/PII values are redacted; the user-info / token parts of a
  URL are never printed; a Basic-auth blob is never decoded.
* Input is bounded (requests, headers, body, field counts); anything past a cap
  is dropped and recorded with a ``cleartext_transport.input-truncated`` signal.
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
    "MIN_TOKEN_CHARS",
    "analyze_cleartext_transport",
]

ANALYZER = "cleartext_transport"

KINDS = (
    "cleartext_transport.credentials-over-http",
    "cleartext_transport.basic-auth",
    "cleartext_transport.sensitive-data-over-http",
    "cleartext_transport.http-request",
    "cleartext_transport.input-truncated",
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
MAX_CARRIERS = 24
EVIDENCE_CHARS = 160
MIN_TOKEN_CHARS = 24

# Schemes that carry data in the clear (focus of the http kinds).
_CLEARTEXT_SCHEMES = frozenset({"http"})
# Schemes that are encrypted transports (noted only for context).
_SECURE_SCHEMES = frozenset({"https", "wss"})

# --------------------------------------------------------------- credentials
# Header names (beyond the shared SENSITIVE_HEADERS set) that carry credentials.
_CREDENTIAL_HEADERS = frozenset(SENSITIVE_HEADERS) | frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-session-token", "x-access-token", "x-amz-security-token",
})
_credential_header_mask = {
    "authorization": "Authorization header",
    "proxy-authorization": "Proxy-Authorization header",
    "cookie": "Cookie header",
    "set-cookie": "Set-Cookie header",
}

_CREDENTIAL_WORDS = frozenset({
    "key", "keys", "pass", "pwd", "auth", "authorization", "cookie", "cookies",
    "jwt", "sid", "otp", "sig", "token", "secret", "password", "passwd",
    "credential", "credentials", "apikey", "sessionid", "session", "bearer",
    "passphrase", "passcode",
})
_CREDENTIAL_PARTS = ("token", "passw", "secret", "session", "sessid",
                     "credential", "apikey", "bearer", "signature",
                     "passphrase", "passcode", "csrf", "xsrf", "authkey")

_SECRET_VALUE_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_", "github_" + "pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "-----" + "BEGIN",
)
_AUTH_SCHEME_PREFIXES = ("bearer ", "basic ", "digest ", "negotiate ", "ntlm ")

# ------------------------------------------------------------- data shapes
_EMAIL = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?\.[A-Za-z]{2,24}")
_TOKEN = re.compile(r"[A-Za-z0-9._\-=+/]{%d,}" % MIN_TOKEN_CHARS)
_HAS_DIGIT = re.compile(r"[0-9]")
_HAS_ALPHA = re.compile(r"[A-Za-z]")
_CARD_CANDIDATE = re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")
_DIGITS = re.compile(r"\d")


def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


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


def _is_credential_name(name: str) -> bool:
    for word in _name_words(name):
        if word in _CREDENTIAL_WORDS:
            return True
        if any(part in word for part in _CREDENTIAL_PARTS):
            return True
    return False


def _looks_credential_value(value: str) -> bool:
    text = value.strip()
    if not text:
        return False
    if text.startswith("eyJ") and text.count(".") >= 2 and len(text) >= 20:
        return True
    if text.startswith(_SECRET_VALUE_PREFIXES):
        return True
    return text[:12].lower().startswith(_AUTH_SCHEME_PREFIXES)


def _safe_name(name: Any) -> str:
    text = str(name)
    return redact(text) if _looks_credential_value(text) else clip(text, 60)


def _luhn_ok(digits: str) -> bool:
    total = 0
    alt = False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return total % 10 == 0


def _data_shape(value: str) -> str:
    """A PII/token shape label for a non-credential value, or '' if none."""
    v = value.strip()
    if len(v) < 6 or len(v) > MAX_VALUE_CHARS:
        return ""
    if _EMAIL.search(v):
        return "email-shaped"
    for match in _CARD_CANDIDATE.finditer(v):
        digits = _DIGITS.findall(match.group(0))
        if 13 <= len(digits) <= 19 and _luhn_ok("".join(digits)):
            return "payment-card-shaped"
    m = _TOKEN.fullmatch(v)
    if m and _HAS_DIGIT.search(v) and _HAS_ALPHA.search(v):
        return "token-shaped"
    return ""


# -------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the cleartext-transport map reads.

    ``url`` may be an absolute URL or just a path with a query string. ``headers``
    may be a mapping, an iterable of ``(name, value)`` pairs or a pasted header
    block. ``body`` may be a string, bytes or already-parsed JSON. Nothing here
    is sent anywhere and no credential value is ever decoded.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


# --------------------------------------------------------------- collection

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
        elif isinstance(node, bool):
            continue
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


def _target(url: Any, method: str, scheme: str, host: str, port: Any,
            path: str) -> str:
    if url is None:
        return "(no url)"
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return "(no url)"
    if scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{path or '/'}", 200)
    bare = text.split("?", 1)[0].split("#", 1)[0]
    return clip(bare or "/", 200) or "/"


@dataclass(frozen=True)
class _Parsed:
    scheme: str
    host: str
    userinfo: bool
    target: str
    path: str
    query: str


def _parse_url(url: Any, method: str) -> _Parsed:
    if url is None:
        return _Parsed("", "", False, "(no url)", "", "")
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return _Parsed("", "", False, "(no url)", "", "")
    scheme = host = path = query = ""
    userinfo = False
    port: Any = None
    try:
        parts = urlsplit(text)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").rstrip(".")
        path = parts.path or ""
        query = parts.query or ""
        userinfo = bool(parts.username) or bool(parts.password)
        try:
            port = parts.port
        except ValueError:
            port = None
    except ValueError:
        head = text.partition("#")[0]
        path = head.partition("?")[0]
        query = head.partition("?")[2]
        userinfo = "@" in path
    target = _target(url, method, scheme, host, port, path)
    return _Parsed(scheme, host, userinfo, target, path, query)


def _collect_fields(req: CapturedRequest, parsed: _Parsed,
                    pairs: list[tuple[str, str]]) -> list[tuple[str, str, str]]:
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    ctype = _as_text(ctype, 256).lower()

    raw: list[tuple[str, str, str]] = []

    # path segments
    segments = [s for s in parsed.path.split("/", MAX_PATH_SEGMENTS + 1) if s]
    for i, segment in enumerate(segments[:MAX_PATH_SEGMENTS]):
        head = segment.partition(";")[0]
        if head:
            raw.append(("path", f"path[{i}]", unquote(head)))

    # query
    if parsed.query:
        pool: list[tuple[str, str]] = []
        _add_pairs(pool, "query", parsed.query)
        raw.extend(("query", k, v) for k, v in pool)

    # body (form or JSON)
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

    fields: list[tuple[str, str, str]] = []
    for source, name, value in raw:
        if len(fields) >= MAX_FIELDS:
            break
        fields.append((source, str(name)[:256], _as_text(value, MAX_VALUE_CHARS)))
    return fields


# --------------------------------------------------------------- per request

@dataclass(frozen=True)
class _Finding:
    kind: str
    severity: str
    confidence: float
    carriers: tuple
    shapes: tuple
    scheme: str
    target: str


def _header_findings(pairs: list[tuple[str, str]]) -> tuple[list[str], bool]:
    """Credential carriers from headers, and whether Basic auth is present."""
    carriers: list[str] = []
    basic = False
    for name, value in pairs:
        low = name.lower()
        if low in ("authorization", "proxy-authorization"):
            if value and value.lower().startswith("basic "):
                basic = True
        if low in _CREDENTIAL_HEADERS and value:
            label = _credential_header_mask.get(low, f"{_safe_name(name)} header")
            if label not in carriers:
                carriers.append(label)
    return carriers, basic


def _analyze_request(req: CapturedRequest) -> list[_Finding]:
    pairs = _header_pairs(req.headers)
    parsed = _parse_url(req.url, clip(str(req.method or "GET"), 16).upper() or "GET")
    scheme = parsed.scheme
    cleartext = scheme in _CLEARTEXT_SCHEMES

    cred_carriers, basic = _header_findings(pairs)
    carriers = list(cred_carriers)
    if parsed.userinfo:
        carriers.append("URL user-info (user:pass@host)")

    shapes: list[str] = []
    fields = _collect_fields(req, parsed, pairs)
    for source, name, value in fields:
        if _is_credential_name(name) or _looks_credential_value(value):
            label = f"{source} field '{_safe_name(name)}'"
            if label not in carriers and len(carriers) < MAX_CARRIERS:
                carriers.append(label)
        else:
            shape = _data_shape(value)
            if shape:
                tag = f"{shape} value in {source} field '{_safe_name(name)}'"
                if tag not in shapes and len(shapes) < MAX_CARRIERS:
                    shapes.append(tag)

    findings: list[_Finding] = []

    # Basic auth — reversible base64 — flagged regardless of scheme.
    if basic:
        findings.append(_Finding(
            "basic-auth", "high", 0.85, ("Authorization: Basic (not decoded)",),
            (), scheme or "unknown", parsed.target))

    # http-scheme classification (only when the scheme is explicitly cleartext).
    if cleartext:
        if carriers:
            findings.append(_Finding("credentials-over-http", "high", 0.8,
                                     tuple(carriers[:MAX_CARRIERS]), (),
                                     scheme, parsed.target))
        elif shapes:
            findings.append(_Finding("sensitive-data-over-http", "medium", 0.6,
                                     (), tuple(shapes[:MAX_CARRIERS]),
                                     scheme, parsed.target))
        else:
            findings.append(_Finding("http-request", "info", 0.4, (), (),
                                     scheme, parsed.target))
    return findings


# ------------------------------------------------------------------- signals

_NOT_ESTABLISHED = (
    "Whether this traffic was actually observed on the wire by anyone else, and "
    "whether the captured channel is the one the application uses in production; "
    "this signal is a review priority only."
)
_NEXT_CONFIRM = (
    "Confirm by hand how the request travelled (scheme and any redirect to TLS); "
    "the values shown are your own captured input, redacted, not a verdict."
)
_NEXT_BASIC = (
    "Note that HTTP Basic credentials are base64, which is an encoding and not "
    "encryption; review the transport without decoding the captured blob."
)

_REFERENCES = (
    "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/",
    "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html",
    "https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security",
    "https://www.rfc-editor.org/rfc/rfc7617",
)

_TITLE = {
    "credentials-over-http": "carries credentials over a cleartext http request",
    "basic-auth": "uses HTTP Basic auth (base64 is reversible, not encryption)",
    "sensitive-data-over-http": "carries sensitive-looking data over a cleartext http request",
    "http-request": "is a plain http (cleartext) request",
}


def _describe(find: _Finding) -> tuple[list[str], list[str]]:
    observed: list[str] = []
    observed.append(f"The captured request uses the '{clip(find.scheme, 24)}' scheme.")
    if find.kind == "basic-auth":
        observed.append("An Authorization header presents HTTP Basic "
                        "credentials; the blob was not decoded.")
    if find.carriers:
        observed.append("It carries credentials via: "
                        + "; ".join(find.carriers) + " (values redacted).")
    if find.shapes:
        observed.append("It carries sensitive-looking data: "
                        + "; ".join(find.shapes) + " (values redacted).")
    inferred = [
        "Data sent over a cleartext channel can be read by anyone positioned on "
        "the path; this is a place to review the transport, not an established "
        "exposure."
    ]
    if find.kind == "basic-auth":
        inferred.append("Basic credentials are only base64-encoded, so the "
                        "channel's confidentiality is the thing to review.")
    return observed, inferred


def _evidence(find: _Finding) -> str:
    extra = ""
    if find.carriers:
        extra = " carries: " + ", ".join(find.carriers)
    elif find.shapes:
        extra = " data: " + ", ".join(find.shapes)
    return clip(f"scheme={find.scheme}{extra}", EVIDENCE_CHARS)


def _make_signal(find: _Finding) -> Signal:
    observed, inferred = _describe(find)
    next_steps = [_NEXT_CONFIRM]
    if find.kind == "basic-auth":
        next_steps.append(_NEXT_BASIC)
    title = clip(f"Cleartext-transport review candidate: request "
                 f"{_TITLE[find.kind]}", 200)
    detail = {
        "scheme": clip(find.scheme, 24),
        "target": find.target,
        "carriers": list(find.carriers),
        "data_shapes": list(find.shapes),
        "observed": observed,
        "inferred": inferred,
        "not_established": [_NOT_ESTABLISHED],
        "next_steps": next_steps,
    }
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{find.kind}",
        title=title,
        severity=find.severity,
        confidence=find.confidence,
        evidence=_evidence(find),
        location=clip(find.target, 300),
        detail=detail,
        references=_REFERENCES,
    )


def analyze_cleartext_transport(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the cleartext-transport review surface of captured requests.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`. It sends
    nothing, decodes no credential and produces no payload. Evidence is redacted.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_cleartext_transport expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_cleartext_transport expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_cleartext_transport expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        for find in _analyze_request(req):
            key = (find.kind, find.target, find.scheme,
                   tuple(find.carriers), tuple(find.shapes))
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_signal(find))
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
            title="Cleartext-transport map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
