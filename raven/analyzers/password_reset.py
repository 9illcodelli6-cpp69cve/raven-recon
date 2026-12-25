"""Passive password-reset-flow review map from captured requests.

This analyzer reads request/response pairs the researcher has ALREADY captured
against an authorized, in-scope target and points out the places a reviewer
should look at first when checking a password-reset / forgot-password flow for
reset-link poisoning and token-handling weaknesses: a request to a reset /
forgot / recover / password endpoint that carries a ``Host`` or a forwarding
header (``X-Forwarded-Host`` / ``X-Forwarded-Server`` / ``X-Host``) whose host
differs from the apparent canonical host (the host the server would be expected
to build the reset link from), a reset token exposed in a link's query string in
the captured URL or response body, a reset endpoint worth reviewing, and a reset
request keyed only by an attacker-controllable e-mail / user parameter.

It sends nothing, resolves nothing, rewrites nothing and triggers no reset.
Signals are review priorities, never vulnerability verdicts. The analyzer only
flags the researcher's OWN captured data so a human can replay a request by hand
and watch whether the reset link is built from the supplied host. It deliberately
does NOT craft a poisoned ``Host`` value, an injection string or an example reset
link — a value shown in ``evidence`` is one the operator already captured,
clipped and redacted, never a crafted attack string, and a reset token value is
never printed.

Scope note
----------
This module is deliberately narrow: it fires only for reset / forgot / recover /
password endpoints (by path) and for reset-link specifics (token-in-link, the
reset initiation request). General host-header / routing-trust review across all
endpoints is the ``host_header`` analyzer's job; this one does not duplicate it.

What is reported
----------------
* ``password_reset.host-override-on-reset`` — a request to a reset / forgot
  endpoint carries a ``Host`` or an ``X-Forwarded-Host`` / ``X-Forwarded-Server``
  / ``X-Host`` header whose host differs from the apparent canonical host; this is
  the classic reset-link-poisoning review priority.
* ``password_reset.reset-token-in-url`` — a reset token appears in a link's query
  string in the captured URL or response body (the token value is redacted).
* ``password_reset.reset-endpoint`` (info) — an endpoint whose path looks like a
  password-reset receiver worth reviewing.
* ``password_reset.user-param-only`` (info) — a reset request keyed only by an
  e-mail / user parameter the requester controls, with no token / secret present.

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that the server trusts the supplied host or that a token
  is predictable.
* A ``Host`` that differs from the connection target may be normal routing; one
  capture cannot tell that apart from the host being used to build the link. The
  analyzer says so instead of guessing.
* Host comparison is a byte-level hostname comparison after lower-casing and
  dropping any port; it is not a Public Suffix check.
* Reset-token, credential-shaped and user-info values are redacted; ``Cookie`` /
  ``Authorization`` values are never emitted.
* Input is bounded (requests, headers, header values, URL, body, fields, signal
  count); anything past a cap is dropped and recorded with a
  ``password_reset.input-truncated`` signal.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedRequest",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_HEADERS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "RESET_KEYWORDS",
    "OVERRIDE_HEADERS",
    "analyze_password_reset",
]

ANALYZER = "password_reset"

KINDS = (
    "password_reset.host-override-on-reset",
    "password_reset.reset-token-in-url",
    "password_reset.reset-endpoint",
    "password_reset.user-param-only",
    "password_reset.input-truncated",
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
MAX_PAIRS = 500
MAX_SIGNALS = 500
MAX_BODY_LINKS = 2_000
EVIDENCE_CHARS = 160
MAX_LISTED = 8

# ----------------------------------------------- reset endpoint / link scoping
# A path (or link path) is a reset receiver when it contains one of these roots.
RESET_KEYWORDS = ("reset", "forgot", "recover", "password")
_RESET_PATH = re.compile(r"(?i)(reset|forgot|recover|password)")

# Host-override headers whose value can seed a reset link (narrow, reset-scoped).
_FWD_HOST = ("x-forwarded-host", "x-forwarded-server", "x-host")
OVERRIDE_HEADERS = frozenset(_FWD_HOST)

# ----------------------------------------------- identity vs. token parameters
_IDENTITY_WORDS = frozenset({
    "email", "emailaddress", "mail", "e", "user", "username", "userid",
    "login", "account", "accountid", "phone", "mobile", "msisdn", "handle",
    "identifier", "id",
})
# A reset request that also carries one of these is NOT keyed by the e-mail alone.
_TOKEN_WORDS = frozenset({
    "token", "code", "key", "otp", "signature", "sig", "hash", "nonce",
    "secret", "challenge", "selector", "validator", "resettoken", "authtoken",
})
# Query-parameter keys whose VALUE is a reset token (value always redacted).
_TOKEN_KEY = re.compile(
    r"(?i)^(?:(?:reset|recovery|verification|confirmation|password|pwd|auth|"
    r"activation|email)[_-]?)?(?:token|code|key|hash|otp|signature|sig|nonce|"
    r"secret|selector|validator|rt)$"
)

# -------------------------------------------------------------- link scanning
# A URL (absolute) or a root-relative path with a query, bounded and conservative.
_LINK = re.compile(
    r"(?i)(?:https?://[^\s\"'<>\\)\]]{1,2048}|/[A-Za-z0-9._~%/\-]{0,512}\?[^\s\"'<>\\)\]]{1,1024})"
)
_QUERY_PAIR = re.compile(r"([^?&#=\s]{1,128})=([^&#\s]{1,1024})")

# --------------------------------------------------------------- credentials
_SECRET_VALUE_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "AK" + "IA", "AS" + "IA",
    "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_", "github_" + "pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-", "AI" + "za",
    "-----" + "BEGIN",
)
_SECRET_QUERY_KEY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|token|api[_-]?key|"
    r"apikey|secret|session(?:id)?|sig|signature|password|passwd|pwd|auth|"
    r"code|jwt|key|otp|nonce|hash|selector|validator)=[^&#\s]+"
)

_REFERENCES = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Forgot_Password_Cheat_Sheet.html",
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "17-Testing_for_Host_Header_Injection",
    "https://portswigger.net/web-security/host-header/"
    "exploiting/password-reset-poisoning",
)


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


def _redact_token_pairs(text: str) -> str:
    """Redact the VALUE of any reset-token / secret query parameter in ``text``."""
    def repl(match: "re.Match[str]") -> str:
        key, value = match.group(1), match.group(2)
        if _TOKEN_KEY.fullmatch(key):
            return f"{key}={redact(value, 0)}"
        return match.group(0)
    masked = _QUERY_PAIR.sub(repl, text)
    masked = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        masked,
    )
    return masked


def _redact_value(value: str) -> str:
    v = value.strip()
    if _looks_credential_value(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _redact_token_pairs(v)
    return clip(v, EVIDENCE_CHARS)


# --------------------------------------------------------------- host parsing

def _host_token(value: str) -> str:
    """Bare lower-cased hostname of a ``host[:port]`` / URL / authority value."""
    v = str(value).strip()
    if "://" in v:
        v = v.split("://", 1)[1]
    for sep in ("/", "?", "#", " ", "\t", ","):
        v = v.split(sep, 1)[0]
    if not v:
        return ""
    if "@" in v:
        v = v.rsplit("@", 1)[1]
    if v.startswith("["):
        end = v.find("]")
        return v[1:end].rstrip(".").lower() if end > 1 else ""
    if v.count(":") == 1:
        head, _, port = v.partition(":")
        if port.isdigit():
            v = head
    return v.rstrip(".").lower()


def _target(url: Any) -> tuple[str, str, str]:
    """Return ``(display, connection-host, path)`` for the captured URL."""
    if url is None:
        return "(no url)", "", ""
    text = bound(url, MAX_URL_CHARS).strip()
    if not text:
        return "(no url)", "", ""
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".").lower()
        port = parts.port
        scheme = parts.scheme.lower()
        path = parts.path or ""
    except ValueError:
        parts, host, port, scheme, path = None, "", None, "", ""
    if parts is not None and scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{path or '/'}", 200), host, path or "/"
    bare = text.split("?", 1)[0].split("#", 1)[0]
    return clip(bare or "/", 200) or "/", "", bare or "/"


def _reset_keyword(path: str) -> str:
    m = _RESET_PATH.search(path or "")
    return m.group(1).lower() if m else ""


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request/response pair reduced to what reset-flow review reads.

    ``url`` may be an absolute URL (its host is treated as the connection target)
    or just a path with a query. ``headers`` may be a mapping, an iterable of
    ``(name, value)`` pairs or a pasted header block. ``body`` may be a string,
    bytes or already-parsed form/JSON data. ``response_body`` is the captured
    response text, read only to notice a reset token in a link. Nothing here is
    sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None
    response_body: Any = None


# --------------------------------------------------------------- collection

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    """Normalise a header mapping / pair list / pasted block; order preserved; bounded."""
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


def _values_for(pairs: list[tuple[str, str]], names: Iterable[str]) -> list[tuple[str, str]]:
    want = frozenset(n.lower() for n in names)
    return [(n, v) for n, v in pairs if n.strip().lower() in want]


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


def _param_names(req: CapturedRequest) -> list[str]:
    """Query + simple body parameter names of a reset request (bounded)."""
    names: list[str] = []

    def add_query(query: str) -> None:
        for part in query.split("&", MAX_PAIRS)[:MAX_PAIRS]:
            if not part or len(names) >= MAX_FIELDS:
                continue
            key = part.partition("=")[0].strip()
            if key:
                names.append(key[:128])

    if req.url is not None:
        text = bound(req.url, MAX_URL_CHARS)
        try:
            query = urlsplit(text).query
        except ValueError:
            query = text.partition("#")[0].partition("?")[2]
        add_query(query)

    body = req.body
    if body is not None:
        if isinstance(body, Mapping):
            for key in list(body)[:MAX_FIELDS]:
                names.append(str(key)[:128])
        elif isinstance(body, (list, tuple)):
            for item in body[:MAX_FIELDS]:
                if isinstance(item, Mapping) and "name" in item:
                    names.append(str(item["name"])[:128])
        else:
            ctype = req.content_type
            if ctype is None:
                ctype = ""
            ctype = _as_text(ctype, 256).lower()
            text = _as_text(body, MAX_BODY_CHARS).strip()
            looks_json = text[:1] in "{["
            if text and not looks_json and "multipart/" not in ctype and "=" in text \
                    and "\n" not in text and "<" not in text[:200]:
                add_query(text)
            elif text and (looks_json or "json" in ctype):
                for key in set(re.findall(r'"([^"\\]{1,128})"\s*:', text[:MAX_BODY_CHARS])):
                    if len(names) >= MAX_FIELDS:
                        break
                    names.append(key)
    return names


# ------------------------------------------------------------------- findings

@dataclass(frozen=True)
class _Finding:
    kind: str
    severity: str
    confidence: float
    evidence: str
    observed: tuple
    inferred: tuple
    not_established: tuple
    next_steps: tuple
    extra: tuple
    dedup: tuple


_NO_VERDICT = (
    "Whether the server actually builds the reset link from this value, or "
    "whether the token is predictable or long-lived; this signal is a review "
    "priority only."
)
_REFLECT_NOTE = (
    "A host that differs from the connection target cannot, from one capture, be "
    "told apart from normal routing; replay the reset request with a benign "
    "marker host you control and check the link in the delivered reset e-mail."
)
_NEXT_MARKER = (
    "Replay this captured reset request by hand, changing only this header to a "
    "benign marker host you control, and read the reset link in the e-mail the "
    "application sends to your own test account."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether the reset link is built from this value; the value "
    "shown is your own captured input, not a verdict."
)
_NEXT_TOKEN = (
    "Review by hand where this reset link (and its token) can leak — browser "
    "history, Referer to third parties, server logs — and whether the token can "
    "be reused or is tied to one account."
)


def _reset_endpoint_finding(keyword: str, method: str, display: str) -> _Finding:
    return _Finding(
        kind="reset-endpoint", severity="info", confidence=0.4,
        evidence=clip(f"{method} {display} (matched path keyword: {keyword})", EVIDENCE_CHARS),
        observed=(f"The request path contains the reset keyword '{keyword}', so the "
                  f"endpoint looks like a password-reset receiver.",),
        inferred=("Password-reset flows are a common place for host-header link "
                  "poisoning and token-handling weaknesses; this endpoint is worth "
                  "a focused manual review.",),
        not_established=(_NO_VERDICT,),
        next_steps=(_NEXT_CONFIRM,),
        extra=(("matched_keyword", keyword), ("method", method)),
        dedup=(keyword,),
    )


def _host_override_finding(header: str, value: str, conn_host: str,
                           hv_host: str, differs: bool) -> _Finding:
    if not conn_host:
        severity, confidence = "medium", 0.5
    elif differs:
        severity, confidence = ("high", 0.65) if header.lower() != "host" else ("medium", 0.55)
    else:
        severity, confidence = "low", 0.4
    observed = [
        f"A request to a reset/forgot endpoint carried a '{clip(header, 60)}' header."
    ]
    if conn_host and differs:
        observed.append(
            f"Its host ('{clip(hv_host, 80)}') differs from the apparent canonical "
            f"host ('{clip(conn_host, 80)}').")
    elif not conn_host:
        observed.append("The connection target host was not captured, so the header "
                        "host could not be compared to a canonical host.")
    else:
        observed.append(f"Its host matches the connection target ('{clip(conn_host, 80)}').")
    inferred = [
        "If the application builds the reset link from this header, a chosen host "
        "would be reflected into the link e-mailed to the account owner "
        "(password-reset-link poisoning); this is a place to look, not an "
        "established finding.",
        _REFLECT_NOTE,
    ]
    return _Finding(
        kind="host-override-on-reset", severity=severity, confidence=confidence,
        evidence=clip(f"{header}: {_redact_value(value)} "
                      f"(canonical host: {clip(conn_host or '(not captured)', 60)})",
                      EVIDENCE_CHARS),
        observed=tuple(observed),
        inferred=tuple(inferred),
        not_established=(_NO_VERDICT,),
        next_steps=(_NEXT_MARKER, _NEXT_CONFIRM),
        extra=(("header", clip(header.lower(), 60)),
               ("header_host", clip(hv_host, 80)),
               ("canonical_host", clip(conn_host, 80)),
               ("differs_from_canonical", bool(conn_host and differs))),
        dedup=(clip(header.lower(), 60), clip(hv_host, 80),
               bool(conn_host and differs)),
    )


def _token_in_url_finding(source: str, link: str, keys: list[str]) -> _Finding:
    redacted = _redact_token_pairs(_mask_userinfo(link))
    return _Finding(
        kind="reset-token-in-url", severity="medium",
        confidence=0.6 if source == "url" else 0.5,
        evidence=clip(f"reset token in {source} link: {redacted}", EVIDENCE_CHARS),
        observed=(f"A reset-context link in the captured {source} carries a token "
                  f"query parameter (param name shown, value redacted): "
                  f"{', '.join(sorted(set(keys))[:MAX_LISTED])}.",),
        inferred=("A reset token placed in a URL can leak through browser history, "
                  "the Referer header to third-party resources, or server/proxy "
                  "logs; whether this token is reusable or account-bound is to be "
                  "confirmed.",),
        not_established=(_NO_VERDICT,),
        next_steps=(_NEXT_TOKEN,),
        extra=(("source", source),
               ("token_param_names", sorted(set(keys))[:MAX_LISTED])),
        dedup=(source, tuple(sorted(set(keys))[:MAX_LISTED])),
    )


def _user_param_only_finding(identity: list[str]) -> _Finding:
    shown = ", ".join(sorted(set(identity))[:MAX_LISTED])
    return _Finding(
        kind="user-param-only", severity="info", confidence=0.45,
        evidence=clip(f"reset request keyed only by: {shown}", EVIDENCE_CHARS),
        observed=(f"The reset request carries an identity parameter "
                  f"({shown}) and no token / secret parameter.",),
        inferred=("A reset request keyed only by a requester-controlled e-mail / "
                  "user value is exactly the initiation step where a host-override "
                  "header, if trusted, would poison the generated reset link; it is "
                  "the request to replay first.",),
        not_established=(_NO_VERDICT,),
        next_steps=(_NEXT_CONFIRM,),
        extra=(("identity_params", sorted(set(identity))[:MAX_LISTED]),),
        dedup=(tuple(sorted(set(identity))[:MAX_LISTED]),),
    )


def _scan_links(text: str, source: str) -> list[_Finding]:
    """Find reset-context links that carry a token query parameter (value redacted)."""
    out: list[_Finding] = []
    seen: set[tuple] = set()
    for i, m in enumerate(_LINK.finditer(text)):
        if i >= MAX_BODY_LINKS:
            break
        link = m.group(0)
        path = link.split("?", 1)[0]
        query = link.split("?", 1)[1] if "?" in link else ""
        if not query or not _RESET_PATH.search(path):
            continue
        keys = [k for k, _v in _QUERY_PAIR.findall("?" + query)
                if _TOKEN_KEY.fullmatch(k)]
        if not keys:
            continue
        dedup = (source, tuple(sorted(set(keys))))
        if dedup in seen:
            continue
        seen.add(dedup)
        out.append(_token_in_url_finding(source, link, keys))
    return out


def _collect(req: CapturedRequest) -> list[tuple[str, _Finding]]:
    display, conn_host, path = _target(req.url)
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    keyword = _reset_keyword(path)
    findings: list[_Finding] = []

    if keyword:
        findings.append(_reset_endpoint_finding(keyword, method, display))

        pairs = _header_pairs(req.headers)
        # Host header vs. canonical host.
        for name, value in _values_for(pairs, ("host",)):
            if not value:
                continue
            hv = _host_token(value)
            differs = bool(conn_host and hv and hv != conn_host)
            if differs:
                findings.append(_host_override_finding(name, value, conn_host, hv, True))
        # Forwarding / rewrite host-override headers (always worth review on reset).
        for name, value in _values_for(pairs, _FWD_HOST):
            if not value:
                continue
            hv = _host_token(value)
            differs = bool(conn_host and hv and hv != conn_host)
            findings.append(_host_override_finding(name, value, conn_host, hv, differs))

        # Reset request keyed only by an identity parameter.
        words = [w for name in _param_names(req) for w in _name_words(name)]
        has_token = any(w in _TOKEN_WORDS for w in words)
        identity = [w for w in words if w in _IDENTITY_WORDS]
        if identity and not has_token:
            findings.append(_user_param_only_finding(identity))

    # Reset token exposed in a link (captured URL and/or response body).
    if req.url is not None:
        url_text = bound(req.url, MAX_URL_CHARS)
        if "?" in url_text and _RESET_PATH.search(url_text.split("?", 1)[0]):
            findings.extend(_scan_links(url_text, "url"))
    if req.response_body is not None:
        findings.extend(_scan_links(bound(req.response_body, MAX_BODY_CHARS), "response-body"))

    return [(display, f) for f in findings]


_TITLES = {
    "reset-endpoint": "A password-reset endpoint worth reviewing",
    "host-override-on-reset": "A host-override header is present on a reset request",
    "reset-token-in-url": "A reset token appears in a link's query string",
    "user-param-only": "A reset request is keyed only by a user-controlled parameter",
}


def _make_signal(display: str, f: _Finding) -> Signal:
    location = clip(f"{display} [{f.kind}]", 300)
    detail = {
        "target": display,
        "observed": list(f.observed),
        "inferred": list(f.inferred),
        "not_established": list(f.not_established),
        "next_steps": list(f.next_steps),
    }
    for key, value in f.extra:
        detail[key] = value
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{f.kind}",
        title=clip("Password-reset review candidate: " + _TITLES[f.kind], 200),
        severity=f.severity,
        confidence=f.confidence,
        evidence=f.evidence,
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def _coerce(item: Any) -> CapturedRequest | None:
    if isinstance(item, CapturedRequest):
        return item
    if isinstance(item, Mapping):
        allowed = ("url", "method", "headers", "body", "content_type", "response_body")
        kw = {k: item[k] for k in allowed if k in item}
        try:
            return CapturedRequest(**kw)
        except (TypeError, ValueError):
            return None
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedRequest(url=bound(item, MAX_URL_CHARS))
    return None


def analyze_password_reset(
    requests: "CapturedRequest | Mapping | str | Iterable | None",
) -> list[Signal]:
    """Map the password-reset-flow review surface of captured requests.

    Sends nothing and triggers no reset. Accepts one :class:`CapturedRequest`
    (or a dict / URL string coerced into one) or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    reset-link-poisoning or token-handling concern worth a manual review. Values
    are redacted and no reset token, poisoned host or crafted link is ever
    produced. Never raises on bad input: unusable items are skipped and recorded
    with a ``password_reset.input-truncated`` signal.
    """
    if requests is None:
        return []
    if isinstance(requests, (CapturedRequest, Mapping, str, bytes, bytearray)):
        items: Iterable[Any] = [requests]
    else:
        try:
            items = list(requests)
        except TypeError:
            items = [requests]

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    ignored = 0
    capped = False
    for index, raw in enumerate(items):
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        req = _coerce(raw)
        if req is None:
            ignored += 1
            continue
        for display, f in _collect(req):
            key = (f.kind, display, f.evidence, f.dedup)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(_make_signal(display, f))
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break

    if dropped or capped or ignored:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if ignored:
            reasons.append(f"{ignored} item(s) were not a captured request and were skipped")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Password-reset surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "ignored_items": ignored,
                    "signal_cap_reached": capped},
            references=_REFERENCES))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
