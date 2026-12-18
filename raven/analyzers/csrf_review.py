"""Passive CSRF-defence review map from captured state-changing requests.

This analyzer reads requests the operator has ALREADY captured (a method, a
URL, a header set, a body, and optionally the ``Set-Cookie`` the response
returned) and points out the state-changing requests a reviewer should check
first for cross-site request forgery. It looks only at the posture a capture
makes visible:

* whether the request is state-changing at all (``POST`` / ``PUT`` / ``PATCH``
  / ``DELETE``, or a ``GET`` whose path segment is an action verb such as
  ``delete`` / ``logout`` / ``transfer``);
* whether an anti-CSRF **token** is present as a parameter or header (names
  ``csrf``, ``xsrf``, ``_token``, ``authenticity_token``,
  ``requestverificationtoken`` and their close variants);
* the session cookie's ``SameSite`` attribute, when a ``Set-Cookie`` was
  captured;
* whether the request appears to rely on ``Origin`` / ``Referer`` (their mere
  presence, which a server may or may not actually validate).

It sends nothing, fetches nothing and forges nothing.
Signals are review priorities, never vulnerability verdicts: the analyzer only
flags the researcher's own captured requests so a human can confirm by hand
whether the server really requires a token, validates ``Origin`` / ``Referer``,
or relies on ``SameSite``. It deliberately does NOT build a cross-site form or
forge a token to try — the "visible defence" it gates on is an anti-CSRF token
in the request; ``SameSite`` and ``Origin`` / ``Referer`` are context that
raises or lowers the review priority, not something it weaponises.

What is reported
----------------
One ``csrf_review.no-anti-csrf-token`` signal per state-changing request that
carries no visible anti-CSRF token. Its review priority is set by context:

* highest when the request carries ambient cookies and the session cookie is
  ``SameSite=None`` (the browser provides no cross-site protection);
* medium when cookies are ambient and ``SameSite`` is missing / not captured,
  or ``SameSite=Lax`` on a top-level ``GET`` action;
* low when ``SameSite=Strict`` (or ``Lax`` on an unsafe method) is observed, a
  cookie-layer defence that still needs confirming for this flow;
* informational when no ambient cookie was observed (an ``Authorization``-only
  request where CSRF commonly does not apply).

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a request is forgeable. Whether the server
  enforces a token, ``Origin`` / ``Referer`` or ``SameSite`` is marked "to be
  confirmed".
* This is not the general cookie-attribute analyzer: it reads a ``Set-Cookie``
  only to read the session cookie's ``SameSite`` as it bears on CSRF.
* A token carried only in a cookie (a double-submit cookie with no matching
  request header or parameter) is not counted as a visible defence; it is noted.
* Session-cookie and action-verb classification are small built-in heuristics,
  not exhaustive.
* Token values, cookie values and credential-bearing headers are redacted and
  never echoed; input is bounded and anything past a cap is recorded with a
  ``csrf_review.input-truncated`` signal.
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
    "CSRF_TOKEN_NAMES",
    "CapturedRequest",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_FIELDS",
    "MAX_HEADERS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "STATE_CHANGING_METHODS",
    "analyze_csrf_review",
]

ANALYZER = "csrf_review"

KINDS = (
    "csrf_review.no-anti-csrf-token",
    "csrf_review.input-truncated",
)

# Names the brief lists as anti-CSRF tokens (shown to the reviewer, not matched
# literally: matching is done on a normalised form by :func:`_is_csrf_name`).
CSRF_TOKEN_NAMES = (
    "csrf", "xsrf", "_token", "authenticity_token", "requestverificationtoken",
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
MAX_COOKIES = 200
MAX_JSON_NODES = 5_000
MAX_JSON_DEPTH = 32
MAX_MULTIPART_NAMES = 200
EVIDENCE_CHARS = 180

# --------------------------------------------------------------------- methods
STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "TRACE", "CONNECT"})

# A GET whose path segment is one of these reads as an action, not a fetch. A
# tight, mutation-leaning set; display/form verbs (edit, new) are left out on
# purpose so a GET form page is not flagged.
_GET_ACTION_VERBS = frozenset({
    "delete", "remove", "destroy", "drop", "purge", "unlink", "erase",
    "logout", "signout", "logoff",
    "enable", "disable", "activate", "deactivate", "reactivate", "toggle",
    "lock", "unlock",
    "reset", "revoke", "rotate", "regenerate", "invalidate",
    "grant", "approve", "reject", "deny", "confirm", "cancel", "verify",
    "transfer", "pay", "purchase", "charge", "refund", "withdraw", "deposit",
    "checkout", "order",
    "subscribe", "unsubscribe", "follow", "unfollow", "block", "unblock",
    "ban", "unban", "mute", "unmute",
    "publish", "unpublish", "archive", "restore", "promote", "demote",
    "add", "apply", "vote", "like", "join", "leave", "accept", "decline",
    "merge", "close", "reopen", "assign", "unassign", "share", "unshare",
    "invite", "kick", "disconnect",
})

# ------------------------------------------------------------- token matching
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
# Normalised names that are exactly an anti-CSRF token field (after stripping
# non-alphanumerics). "_token" normalises to "token", so a bare "token" is
# matched only via its original form, never as a normalised name.
_CSRF_EXACT = frozenset({
    "authenticitytoken", "requestverificationtoken", "antiforgerytoken",
    "antiforgery", "verificationtoken", "csrfmiddlewaretoken",
})


def _norm(name: Any) -> str:
    return _NON_ALNUM.sub("", str(name)[:MAX_HEADER_NAME_CHARS].lower())


def _is_csrf_name(name: Any) -> bool:
    """True when a parameter / header / cookie name reads as an anti-CSRF token."""
    low = str(name)[:MAX_HEADER_NAME_CHARS].strip().lower()
    norm = _norm(low)
    if not norm:
        return False
    if "csrf" in norm or "xsrf" in norm:
        return True
    if low in ("_token", "__token"):
        return True
    if norm in _CSRF_EXACT or norm.endswith("requestverificationtoken"):
        return True
    return False


# --------------------------------------------------------------- session cookie
_SESSION_COOKIE_EXACT = frozenset({
    "sid", "ssid", "connectsid", "phpsessid", "jsessionid", "aspsessionid",
    "aspnetsessionid", "aspxauth", "aspnetcoreantiforgery", "sessionid",
    "laravelsession", "ci_session", "rack.session", "racksession", "_session",
})


def _is_session_cookie(name: Any) -> bool:
    norm = _norm(name)
    if not norm:
        return False
    if "session" in norm or "sessid" in norm:
        return True
    return norm in _SESSION_COOKIE_EXACT


# ------------------------------------------------------------- input dataclass

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request reduced to what the CSRF-defence map reads.

    ``url`` may be an absolute URL or just a path with a query string.
    ``headers`` may be a mapping, an iterable of ``(name, value)`` pairs or a
    pasted header block. ``body`` may be a string, bytes or already-parsed JSON
    (mapping / list). ``set_cookie`` is the response ``Set-Cookie`` value(s) —
    a string or a list of strings — supplied only so the session cookie's
    ``SameSite`` attribute can be read. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None
    set_cookie: Any = None


# --------------------------------------------------------------- text helpers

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


def _target(url: Any) -> str:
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


def _path_of(url: Any) -> str:
    if url is None:
        return ""
    text = _as_text(url, MAX_URL_CHARS).strip()
    try:
        return urlsplit(text).path
    except ValueError:
        return text.split("?", 1)[0].split("#", 1)[0]


# ------------------------------------------------------------- state change

def _segment_words(segment: str) -> list[str]:
    words: list[str] = []
    cur = ""
    for ch in unquote(segment)[:128]:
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


def _get_action_verb(path: str) -> str:
    """First action-verb word found in a path segment, or ''."""
    segments = [s for s in path.split("/", MAX_PATH_SEGMENTS + 1) if s][:MAX_PATH_SEGMENTS]
    for segment in segments:
        head = segment.split(";", 1)[0]
        for word in _segment_words(head):
            if word in _GET_ACTION_VERBS:
                return word
    return ""


# ------------------------------------------------------------- field names

def _query_names(url: Any) -> list[str]:
    if url is None:
        return []
    text = _as_text(url, MAX_URL_CHARS)
    try:
        query = urlsplit(text).query
    except ValueError:
        query = text.partition("#")[0].partition("?")[2]
    names: list[str] = []
    for part in query.split("&", MAX_PAIRS)[:MAX_PAIRS]:
        if not part:
            continue
        key = part.partition("=")[0]
        if key:
            names.append(unquote_plus(key))
    return names


def _json_key_names(doc: Any) -> list[str]:
    names: list[str] = []
    stack: list[tuple[Any, int]] = [(doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES:
        node, depth = stack.pop()
        visited += 1
        if isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in list(node)[:MAX_JSON_NODES]:
                names.append(str(key)[:MAX_HEADER_NAME_CHARS])
                stack.append((node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for item in list(node)[:MAX_JSON_NODES]:
                stack.append((item, depth + 1))
    return names


_MULTIPART_NAME = re.compile(r'name="([^"\r\n]{1,128})"')


def _body_names(body: Any, ctype: str) -> tuple[str, list[str]]:
    """Return ``(location, names)`` for a request body, or ``("", [])``.

    ``location`` is ``form``, ``json``, ``multipart`` or ``""``. Only field
    names are collected; values are never read into a signal.
    """
    if body is None:
        return "", []
    if isinstance(body, (Mapping, list, tuple)):
        return "json", _json_key_names(body)[:MAX_FIELDS]
    text = _as_text(body, MAX_BODY_CHARS).strip()
    if not text:
        return "", []
    looks_json = text[:1] in "{["
    if "multipart/" in ctype:
        return "multipart", _MULTIPART_NAME.findall(text)[:MAX_MULTIPART_NAMES]
    if "x-www-form-urlencoded" in ctype or (
        "json" not in ctype and not looks_json and "=" in text
        and "\n" not in text and "<" not in text[:200]
    ):
        names: list[str] = []
        for part in text.split("&", MAX_PAIRS)[:MAX_PAIRS]:
            if not part:
                continue
            key = part.partition("=")[0]
            if key:
                names.append(unquote_plus(key))
        return "form", names[:MAX_FIELDS]
    if "json" in ctype or looks_json:
        try:
            doc = json.loads(text)
        except (ValueError, RecursionError):
            return "", []
        return "json", _json_key_names(doc)[:MAX_FIELDS]
    return "", []


# ------------------------------------------------------------- cookies

def _request_cookie_names(cookie_header: str) -> list[str]:
    names: list[str] = []
    for part in cookie_header.split(";", MAX_COOKIES)[:MAX_COOKIES]:
        name = part.partition("=")[0].strip()
        if name:
            names.append(name[:MAX_HEADER_NAME_CHARS])
    return names


def _set_cookie_values(set_cookie: Any) -> list[str]:
    if set_cookie is None:
        return []
    if isinstance(set_cookie, (list, tuple)):
        out: list[str] = []
        for item in set_cookie:
            if item is None:
                continue
            out.append(_as_text(item, MAX_HEADER_VALUE_CHARS))
            if len(out) >= MAX_COOKIES:
                break
        return out
    # A string holds one Set-Cookie value, or several pasted one per line.
    # Never split on ',' — cookie Expires dates contain a comma.
    text = _as_text(set_cookie, MAX_HEADER_VALUE_CHARS * MAX_COOKIES)
    lines = [ln for ln in text.split("\n", MAX_COOKIES)[:MAX_COOKIES] if ln.strip()]
    return lines


def _parse_set_cookie(value: str) -> tuple[str, str]:
    """Return ``(name, samesite)`` for one Set-Cookie value; samesite is one of
    ``strict`` / ``lax`` / ``none`` / ``unset``."""
    first, _, attrs = value.partition(";")
    name = first.partition("=")[0].strip()[:MAX_HEADER_NAME_CHARS]
    samesite = "unset"
    for attr in attrs.split(";", 64)[:64]:
        key, sep, val = attr.partition("=")
        if key.strip().lower() == "samesite" and sep:
            token = val.strip().lower()
            samesite = token if token in ("strict", "lax", "none") else "unset"
            break
    return name, samesite


def _session_samesite(set_cookie: Any) -> tuple[str, str]:
    """Return ``(samesite, cookie_name)`` for the session cookie set on the
    response. ``samesite`` is ``strict`` / ``lax`` / ``none`` / ``unset`` /
    ``not-observed``; ``cookie_name`` is a display name or ``""``."""
    values = _set_cookie_values(set_cookie)
    if not values:
        return "not-observed", ""
    first_any: tuple[str, str] | None = None
    for value in values:
        name, samesite = _parse_set_cookie(value)
        if first_any is None and name:
            first_any = (samesite, name)
        if _is_session_cookie(name):
            return samesite, clip(name, 60)
    # A Set-Cookie was captured but no session-looking cookie was recognised.
    return "not-observed", clip(first_any[1], 60) if first_any else ""


# ------------------------------------------------------------- digest

@dataclass(frozen=True)
class _Review:
    method: str
    target: str
    path: str
    state_reason: str          # "method" | "get-action-verb-path"
    action_verb: str
    token_locations: tuple     # where an anti-CSRF token was seen (query/form/json/multipart/header)
    auth_mode: str             # "cookie" | "token" | "unknown"
    ambient_cookies: bool
    csrf_cookie_present: bool
    origin_present: bool
    referer_present: bool
    custom_header_present: bool
    samesite: str
    session_cookie: str


def _digest(req: CapturedRequest) -> _Review | None:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    path = _path_of(req.url)
    if method in STATE_CHANGING_METHODS:
        state_reason, action_verb = "method", ""
    elif method == "GET" or method not in _SAFE_METHODS:
        verb = _get_action_verb(path)
        if method == "GET" and verb:
            state_reason, action_verb = "get-action-verb-path", verb
        else:
            return None
    else:
        return None

    pairs = _header_pairs(req.headers)
    ctype = req.content_type
    if ctype is None:
        ctype = next((v for k, v in pairs if k.lower() == "content-type"), "")
    ctype = _as_text(ctype, 256).lower()

    token_locations: list[str] = []
    for name in _query_names(req.url):
        if _is_csrf_name(name):
            token_locations.append("query")
            break
    location, body_names = _body_names(req.body, ctype)
    if location and any(_is_csrf_name(n) for n in body_names):
        token_locations.append(location)

    origin_present = referer_present = custom_header_present = False
    cookie_header = ""
    has_authorization = False
    token_in_header = False
    for name, value in pairs:
        low = name.lower()
        if _is_csrf_name(name):
            token_in_header = True
        if low == "origin":
            origin_present = True
        elif low in ("referer", "referrer"):
            referer_present = True
        elif low == "x-requested-with" and value:
            custom_header_present = True
        elif low == "cookie":
            cookie_header = value
        elif low == "authorization" and value:
            has_authorization = True
    if token_in_header:
        token_locations.append("header")

    cookie_names = _request_cookie_names(cookie_header) if cookie_header else []
    ambient_cookies = bool(cookie_names)
    csrf_cookie_present = any(_is_csrf_name(n) for n in cookie_names)
    if ambient_cookies:
        auth_mode = "cookie"
    elif has_authorization:
        auth_mode = "token"
    else:
        auth_mode = "unknown"

    samesite, session_cookie = _session_samesite(req.set_cookie)
    if not session_cookie:
        for name in cookie_names:
            if _is_session_cookie(name):
                session_cookie = clip(name, 60)
                break

    return _Review(
        method=method, target=_target(req.url), path=clip(path or "/", 160),
        state_reason=state_reason, action_verb=action_verb,
        token_locations=tuple(dict.fromkeys(token_locations)),
        auth_mode=auth_mode, ambient_cookies=ambient_cookies,
        csrf_cookie_present=csrf_cookie_present, origin_present=origin_present,
        referer_present=referer_present, custom_header_present=custom_header_present,
        samesite=samesite, session_cookie=session_cookie,
    )


# ------------------------------------------------------------- priority

def _priority(rev: _Review) -> tuple[str, float]:
    is_get_action = rev.state_reason == "get-action-verb-path"
    if rev.auth_mode == "token":
        return "info", 0.35
    cookie = rev.auth_mode == "cookie"
    ss = rev.samesite
    if ss == "none":
        return ("high" if cookie else "medium"), (0.6 if cookie else 0.45)
    if ss == "strict":
        return "low", (0.5 if cookie else 0.4)
    if ss == "lax":
        if is_get_action:
            return ("medium" if cookie else "low"), (0.6 if cookie else 0.45)
        return "low", (0.5 if cookie else 0.4)
    # "unset" (SameSite attribute absent) or "not-observed" (no Set-Cookie)
    return ("medium" if cookie else "low"), (0.55 if cookie else 0.4)


# ------------------------------------------------------------- description

_NOT_ESTABLISHED = (
    "Whether the server actually requires an anti-CSRF token, validates the "
    "Origin or Referer header, or relies on the session cookie's SameSite "
    "attribute; this signal is a review priority only."
)
_NOT_ESTABLISHED_AUTH = (
    "Whether the ambient cookie, if any, is the credential that authorises this "
    "specific action."
)
_NEXT_TOKEN = (
    "Confirm by hand, in your own authenticated session, whether this request "
    "still succeeds without any anti-CSRF token or custom header; the request "
    "shown is your own captured input, not a verdict."
)
_NEXT_ORIGIN = (
    "Check whether the server rejects the request when the Origin or Referer "
    "header is removed or changed."
)
_NEXT_SAMESITE = (
    "Review the session cookie's SameSite attribute on the Set-Cookie response "
    "and whether it covers this method and flow."
)

_SAMESITE_WORDS = {
    "strict": ("SameSite=Strict", "A SameSite=Strict session cookie is not sent cross-site "
               "at all, a strong cookie-layer defence; confirm it is the authorising cookie."),
    "lax": ("SameSite=Lax", ""),
    "none": ("SameSite=None", "A SameSite=None session cookie is sent on cross-site requests, "
             "so the browser provides no CSRF protection for this request."),
    "unset": ("no SameSite attribute (browsers default to Lax)", ""),
    "not-observed": ("to be confirmed (no Set-Cookie was captured)", ""),
}


def _describe(rev: _Review) -> tuple[list[str], list[str], list[str]]:
    observed: list[str] = []
    if rev.state_reason == "method":
        observed.append(f"The captured request uses the state-changing method {rev.method}.")
    else:
        observed.append(
            f"The captured GET request targets an action-verb path segment "
            f"('{clip(rev.action_verb, 32)}'), so it reads as state-changing.")
    observed.append(
        "No anti-CSRF token was seen in the query string, request body or "
        "request headers (names checked: " + ", ".join(CSRF_TOKEN_NAMES) + ").")
    if rev.auth_mode == "cookie":
        observed.append("The request carried a Cookie header, so ambient credentials "
                        "are attached to it by the browser.")
    elif rev.auth_mode == "token":
        observed.append("The request carried an Authorization header and no Cookie header.")
    else:
        observed.append("Neither a Cookie nor an Authorization header was captured on "
                        "this request.")
    ss_word = _SAMESITE_WORDS[rev.samesite][0]
    if rev.samesite == "not-observed":
        observed.append(f"The session cookie's SameSite attribute is {ss_word}.")
    else:
        observed.append(f"The session cookie set on the response has {ss_word}."
                        if rev.samesite != "unset"
                        else "The session cookie set on the response has "
                             "no SameSite attribute (browsers default to Lax).")
    observed.append(
        f"Origin header {'present' if rev.origin_present else 'absent'}; "
        f"Referer header {'present' if rev.referer_present else 'absent'} on the "
        "captured request.")
    if rev.csrf_cookie_present:
        observed.append("A CSRF-token-shaped cookie is present, but no matching request "
                        "header or parameter was seen; a double-submit defence needs that echo.")
    if rev.custom_header_present:
        observed.append("An X-Requested-With header is present, which some applications "
                        "treat as a custom-header CSRF defence; confirm the server enforces it.")

    inferred = [
        "If the server authorises this action from an ambient cookie and does not "
        "check an unpredictable per-request token, a cross-site page could drive it "
        "in a logged-in victim's browser; this is a place to review, not an "
        "established finding."
    ]
    if rev.samesite == "lax":
        if rev.state_reason == "get-action-verb-path":
            inferred.append("A SameSite=Lax session cookie is still sent on a top-level GET "
                            "navigation, so Lax does not cover this GET action.")
        else:
            inferred.append("A SameSite=Lax session cookie is not sent on a cross-site "
                            f"{rev.method}, which already blocks the classic cross-site form; "
                            "confirm the cookie is the one that authorises this and that no "
                            "exempt flow exists.")
    elif _SAMESITE_WORDS[rev.samesite][1]:
        inferred.append(_SAMESITE_WORDS[rev.samesite][1])
    if rev.auth_mode == "token":
        inferred.append("No ambient cookie was observed; if the action is authorised only "
                        "by the Authorization header, a cross-site page cannot set it and "
                        "CSRF may not apply.")

    not_established = [_NOT_ESTABLISHED, _NOT_ESTABLISHED_AUTH]
    if rev.samesite == "not-observed":
        not_established.append("The session cookie's SameSite attribute was not captured and "
                               "is to be confirmed.")
    return observed, inferred, not_established


def _evidence(rev: _Review) -> str:
    ss = {
        "not-observed": "SameSite to be confirmed",
        "unset": "session cookie SameSite unset",
    }.get(rev.samesite, f"session cookie SameSite={rev.samesite}")
    cookie = {
        "cookie": "ambient cookies present",
        "token": "Authorization header, no cookie",
        "unknown": "no cookie/authorization captured",
    }[rev.auth_mode]
    return clip(f"{rev.method} {rev.path} | no anti-CSRF token in query/body/headers "
                f"| {ss} | {cookie}", EVIDENCE_CHARS)


def _make_signal(rev: _Review) -> Signal:
    severity, confidence = _priority(rev)
    observed, inferred, not_established = _describe(rev)
    title = clip(
        f"CSRF review candidate: {rev.method} {rev.path} has no visible "
        "anti-CSRF token", 200)
    detail = {
        "method": rev.method,
        "target": rev.target,
        "state_change": rev.state_reason,
        "action_verb": rev.action_verb,
        "auth_mode": rev.auth_mode,
        "ambient_cookies": rev.ambient_cookies,
        "session_cookie": rev.session_cookie or "(not identified)",
        "samesite": rev.samesite,
        "origin_header_present": rev.origin_present,
        "referer_header_present": rev.referer_present,
        "custom_header_present": rev.custom_header_present,
        "csrf_cookie_present": rev.csrf_cookie_present,
        "token_locations_checked": ["query", "body", "headers"],
        "observed": observed,
        "inferred": inferred,
        "not_established": not_established,
        "next_steps": [_NEXT_TOKEN, _NEXT_ORIGIN, _NEXT_SAMESITE],
    }
    return Signal(
        analyzer=ANALYZER,
        kind="csrf_review.no-anti-csrf-token",
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=_evidence(rev),
        location=clip(f"{rev.method} {rev.target}", 300),
        detail=detail,
        references=(
            "https://owasp.org/www-community/attacks/csrf",
            "https://cheatsheetseries.owasp.org/cheatsheets/"
            "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html",
            "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"
            "Set-Cookie/SameSite",
        ),
    )


# --------------------------------------------------------------- public API

def analyze_csrf_review(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the CSRF-defence review surface of captured requests. Sends nothing.

    Accepts one :class:`CapturedRequest` or an iterable of them. Returns a
    deterministic, review-priority-sorted list of :class:`Signal`, one per
    state-changing request that carries no visible anti-CSRF token. Token
    values, cookie values and credential headers are redacted and no cross-site
    form or token is ever produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_csrf_review expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_csrf_review expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_csrf_review expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        rev = _digest(req)
        if rev is None:
            continue
        if rev.token_locations:
            # A visible anti-CSRF token is a defence: not a review candidate.
            continue
        key = (rev.method, rev.target, rev.state_reason, rev.action_verb,
               rev.auth_mode, rev.samesite, rev.ambient_cookies,
               rev.origin_present, rev.referer_present, rev.csrf_cookie_present)
        if key in seen:
            continue
        seen.add(key)
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break
        signals.append(_make_signal(rev))

    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind="csrf_review.input-truncated",
            title="CSRF review map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))
    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
