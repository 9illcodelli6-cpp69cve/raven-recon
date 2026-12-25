"""Passive review of captured OAuth 2.0 / OpenID Connect *request* security.

Purpose
-------
Read authorization and token requests a researcher has ALREADY captured against
an authorised, in-scope target (a reduced ``CapturedRequest``: url, method,
headers, body, content_type) and point at the parts of the request that deserve
a manual look:

* ``oauth_flow.missing-state`` — an authorization (``/authorize``) request that
  carries ``response_type``/``client_id`` but no ``state`` parameter (a CSRF
  review priority).
* ``oauth_flow.implicit-flow`` — ``response_type=token`` (or ``id_token``), so a
  token is returned in the URL / fragment (a review priority).
* ``oauth_flow.no-pkce`` — an authorization-code request with no
  ``code_challenge`` (PKCE) parameter.
* ``oauth_flow.client-secret-in-front-channel`` — a ``client_secret`` observed in
  a front-channel request (a GET, an ``/authorize`` request, or the URL query /
  fragment). The value is redacted.
* ``oauth_flow.broad-redirect-uri`` — a ``redirect_uri`` that uses plain
  ``http://``, carries a wildcard / userinfo / backslash / dot-segment / nested
  redirect-style shape, or sits on a different registrable domain than the
  request's own ``Origin`` / ``Referer``.

This is a sibling of :mod:`raven.analyzers.oauth_oidc`, which parses OAuth URLs,
callbacks, token responses and discovery metadata into dataclasses. This module
instead reviews the *request* a researcher captured, reasoning about where each
parameter travelled (front channel vs. back channel). The two do not share kinds.

Limits
------
* **Offline and pure.** Nothing here opens a socket, resolves DNS, reads the
  filesystem or spawns a process. No request is built, mutated or sent; the
  module only describes what it was given.
* **Signals are review priorities, never verdicts.** A passive observation
  cannot show how the authorization server validates a parameter, so nothing is
  asserted about exploitability. A fact the captured data does not establish is
  left to be confirmed by hand.
* **No crafted strings.** Everything in ``evidence`` is the researcher's OWN
  captured input, clipped and redacted — never an attack payload, redirect or
  template the module invented.
* **Secrets are redacted.** ``client_secret``, ``code``, tokens, ``state``,
  ``nonce`` and the userinfo / secret-query parts of a URL never appear in
  ``evidence``, ``detail`` or ``to_dict`` output; they pass through
  :func:`raven.analyzers.base.redact`.
* **Registrable domain is a heuristic.** A short built-in list of multi-label
  suffixes is used; it is not the Public Suffix List.
* Input is bounded (requests, headers, body, parameter count, bytes per value);
  anything past a cap is dropped and recorded with an
  ``oauth_flow.input-truncated`` signal.
"""
from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote_plus, urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS

__all__ = [
    "ANALYZER",
    "KINDS",
    "CapturedRequest",
    "MAX_REQUESTS",
    "MAX_HEADERS",
    "MAX_PARAMS",
    "MAX_URL_CHARS",
    "MAX_BODY_CHARS",
    "MAX_VALUE_CHARS",
    "MAX_SIGNALS",
    "OAUTH_PARAMS",
    "analyze_oauth_flow",
]

ANALYZER = "oauth_flow"

KINDS = (
    "oauth_flow.missing-state",
    "oauth_flow.implicit-flow",
    "oauth_flow.no-pkce",
    "oauth_flow.client-secret-in-front-channel",
    "oauth_flow.broad-redirect-uri",
    "oauth_flow.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_PARAMS = 500
MAX_NAME_CHARS = 256
MAX_VALUE_CHARS = 4_096
MAX_SIGNALS = 500
MAX_JSON_NODES = 2_000
MAX_JSON_DEPTH = 8
EVIDENCE_CHARS = 160

# ---------------------------------------------------------------- references
_REF_RFC6749 = "https://www.rfc-editor.org/rfc/rfc6749"
_REF_RFC6750 = "https://www.rfc-editor.org/rfc/rfc6750"
_REF_PKCE = "https://www.rfc-editor.org/rfc/rfc7636"
_REF_BCP = "https://www.rfc-editor.org/rfc/rfc9700"
_REF_OIDC = "https://openid.net/specs/openid-connect-core-1_0.html"
_REF_OWASP = (
    "https://cheatsheetseries.owasp.org/cheatsheets/"
    "Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html"
)

# -------------------------------------------------------------- OAuth params
OAUTH_PARAMS = frozenset({
    "client_id", "response_type", "redirect_uri", "scope", "state", "nonce",
    "code_challenge", "code_challenge_method", "grant_type", "client_secret",
    "code", "refresh_token", "response_mode", "prompt", "assertion",
    "device_code", "code_verifier", "client_assertion",
})

# Parameter names whose VALUE is always masked in evidence / detail.
_SECRET_PARAMS = frozenset({
    "client_secret", "code", "access_token", "id_token", "refresh_token",
    "state", "nonce", "code_challenge", "code_verifier", "assertion",
    "device_code", "token", "client_assertion", "password", "passwd",
    "login_hint", "username", "secret", "key", "sig", "signature", "jwt",
})

# Redirect-style query parameter names (open-redirect shape inside a redirect_uri).
_NESTED_REDIRECT_PARAMS = frozenset({
    "next", "url", "redirect", "redirect_to", "redirect_url", "redirecturl",
    "return", "return_to", "returnto", "returnurl", "return_url", "continue",
    "dest", "destination", "target", "goto", "rurl", "forward", "r", "u",
})

# Heuristic stand-in for the Public Suffix List (see module limits).
_MULTI_LABEL_SUFFIXES = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "com.au", "net.au", "org.au",
    "co.nz", "co.jp", "ne.jp", "or.jp", "co.kr", "co.in", "co.il", "org.il",
    "ac.il", "co.za", "com.br", "com.cn", "com.mx", "com.tr", "com.sg", "com.hk",
    "com.tw", "com.ar", "com.co", "com.ua", "com.pl", "co.id", "co.th",
    "github.io", "gitlab.io", "herokuapp.com", "azurewebsites.net",
    "cloudfront.net", "appspot.com", "web.app", "firebaseapp.com",
    "netlify.app", "vercel.app", "pages.dev", "workers.dev", "onrender.com",
})

_SECRET_QUERY_KEY = re.compile(
    r"(?i)(access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|"
    r"client[_-]?assertion|code[_-]?verifier|code[_-]?challenge|assertion|"
    r"device[_-]?code|session(?:id)?|password|passwd|api[_-]?key|apikey|"
    r"secret|token|state|nonce|sig|signature|jwt)=[^&#\s]+"
)
_SAFE_METHODS = frozenset({"GET", "HEAD"})
_STATE_CHANGING_HINT = frozenset({"POST", "PUT", "PATCH", "DELETE"})


# ------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured OAuth request reduced to what the flow review reads.

    ``url`` may be an absolute URL or just a path with a query string, and may
    carry a ``#fragment``. ``body`` may be a string, bytes or already-parsed JSON
    (mapping / list). ``headers`` may be a mapping, an iterable of
    ``(name, value)`` pairs, or a pasted header block. ``content_type`` overrides
    any ``Content-Type`` header. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    body: Any = None
    content_type: str | None = None


# --------------------------------------------------------------- small helpers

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


def _header_map(pairs: list[tuple[str, str]]) -> dict[str, str]:
    out: dict[str, str] = {}
    for name, value in pairs:
        key = name.strip().lower()
        if not key:
            continue
        out[key] = f"{out[key]}, {value}" if key in out else value
    return out


def _split_url(url: str):
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _host(parts) -> str:
    if parts is None:
        return ""
    try:
        return (parts.hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return True


def _is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def _registrable(host: str) -> str:
    """Heuristic registrable domain of ``host`` (see module limits)."""
    host = host.lower().strip(".")
    if not host or _is_ip(host):
        return host
    labels = [label for label in host.split(".") if label]
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _target(url: Any, method: str) -> str:
    if url is None:
        return "(no url)"
    text = _as_text(url, MAX_URL_CHARS).strip()
    if not text:
        return "(no url)"
    parts = _split_url(text.split("#", 1)[0])
    host = _host(parts)
    scheme = parts.scheme.lower() if parts is not None else ""
    if parts is not None and scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        try:
            port = parts.port
        except ValueError:
            port = None
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{parts.path or '/'}", 200)
    path = text.split("?", 1)[0].split("#", 1)[0]
    return clip(path or "/", 200) or "/"


def _pairs(text: str) -> tuple[list[tuple[str, str]], bool]:
    """Decode ``a=b&c=d`` into (name, value) pairs, capped at MAX_PARAMS."""
    chunks = text.split("&", MAX_PARAMS)
    truncated = len(chunks) > MAX_PARAMS
    out: list[tuple[str, str]] = []
    for chunk in chunks[:MAX_PARAMS]:
        if not chunk:
            continue
        name, _, value = chunk.partition("=")
        name = unquote_plus(name[:MAX_NAME_CHARS * 3])[:MAX_NAME_CHARS]
        if name:
            out.append((name, unquote_plus(value[:MAX_VALUE_CHARS * 3])[:MAX_VALUE_CHARS]))
    return out, truncated


def _flatten_json(doc: Any) -> list[tuple[str, str]]:
    """Top-ish string leaves of a JSON body as (name, value) pairs; bounded."""
    out: list[tuple[str, str]] = []
    stack: list[tuple[str, Any, int]] = [("", doc, 0)]
    visited = 0
    while stack and visited < MAX_JSON_NODES:
        path, node, depth = stack.pop()
        visited += 1
        if isinstance(node, str):
            name = path.rsplit(".", 1)[-1] if path else "$"
            out.append((name[:MAX_NAME_CHARS], node[:MAX_VALUE_CHARS]))
        elif isinstance(node, Mapping):
            if depth >= MAX_JSON_DEPTH:
                continue
            for key in reversed(list(node)[:MAX_JSON_NODES]):
                label = str(key)[:MAX_NAME_CHARS]
                stack.append((f"{path}.{label}" if path else label,
                              node[key], depth + 1))
        elif isinstance(node, (list, tuple)):
            if depth >= MAX_JSON_DEPTH:
                continue
            for item in reversed(list(node)[:MAX_JSON_NODES]):
                stack.append((path, item, depth + 1))
    return out


# --------------------------------------------------------- parameter gathering

@dataclass(frozen=True)
class _Params:
    values: dict           # name(lower) -> value (first occurrence wins)
    locations: dict        # name(lower) -> "query" | "fragment" | "body"
    scopes: tuple          # lower-cased scope tokens
    response_types: tuple  # lower-cased response_type tokens
    truncated: bool


def _collect_params(req: CapturedRequest, ctype: str) -> _Params:
    values: dict = {}
    locations: dict = {}
    truncated = False

    def add(name: str, value: str, where: str) -> None:
        key = name.strip().lower()
        if key and key not in values:
            values[key] = value
            locations[key] = where

    # --- URL query and fragment ---
    if req.url is not None:
        text = _as_text(req.url, MAX_URL_CHARS)
        head, _, fragment = text.partition("#")
        query = head.partition("?")[2]
        if query:
            pool, over = _pairs(query)
            truncated = truncated or over
            for name, value in pool:
                add(name, value, "query")
        if fragment:
            # SPA routers can put a path first: "#/cb?a=b".
            frag = fragment.partition("?")[2] if "?" in fragment else fragment
            pool, over = _pairs(frag)
            truncated = truncated or over
            for name, value in pool:
                add(name, value, "fragment")

    # --- body: form or JSON ---
    body = req.body
    if body is not None:
        if isinstance(body, (Mapping, list, tuple)):
            for name, value in _flatten_json(body):
                add(name, value, "body")
        else:
            btext = _as_text(body, MAX_BODY_CHARS).strip()
            if btext:
                looks_json = btext[:1] in "{["
                if "json" in ctype or (looks_json and "form" not in ctype
                                       and "multipart" not in ctype):
                    try:
                        doc = json.loads(btext)
                    except (ValueError, RecursionError):
                        doc = None
                    if doc is not None:
                        for name, value in _flatten_json(doc):
                            add(name, value, "body")
                elif "multipart/" in ctype:
                    pass
                elif "=" in btext and "\n" not in btext and "<" not in btext[:200]:
                    pool, over = _pairs(btext)
                    truncated = truncated or over
                    for name, value in pool:
                        add(name, value, "body")

    scopes = tuple(s.lower() for s in values.get("scope", "").split()[:100])
    rtypes = tuple(s.lower() for s in values.get("response_type", "").split()[:10])
    return _Params(values, locations, scopes, rtypes, truncated)


# -------------------------------------------------------------- evidence masking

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


def _safe_url(value: Any, limit: int = EVIDENCE_CHARS) -> str:
    text = _as_text(value, MAX_VALUE_CHARS).strip()
    text = _mask_userinfo(text)
    text = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        text,
    )
    return clip(text, limit)


def _safe_pair(name: str, value: str, limit: int = 80) -> str:
    low = name.strip().lower()
    if low in _SECRET_PARAMS:
        return f"{clip(name, 40)}={redact(value, 0)}"
    return clip(f"{name}={value}", limit)


# ------------------------------------------------------------------ the signal

def _sig(kind: str, title: str, severity: str, confidence: float, *,
         evidence: str = "", location: str = "", detail: dict | None = None,
         references: tuple = ()) -> Signal:
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{kind}",
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        location=location,
        detail=detail or {},
        references=references or (_REF_BCP,),
    )


_NOT_ESTABLISHED = (
    "Whether the authorization server rejects, rotates or otherwise mitigates "
    "this; a passive request review cannot show server-side validation. This "
    "signal is a review priority only, to be confirmed by hand."
)


def _loc(target: str, method: str, where: str, param: str) -> str:
    return clip(f"{method} {target} [{where}:{param}]", 300)


# ------------------------------------------------------------------ detectors

def _detect(index: int, req: CapturedRequest) -> list[Signal]:
    method = clip(str(req.method or "GET"), 16).upper() or "GET"
    pairs = _header_pairs(req.headers)
    hmap = _header_map(pairs)
    ctype = req.content_type
    if ctype is None:
        ctype = hmap.get("content-type", "")
    ctype = _as_text(ctype, 256).lower()
    target = _target(req.url, method)
    params = _collect_params(req, ctype)
    values, where = params.values, params.locations

    present = set(values) & OAUTH_PARAMS
    is_token = "grant_type" in values
    is_authorize = ("response_type" in values) or (
        not is_token and "client_id" in values
        and ("redirect_uri" in values or "scope" in values) and method in _SAFE_METHODS
    )
    is_oauth = (is_authorize or is_token or "code_challenge" in values
                or "code_verifier" in values or len(present) >= 2)

    out: list[Signal] = []
    if not is_oauth and not params.truncated:
        return out
    if not is_oauth:
        # Only the housekeeping truncation note for an unrecognised request.
        out.append(_sig(
            "input-truncated",
            "an OAuth request exceeded a parsing cap and was cut",
            "info", 1.0, location=_loc(target, method, "input", "params"),
            detail={"method": method, "target": target,
                    "note": "parameters past the cap were not read"}))
        return out

    rtypes = set(params.response_types)
    front_tokens = sorted(rtypes & {"token", "id_token"})
    wants_code = "code" in rtypes
    rt_evidence = f"response_type={clip(values.get('response_type', ''), 80)}"

    # --- implicit / hybrid: token returned in the front channel ---
    if front_tokens:
        if "token" in rtypes:
            sev, note = "medium", "an access token is returned in the URL / fragment"
        else:
            sev, note = "low", "an id_token is returned in the URL / fragment"
        out.append(_sig(
            "implicit-flow",
            "response_type returns a token in the front channel (review candidate)",
            sev, 0.8, evidence=rt_evidence,
            location=_loc(target, method, where.get("response_type", "query"), "response_type"),
            detail={"method": method, "target": target,
                    "response_type": clip(values.get("response_type", ""), 120),
                    "front_channel": front_tokens, "hybrid": wants_code,
                    "observed": [note], "not_established": [_NOT_ESTABLISHED]},
            references=(_REF_RFC6749, _REF_BCP) if "token" in rtypes
            else (_REF_OIDC, _REF_BCP)))

    # --- missing state on an authorization request (CSRF review priority) ---
    if is_authorize and not (values.get("state") or "").strip():
        has_pkce = bool((values.get("code_challenge") or "").strip())
        out.append(_sig(
            "missing-state",
            "authorization request carries no state parameter (CSRF review candidate)",
            "low" if has_pkce else "medium", 0.7,
            evidence=rt_evidence or f"client_id={clip(values.get('client_id', ''), 60)}",
            location=_loc(target, method, "query", "state"),
            detail={"method": method, "target": target, "pkce_present": has_pkce,
                    "observed": ["no state parameter was sent with this "
                                 "authorization request"],
                    "note": "PKCE or nonce can also bind the response to the "
                            "browser session; confirm by hand",
                    "not_established": [_NOT_ESTABLISHED]},
            references=(_REF_RFC6749, _REF_BCP, _REF_OWASP)))

    # --- authorization-code request without PKCE ---
    if is_authorize and wants_code and not (values.get("code_challenge") or "").strip():
        redirect = values.get("redirect_uri") or ""
        rparts = _split_url(redirect)
        rscheme = rparts.scheme.lower() if rparts is not None else ""
        native_hint = bool(rscheme) and (
            rscheme not in ("http", "https")
            or (rscheme == "http" and _is_loopback(_host(rparts))))
        out.append(_sig(
            "no-pkce",
            "authorization-code request without a PKCE code_challenge (review candidate)",
            "medium" if native_hint else "low", 0.6 if native_hint else 0.5,
            evidence=rt_evidence,
            location=_loc(target, method, where.get("response_type", "query"), "code_challenge"),
            detail={"method": method, "target": target,
                    "response_type": clip(values.get("response_type", ""), 120),
                    "native_or_public_client_hint": native_hint,
                    "observed": ["no code_challenge parameter was sent"],
                    "note": "client type cannot be confirmed from one request",
                    "not_established": [_NOT_ESTABLISHED]},
            references=(_REF_PKCE, _REF_BCP)))

    # --- client_secret in the front channel ---
    if "client_secret" in values:
        loc = where.get("client_secret", "body")
        front = loc in ("query", "fragment") or method in _SAFE_METHODS or is_authorize
        in_url = loc in ("query", "fragment")
        if front:
            out.append(_sig(
                "client-secret-in-front-channel",
                "client_secret observed in a front-channel request (review candidate)",
                "high", 0.9,
                evidence=f"client_secret={redact(values['client_secret'], 0)}",
                location=_loc(target, method, loc, "client_secret"),
                detail={"method": method, "target": target, "parameter_location": loc,
                        "in_url": in_url,
                        "observed": ["a client_secret travelled where the browser "
                                     "or server logs can see it"],
                        "note": "a confidential client secret belongs only in the "
                                "back-channel token request body",
                        "not_established": [_NOT_ESTABLISHED]},
                references=(_REF_RFC6749, _REF_BCP)))

    # --- broad / loose redirect_uri ---
    if "redirect_uri" in values and (is_authorize
                                     or where.get("redirect_uri") in ("query", "fragment")):
        sig = _redirect_signal(values["redirect_uri"], hmap, target, method,
                               where.get("redirect_uri", "query"))
        if sig is not None:
            out.append(sig)

    if params.truncated:
        out.append(_sig(
            "input-truncated",
            "an OAuth request exceeded a parsing cap and was cut",
            "info", 1.0, location=_loc(target, method, "input", "params"),
            detail={"method": method, "target": target,
                    "note": "parameters past the cap were not read"}))
    return out


def _origin_host(hmap: dict[str, str]) -> str:
    for name in ("origin", "referer", "referrer"):
        raw = hmap.get(name)
        if raw:
            host = _host(_split_url(raw.split(",", 1)[0].strip()))
            if host:
                return host
    return ""


def _redirect_signal(raw: Any, hmap: dict[str, str], target: str, method: str,
                     where: str) -> Signal | None:
    uri = _as_text(raw, MAX_VALUE_CHARS)
    parts = _split_url(uri)
    scheme = parts.scheme.lower() if parts is not None else ""
    netloc = parts.netloc if parts is not None else ""
    path = parts.path if parts is not None else ""
    host = _host(parts)
    lowered = uri.lower()
    reasons: list[str] = []
    severity = "low"

    if scheme == "http" and host and not _is_loopback(host):
        reasons.append("uses plain http on a non-loopback host")
        severity = "medium"
    if "*" in netloc or "*" in path:
        reasons.append("contains a wildcard character in the host or path")
        severity = "medium"
    if "@" in netloc:
        reasons.append("carries userinfo before the host")
        severity = "medium"
    if "\\" in uri:
        reasons.append("contains a backslash")
        severity = "medium"
    if any(ord(c) < 33 or ord(c) == 127 for c in uri[:MAX_VALUE_CHARS]):
        reasons.append("contains whitespace or control characters")
    segments = path.split("/")
    if (".." in segments or "%2e%2e" in lowered or "..;" in lowered
            or "%2e." in lowered or ".%2e" in lowered):
        reasons.append("contains dot segments in the path")
        severity = "medium"
    if "#" in uri:
        reasons.append("contains a fragment (RFC 6749 forbids a fragment in redirect_uri)")
    if parts is not None and parts.query:
        names = {n.lower() for n, _ in _pairs(parts.query[:MAX_VALUE_CHARS])[0]}
        nested = sorted(names & _NESTED_REDIRECT_PARAMS)
        if nested:
            reasons.append("carries a redirect-style query parameter: "
                           + clip(", ".join(nested), 80))

    origin_host = _origin_host(hmap)
    off_origin = False
    if origin_host and host and not _is_ip(host) and not _is_ip(origin_host):
        if _registrable(host) != _registrable(origin_host):
            off_origin = True
            reasons.append("is on a different registrable domain than the "
                           "request Origin / Referer")
            severity = "medium"

    if not reasons:
        return None
    detail = {
        "method": method, "target": target, "redirect_host": clip(host, 120),
        "redirect_scheme": clip(scheme, 24), "reasons": reasons,
        "off_apparent_origin": off_origin,
        "observed": reasons,
        "note": "how the server matches redirect_uri cannot be read from one "
                "request; confirm the registered values by hand",
        "not_established": [_NOT_ESTABLISHED],
    }
    if off_origin:
        detail["origin_host"] = clip(origin_host, 120)
    return _sig(
        "broad-redirect-uri",
        "redirect_uri shape is worth a manual review (review candidate)",
        severity, 0.6, evidence=_safe_url(uri),
        location=_loc(target, method, where, "redirect_uri"),
        detail=detail, references=(_REF_RFC6749, _REF_BCP))


# --------------------------------------------------------------- coercion / API

def _coerce(item: Any) -> CapturedRequest | None:
    if isinstance(item, CapturedRequest):
        return item
    if isinstance(item, Mapping):
        return CapturedRequest(
            url=item.get("url"),
            method=item.get("method", "GET") or "GET",
            headers=item.get("headers"),
            body=item.get("body"),
            content_type=item.get("content_type") or item.get("contentType"),
        )
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedRequest(url=_as_text(item, MAX_URL_CHARS))
    return None


def analyze_oauth_flow(
    requests: "CapturedRequest | Mapping | str | Iterable[Any] | None",
) -> list[Signal]:
    """Review captured OAuth 2.0 / OIDC authorization and token requests.

    Accepts one :class:`CapturedRequest` (or a ``dict`` / URL string coerced to
    one) or an iterable of them. Returns a deterministic, review-priority-sorted
    list of :class:`Signal`. Evidence is the researcher's own captured input,
    clipped and redacted; no payload, redirect or template is ever produced.
    Never raises on hostile *content*: unusable items are skipped and recorded
    with an ``oauth_flow.input-truncated`` signal.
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
    for index, item in enumerate(items):
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        req = _coerce(item)
        if req is None:
            ignored += 1
            continue
        for sig in _detect(index, req):
            key = (sig.kind, sig.location, sig.evidence)
            if key in seen:
                continue
            seen.add(key)
            if len(signals) >= MAX_SIGNALS:
                capped = True
                break
            signals.append(sig)
        if len(signals) >= MAX_SIGNALS:
            capped = True
            break

    if dropped or ignored or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if ignored:
            reasons.append(f"{ignored} item(s) were not a usable request and were skipped")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="OAuth request review is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "ignored_items": ignored,
                    "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
