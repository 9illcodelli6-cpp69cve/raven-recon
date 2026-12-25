"""Passive Referer/referrer-leakage review from captured responses.

This analyzer reads responses the operator has ALREADY captured against an
authorized, in-scope target (a URL, a status, a header set, a body) and points
out where the browser's ``Referer`` header could carry a sensitive URL to a
third party. It looks at exactly three things and nothing else:

* the ``Referrer-Policy`` header value (missing, or a value that lets the full
  URL or the origin travel to other sites),
* query parameters in the response's own URL, or in a URL linked from the body,
  whose *name* looks like a token / session / reset-style secret, and
* links in the body that point at a different origin and would therefore
  receive a ``Referer`` carrying the current (possibly sensitive) URL.

Signals are review priorities for a human, never vulnerability verdicts. The
analyzer sends nothing, fetches nothing and resolves nothing over the network;
``urllib.parse`` is used only for string parsing. A value shown in ``evidence``
is the operator's OWN captured input, clipped and with credential-shaped query
values masked — never a crafted string the module invented.

Scope note
----------
This module deliberately does NOT re-review the general security-header set
(HSTS, CSP, X-Frame-Options, and the rest): that is the security-headers
analyzer's job. The only header it reads is ``Referrer-Policy`` (and
``Content-Type`` for context). Whether the browser actually performs a
cross-origin request, and whether any secret in a URL is live, is "to be
confirmed" by a human — it is never guessed here.

Limits
------
* Offline and pure: the function only transforms the data it is given.
* ``severity`` and ``confidence`` rank review effort, not exploitability.
* Sensitivity of a query parameter is a small name heuristic; a flagged name
  may be perfectly benign, and an unflagged one may still carry a secret.
* Cross-origin classification is by scheme+host+port of the resolved link; a
  link the body never actually loads is still flagged, because it is worth a
  manual look.
* Input is bounded (responses, header pairs, body bytes, links, query pairs);
  anything past a cap is dropped and recorded with ``referrer_leak.input-truncated``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import unquote_plus, urljoin, urlsplit, urlunsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CapturedResponse",
    "KINDS",
    "MAX_BODY_CHARS",
    "MAX_HEADER_PAIRS",
    "MAX_LINKS",
    "MAX_QUERY_PAIRS",
    "MAX_RESPONSES",
    "MAX_SIGNALS",
    "MAX_URL_CHARS",
    "SENSITIVE_QUERY_WORDS",
    "analyze_referrer_leak",
]

ANALYZER = "referrer_leak"

KINDS = (
    "referrer_leak.weak-referrer-policy",
    "referrer_leak.sensitive-data-in-url",
    "referrer_leak.cross-origin-link",
    "referrer_leak.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_RESPONSES = 1_000
MAX_HEADER_PAIRS = 2_000
MAX_HEADER_VALUE_CHARS = 16_384
MAX_HEADER_VALUES = 20
MAX_URL_CHARS = 8_192
MAX_BODY_CHARS = 1_000_000
MAX_LINKS = 500
MAX_QUERY_PAIRS = 200
MAX_PARAMS_REPORTED = 20
MAX_EXAMPLE_LINKS = 3
MAX_CROSS_ORIGINS = 100
MAX_SIGNALS = 1_000
EVIDENCE_CHARS = 180

# ----------------------------------------------------------------- references
_MDN_RP = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"
_MDN_REFERER = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referer"
_W3C_RP = "https://www.w3.org/TR/referrer-policy/"
_OWASP_RP = "https://owasp.org/www-project-secure-headers/#referrer-policy"
_OWASP_QUERY_LEAK = (
    "https://owasp.org/www-community/vulnerabilities/"
    "Information_exposure_through_query_strings_in_url"
)

# ------------------------------------------------------- Referrer-Policy model
# The eight values a browser recognises in the header (RFC/W3C Referrer Policy).
_RECOGNISED = frozenset({
    "no-referrer",
    "no-referrer-when-downgrade",
    "origin",
    "origin-when-cross-origin",
    "same-origin",
    "strict-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
})
# label -> (weak, sends_full_url_cross_origin, sends_origin_cross_origin)
# "" is the absent-or-unrecognised case: the default varies between browsers,
# so the full URL is treated as possibly sent (flagged, lower confidence).
_POLICY = {
    "": (True, True, True),
    "unsafe-url": (True, True, True),
    "no-referrer-when-downgrade": (True, True, True),
    "origin-when-cross-origin": (True, False, True),
    "origin": (False, False, True),
    "strict-origin": (False, False, True),
    "strict-origin-when-cross-origin": (False, False, True),
    "same-origin": (False, False, False),
    "no-referrer": (False, False, False),
}
_POLICY_TITLE = {
    "": "Referrer-Policy is not set, so the browser default decides what the "
        "Referer carries to other sites",
    "unsafe-url": "Referrer-Policy is unsafe-url, so the full URL is sent as the "
                  "Referer to every site, including over HTTP",
    "no-referrer-when-downgrade": "Referrer-Policy is no-referrer-when-downgrade, so "
                                  "the full URL may be sent as the Referer to other HTTPS sites",
    "origin-when-cross-origin": "Referrer-Policy is origin-when-cross-origin, so the "
                                "origin is sent as the Referer to other sites",
}

# ----------------------------------------------------------- sensitive params
# Whole words (snake / kebab / camelCase aware) that mark a query key as a
# token/session/reset-style secret worth a Referer-leak review.
SENSITIVE_QUERY_WORDS = frozenset({
    "token", "accesstoken", "refreshtoken", "idtoken", "resettoken",
    "secret", "password", "passwd", "pwd", "passcode", "passphrase",
    "auth", "authorization", "bearer", "credential", "credentials",
    "apikey", "key", "jwt", "otp", "sig", "signature", "session",
    "sessionid", "sid", "oauth", "saml", "assertion", "ticket", "invite",
    "nonce", "state", "code", "reset", "confirmation", "verification",
    "verify", "magic", "activation", "csrf", "xsrf",
})
# Long, unambiguous keywords matched inside a glued key name.
_SENSITIVE_SUBSTRINGS = (
    "accesstoken", "refreshtoken", "idtoken", "resettoken", "sessiontoken",
    "apikey", "authtoken", "passwordreset", "confirmationtoken",
    "verificationtoken", "sessionid", "csrftoken", "xsrftoken",
)

# ----------------------------------------------------------------- link model
_ATTR_URL_RE = re.compile(
    r"""(?is)\b(href|src|srcset|action|formaction|poster|cite|background|longdesc|data)"""
    r"""\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"""
)
_BARE_URL_RE = re.compile(r"""(?i)\bhttps?://[^\s"'<>\\)]{1,2048}""")
_SUBRESOURCE_ATTRS = frozenset(
    {"src", "srcset", "poster", "background", "data", "formaction"}
)
_SKIP_PREFIXES = (
    "javascript:", "data:", "mailto:", "tel:", "blob:", "about:",
    "#", "sms:", "callto:", "ftp:", "file:",
)


# ------------------------------------------------------------------- helpers

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _key_words(name: str) -> list[str]:
    """camelCase / snake / kebab split of a key name, lower-cased."""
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


def _is_sensitive_key(name: str) -> bool:
    words = _key_words(name)
    for word in words:
        if word in SENSITIVE_QUERY_WORDS:
            return True
    joined = "".join(words)
    return any(sub in joined for sub in _SENSITIVE_SUBSTRINGS)


def _sensitive_params(query: str) -> list[str]:
    """Names of sensitive, non-empty query parameters (deduped, bounded)."""
    found: list[str] = []
    seen: set[str] = set()
    for part in query.split("&", MAX_QUERY_PAIRS)[:MAX_QUERY_PAIRS]:
        key, sep, value = part.partition("=")
        if not key or not sep or not value:
            continue
        name = unquote_plus(key)
        if _is_sensitive_key(name):
            shown = clip(name, 60)
            if shown not in seen:
                seen.add(shown)
                found.append(shown)
                if len(found) >= MAX_PARAMS_REPORTED:
                    break
    return found


def _redact_query(query: str) -> str:
    """Mask the value of every sensitive query parameter, keep names and shape."""
    out: list[str] = []
    for part in query.split("&", MAX_QUERY_PAIRS)[:MAX_QUERY_PAIRS]:
        key, sep, value = part.partition("=")
        if sep and value and _is_sensitive_key(unquote_plus(key)):
            out.append(f"{key}={redact(value, 0)}")
        else:
            out.append(part)
    return "&".join(out)


def _redact_url(text: str) -> str:
    """Redacted, bounded form of a URL: userinfo and secret query values masked."""
    text = _as_text(text, MAX_URL_CHARS)
    try:
        parts = urlsplit(text)
    except ValueError:
        return clip(text, EVIDENCE_CHARS)
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, _, hostpart = netloc.rpartition("@")
        netloc = f"{redact(userinfo, 0)}@{hostpart}"
    query = _redact_query(parts.query) if parts.query else parts.query
    try:
        rebuilt = urlunsplit((parts.scheme, netloc, parts.path, query, parts.fragment))
    except ValueError:
        rebuilt = text
    return clip(rebuilt, EVIDENCE_CHARS)


def _origin(text: str) -> tuple[str, str, int] | None:
    """(scheme, host, port) for an absolute http(s) URL, else ``None``."""
    try:
        parts = urlsplit(text)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            return None
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            return None
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = 443 if scheme == "https" else 80
    return scheme, host, port


def _origin_str(origin: tuple[str, str, int]) -> str:
    scheme, host, port = origin
    default = 443 if scheme == "https" else 80
    hostpart = f"[{host}]" if ":" in host else host
    return f"{scheme}://{hostpart}" if port == default else f"{scheme}://{hostpart}:{port}"


# ------------------------------------------------------------- header reading

def _iter_header_pairs(headers: Any) -> Iterable[tuple[Any, Any]]:
    """Yield (name, value) pairs from a mapping, a pair list, or a pasted block."""
    if headers is None:
        return
    if isinstance(headers, (str, bytes, bytearray)):
        block = _as_text(headers, MAX_HEADER_PAIRS * 400)
        for line in block.split("\n", MAX_HEADER_PAIRS * 2)[: MAX_HEADER_PAIRS * 2]:
            name, sep, value = line.partition(":")
            if sep and name.strip() and " " not in name.strip():
                yield name, value.strip()
        return
    if isinstance(headers, Mapping):
        yield from headers.items()
        return
    try:
        iterator = iter(headers)
    except TypeError:
        return
    for entry in iterator:
        if isinstance(entry, Mapping) and "name" in entry and "value" in entry:
            yield entry["name"], entry["value"]
        elif isinstance(entry, (list, tuple)) and len(entry) == 2:
            yield entry[0], entry[1]


def _header_values(value: Any) -> list[str]:
    if isinstance(value, (list, tuple)):
        return [_as_text(v, MAX_HEADER_VALUE_CHARS) for v in value[:MAX_HEADER_VALUES]]
    return [_as_text(value, MAX_HEADER_VALUE_CHARS)]


def _collect_headers(headers: Any) -> tuple[list[str], str | None, bool]:
    """Return (Referrer-Policy values, Content-Type, header-cap truncated)."""
    rp: list[str] = []
    ctype: str | None = None
    truncated = False
    count = 0
    for name, value in _iter_header_pairs(headers):
        count += 1
        if count > MAX_HEADER_PAIRS:
            truncated = True
            break
        low = _as_text(name, 128).strip().lower()
        if low == "referrer-policy":
            for v in _header_values(value):
                if len(rp) < MAX_HEADER_VALUES:
                    rp.append(v)
        elif low == "content-type" and ctype is None:
            vals = _header_values(value)
            if vals:
                ctype = clip(vals[0], 120)
    return rp, ctype, truncated


def _effective_policy(values: list[str]) -> str:
    """Last recognised Referrer-Policy token across all values (unknown skipped)."""
    effective = ""
    for raw in values:
        for token in raw.split(",", MAX_QUERY_PAIRS)[:MAX_QUERY_PAIRS]:
            token = token.strip().lower()
            if token in _RECOGNISED:
                effective = token
    return effective


# ------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedResponse:
    """One captured HTTP response reduced to what the referrer-leak review reads.

    ``url`` is the address the response was served from (absolute, or a path).
    ``status`` is the HTTP status code (used only for context in ``detail``).
    ``headers`` may be a mapping, an iterable of ``(name, value)`` pairs, or a
    pasted header block. ``body`` may be a string or bytes. Nothing is sent.
    """

    url: str | None = None
    status: Any = None
    headers: Any = None
    body: Any = None


def _coerce(item: Any) -> CapturedResponse | None:
    if isinstance(item, CapturedResponse):
        return item
    if isinstance(item, Mapping):
        return CapturedResponse(
            url=item.get("url"),
            status=item.get("status", item.get("response_status")),
            headers=item.get("headers", item.get("response_headers")),
            body=item.get("body", item.get("response_body")),
        )
    if isinstance(item, (str, bytes, bytearray)):
        return CapturedResponse(body=item)
    return None


def _status_int(status: Any) -> int | None:
    if isinstance(status, bool):
        return None
    if isinstance(status, int):
        return status
    try:
        text = str(status).strip()
        return int(text) if text else None
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------- scanning

@dataclass
class _Agg:
    signals: list[Signal]
    seen: set
    dropped_responses: int = 0
    ignored_items: int = 0
    header_truncated: bool = False
    link_truncated: bool = False
    capped: bool = False

    def emit(self, signal: Signal) -> bool:
        key = (signal.kind, signal.location, signal.evidence)
        if key in self.seen:
            return True
        if len(self.signals) >= MAX_SIGNALS:
            self.capped = True
            return False
        self.seen.add(key)
        self.signals.append(signal)
        return True


_NOT_ESTABLISHED = (
    "Whether the browser performs a cross-origin request from this page, and "
    "whether any value in the URL is live, is not established; this signal is a "
    "review priority only."
)
_NEXT_STEP = (
    "By hand, load this captured page in a browser you control and read the "
    "Referer header sent on its cross-origin requests; the value shown is your "
    "own captured input, redacted, not a verdict."
)


def _extract_links(body: Any) -> tuple[list[tuple[str, str]], bool]:
    """(role, raw-link) pairs from a body; bounded. role: subresource|navigational|reference."""
    if body is None:
        return [], False
    text = bound(body, MAX_BODY_CHARS)
    links: list[tuple[str, str]] = []
    truncated = False
    for match in _ATTR_URL_RE.finditer(text):
        if len(links) >= MAX_LINKS:
            truncated = True
            break
        attr = match.group(1).lower()
        raw = match.group(2) or match.group(3) or match.group(4) or ""
        if attr == "srcset":
            for cand in raw.split(",", 32)[:32]:
                tok = cand.strip().split()
                if not tok:
                    continue
                if len(links) >= MAX_LINKS:
                    truncated = True
                    break
                links.append(("subresource", tok[0]))
        else:
            role = "subresource" if attr in _SUBRESOURCE_ATTRS else "navigational"
            links.append((role, raw))
    if not truncated:
        for match in _BARE_URL_RE.finditer(text):
            if len(links) >= MAX_LINKS:
                truncated = True
                break
            links.append(("reference", match.group(0)))
    return links, truncated


def _analyze_one(resp: CapturedResponse, agg: _Agg) -> None:
    url_text = _as_text(resp.url, MAX_URL_CHARS).strip() if resp.url is not None else ""
    base_origin = _origin(url_text) if url_text else None
    try:
        own_query = urlsplit(url_text).query if url_text else ""
    except ValueError:
        own_query = ""
    own_params = _sensitive_params(own_query) if own_query else []
    status = _status_int(resp.status)

    rp_values, ctype, header_trunc = _collect_headers(resp.headers)
    if header_trunc:
        agg.header_truncated = True
    effective = _effective_policy(rp_values)
    weak, sends_full, sends_origin = _POLICY[effective]
    raw_header = clip(", ".join(rp_values), EVIDENCE_CHARS) if rp_values else ""
    policy_detail = {
        "referrer_policy": effective or "(absent or unrecognised)",
        "raw_header": raw_header,
        "sends_full_url_cross_origin": sends_full,
        "sends_origin_cross_origin": sends_origin,
    }
    if ctype:
        policy_detail["content_type"] = ctype
    if status is not None:
        policy_detail["status"] = status
    # Redacted page reference used in locations/detail (never the raw URL).
    where = _redact_url(url_text) if url_text else "(no url)"

    # --- 1. Referrer-Policy itself ----------------------------------------
    if weak:
        if own_params:
            severity = "medium" if sends_full else "low"
        else:
            severity = "low" if (sends_full and effective) else "info"
        confidence = 0.5 if effective == "" else 0.75
        title = _POLICY_TITLE.get(
            effective,
            "Referrer-Policy allows the full URL or origin to be sent as the "
            "Referer to other sites",
        )
        detail = dict(policy_detail)
        detail["url_has_sensitive_params"] = list(own_params)
        detail["not_established"] = [_NOT_ESTABLISHED]
        detail["next_step"] = [_NEXT_STEP]
        agg.emit(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.weak-referrer-policy",
            title=clip(title, 200),
            severity=severity,
            confidence=confidence,
            evidence=clip(f"Referrer-Policy: {raw_header or '(absent)'}", EVIDENCE_CHARS),
            location=f"referer:{where}",
            detail=detail,
            references=(_MDN_RP, _W3C_RP, _OWASP_RP),
        ))

    # --- 2. sensitive data in the response's own URL ----------------------
    if own_params:
        severity = "medium" if sends_full else "low"
        agg.emit(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.sensitive-data-in-url",
            title=clip(
                "Response URL carries token/session/reset-style query parameters "
                "that may travel in the Referer header to other sites", 200),
            severity=severity,
            confidence=0.6,
            evidence=_redact_url(url_text),
            location=f"url:{where}",
            detail={
                "in": "response-url",
                "parameters": list(own_params),
                "referrer_policy": effective or "(absent or unrecognised)",
                "sends_full_url_cross_origin": sends_full,
                "not_established": [_NOT_ESTABLISHED],
                "next_step": [
                    "Confirm by hand whether these parameters are secrets and "
                    "whether the page triggers any cross-origin request.",
                ],
            },
            references=(_OWASP_QUERY_LEAK, _MDN_REFERER),
        ))

    # --- 3. links in the body --------------------------------------------
    links, link_trunc = _extract_links(resp.body)
    if link_trunc:
        agg.link_truncated = True

    # group distinct cross-origin destinations; scan each link for secrets
    cross: dict[str, dict] = {}
    cross_order: list[str] = []
    seen_links: set[str] = set()
    for role, raw in links:
        raw = raw.strip()
        if not raw:
            continue
        low = raw.lower()
        if low.startswith(_SKIP_PREFIXES):
            continue
        if base_origin is not None:
            try:
                resolved = urljoin(url_text, raw)
            except ValueError:
                resolved = raw
        else:
            resolved = raw
        link_origin = _origin(resolved)
        if link_origin is None:
            continue
        # A bare absolute URL and the attribute it came from resolve alike; the
        # attribute is scanned first and keeps its role, the duplicate is dropped.
        if resolved in seen_links:
            continue
        seen_links.add(resolved)
        link_query = ""
        try:
            link_query = urlsplit(resolved).query
        except ValueError:
            link_query = ""
        link_params = _sensitive_params(link_query) if link_query else []

        is_cross = base_origin is not None and link_origin != base_origin

        if is_cross:
            key = _origin_str(link_origin)
            bucket = cross.get(key)
            if bucket is None:
                if len(cross) >= MAX_CROSS_ORIGINS:
                    agg.link_truncated = True
                    bucket = None
                else:
                    bucket = {"count": 0, "roles": set(), "examples": [], "secret_links": 0}
                    cross[key] = bucket
                    cross_order.append(key)
            if bucket is not None:
                bucket["count"] += 1
                bucket["roles"].add(role)
                if link_params:
                    bucket["secret_links"] += 1
                if len(bucket["examples"]) < MAX_EXAMPLE_LINKS:
                    red = _redact_url(resolved)
                    if red not in bucket["examples"]:
                        bucket["examples"].append(red)

        # a link that itself carries a secret in its query (own or cross origin)
        if link_params and (is_cross or base_origin is None):
            severity = "medium" if is_cross else "low"
            agg.emit(Signal(
                analyzer=ANALYZER,
                kind=f"{ANALYZER}.sensitive-data-in-url",
                title=clip(
                    "A linked URL in the body carries token/session/reset-style "
                    "query parameters", 200),
                severity=severity,
                confidence=0.5,
                evidence=_redact_url(resolved),
                location=f"link:{_origin_str(link_origin)}",
                detail={
                    "in": "body-link",
                    "parameters": list(link_params),
                    "cross_origin": bool(is_cross),
                    "link_role": role,
                    "page": where,
                    "not_established": [_NOT_ESTABLISHED],
                },
                references=(_OWASP_QUERY_LEAK, _MDN_REFERER),
            ))

    if not (sends_full or sends_origin):
        # no-referrer / same-origin: nothing is sent cross-origin, so the
        # cross-origin links carry no Referer to leak.
        return

    for key in sorted(cross_order):
        bucket = cross[key]
        if own_params and sends_full:
            severity = "medium"
        elif own_params and sends_origin:
            severity = "low"
        elif sends_full:
            severity = "low"
        else:
            severity = "info"
        confidence = 0.5 if effective else 0.4
        carries = "the full URL" if sends_full else "the origin"
        agg.emit(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.cross-origin-link",
            title=clip(
                f"Body links to a different origin ({key}) that would receive "
                f"a Referer carrying {carries} of this page", 200),
            severity=severity,
            confidence=confidence,
            evidence=bucket["examples"][0] if bucket["examples"] else clip(key, EVIDENCE_CHARS),
            location=f"cross-origin:{clip(key, 120)}",
            detail={
                "destination_origin": key,
                "page": where,
                "link_count": bucket["count"],
                "link_roles": sorted(bucket["roles"]),
                "example_links": list(bucket["examples"]),
                "links_with_secret_query": bucket["secret_links"],
                "referrer_policy": effective or "(absent or unrecognised)",
                "referer_carries": "full-url" if sends_full else "origin",
                "page_url_has_sensitive_params": list(own_params),
                "not_established": [_NOT_ESTABLISHED],
                "next_step": [_NEXT_STEP],
            },
            references=(_MDN_REFERER, _MDN_RP),
        ))


def analyze_referrer_leak(
    responses: "CapturedResponse | Iterable[CapturedResponse] | Mapping | str | bytes | None",
) -> list[Signal]:
    """Review captured responses for Referer/referrer leakage. Sends nothing.

    Accepts one :class:`CapturedResponse` or an iterable of them. A mapping is
    coerced to a response by its ``url`` / ``status`` / ``headers`` / ``body``
    keys, and a bare string/bytes is treated as a response body. Items that
    cannot be coerced are skipped and counted. Never raises on hostile content.

    Returns a deterministic, review-priority-sorted list of :class:`Signal`:
    weak/absent ``Referrer-Policy``, secret-looking query parameters in the
    response URL or a linked URL, and cross-origin links that would receive a
    ``Referer`` from the page. Evidence is redacted and no payload is produced.
    """
    if responses is None:
        return []
    if isinstance(responses, (CapturedResponse, Mapping, str, bytes, bytearray)):
        items: Iterable = [responses]
    else:
        try:
            items = iter(responses)
        except TypeError:
            items = [responses]

    agg = _Agg(signals=[], seen=set())
    for index, item in enumerate(items):
        if index >= MAX_RESPONSES:
            agg.dropped_responses += 1
            continue
        resp = _coerce(item)
        if resp is None:
            agg.ignored_items += 1
            continue
        _analyze_one(resp, agg)
        if agg.capped:
            break

    if (agg.dropped_responses or agg.ignored_items or agg.header_truncated
            or agg.link_truncated or agg.capped):
        reasons: list[str] = []
        if agg.dropped_responses:
            reasons.append(
                f"{agg.dropped_responses} response(s) beyond the first "
                f"{MAX_RESPONSES} were ignored")
        if agg.ignored_items:
            reasons.append(f"{agg.ignored_items} input item(s) were not a response and were skipped")
        if agg.header_truncated:
            reasons.append("a header set exceeded the pair cap and was truncated")
        if agg.link_truncated:
            reasons.append("a body reached the link/origin cap and some links were dropped")
        if agg.capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        agg.signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.input-truncated",
            title="Referrer-leak review is incomplete: a cap was reached",
            severity="info",
            confidence=1.0,
            evidence=clip("; ".join(reasons), EVIDENCE_CHARS),
            location="input",
            detail={
                "dropped_responses": agg.dropped_responses,
                "ignored_items": agg.ignored_items,
                "header_truncated": agg.header_truncated,
                "link_truncated": agg.link_truncated,
                "signal_cap_reached": agg.capped,
            },
            references=(_OWASP_RP,),
        ))

    agg.signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(agg.signals)
