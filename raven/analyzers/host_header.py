"""Passive host-header / routing-trust review map from captured requests.

This analyzer reads request/response pairs the researcher has ALREADY captured
(a connection URL, the request headers, and optionally the response headers and
body) and points out the routing-trust concerns a reviewer should look at first
when checking for host-header injection: a ``Host`` header whose host differs
from the connection target when both are visible, the presence and values of the
usual forwarding / rewrite headers (``X-Forwarded-Host``, ``X-Forwarded-For``,
``X-Forwarded-Proto``, ``Forwarded``, ``X-Host``, ``X-Original-URL``,
``X-Rewrite-URL``), a captured ``Host`` value that appears reflected in the
response body or in a ``Location`` / absolute URL (password-reset-link poisoning
and web-cache concerns), and duplicate ``Host`` headers.

It sends nothing, resolves nothing and rewrites nothing.
Signals are review priorities, never vulnerability verdicts.
The analyzer only flags the
researcher's own captured headers so a human can replay them by hand and watch
where (if anywhere) the trusted host is used. It deliberately does NOT craft a
malicious ``Host`` value, an injection string or a poisoned link — a value shown
in ``evidence`` is one the operator already captured, redacted, not a crafted
attack string.

What is reported
----------------
* ``host_header.host-mismatch`` — a captured ``Host`` header host differs from
  the connection-target host (both visible).
* ``host_header.duplicate-host`` — more than one ``Host`` header line was sent,
  so hops may disagree on the authority.
* ``host_header.forwarded-host`` — an ``X-Forwarded-Host`` / ``X-Host`` header,
  or a ``Forwarded`` ``host=`` directive, is present (commonly used to build
  absolute URLs).
* ``host_header.url-override`` — an ``X-Original-URL`` / ``X-Rewrite-URL`` header
  is present (front-end path / access-control routing override).
* ``host_header.forwarded`` — an RFC 7239 ``Forwarded`` header is present.
* ``host_header.forwarded-for`` — an ``X-Forwarded-For`` header is present.
* ``host_header.forwarded-proto`` — an ``X-Forwarded-Proto`` header is present.
* ``host_header.host-reflected-location`` — a captured host value appears in a
  response ``Location`` header.
* ``host_header.host-reflected-body`` — a captured host value appears in the
  captured response body (as an absolute-URL host or as plain text).

Limits
------
* ``severity`` and ``confidence`` rank review effort, not exploitability; the
  analyzer never decides that a value is attacker-controlled or that the server
  trusts it.
* A reflected host may simply be the application's own canonical host hard-coded
  into its output; one capture cannot tell that apart from the ``Host`` header
  being reflected. The analyzer says so instead of guessing.
* Host comparison is a byte-level hostname comparison after lower-casing and
  dropping any port; it is not a Public Suffix check.
* Credential-shaped header values are redacted, user-info and secret-looking
  query parameters inside a URL-valued header are masked, and ``Cookie`` /
  ``Authorization`` headers are never read.
* Input is bounded (requests, headers, header values, body length, signal
  count); anything past a cap is dropped and recorded with a
  ``host_header.input-truncated`` signal.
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
    "MAX_HEADERS",
    "MAX_REQUESTS",
    "MAX_SIGNALS",
    "ROUTING_HEADERS",
    "analyze_host_header",
]

ANALYZER = "host_header"

KINDS = (
    "host_header.host-reflected-location",
    "host_header.host-mismatch",
    "host_header.duplicate-host",
    "host_header.forwarded-host",
    "host_header.url-override",
    "host_header.host-reflected-body",
    "host_header.forwarded",
    "host_header.forwarded-for",
    "host_header.forwarded-proto",
    "host_header.input-truncated",
)

# ----------------------------------------------------------------- input caps
MAX_REQUESTS = 2_000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 8_192
MAX_URL_CHARS = 16_384
MAX_BODY_CHARS = 1_000_000
MAX_SIGNALS = 500
MAX_BODY_URLS = 2_000
EVIDENCE_CHARS = 160
MAX_LISTED = 8

# --------------------------------------------------- routing-trust header sets
# Only the headers the brief enumerates are read, each mapped to one concern.
_FWD_HOST = frozenset({"x-forwarded-host", "x-host"})
_URL_OVERRIDE = frozenset({"x-original-url", "x-rewrite-url"})
_FORWARDED = frozenset({"forwarded"})
_FWD_FOR = frozenset({"x-forwarded-for"})
_FWD_PROTO = frozenset({"x-forwarded-proto"})
# Headers whose value is a URL (user-info / secret query params masked in evidence).
_URL_VALUED = _URL_OVERRIDE
ROUTING_HEADERS = _FWD_HOST | _URL_OVERRIDE | _FORWARDED | _FWD_FOR | _FWD_PROTO

_REFERENCES = (
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/07-Input_Validation_Testing/"
    "17-Testing_for_Host_Header_Injection",
    "https://portswigger.net/web-security/host-header",
)

# --------------------------------------------------------------- credentials
_SENSITIVE_PARTS = ("token", "passw", "secret", "session", "sessid",
                    "credential", "apikey", "bearer", "signature", "passphrase",
                    "passcode", "csrf", "xsrf")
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
_ABS_URL = re.compile(r"(?i)https?://([^\s/?#\"'<>\\]{1,255})")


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


def _redact_value(value: str) -> str:
    v = value.strip()
    if _looks_credential_value(v):
        return redact(v, 0)
    v = _mask_userinfo(v)
    v = _SECRET_QUERY_KEY.sub(
        lambda m: m.group(0).split("=", 1)[0] + "=" + redact(m.group(0).split("=", 1)[1], 0),
        v,
    )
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


def _target(url: Any) -> tuple[str, str]:
    """Return ``(display, connection-host)`` for the captured URL."""
    if url is None:
        return "(no url)", ""
    text = bound(url, MAX_URL_CHARS).strip()
    if not text:
        return "(no url)", ""
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".").lower()
        port = parts.port
        scheme = parts.scheme.lower()
    except ValueError:
        parts, host, port, scheme = None, "", None, ""
    if parts is not None and scheme in ("http", "https") and host:
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port not in (80, 443):
            authority += f":{port}"
        return clip(f"{scheme}://{authority}{parts.path or '/'}", 200), host
    path = text.split("?", 1)[0].split("#", 1)[0]
    return clip(path or "/", 200) or "/", ""


# --------------------------------------------------------------- captured input

@dataclass(frozen=True)
class CapturedRequest:
    """One captured request/response pair reduced to what host-header review reads.

    ``url`` may be an absolute URL (its host is treated as the connection target)
    or just a path. ``headers`` are the request headers; ``response_headers`` and
    ``response_body`` are the captured response, used only to notice a reflected
    host. Headers may be a mapping, an iterable of ``(name, value)`` pairs or a
    pasted header block. Nothing here is sent anywhere.
    """

    url: str | None = None
    method: str = "GET"
    headers: Any = None
    response_headers: Any = None
    response_body: Any = None


# --------------------------------------------------------------- collection

def _as_text(value: Any, limit: int) -> str:
    if isinstance(value, (bytes, bytearray)):
        return bytes(value[:limit]).decode("utf-8", "replace")
    return str(value)[:limit]


def _header_pairs(headers: Any) -> list[tuple[str, str]]:
    """Normalise a header mapping / pair list / pasted block; order and
    duplicates preserved; bounded."""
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


def _values_for(pairs: list[tuple[str, str]], names: frozenset) -> list[tuple[str, str]]:
    return [(n, v) for n, v in pairs if n.strip().lower() in names]


# ------------------------------------------------------------------- analysis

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
    extra: tuple          # (key, value) pairs for detail
    dedup: tuple          # extra key material for de-duplication


_NO_VERDICT = (
    "Whether the server actually trusts this value for routing, link generation "
    "or caching; this signal is a review priority only."
)
_NEXT_MARKER = (
    "Replay this captured request by hand, changing only this header to a benign "
    "marker you control, and watch whether it appears in a generated link, a "
    "redirect target or the routing decision."
)
_NEXT_CONFIRM = (
    "Confirm by hand whether the application reflects or trusts this header; the "
    "value shown is your own captured input, not a verdict."
)
_REFLECT_NOTE = (
    "A captured host appearing in output cannot, from one capture, be told apart "
    "from the application's own canonical host hard-coded into that output; "
    "replay with a benign marker host to confirm whether the header is reflected."
)


def _mismatch_finding(host_value: str, conn_host: str) -> _Finding:
    hv_host = _host_token(host_value)
    return _Finding(
        kind="host-mismatch", severity="medium", confidence=0.6,
        evidence=clip(f"Host: {_redact_value(host_value)} "
                      f"(connection target: {clip(conn_host, 80)})", EVIDENCE_CHARS),
        observed=(
            f"The captured Host header host ('{clip(hv_host, 80)}') differs from "
            f"the connection-target host ('{clip(conn_host, 80)}').",
        ),
        inferred=(
            "A reviewer can replay the request with a chosen Host and watch "
            "whether the application routes by it or builds links from it; this "
            "is a place to look, not an established finding.",
        ),
        not_established=(_NO_VERDICT,),
        next_steps=(_NEXT_MARKER, _NEXT_CONFIRM),
        extra=(("host_header_host", clip(hv_host, 80)),
               ("connection_host", clip(conn_host, 80))),
        dedup=(clip(hv_host, 80), clip(conn_host, 80)),
    )


def _duplicate_finding(host_values: list[str]) -> _Finding:
    shown = " | ".join(_redact_value(v) for v in host_values[:MAX_LISTED])
    return _Finding(
        kind="duplicate-host", severity="medium", confidence=0.7,
        evidence=clip("Host (x%d): %s" % (len(host_values), shown), EVIDENCE_CHARS),
        observed=(f"{len(host_values)} Host header lines were captured on one request.",),
        inferred=(
            "Different hops (front-end, cache, application) may each pick a "
            "different Host line, so the authority used downstream is ambiguous.",
        ),
        not_established=(_NO_VERDICT,),
        next_steps=(_NEXT_MARKER, _NEXT_CONFIRM),
        extra=(("host_values", [clip(_host_token(v), 80) for v in host_values[:MAX_LISTED]]),
               ("count", len(host_values))),
        dedup=(len(host_values),),
    )


_HEADER_SPEC = {
    "forwarded-host": ("medium", 0.5,
                       "A host-override header is present; it is commonly used to "
                       "build absolute URLs (for example password-reset links)."),
    "url-override": ("medium", 0.5,
                     "A URL / path-override header is present; some front ends route "
                     "or apply access control by it."),
    "forwarded": ("low", 0.45,
                  "An RFC 7239 Forwarded header is present; it carries routing hints "
                  "a back end may trust."),
    "forwarded-for": ("low", 0.4,
                      "An X-Forwarded-For header is present; it is commonly trusted "
                      "for the client IP in logging or access decisions."),
    "forwarded-proto": ("low", 0.4,
                        "An X-Forwarded-Proto header is present; it is commonly "
                        "trusted for the request scheme in link generation."),
}


def _header_finding(kind: str, name: str, values: list[str], host_directive: bool) -> _Finding:
    severity, confidence, meaning = _HEADER_SPEC[kind]
    inferred = [meaning]
    if kind == "forwarded" and host_directive:
        severity, confidence = "medium", 0.55
        inferred.append("The Forwarded header carries a host= directive, which may "
                        "override the host used downstream.")
    shown = " | ".join(_redact_value(v) for v in values[:MAX_LISTED])
    return _Finding(
        kind=kind, severity=severity, confidence=confidence,
        evidence=clip(f"{name}: {shown}", EVIDENCE_CHARS),
        observed=(f"The captured request carried a '{clip(name, 60)}' header.",),
        inferred=tuple(inferred),
        not_established=(_NO_VERDICT,),
        next_steps=(_NEXT_MARKER, _NEXT_CONFIRM),
        extra=(("header", clip(name.lower(), 60)),
               ("values", [_redact_value(v) for v in values[:MAX_LISTED]])),
        dedup=(clip(name.lower(), 60), tuple(_host_token(v) for v in values[:MAX_LISTED])),
    )


def _reflection_findings(host_candidates: list[tuple[str, str]],
                         response_headers: Any, response_body: Any) -> list[_Finding]:
    """Flag a captured host value that appears in a Location header or the body."""
    out: list[_Finding] = []
    cand: list[tuple[str, str]] = []
    seen_hosts: set[str] = set()
    for name, value in host_candidates:
        htok = _host_token(value)
        if htok and htok not in seen_hosts:
            seen_hosts.add(htok)
            cand.append((name, htok))
    if not cand:
        return out

    loc_pairs = _values_for(_header_pairs(response_headers), frozenset({"location"}))
    locations = [v for _, v in loc_pairs if v]
    for name, htok in cand:
        hit = next((loc for loc in locations
                    if _host_token(loc) == htok or htok in loc.lower()), None)
        if hit is None:
            continue
        in_host = _host_token(hit) == htok
        out.append(_Finding(
            kind="host-reflected-location",
            severity="high" if in_host else "medium",
            confidence=0.7 if in_host else 0.5,
            evidence=clip(f"host '{clip(htok, 80)}' in Location: {_redact_value(hit)}",
                          EVIDENCE_CHARS),
            observed=(
                f"The captured host '{clip(htok, 80)}' (from the '{clip(name, 40)}' "
                f"header) appears in a response Location header"
                + (" as its host." if in_host else "."),
            ),
            inferred=(
                "If the Location is built from the request host, a chosen host "
                "would be reflected into the redirect target (reset-link poisoning, "
                "or a cache serving the redirect to other users).",
                _REFLECT_NOTE,
            ),
            not_established=(_NO_VERDICT,),
            next_steps=(_NEXT_MARKER, _NEXT_CONFIRM),
            extra=(("source_header", clip(name.lower(), 40)),
                   ("reflected_host", clip(htok, 80)),
                   ("in_location_host", in_host)),
            dedup=(clip(name.lower(), 40), clip(htok, 80), in_host),
        ))

    body = bound(response_body, MAX_BODY_CHARS) if response_body is not None else ""
    if body:
        low = body.lower()
        url_hosts: set[str] = set()
        for i, m in enumerate(_ABS_URL.finditer(low)):
            if i >= MAX_BODY_URLS:
                break
            url_hosts.add(_host_token(m.group(1)))
        for name, htok in cand:
            as_url_host = htok in url_hosts
            if not as_url_host and htok not in low:
                continue
            out.append(_Finding(
                kind="host-reflected-body",
                severity="medium", confidence=0.6 if as_url_host else 0.4,
                evidence=clip(f"host '{clip(htok, 80)}' from '{clip(name, 40)}' "
                              f"appears in the captured response body"
                              + (" as an absolute-URL host" if as_url_host else ""),
                              EVIDENCE_CHARS),
                observed=(
                    f"The captured host '{clip(htok, 80)}' (from the '{clip(name, 40)}' "
                    f"header) appears in the captured response body"
                    + (" as the host of an absolute URL." if as_url_host
                       else " as plain text."),
                ),
                inferred=(
                    "If the body is built from the request host, a chosen host "
                    "would be reflected into links shown to the user (reset-link "
                    "poisoning) or into a cached response served to others.",
                    _REFLECT_NOTE,
                ),
                not_established=(_NO_VERDICT,),
                next_steps=(_NEXT_MARKER, _NEXT_CONFIRM),
                extra=(("source_header", clip(name.lower(), 40)),
                       ("reflected_host", clip(htok, 80)),
                       ("as_absolute_url_host", as_url_host)),
                dedup=(clip(name.lower(), 40), clip(htok, 80), as_url_host),
            ))
    return out


def _collect(req: CapturedRequest) -> list[_Finding]:
    display, conn_host = _target(req.url)
    pairs = _header_pairs(req.headers)
    findings: list[_Finding] = []

    host_pairs = _values_for(pairs, frozenset({"host"}))
    host_values = [v for _, v in host_pairs if v]

    # duplicate Host
    if len(host_pairs) > 1:
        findings.append(_duplicate_finding([v for _, v in host_pairs]))

    # Host vs connection target (only when both visible)
    if conn_host and host_values:
        for hv in host_values:
            if _host_token(hv) and _host_token(hv) != conn_host:
                findings.append(_mismatch_finding(hv, conn_host))
                break

    # forwarding / override headers
    fwd_host = _values_for(pairs, _FWD_HOST)
    if fwd_host:
        findings.append(_header_finding(
            "forwarded-host", fwd_host[0][0], [v for _, v in fwd_host], False))
    url_override = _values_for(pairs, _URL_OVERRIDE)
    if url_override:
        findings.append(_header_finding(
            "url-override", url_override[0][0], [v for _, v in url_override], False))
    forwarded = _values_for(pairs, _FORWARDED)
    if forwarded:
        host_directive = any("host=" in v.lower() for _, v in forwarded)
        findings.append(_header_finding(
            "forwarded", forwarded[0][0], [v for _, v in forwarded], host_directive))
    fwd_for = _values_for(pairs, _FWD_FOR)
    if fwd_for:
        findings.append(_header_finding(
            "forwarded-for", fwd_for[0][0], [v for _, v in fwd_for], False))
    fwd_proto = _values_for(pairs, _FWD_PROTO)
    if fwd_proto:
        findings.append(_header_finding(
            "forwarded-proto", fwd_proto[0][0], [v for _, v in fwd_proto], False))

    # reflection of a captured host value
    candidates = host_pairs + fwd_host
    if candidates and (req.response_headers is not None or req.response_body is not None):
        findings.extend(_reflection_findings(
            candidates, req.response_headers, req.response_body))

    return [(display, conn_host, f) for f in findings]


def _make_signal(display: str, f: _Finding) -> Signal:
    location = clip(f"{display} [{f.kind}]", 300)
    titles = {
        "host-mismatch": "Host header differs from the connection target",
        "duplicate-host": "More than one Host header was captured",
        "forwarded-host": "A host-override header is present",
        "url-override": "A URL / path-override header is present",
        "forwarded": "An RFC 7239 Forwarded header is present",
        "forwarded-for": "An X-Forwarded-For header is present",
        "forwarded-proto": "An X-Forwarded-Proto header is present",
        "host-reflected-location": "A captured host is reflected in a response Location",
        "host-reflected-body": "A captured host is reflected in the response body",
    }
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
        title=clip("Host-header review candidate: " + titles[f.kind], 200),
        severity=f.severity,
        confidence=f.confidence,
        evidence=f.evidence,
        location=location,
        detail=detail,
        references=_REFERENCES,
    )


def analyze_host_header(
    requests: "CapturedRequest | Iterable[CapturedRequest] | None",
) -> list[Signal]:
    """Map the host-header / routing-trust review surface of captured requests.

    Sends nothing. Accepts one :class:`CapturedRequest` or an iterable of them.
    Returns a deterministic, review-priority-sorted list of :class:`Signal`, one
    per routing-trust concern worth a host-header-injection review. Header values
    are redacted where sensitive and no payload or crafted host is ever produced.

    Raises ``TypeError`` when an item is not a ``CapturedRequest``; hostile
    *content* (oversized, malformed or binary values) never raises.
    """
    if requests is None:
        return []
    if isinstance(requests, CapturedRequest):
        requests = [requests]
    elif isinstance(requests, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_host_header expects CapturedRequest instances")
    try:
        iterator = iter(requests)
    except TypeError:
        raise TypeError("analyze_host_header expects CapturedRequest instances") from None

    signals: list[Signal] = []
    seen: set[tuple] = set()
    dropped = 0
    capped = False
    for index, req in enumerate(iterator):
        if not isinstance(req, CapturedRequest):
            raise TypeError("analyze_host_header expects CapturedRequest instances")
        if index >= MAX_REQUESTS:
            dropped += 1
            continue
        for display, conn_host, f in _collect(req):
            key = (f.kind, display, conn_host, f.evidence, f.dedup)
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

    if dropped or capped:
        reasons = []
        if dropped:
            reasons.append(f"{dropped} request(s) beyond the first {MAX_REQUESTS} were ignored")
        if capped:
            reasons.append(f"the signal cap of {MAX_SIGNALS} was reached")
        signals.append(Signal(
            analyzer=ANALYZER, kind=f"{ANALYZER}.input-truncated",
            title="Host-header surface map is incomplete: a cap was reached",
            severity="info", confidence=1.0, evidence="; ".join(reasons),
            location="input",
            detail={"dropped_requests": dropped, "signal_cap_reached": capped}))

    signals.sort(key=lambda s: (
        s.kind, s.location, s.evidence,
        repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)
