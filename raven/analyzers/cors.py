"""Passive CORS policy analyzer.

Works on request/response pairs RAVEN has already captured: the ``Origin`` a
request carried and the response headers that came back. It sends nothing and
resolves nothing. :func:`plan_cors_probes` only *describes* ``Origin`` values a
researcher could try by hand in the Repeater; it never issues them.

What is reported
----------------
* ``Access-Control-Allow-Origin`` (ACAO) echoing an unrelated request Origin,
  with or without ``Access-Control-Allow-Credentials: true``.
* ``null`` origin allowed, wildcard ``*`` (and ``*`` together with credentials,
  which browsers refuse), plaintext ``http`` origins on ``https`` resources,
  same-site, loopback and third-party origins.
* Prefix / suffix / unescaped-dot matching, inferred only when several
  observations with different origins are supplied for the same endpoint.
* Missing ``Vary: Origin`` while ACAO looks dynamic, broad ``Allow-Methods`` /
  ``Allow-Headers``, long ``Max-Age``, sensitive ``Expose-Headers``,
  ``Allow-Private-Network`` and malformed CORS headers.

Limits
------
* Every signal is a review priority. ``detail`` separates ``observed`` facts
  from ``inferred`` behaviour and lists what is ``not_established``. A single
  reflected origin cannot be told apart from a static allowlist that happens to
  contain it; the analyzer says so instead of guessing.
* "Same site" is a small built-in heuristic (last two labels, a few
  country-code second levels, a short list of shared hosting suffixes). It is
  not the Public Suffix List, so a tenant of an unlisted shared suffix can be
  misread as same-site.
* Observations are grouped per endpoint (scheme, host, port, path; the query is
  ignored and never echoed). Policies that differ per query string are merged.
* Input is bounded: at most ``MAX_OBSERVATIONS`` observations, ``MAX_HEADERS``
  headers each, ``MAX_HEADER_VALUE_CHARS`` per value. Anything beyond is
  ignored (an info signal records dropped observations).
"""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
from raven.scope import canonical_url

__all__ = [
    "ANALYZER",
    "ATTACKER_ORIGIN",
    "CorsObservation",
    "MAX_HEADERS",
    "MAX_HEADER_VALUE_CHARS",
    "MAX_OBSERVATIONS",
    "analyze_cors",
    "plan_cors_probes",
]

ANALYZER = "cors"

# Placeholder under a reserved TLD (RFC 2606): it cannot be registered, so a
# hand-made probe using it never points at a real third party.
ATTACKER_ORIGIN = "https://attacker.example"

MAX_OBSERVATIONS = 2000
MAX_HEADERS = 200
MAX_HEADER_NAME_CHARS = 128
MAX_HEADER_VALUE_CHARS = 4096
MAX_URL_CHARS = 8192
_MAX_TOKENS = 100        # entries read from one comma-separated header
_MAX_LISTED = 8          # origins / names listed in one detail field
_SHOW_CHARS = 120

_MAX_AGE_CHROMIUM_CAP = 7200
_MAX_AGE_FIREFOX_CAP = 86400
_ALLOW_HEADERS_LONG = 15
_ALLOW_METHODS_MANY = 6

_REFERENCES = (
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS",
    "https://fetch.spec.whatwg.org/#http-cors-protocol",
    "https://owasp.org/www-project-web-security-testing-guide/latest/"
    "4-Web_Application_Security_Testing/11-Client-side_Testing/"
    "07-Testing_Cross_Origin_Resource_Sharing",
)
_REF_VARY = ("https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Vary",) + _REFERENCES[:2]
_REF_PNA = ("https://wicg.github.io/private-network-access/",) + _REFERENCES[:1]

# Second-level labels that behave like a TLD under two-letter country codes.
_CC_SECOND_LEVEL = frozenset({"ac", "co", "com", "edu", "go", "gov", "mil", "ne", "net", "or", "org"})
# Shared hosting suffixes where every customer gets its own label. Not exhaustive.
_SHARED_SUFFIXES = frozenset({
    "appspot.com", "azureedge.net", "azurewebsites.net", "blogspot.com", "cloudapp.net",
    "cloudfront.net", "firebaseapp.com", "fly.dev", "github.io", "gitlab.io", "glitch.me",
    "herokuapp.com", "myshopify.com", "netlify.app", "ngrok.io", "ngrok-free.app", "now.sh",
    "onrender.com", "pages.dev", "repl.co", "s3.amazonaws.com", "surge.sh", "vercel.app",
    "web.app", "workers.dev",
})
_RESERVED_SUFFIXES = (".example", ".invalid", ".test")
_RESERVED_HOSTS = frozenset({"example", "invalid", "test", "example.com", "example.net", "example.org"})

_SENSITIVE_NAME_PARTS = (
    "auth", "cookie", "token", "secret", "session", "csrf", "xsrf", "api-key", "apikey",
    "password", "passwd", "jwt", "signature", "credential",
)
_RISKY_METHODS = frozenset({"TRACE", "TRACK", "CONNECT"})
_ODD_ALLOW_HEADERS = frozenset({"cookie", "set-cookie", "proxy-authorization"})

_ACAO = "access-control-allow-origin"
_ACAC = "access-control-allow-credentials"
_ACAM = "access-control-allow-methods"
_ACAH = "access-control-allow-headers"
_ACEH = "access-control-expose-headers"
_ACMA = "access-control-max-age"
_ACAPN = "access-control-allow-private-network"
_KEPT_HEADERS = (_ACAO, _ACAC, _ACAM, _ACAH, _ACEH, _ACMA, _ACAPN, "vary", "cache-control")

_NO_VERDICT = "Whether any sensitive data is readable cross-origin; this signal is a review priority only."
_NO_COOKIES = (
    "Whether the browser would attach the session to a cross-site request "
    "(SameSite cookie attributes, third-party cookie blocking) was not observed."
)


# --------------------------------------------------------------------------- #
# Public input type
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class CorsObservation:
    """One captured request/response pair, reduced to what CORS analysis needs.

    ``response_headers`` may be a mapping (values may be a string or a list of
    strings for repeated headers) or an iterable of ``(name, value)`` pairs.
    ``request_origin`` is the ``Origin`` header the request carried, or ``None``
    when it carried none. ``request_had_credentials`` records whether the
    captured request carried cookies or HTTP authentication.
    """

    url: str
    request_origin: str | None
    response_headers: Any
    method: str = "GET"
    status: int | None = None
    request_had_credentials: bool = False

    def to_dict(self) -> dict:
        """Serialisable view for display: query and secret-looking values are redacted."""
        headers = _normalise_headers(self.response_headers)
        shown: dict[str, list[str]] = {}
        for name in sorted(headers):
            values = headers[name]
            if _is_sensitive_name(name):
                shown[name] = [redact(v) for v in values]
            else:
                shown[name] = [clip(_mask_userinfo(v)) for v in values]
        origin = _clean(self.request_origin)
        return {
            "url": _parse_target(self.url).endpoint,
            "request_origin": None if origin is None else _show(origin),
            "response_headers": shown,
            "method": _method(self.method),
            "status": _status(self.status),
            "request_had_credentials": bool(self.request_had_credentials),
        }


# --------------------------------------------------------------------------- #
# Normalisation of hostile input
# --------------------------------------------------------------------------- #

def _clean(value: Any) -> str | None:
    """Bounded, stripped text, or ``None`` for a missing / empty value."""
    if value is None:
        return None
    text = bound(value, MAX_HEADER_VALUE_CHARS).strip()
    return text or None


def _method(value: Any) -> str:
    text = clip(bound(value, 32), 16).upper() if value is not None else ""
    return text or "GET"


def _status(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 100 <= value <= 999 else None
    return None


def _normalise_headers(raw: Any) -> dict[str, tuple[str, ...]]:
    """Lower-cased header names mapped to their bounded values, in arrival order."""
    if raw is None:
        return {}
    if isinstance(raw, Mapping):
        pairs: Iterable[Any] = raw.items()
    elif isinstance(raw, (str, bytes, bytearray)):
        raise TypeError("response_headers must be a mapping or an iterable of (name, value) pairs")
    else:
        try:
            pairs = iter(raw)
        except TypeError:
            raise TypeError(
                "response_headers must be a mapping or an iterable of (name, value) pairs"
            ) from None
    out: dict[str, list[str]] = {}
    seen = 0
    for scanned, pair in enumerate(pairs):
        if seen >= MAX_HEADERS or scanned >= MAX_HEADERS * 4:
            break
        if isinstance(pair, (str, bytes, bytearray)):
            continue
        try:
            name, value = pair
        except (TypeError, ValueError):
            continue
        key = bound(name, MAX_HEADER_NAME_CHARS).strip().lower()
        if not key:
            continue
        values = value if isinstance(value, (list, tuple)) else (value,)
        for item in values:
            if seen >= MAX_HEADERS:
                break
            seen += 1
            if item is None:
                continue
            out.setdefault(key, []).append(bound(item, MAX_HEADER_VALUE_CHARS).strip())
    return {name: tuple(values) for name, values in out.items()}


def _tokens(values: tuple[str, ...]) -> list[str]:
    """Entries of a comma-separated header, lower-cased, de-duplicated, order kept."""
    out: list[str] = []
    seen: set[str] = set()
    for value in values:
        for part in value.split(",", _MAX_TOKENS + 1)[:_MAX_TOKENS]:
            token = part.strip().lower()
            if token and token not in seen:
                seen.add(token)
                out.append(token)
                if len(out) >= _MAX_TOKENS:
                    return out
    return out


def _is_sensitive_name(name: str) -> bool:
    return any(part in name for part in _SENSITIVE_NAME_PARTS)


def _mask_userinfo(text: str) -> str:
    """Hide ``user:password@`` in a URL-like text; origins never legitimately carry it."""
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
    return f"{head}://{redact(userinfo)}@{hostpart}{rest[end:]}"


def _show(text: str) -> str:
    return clip(_mask_userinfo(text), _SHOW_CHARS)


# --------------------------------------------------------------------------- #
# Origins, targets and how they relate
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Origin:
    scheme: str
    host: str
    port: int | None
    serialised: bool      # exactly the form a browser sends: scheme://host[:port]


@dataclass(frozen=True)
class _Target:
    endpoint: str         # scheme://host[:port]/path, no query, no userinfo
    scheme: str
    host: str
    port: int | None
    site: str
    known: bool


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _is_reserved(host: str) -> bool:
    return host in _RESERVED_HOSTS or host.endswith(_RESERVED_SUFFIXES) or any(
        host.endswith("." + name) for name in ("example.com", "example.net", "example.org")
    )


def _site_of(host: str) -> str:
    """Heuristic registrable domain of ``host`` (see module limits)."""
    if not host or _is_ip(host):
        return host
    labels = host.split(".")
    keep = 2
    for suffix in _SHARED_SUFFIXES:
        if host == suffix or host.endswith("." + suffix):
            keep = max(keep, suffix.count(".") + 2)
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _CC_SECOND_LEVEL:
        keep = max(keep, 3)
    return ".".join(labels[-keep:])


def _default_port(scheme: str, port: int | None) -> int | None:
    if port is not None:
        return port
    return {"http": 80, "https": 443}.get(scheme)


def _parse_origin(text: str | None) -> _Origin | None:
    if not text or "://" not in text:
        return None
    if any(c.isspace() or not c.isprintable() for c in text):
        return None
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".").lower()
        port = parts.port
        has_userinfo = parts.username is not None or "@" in parts.netloc
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if not scheme or not host:
        return None
    serialised = (
        scheme in ("http", "https")
        and not parts.path and "?" not in text and "#" not in text
        and not has_userinfo and "*" not in host and text == text.lower()
        and not parts.netloc.endswith((":", "."))
    )
    return _Origin(scheme, host, _default_port(scheme, port), serialised)


def _parse_target(url: Any) -> _Target:
    text = bound(url, MAX_URL_CHARS + 1).strip() if url is not None else ""
    fallback = clip(_mask_userinfo(text.split("?", 1)[0].split("#", 1)[0]), 200) or "(no url)"
    if not text or len(text) > MAX_URL_CHARS:
        return _Target(fallback, "", "", None, "", False)
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").rstrip(".").lower()
        port = parts.port
    except ValueError:
        return _Target(fallback, "", "", None, "", False)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not host:
        return _Target(fallback, "", "", None, "", False)
    authority = f"[{host}]" if ":" in host else host
    if port is not None and port != _default_port(scheme, None):
        authority += f":{port}"
    endpoint = clip(f"{scheme}://{authority}{parts.path or '/'}", 300)
    return _Target(endpoint, scheme, host, _default_port(scheme, port), _site_of(host), True)


def _lookalike_shapes(host: str, target: _Target) -> tuple[str, ...]:
    """Which naive origin checks would accept ``host`` although it is not the target's."""
    shapes: list[str] = []
    bases = [target.host] if target.site == target.host else [target.host, target.site]
    for base in bases:
        if len(host) == len(base) and host != base and "." in base and all(
            a == b or b == "." for a, b in zip(host, base)
        ):
            shapes.append("unescaped-dot")
            break
    if any(host.startswith(base) and len(host) > len(base) for base in bases):
        shapes.append("prefix")
    if any(
        host.endswith(base) and len(host) > len(base) and host[-len(base) - 1] != "."
        for base in bases
    ):
        shapes.append("suffix")
    return tuple(shapes)


def _relation(origin: _Origin | None, target: _Target) -> tuple[str, tuple[str, ...]]:
    """Relation of an origin to the resource: one of same-origin, same-site,
    http-downgrade, loopback, lookalike, unrelated (plus lookalike shapes)."""
    if origin is None or not target.known:
        return "unrelated", ()
    host = origin.host
    if _is_loopback(host) and not _is_loopback(target.host):
        return "loopback", ()
    downgrade = origin.scheme == "http" and target.scheme == "https"
    if host == target.host:
        if origin.scheme == target.scheme and origin.port == target.port:
            return "same-origin", ()
        return ("http-downgrade" if downgrade else "same-site"), ()
    if not _is_ip(target.host) and (host == target.site or host.endswith("." + target.site)):
        return ("http-downgrade" if downgrade else "same-site"), ()
    shapes = _lookalike_shapes(host, target)
    if shapes:
        return "lookalike", shapes
    return "unrelated", ()


# --------------------------------------------------------------------------- #
# One observation, digested
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class _Row:
    index: int
    target: _Target
    headers: dict
    method: str
    status: int | None
    had_credentials: bool
    origin: str | None            # request Origin, bounded and stripped
    origin_relation: str
    acao: str | None              # the single ACAO value, when exactly one was sent
    acao_count: int
    acao_relation: str | None     # relation of the allowed origin, when it parses
    acao_shapes: tuple
    creds: bool                   # exactly one ACAC header with the value "true"
    reflected: bool               # ACAO equals the request Origin byte for byte

    @property
    def order(self) -> tuple:
        return (self.origin or "", self.acao or "", self.method, self.status or 0, self.index)


def _digest(index: int, obs: CorsObservation) -> _Row:
    target = _parse_target(obs.url)
    full = _normalise_headers(obs.response_headers)
    # Keep only what the checks read, so a large capture is not held in memory twice.
    wanted = set(_KEPT_HEADERS) | {n for n in _tokens(full.get(_ACEH, ())) if _is_sensitive_name(n)}
    headers = {name: values for name, values in full.items() if name in wanted}
    origin = _clean(obs.request_origin)
    acao_values = tuple(v for v in headers.get(_ACAO, ()) if v)
    acao = acao_values[0] if len(acao_values) == 1 else None
    creds_values = headers.get(_ACAC, ())
    creds = len(creds_values) == 1 and creds_values[0] == "true"
    origin_relation = "null" if origin == "null" else _relation(_parse_origin(origin), target)[0]
    acao_relation: str | None = None
    acao_shapes: tuple = ()
    reflected = acao is not None and origin is not None and acao == origin
    if acao is not None and acao not in ("*", "null"):
        parsed = _parse_origin(acao)
        if parsed is not None or reflected:
            acao_relation, acao_shapes = _relation(parsed, target)
    return _Row(
        index=index, target=target, headers=headers, method=_method(obs.method),
        status=_status(obs.status), had_credentials=bool(obs.request_had_credentials),
        origin=origin, origin_relation=origin_relation, acao=acao, acao_count=len(acao_values),
        acao_relation=acao_relation, acao_shapes=acao_shapes, creds=creds, reflected=reflected,
    )


# --------------------------------------------------------------------------- #
# Signal construction helpers
# --------------------------------------------------------------------------- #

def _listed(values: Iterable[str]) -> list[str]:
    return sorted({_show(v) for v in values})[:_MAX_LISTED]


def _pair_evidence(row: _Row) -> str:
    parts = [f"Origin: {_show(row.origin) if row.origin else '(none sent)'}"]
    parts.append(f"Access-Control-Allow-Origin: {_show(row.acao) if row.acao else '(absent)'}")
    if row.creds:
        parts.append("Access-Control-Allow-Credentials: true")
    return " | ".join(parts)


def _detail(rows: list[_Row], observed: list[str], inferred: list[str],
            not_established: list[str], next_steps: list[str], **extra: Any) -> dict:
    target = rows[0].target
    detail = {
        "url": target.endpoint,
        "observed": observed,
        "inferred": inferred,
        "not_established": not_established,
        "next_steps": next_steps,
        "observation_count": len(rows),
        "request_origins": _listed(r.origin for r in rows if r.origin),
        "allow_credentials": any(r.creds for r in rows),
        "request_had_credentials": any(r.had_credentials for r in rows),
        "methods": sorted({r.method for r in rows}),
        "statuses": sorted({r.status for r in rows if r.status is not None}),
    }
    if not target.known:
        detail["inferred"] = inferred + [
            "The observation URL could not be parsed as an absolute http(s) URL, so the "
            "relation between the origin and the resource is unknown and was treated as unrelated."
        ]
    detail.update(extra)
    return detail


def _credential_notes(rows: list[_Row], observed: list[str], not_established: list[str]) -> None:
    if any(r.had_credentials for r in rows):
        observed.append("At least one captured request carried credentials (cookies or HTTP authentication).")
    else:
        not_established.append(
            "No captured request carried credentials, so whether authenticated content "
            "is returned on this endpoint was not observed."
        )


def _signal(kind: str, title: str, severity: str, confidence: float, rows: list[_Row],
            detail: dict, *, evidence: str | None = None, location: str | None = None,
            references: tuple = _REFERENCES) -> Signal:
    first = min(rows, key=lambda r: r.order)
    if not first.target.known:
        confidence = min(confidence, 0.5)
    return Signal(
        analyzer=ANALYZER, kind=kind, title=title, severity=severity, confidence=confidence,
        evidence=_pair_evidence(first) if evidence is None else evidence,
        location=first.target.endpoint if location is None else location,
        detail=detail, references=references,
    )


def _split_by_creds(rows: list[_Row]) -> list[tuple[bool, list[_Row]]]:
    with_creds = [r for r in rows if r.creds]
    without = [r for r in rows if not r.creds]
    return [(flag, part) for flag, part in ((True, with_creds), (False, without)) if part]


_PROBE_HINT = (
    "Replay the request by hand with the Origin values listed by plan_cors_probes "
    "and feed the captured pairs back into analyze_cors."
)
_BROWSER_HINT = (
    "Confirm from a page you control, signed in to your own test account, whether a "
    "cross-origin fetch with credentials can actually read the response."
)


# --------------------------------------------------------------------------- #
# Origin acceptance signals (per endpoint)
# --------------------------------------------------------------------------- #

def _reflection_signals(rows: list[_Row]) -> list[Signal]:
    out: list[Signal] = []
    for creds, part in _split_by_creds(rows):
        origins = _listed(r.origin for r in part if r.origin)
        distinct = len({r.origin for r in part})
        parsed = [_parse_origin(r.origin) for r in part]
        reserved = any(o is not None and _is_reserved(o.host) for o in parsed)
        lookalike = sorted({shape for r in part for shape in r.acao_shapes})
        observed = [
            f"Access-Control-Allow-Origin equalled the request Origin for {distinct} distinct "
            f"origin(s) that are not same-site with the resource: {', '.join(origins)}."
        ]
        inferred: list[str] = []
        not_established = [_NO_VERDICT]
        if creds:
            observed.append("Access-Control-Allow-Credentials: true was present on the same response(s).")
            not_established.append(_NO_COOKIES)
        else:
            observed.append("Access-Control-Allow-Credentials: true was not present on these response(s).")
            not_established.append(
                "Without Access-Control-Allow-Credentials: true browsers do not attach cookies or "
                "HTTP authentication to a readable cross-origin request, so no impact is "
                "established by this observation. It matters only if the response is sensitive "
                "without credentials (for example access granted by network position)."
            )
        if distinct >= 2:
            inferred.append("Several different origins were echoed, so the server probably reflects any Origin.")
        elif reserved:
            inferred.append(
                "The echoed origin is under a reserved documentation domain, so a static "
                "allowlist containing it is unlikely; the server probably reflects any Origin."
            )
        else:
            inferred.append(
                "The server may reflect any Origin. A static allowlist that happens to contain "
                "this origin would produce the same response; one observation cannot tell them apart."
            )
        if lookalike:
            inferred.append(
                "At least one echoed origin resembles the target name (" + ", ".join(lookalike)
                + " shape), so loose prefix/suffix/regex matching is an alternative explanation; "
                "no unrelated origin was seen being refused on this endpoint."
            )
        _credential_notes(part, observed, not_established)
        confidence = 0.95 if (distinct >= 2 or reserved) else 0.85
        steps = [_PROBE_HINT] + ([_BROWSER_HINT] if creds else [])
        detail = _detail(part, observed, inferred, not_established, steps,
                         reflected_origins=origins, lookalike_shapes=lookalike)
        if creds:
            out.append(_signal(
                "cors.origin-reflected-with-credentials",
                "Access-Control-Allow-Origin reflects an unrelated request Origin and credentials are allowed",
                "high", confidence, part, detail))
        else:
            out.append(_signal(
                "cors.origin-reflected",
                "Access-Control-Allow-Origin reflects an unrelated request Origin (credentials not allowed)",
                "low", confidence, part, detail))
    return out


_SHAPE_TEXT = {
    "prefix": (
        "cors.origin-prefix-match",
        "Origin validation appears to accept hosts that only start with the trusted name",
        "The check probably compares only the beginning of the Origin (for example a "
        "starts-with test or a regular expression without an end anchor).",
    ),
    "suffix": (
        "cors.origin-suffix-match",
        "Origin validation appears to accept hosts that only end with the trusted name",
        "The check probably compares only the end of the Origin without requiring a dot "
        "before the trusted name (for example an ends-with test).",
    ),
    "unescaped-dot": (
        "cors.origin-unescaped-dot-match",
        "Origin validation appears to treat a dot in the trusted host as any character",
        "The check is probably a regular expression in which the dots of the trusted host "
        "are not escaped.",
    ),
}
_SHAPE_ORDER = ("unescaped-dot", "prefix", "suffix")


def _lookalike_signals(rows: list[_Row], contrast: list[_Row]) -> list[Signal]:
    out: list[Signal] = []
    refused = _listed(r.origin for r in contrast if r.origin)
    for shape in _SHAPE_ORDER:
        # Each origin is reported under its most specific shape only.
        shaped = [r for r in rows if next(s for s in _SHAPE_ORDER if s in r.acao_shapes) == shape]
        kind, title, explanation = _SHAPE_TEXT[shape]
        for creds, part in _split_by_creds(shaped):
            origins = _listed(r.origin for r in part if r.origin)
            observed = [
                "Access-Control-Allow-Origin equalled the request Origin for look-alike origin(s): "
                + ", ".join(origins) + ".",
                "On the same endpoint these unrelated origin(s) were not echoed: " + ", ".join(refused) + ".",
                "Access-Control-Allow-Credentials: true was "
                + ("present" if creds else "not present") + " on the accepting response(s).",
            ]
            inferred = [
                explanation,
                "This is inferred from the contrast between accepted and refused origins; an "
                "allowlist that explicitly contains the look-alike host cannot be ruled out.",
            ]
            consistent = sorted({s for r in part for s in r.acao_shapes})
            if len(consistent) > 1:
                inferred.append("The accepted host is also consistent with: " + ", ".join(consistent) + ".")
            not_established = [
                _NO_VERDICT,
                "Whether a host of this shape can actually be registered or controlled by a third party.",
            ]
            if creds:
                not_established.append(_NO_COOKIES)
            _credential_notes(part, observed, not_established)
            detail = _detail(part, observed, inferred, not_established,
                             [_PROBE_HINT] + ([_BROWSER_HINT] if creds else []),
                             accepted_origins=origins, refused_origins=refused,
                             consistent_shapes=consistent)
            out.append(_signal(kind, title, "high" if creds else "low", 0.8, part, detail))
    return out


def _third_party_signals(rows: list[_Row], contrast: list[_Row]) -> list[Signal]:
    out: list[Signal] = []
    for creds, part in _split_by_creds(rows):
        allowed = _listed(r.acao for r in part if r.acao)
        selective = any(r.reflected for r in part)
        observed = ["Access-Control-Allow-Origin named origin(s) that are not same-site with the resource: "
                    + ", ".join(allowed) + "."]
        inferred = []
        if selective:
            observed.append(
                "Other unrelated origin(s) were not echoed on the same endpoint: "
                + ", ".join(_listed(r.origin for r in contrast if r.origin)) + "."
            )
            inferred.append("The endpoint probably uses an allowlist that contains the echoed origin(s), "
                            "rather than reflecting any Origin.")
        else:
            inferred.append("The allowed origin does not depend on the request Origin in the "
                            "captured pair(s), so it is probably configured statically.")
        observed.append("Access-Control-Allow-Credentials: true was "
                        + ("present." if creds else "not present."))
        not_established = [
            _NO_VERDICT,
            "Whether the named origin is a trusted partner, an abandoned domain or one a third party can obtain.",
        ]
        _credential_notes(part, observed, not_established)
        detail = _detail(part, observed, inferred, not_established,
                         ["Check who controls the allowed origin and whether it is still in use."],
                         allowed_origins=allowed, basis="selective-reflection" if selective else "static")
        out.append(_signal(
            "cors.third-party-origin-allowed",
            "A third-party origin is allowed by Access-Control-Allow-Origin",
            "low" if creds else "info", 0.6 if selective else 0.8, part, detail))
    return out


def _null_signals(rows: list[_Row]) -> list[Signal]:
    out: list[Signal] = []
    for creds, part in _split_by_creds(rows):
        sent_null = any(r.origin == "null" for r in part)
        observed = ["Access-Control-Allow-Origin: null was returned"
                    + (" to a request that carried Origin: null." if sent_null
                       else " although the request did not carry Origin: null.")]
        observed.append("Access-Control-Allow-Credentials: true was " + ("present." if creds else "not present."))
        inferred = [
            "Documents with an opaque origin (sandboxed iframes, data: and file: documents, "
            "some redirect chains) send Origin: null, so any site could create such a context."
        ]
        not_established = [_NO_VERDICT]
        if creds:
            not_established.append(_NO_COOKIES)
        else:
            not_established.append("Without Access-Control-Allow-Credentials: true no credentialed read is possible.")
        _credential_notes(part, observed, not_established)
        detail = _detail(part, observed, inferred, not_established,
                         [_PROBE_HINT] + ([_BROWSER_HINT] if creds else []))
        out.append(_signal(
            "cors.null-origin-allowed",
            "The null origin is allowed by Access-Control-Allow-Origin"
            + (" and credentials are allowed" if creds else ""),
            "high" if creds else "low", 0.8, part, detail))
    return out


def _wildcard_signals(rows: list[_Row]) -> list[Signal]:
    out: list[Signal] = []
    for creds, part in _split_by_creds(rows):
        observed = ["Access-Control-Allow-Origin: * was returned."]
        not_established = [_NO_VERDICT]
        if creds:
            observed.append("Access-Control-Allow-Credentials: true was returned on the same response.")
            inferred = [
                "Browsers refuse the wildcard for credentialed requests, so this combination is a "
                "misconfiguration that does not by itself allow a credentialed cross-origin read.",
                "The combination often comes from a framework default; the policy may behave "
                "differently when a concrete Origin is supplied.",
            ]
            not_established.append("How the endpoint answers a request that carries a concrete Origin header.")
            kind, title, severity = (
                "cors.wildcard-with-credentials",
                "Wildcard Access-Control-Allow-Origin is combined with Access-Control-Allow-Credentials: true",
                "low",
            )
        else:
            inferred = [
                "Any origin may read the response without credentials. That is intended for "
                "public resources and matters only if the response is sensitive without "
                "credentials (for example access granted by network position)."
            ]
            kind, title, severity = (
                "cors.wildcard-origin", "Access-Control-Allow-Origin is the wildcard *", "info",
            )
        _credential_notes(part, observed, not_established)
        detail = _detail(part, observed, inferred, not_established, [_PROBE_HINT])
        out.append(_signal(kind, title, severity, 0.9, part, detail))
    return out


def _related_signals(rows: list[_Row], relation: str) -> list[Signal]:
    spec = {
        "http-downgrade": (
            "cors.http-origin-allowed",
            "A plaintext http origin is allowed on an https resource",
            ("medium", "low"), 0.8,
            "Content of an http origin can be altered by anyone positioned on the network path, "
            "so trust in it extends to such a position.",
            "Whether the http origin is reachable and whether HSTS (with includeSubDomains) "
            "prevents browsers from loading it over plaintext.",
        ),
        "same-site": (
            "cors.same-site-origin-allowed",
            "A same-site origin other than the resource's own origin is allowed",
            ("low", "info"), 0.6,
            "Trust extends to another origin of the same site; script injection or a takeover "
            "of that host would inherit this access. If the echoed host does not exist, all "
            "subdomains may be accepted.",
            "Whether the allowed host exists, and whether the same-site heuristic is right for "
            "this domain (shared hosting suffixes are only partly known to the analyzer).",
        ),
        "loopback": (
            "cors.loopback-origin-allowed",
            "A loopback origin is allowed by Access-Control-Allow-Origin",
            ("low", "info"), 0.7,
            "This is commonly a development leftover; any local web server on a visitor's "
            "machine would be covered by it.",
            "Whether a realistic local origin exists on a user's machine.",
        ),
    }[relation]
    kind, title, severities, confidence, meaning, unknown = spec
    out: list[Signal] = []
    for creds, part in _split_by_creds(rows):
        allowed = _listed(r.acao for r in part if r.acao)
        reflected = any(r.reflected for r in part)
        observed = [
            "Access-Control-Allow-Origin named: " + ", ".join(allowed) + (
                " (equal to the request Origin)." if reflected else " (not taken from the request Origin)."),
            "Access-Control-Allow-Credentials: true was " + ("present." if creds else "not present."),
        ]
        not_established = [_NO_VERDICT, unknown]
        _credential_notes(part, observed, not_established)
        detail = _detail(part, observed, [meaning], not_established, [_PROBE_HINT], allowed_origins=allowed)
        out.append(_signal(kind, title, severities[0] if creds else severities[1], confidence, part, detail))
    return out


def _vary_signals(rows: list[_Row]) -> list[Signal]:
    distinct_acao = {r.acao for r in rows if r.acao}
    observed_dynamic = len(distinct_acao) >= 2
    affected = [
        r for r in rows
        if r.acao and r.acao != "*" and (r.reflected or observed_dynamic)
        and not {"origin", "*"} & set(_tokens(r.headers.get("vary", ())))
    ]
    if not affected:
        return []
    cache_tokens = sorted({t.split("=", 1)[0] for r in affected for t in _tokens(r.headers.get("cache-control", ()))})
    uncacheable = bool({"private", "no-store"} & set(cache_tokens))
    observed = [f"{len(affected)} response(s) carried a non-wildcard Access-Control-Allow-Origin "
                "without Origin in the Vary header."]
    inferred: list[str] = []
    if observed_dynamic:
        observed.append("Different Access-Control-Allow-Origin values were returned on this endpoint: "
                        + ", ".join(_listed(distinct_acao)) + ".")
        confidence = 0.9
    else:
        foreign = any(r.acao_relation in ("unrelated", "lookalike") for r in affected)
        inferred.append(
            "Access-Control-Allow-Origin equalled the request Origin, which suggests it is "
            "generated per request; a static value that matches this origin would look the same."
        )
        confidence = 0.7 if foreign else 0.4
    inferred.append(
        "A shared cache that ignores the Origin header could serve a response generated for "
        "one origin to another (stale or attacker-chosen Access-Control-Allow-Origin)."
    )
    if uncacheable:
        observed.append("Cache-Control marked the response private or no-store.")
    detail = _detail(
        affected, observed, inferred,
        ["Whether any shared cache (CDN, reverse proxy) stores this response.", _NO_VERDICT],
        ["Check cache behaviour by hand: response age/hit headers across two different Origin values."],
        basis="observed" if observed_dynamic else "inferred",
        vary=_listed(t for r in affected for t in _tokens(r.headers.get("vary", ()))),
        cache_control=[clip(t, 48) for t in cache_tokens[:_MAX_LISTED]],
    )
    first = min(affected, key=lambda r: r.order)
    vary_shown = ", ".join(_tokens(first.headers.get("vary", ()))[:_MAX_LISTED]) or "(absent)"
    return [_signal(
        "cors.vary-origin-missing",
        "Vary: Origin is missing while Access-Control-Allow-Origin appears dynamic",
        "info" if uncacheable else "low", confidence, affected, detail,
        evidence=f"{_pair_evidence(first)} | Vary: {vary_shown}", references=_REF_VARY)]


# --------------------------------------------------------------------------- #
# Static header signals (per response, de-duplicated per endpoint)
# --------------------------------------------------------------------------- #

def _permissive(row: _Row) -> bool:
    """ACAO lets an origin outside the site read this response."""
    return row.acao in ("*", "null") or (
        row.reflected and row.acao_relation in ("unrelated", "lookalike"))


def _header_signals(rows: list[_Row]) -> list[Signal]:
    out: list[Signal] = []
    seen: set[tuple] = set()

    def once(kind: str, raw: tuple) -> bool:
        key = (kind, raw)
        if key in seen:
            return False
        seen.add(key)
        return True

    def same(header: str, raw: tuple) -> list[_Row]:
        return [r for r in rows if r.headers.get(header, ()) == raw]

    for row in sorted(rows, key=lambda r: r.order):
        headers = row.headers

        if row.acao_count > 1 and once("malformed-acao-multi", headers[_ACAO]):
            part = same(_ACAO, headers[_ACAO])
            out.append(_signal(
                "cors.header-malformed",
                "Access-Control-Allow-Origin was sent more than once",
                "info", 0.9, part,
                _detail(part, [f"{row.acao_count} Access-Control-Allow-Origin header lines were returned."],
                        ["Browsers combine repeated headers into one list and then reject it, so "
                         "cross-origin reads fail; intermediaries may pick one value."],
                        [_NO_VERDICT], [], header=_ACAO, values=_listed(headers[_ACAO])),
                evidence="Access-Control-Allow-Origin: " + " | ".join(_show(v) for v in headers[_ACAO][:4]),
                location=f"{row.target.endpoint} header:{_ACAO}"))
        elif row.acao and row.acao not in ("*", "null") and once("malformed-acao", headers[_ACAO]):
            parsed = _parse_origin(row.acao)
            if parsed is None or not parsed.serialised:
                part = same(_ACAO, headers[_ACAO])
                out.append(_signal(
                    "cors.header-malformed",
                    "Access-Control-Allow-Origin is not a serialised origin",
                    "info", 0.8, part,
                    _detail(part, ["Access-Control-Allow-Origin was neither *, null nor a lower-case "
                                   "scheme://host[:port] value."],
                            ["Browsers compare this header with the page origin byte for byte, so "
                             "lists, wildcard hosts, paths or upper-case values do not match a real origin."],
                            [_NO_VERDICT], [], header=_ACAO, values=_listed(headers[_ACAO])),
                    evidence="Access-Control-Allow-Origin: " + _show(row.acao),
                    location=f"{row.target.endpoint} header:{_ACAO}"))

        acac = headers.get(_ACAC, ())
        if acac and not row.creds and once("malformed-acac", acac):
            part = same(_ACAC, acac)
            out.append(_signal(
                "cors.header-malformed",
                "Access-Control-Allow-Credentials is not exactly \"true\"",
                "info", 0.8, part,
                _detail(part, ["Access-Control-Allow-Credentials was present with a value other than a "
                               "single lower-case true."],
                        ["Browsers accept only the exact value true, so credentials are not allowed by "
                         "this response; the configuration may still be unintended."],
                        [_NO_VERDICT], [], header=_ACAC, values=_listed(acac)),
                evidence="Access-Control-Allow-Credentials: " + " | ".join(_show(v) for v in acac[:4]),
                location=f"{row.target.endpoint} header:{_ACAC}"))

        raw = headers.get(_ACAM, ())
        if raw and once(_ACAM, raw):
            methods = [t.upper() for t in _tokens(raw)]
            reasons: list[str] = []
            if "*" in methods:
                reasons.append("wildcard * allows every method (for non-credentialed requests)")
            risky = sorted(_RISKY_METHODS & set(methods))
            if risky:
                reasons.append("unusual methods listed: " + ", ".join(risky))
            if len(methods) >= _ALLOW_METHODS_MANY and {"PUT", "DELETE"} & set(methods):
                reasons.append(f"{len(methods)} methods listed including state-changing ones")
            if reasons:
                part = same(_ACAM, raw)
                out.append(_signal(
                    "cors.allow-methods-broad",
                    "Access-Control-Allow-Methods is broad",
                    "low" if ("*" in methods or risky) else "info", 0.8, part,
                    _detail(part, ["Access-Control-Allow-Methods: "
                                   + ", ".join(clip(m, 24) for m in methods[:_MAX_LISTED * 2])],
                            ["The list widens which cross-origin requests pass preflight; it only "
                             "matters for origins that Access-Control-Allow-Origin accepts."],
                            ["Which of these methods the endpoint actually implements.", _NO_VERDICT],
                            [], reasons=reasons, permissive_origin_on_same_response=any(_permissive(r) for r in part)),
                    evidence="Access-Control-Allow-Methods: " + ", ".join(methods),
                    location=f"{row.target.endpoint} header:{_ACAM}"))

        raw = headers.get(_ACAH, ())
        if raw and once(_ACAH, raw):
            names = _tokens(raw)
            reasons = []
            if "*" in names:
                reasons.append("wildcard * allows any request header (Authorization still has to be listed by name)")
            if len(names) > _ALLOW_HEADERS_LONG:
                reasons.append(f"{len(names)} header names listed")
            odd = sorted(_ODD_ALLOW_HEADERS & set(names))
            if odd:
                reasons.append("headers that scripts cannot set are listed: " + ", ".join(odd))
            if reasons:
                part = same(_ACAH, raw)
                out.append(_signal(
                    "cors.allow-headers-broad",
                    "Access-Control-Allow-Headers is broad",
                    "low" if "*" in names else "info", 0.8, part,
                    _detail(part, ["Access-Control-Allow-Headers listed " + str(len(names)) + " name(s)."],
                            ["A broad list lets accepted origins send custom headers the application "
                             "may rely on as a cross-site request barrier; some servers also echo "
                             "Access-Control-Request-Headers back, which looks the same in one capture."],
                            ["Whether the application treats any custom header as proof of a same-origin caller.",
                             _NO_VERDICT],
                            [], reasons=reasons, header_names=[clip(n, 48) for n in names[:_MAX_LISTED * 2]],
                            permissive_origin_on_same_response=any(_permissive(r) for r in part)),
                    evidence="Access-Control-Allow-Headers: " + ", ".join(names),
                    location=f"{row.target.endpoint} header:{_ACAH}"))

        raw = headers.get(_ACMA, ())
        if raw and once(_ACMA, raw):
            value = raw[0]
            part = same(_ACMA, raw)
            digits = value[1:] if value.startswith("-") else value
            if len(raw) > 1 or not (digits.isascii() and digits.isdigit() and len(digits) <= 18):
                out.append(_signal(
                    "cors.max-age-invalid",
                    "Access-Control-Max-Age is not a single integer",
                    "info", 0.8, part,
                    _detail(part, ["Access-Control-Max-Age could not be read as one integer number of seconds."],
                            ["Browsers ignore an invalid value and fall back to their default preflight cache time."],
                            [_NO_VERDICT], [], header=_ACMA),
                    evidence="Access-Control-Max-Age: " + " | ".join(_show(v) for v in raw[:4]),
                    location=f"{row.target.endpoint} header:{_ACMA}"))
            elif not value.startswith("-") and int(digits) > _MAX_AGE_CHROMIUM_CAP:
                seconds = int(digits)
                over_all = seconds > _MAX_AGE_FIREFOX_CAP
                out.append(_signal(
                    "cors.max-age-long",
                    "Access-Control-Max-Age is long",
                    "low" if over_all else "info", 0.9, part,
                    _detail(part, [f"Access-Control-Max-Age: {seconds} seconds."],
                            [f"Chromium caps the preflight cache at {_MAX_AGE_CHROMIUM_CAP} seconds and Firefox at "
                             f"{_MAX_AGE_FIREFOX_CAP} seconds, so larger values have no extra effect there.",
                             "A long preflight cache delays the effect of tightening the policy for "
                             "browsers that already cached a permissive answer."],
                            [_NO_VERDICT], [], seconds=seconds,
                            exceeds_all_known_browser_caps=over_all),
                    evidence=f"Access-Control-Max-Age: {seconds}",
                    location=f"{row.target.endpoint} header:{_ACMA}"))

        raw = headers.get(_ACEH, ())
        if raw and once(_ACEH, raw):
            names = _tokens(raw)
            sensitive = sorted(n for n in names if n != "*" and _is_sensitive_name(n))
            wildcard = "*" in names
            if sensitive or wildcard:
                part = same(_ACEH, raw)
                present = {
                    clip(name, 48): [redact(v) for v in row.headers[name][:2]]
                    for name in sensitive[:_MAX_LISTED] if name in row.headers
                }
                observed = []
                if sensitive:
                    observed.append("Access-Control-Expose-Headers listed sensitive-looking name(s): "
                                    + ", ".join(clip(n, 48) for n in sensitive[:_MAX_LISTED]) + ".")
                if wildcard:
                    observed.append("Access-Control-Expose-Headers contained the wildcard *.")
                if present:
                    observed.append("These exposed headers were present on the captured response "
                                    "(values redacted): " + ", ".join(sorted(present)) + ".")
                inferred = ["Scripts of every origin accepted by Access-Control-Allow-Origin can read the "
                            "exposed response headers."]
                if "set-cookie" in sensitive:
                    inferred.append("Browsers never expose Set-Cookie to scripts, so listing it has no effect "
                                    "and suggests an unreviewed configuration.")
                if wildcard:
                    inferred.append("The wildcard applies to non-credentialed requests only.")
                out.append(_signal(
                    "cors.expose-headers-sensitive",
                    "Access-Control-Expose-Headers exposes sensitive-looking response headers"
                    if sensitive else "Access-Control-Expose-Headers is the wildcard *",
                    "low" if sensitive else "info", 0.7, part,
                    _detail(part, observed, inferred,
                            ["Whether the exposed header values are secrets for the reading origin.", _NO_VERDICT],
                            [], exposed_sensitive=[clip(n, 48) for n in sensitive[:_MAX_LISTED]],
                            wildcard=wildcard, present_in_response=present,
                            permissive_origin_on_same_response=any(_permissive(r) for r in part)),
                    evidence="Access-Control-Expose-Headers: " + ", ".join(names),
                    location=f"{row.target.endpoint} header:{_ACEH}"))

        raw = headers.get(_ACAPN, ())
        if raw and any(v.lower() == "true" for v in raw) and once(_ACAPN, raw):
            part = same(_ACAPN, raw)
            permissive = any(_permissive(r) for r in part)
            out.append(_signal(
                "cors.private-network-allowed",
                "Access-Control-Allow-Private-Network: true is returned",
                "medium" if permissive else "low", 0.7, part,
                _detail(part,
                        ["Access-Control-Allow-Private-Network: true was returned."]
                        + (["Access-Control-Allow-Origin on the same response accepted an origin outside "
                            "the site (wildcard, null or an echoed unrelated origin)."] if permissive else []),
                        ["The resource opts in to requests from public websites to a more private "
                         "network address space, for origins that Access-Control-Allow-Origin accepts."],
                        ["Whether the resource is actually served from a private or local address, and "
                         "which browsers enforce this header.", _NO_VERDICT],
                        [_PROBE_HINT], permissive_origin_on_same_response=permissive),
                evidence=f"Access-Control-Allow-Private-Network: true | {_pair_evidence(row)}",
                location=f"{row.target.endpoint} header:{_ACAPN}", references=_REF_PNA))
    return out


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def _analyze_endpoint(rows: list[_Row]) -> list[Signal]:
    # Unrelated origins that were not echoed: the contrast that separates an
    # allowlist or loose matching from plain reflection of anything.
    contrast = [
        r for r in rows
        if r.origin and r.origin_relation == "unrelated" and not r.reflected and r.acao != "*"
    ]
    foreign = [r for r in rows if r.reflected and r.acao_relation in ("unrelated", "lookalike")]
    plain = [r for r in foreign if r.acao_relation == "unrelated"]
    lookalike = [r for r in foreign if r.acao_relation == "lookalike"]
    static_foreign = [r for r in rows if not r.reflected and r.acao_relation in ("unrelated", "lookalike")]

    signals: list[Signal] = []
    if contrast:
        if lookalike:
            signals += _lookalike_signals(lookalike, contrast)
        if plain or static_foreign:
            signals += _third_party_signals(plain + static_foreign, contrast)
    else:
        if foreign:
            signals += _reflection_signals(foreign)
        if static_foreign:
            signals += _third_party_signals(static_foreign, contrast)
    null_rows = [r for r in rows if r.acao == "null"]
    if null_rows:
        signals += _null_signals(null_rows)
    wildcard_rows = [r for r in rows if r.acao == "*"]
    if wildcard_rows:
        signals += _wildcard_signals(wildcard_rows)
    for relation in ("http-downgrade", "same-site", "loopback"):
        related = [r for r in rows if r.acao_relation == relation]
        if related:
            signals += _related_signals(related, relation)
    signals += _vary_signals(rows)
    signals += _header_signals(rows)
    return signals


def analyze_cors(observations: CorsObservation | Iterable[CorsObservation] | None) -> list[Signal]:
    """Review signals for captured CORS behaviour. Sends nothing.

    Accepts one :class:`CorsObservation` or an iterable of them, for the same
    or for different URLs. Observations of the same endpoint (scheme, host,
    port, path) are compared with each other, which is what allows prefix,
    suffix and unescaped-dot matching to be inferred.

    Raises ``TypeError`` when an item is not a ``CorsObservation`` or when its
    ``response_headers`` is not a mapping / iterable of pairs (the same applies
    to :meth:`CorsObservation.to_dict`). Hostile *content*
    (oversized, malformed or binary values) never raises.
    """
    if observations is None:
        return []
    if isinstance(observations, CorsObservation):
        observations = [observations]
    elif isinstance(observations, (str, bytes, bytearray, Mapping)):
        raise TypeError("analyze_cors expects CorsObservation instances")
    try:
        iterator = iter(observations)
    except TypeError:
        raise TypeError("analyze_cors expects CorsObservation instances") from None

    groups: dict[str, list[_Row]] = {}
    dropped = 0
    for index, obs in enumerate(iterator):
        if not isinstance(obs, CorsObservation):
            raise TypeError("analyze_cors expects CorsObservation instances")
        if index >= MAX_OBSERVATIONS:
            dropped += 1
            continue
        row = _digest(index, obs)
        groups.setdefault(row.target.endpoint, []).append(row)

    signals: list[Signal] = []
    for endpoint in sorted(groups):
        signals += _analyze_endpoint(groups[endpoint])
    if dropped:
        signals.append(Signal(
            analyzer=ANALYZER, kind="cors.input-truncated",
            title="Some observations were not analysed",
            severity="info", confidence=1.0,
            evidence=f"{dropped} observation(s) beyond the first {MAX_OBSERVATIONS} were ignored",
            location="input", detail={"analysed": MAX_OBSERVATIONS, "ignored": dropped}))
    # Full pre-sort so the result does not depend on the order observations arrived in.
    signals.sort(key=lambda s: (s.kind, s.location, s.evidence, repr(sorted(s.detail.items(), key=lambda kv: kv[0]))))
    return sort_signals(signals)


def _probe(probe_id: str, origin: str, tests: str, if_echoed: str, related_signal: str) -> dict:
    return {
        "id": probe_id,
        "origin": origin,
        "header": f"Origin: {origin}",
        "tests": tests,
        "if_echoed": if_echoed,
        "related_signal": related_signal,
        "sent": False,
    }


def plan_cors_probes(url: str) -> list[dict]:
    """Describe ``Origin`` values worth trying by hand against ``url``. Sends nothing.

    Each entry has ``id``, ``origin``, ``header`` (ready to paste into the
    Repeater), ``tests``, ``if_echoed``, ``related_signal`` and ``sent`` (always
    ``False``). The attacker placeholder lives under the reserved ``.example``
    TLD. Capture each hand-sent pair and pass it to :func:`analyze_cors`.

    Raises ``ValueError`` when ``url`` is not an absolute http(s) URL.
    """
    if not isinstance(url, str):
        raise ValueError("url must be a string")
    parts = urlsplit(canonical_url(url))
    scheme, host = parts.scheme, parts.hostname or ""
    own = f"{scheme}://{parts.netloc}"
    attacker_host = urlsplit(ATTACKER_ORIGIN).hostname
    named = not _is_ip(host)
    site = _site_of(host)

    probes = [
        _probe("baseline-same-origin", own,
               "Baseline: how the endpoint answers its own origin.",
               "Expected for many applications; use it as the reference for the other probes.",
               "cors.vary-origin-missing"),
        _probe("arbitrary-origin", ATTACKER_ORIGIN,
               "Whether any Origin is echoed into Access-Control-Allow-Origin.",
               "The policy reflects unrelated origins; check Access-Control-Allow-Credentials on the same response.",
               "cors.origin-reflected-with-credentials"),
        _probe("null-origin", "null",
               "Whether the opaque origin sent by sandboxed documents is allowed.",
               "Access-Control-Allow-Origin: null means any site can create an accepted context.",
               "cors.null-origin-allowed"),
    ]
    if named:
        probes.append(_probe(
            "subdomain", f"{scheme}://raven-probe.{host}",
            "Whether every subdomain is trusted, including one that does not exist.",
            "Trust extends to all subdomains; script injection or a takeover on any of them inherits it.",
            "cors.same-site-origin-allowed"))
        bases = [site] if site == host else [site, host]
        for base in bases:
            suffix = "" if base == site else "-host"
            probes.append(_probe(
                "prefix-confusion" + suffix, f"{scheme}://{base}.{attacker_host}",
                "Whether the check only compares the beginning of the Origin.",
                "A host that merely starts with the trusted name is accepted.",
                "cors.origin-prefix-match"))
        probes.append(_probe(
            "suffix-confusion", f"{scheme}://attacker{site}",
            "Whether the check only compares the end of the Origin without a dot boundary.",
            "A different registrable domain that ends with the trusted name is accepted.",
            "cors.origin-suffix-match"))
        if host != site:
            # Replace the dot that joins the subdomain to the site: the result is
            # still a syntactically registrable name.
            cut = len(host) - len(site) - 1
            probes.append(_probe(
                "unescaped-dot", f"{scheme}://{host[:cut]}x{host[cut + 1:]}",
                "Whether dots in an allowlist regular expression are unescaped.",
                "A host with another character in place of a dot is accepted.",
                "cors.origin-unescaped-dot-match"))
    if scheme == "https":
        probes.append(_probe(
            "http-downgrade", "http://" + (f"[{host}]" if ":" in host else host),
            "Whether the plaintext http version of the resource's own host is trusted.",
            "Trust extends to content that a network-positioned party could alter.",
            "cors.http-origin-allowed"))
    probes.append(_probe(
        "loopback", "http://localhost",
        "Whether a development loopback origin was left in the allowlist.",
        "Any local web server on a visitor's machine is an accepted origin.",
        "cors.loopback-origin-allowed"))
    return probes
