"""Toolkit operations for the HTTP-facing passive analyzers.

Purpose
-------
This module puts the response-oriented analyzers of ``raven.analyzers`` behind
the toolkit registry: the single-exchange pipeline, security headers, CSP,
cookies, CORS, caching, redirects, error text, secrets, personal data, JWT,
OAuth / OIDC, SAML, X.509 and rate-limit headers. Every operation is a thin
wrapper: it checks what the registry cannot check (ranges, cross-field rules,
the shape of structured input), calls the real analyzer function and returns
plain data.

Limits
------
* Offline and pure. Nothing here opens a socket, resolves a name, reads or
  writes a file, starts a process or reads the environment. Parameters are
  data, never paths. An analyzer module is imported the first time one of its
  operations runs.
* Results are review candidates for a human, never a verdict. The planning
  operations (``cors_plan_probes``, ``cache_analysis_path_variants``) return
  text for a manual check; nothing is built for sending and nothing is sent.
* Redaction is the job of each analyzer. Where an analyzer hands back a raw
  value (request cookie values, located JWTs, a matched HMAC secret) the
  wrapper masks it with ``raven.analyzers.base.redact``. ``jwt_inspect_decode``
  shows the claims of the token the operator supplied, because that is its
  purpose; the signature is never returned.
* Clock-relative checks use the ``now`` parameter, then ``OpContext.now``. An
  analyzer that needs a clock and gets neither falls back to its own default,
  which is documented in that analyzer.
* The scope in ``OpContext`` is only passed to ``x509_inspect_hostnames``, the
  one wrapped function that accepts one. It is never built or changed here.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from raven.analyzers.base import clip, redact
from raven.toolkit import OpContext, Operation, Param, ToolkitError

__all__ = ["operations"]

_GROUP = "analyzers"

_URL_CHARS = 8_192
_BODY_CHARS = 2_000_000
_HEADER_PAIRS = 2_000
_HEADER_NAME_CHARS = 256
_HEADER_VALUE_CHARS = 65_536
_MAX_SIGNALS = 2_000
_MAX_EPOCH = 253_402_300_799.0          # 9999-12-31T23:59:59Z
_PIPELINE_MAX_SIGNALS = 1_000
_PIPELINE_FILTERS = 64
_PII_MAX_MATCHES = 500
_JWT_LISTED = 100
_COOKIE_PAIRS_LISTED = 500
_CERTS_LISTED = 50
_CORS_OBSERVATIONS = 2_000
_CHAIN_HOPS = 200
_CANDIDATE_URLS = 5_000
_RATE_OBSERVATIONS = 20_000
_HMAC_CANDIDATES = 1_000

_HTTP_URL_RE = re.compile(r"^https?://[^\s/?#\\]", re.IGNORECASE)
_USERINFO_RE = re.compile(r"^((?:[a-z][a-z0-9+.-]{0,30}:)?//)[^/?#\s]{0,8192}@", re.IGNORECASE)

_Run = Callable[[Dict[str, Any], OpContext], Any]


# --------------------------------------------------------------------------- helpers

def _too_large(message: str) -> ToolkitError:
    return ToolkitError(message, "too_large")


def _pairs(value: Any, name: str = "headers") -> List[Tuple[str, str]]:
    """Header pairs from the registry's ``headers`` type as bounded string tuples."""
    if not value:
        return []
    if len(value) > _HEADER_PAIRS:
        raise _too_large(f"{name} has too many entries (limit {_HEADER_PAIRS})")
    pairs: List[Tuple[str, str]] = []
    for item in value:
        header, content = item
        pairs.append((str(header)[:_HEADER_NAME_CHARS], str(content)[:_HEADER_VALUE_CHARS]))
    return pairs


def _header_values(pairs: List[Tuple[str, str]], wanted: str) -> List[str]:
    return [content for header, content in pairs if header.strip().lower() == wanted]


def _http_url(value: Any, name: str = "url", *, required: bool = True) -> str:
    text = (value or "").strip() if isinstance(value, str) else ""
    if not text:
        if required:
            raise ValueError(f"{name} must be an absolute http(s) URL")
        return ""
    if not _HTTP_URL_RE.match(text) or any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise ValueError(f"{name} must be an absolute http(s) URL without control characters")
    return text


def _bare_url(value: Any) -> str:
    """``value`` without userinfo, query string or fragment (they can carry credentials)."""
    text = _USERINFO_RE.sub(r"\1", str(value or "")[:_URL_CHARS].strip(), count=1)
    for separator in ("?", "#"):
        text = text.split(separator, 1)[0]
    return text


def _label(value: Any) -> str:
    """A caller-supplied source label, bare and short enough to show."""
    return clip(_bare_url(value), 300)


def _status(params: Mapping[str, Any], name: str = "status") -> Optional[int]:
    value = params.get(name)
    if value is None:
        return None
    if not 100 <= value <= 599:
        raise ValueError(f"{name} must be between 100 and 599")
    return int(value)


def _clock(params: Mapping[str, Any], ctx: OpContext, name: str = "now") -> Optional[float]:
    """The ``now`` parameter, else the context clock, else ``None``."""
    value = params.get(name)
    if value is None:
        value = getattr(ctx, "now", None)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
    number = float(value)
    if not math.isfinite(number) or not 0.0 <= number <= _MAX_EPOCH:
        raise ValueError(f"{name} must be epoch seconds between 0 and {int(_MAX_EPOCH)}")
    return number


def _int_range(params: Mapping[str, Any], name: str, low: int, high: int) -> int:
    value = params.get(name)
    if value is None or not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return int(value)


def _signals(items: Any) -> List[Any]:
    """Signals from an analyzer, already sorted by it, cut to a bounded list."""
    return list(items or ())[:_MAX_SIGNALS]


def _objects(value: Any, name: str, limit: int, allowed: Tuple[str, ...]) -> List[Dict[str, Any]]:
    """A JSON array of objects (one object is accepted) with known keys only."""
    if isinstance(value, Mapping):
        value = [value]
    if not isinstance(value, list):
        raise ValueError(f"{name} must be a JSON array of objects")
    if not value:
        raise ValueError(f"{name} must not be empty")
    if len(value) > limit:
        raise _too_large(f"{name} has too many items (limit {limit})")
    items: List[Dict[str, Any]] = []
    for index, item in enumerate(value):
        if not isinstance(item, Mapping):
            raise ValueError(f"{name}[{index}] must be an object")
        unknown = sorted(str(key) for key in item if key not in allowed)
        if unknown:
            raise ValueError(f"{name}[{index}] has unknown key(s): " + clip(", ".join(unknown[:5]), 120))
        items.append(dict(item))
    return items


def _text_field(item: Mapping[str, Any], key: str, where: str, *, required: bool = False,
                limit: int = _URL_CHARS) -> Optional[str]:
    value = item.get(key)
    if value is None:
        if required:
            raise ValueError(f"{where} needs a {key!r} string")
        return None
    if not isinstance(value, str):
        raise ValueError(f"{where}: {key!r} must be a string")
    if len(value) > limit:
        raise _too_large(f"{where}: {key!r} is too long (limit {limit} characters)")
    return value


def _header_field(item: Mapping[str, Any], key: str, where: str) -> Any:
    """Headers inside structured input: an object, a list of pairs or a raw block."""
    value = item.get(key)
    if value is None:
        return []
    if isinstance(value, str):
        if len(value) > _HEADER_VALUE_CHARS * 4:
            raise _too_large(f"{where}: {key!r} is too long")
        return value
    if isinstance(value, Mapping):
        if len(value) > _HEADER_PAIRS:
            raise _too_large(f"{where}: {key!r} has too many entries (limit {_HEADER_PAIRS})")
        return {str(header): content for header, content in value.items()}
    if isinstance(value, list):
        if len(value) > _HEADER_PAIRS:
            raise _too_large(f"{where}: {key!r} has too many entries (limit {_HEADER_PAIRS})")
        pairs = []
        for entry in value:
            if not (isinstance(entry, (list, tuple)) and len(entry) == 2):
                raise ValueError(f"{where}: {key!r} must be an object or a list of [name, value] pairs")
            pairs.append((str(entry[0]), str(entry[1])))
        return pairs
    raise ValueError(f"{where}: {key!r} must be an object, a list of pairs or header text")


def _status_field(item: Mapping[str, Any], where: str, *, required: bool = False) -> Optional[int]:
    value = item.get("status")
    if value is None:
        if required:
            raise ValueError(f"{where} needs an integer 'status'")
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 100 <= value <= 599:
        raise ValueError(f"{where}: 'status' must be an integer between 100 and 599")
    return value


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


# --------------------------------------------------------------------------- shared parameters

def _p_url(description: str, *, required: bool = True, name: str = "url") -> Param:
    return Param(name, "string", required=required, max_chars=_URL_CHARS, description=description)


def _p_headers(description: str, *, required: bool = True, name: str = "headers") -> Param:
    return Param(name, "headers", required=required, description=description)


def _p_status(description: str = "HTTP status code of the captured response.", *,
              required: bool = False) -> Param:
    return Param("status", "integer", required=required, description=description)


def _p_body(description: str, *, required: bool = False, name: str = "body") -> Param:
    return Param(name, "text", required=required, max_chars=_BODY_CHARS, description=description)


_P_NOW = Param("now", "number",
               description="Clock for time checks as epoch seconds; the context clock is used when absent.")


# --------------------------------------------------------------------------- pipeline

_EXCHANGE_PARAMS: Tuple[Param, ...] = (
    _p_url("URL of the captured request."),
    Param("method", "string", default="GET", max_chars=16, description="Request method."),
    _p_status(),
    _p_headers("Request headers of the captured exchange.", required=False, name="request_headers"),
    _p_headers("Response headers of the captured exchange.", required=False, name="response_headers"),
    _p_body("Captured response body."),
    Param("content_type", "string", max_chars=256,
          description="Body type when the response carried no Content-Type header."),
    Param("captured_at", "number",
          description="Capture time as epoch seconds; enables clock-relative checks."),
    Param("only", "list", description="Run only these analyzer ids or categories."),
    Param("skip", "list", description="Leave out these analyzer ids or categories."),
    Param("max_signals", "integer", default=200,
          description=f"Most signals to return (1 to {_PIPELINE_MAX_SIGNALS})."),
)


def _filters(params: Mapping[str, Any], name: str) -> Optional[List[str]]:
    names = params.get(name)
    if not names:
        return None
    if len(names) > _PIPELINE_FILTERS:
        raise _too_large(f"{name} has too many entries (limit {_PIPELINE_FILTERS})")
    if any(len(item) > 64 for item in names):
        raise ValueError(f"{name} entries must be analyzer ids or categories")
    return list(names)


def _pipeline_result(params: Mapping[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import pipeline

    exchange = pipeline.Exchange(
        url=_http_url(params.get("url")),
        method=params.get("method") or "GET",
        status=_status(params),
        request_headers=_pairs(params.get("request_headers"), "request_headers"),
        response_headers=_pairs(params.get("response_headers"), "response_headers"),
        body=params.get("body") or "",
        content_type=params.get("content_type") or "",
        captured_at=_clock(params, ctx, "captured_at"),
    )
    return pipeline.analyze_exchange(
        exchange,
        only=_filters(params, "only"),
        skip=_filters(params, "skip"),
        max_signals=_int_range(params, "max_signals", 1, _PIPELINE_MAX_SIGNALS),
    )


def _run_pipeline(params: Dict[str, Any], ctx: OpContext) -> Any:
    return _pipeline_result(params, ctx).to_dict()


def _run_pipeline_summary(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import pipeline

    max_lines = _int_range(params, "max_lines", 1, 50)
    inner = {key: value for key, value in params.items() if key != "max_lines"}
    return pipeline.quick_summary(_pipeline_result(inner, ctx), max_lines=max_lines)


def _run_pipeline_classify_body(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import pipeline

    content_type = params.get("content_type") or ""
    body = params.get("body") or ""
    url = _http_url(params.get("url"), required=False)
    if not (content_type or body or url):
        raise ValueError("give at least one of content_type, body or url")
    return {"kind": pipeline.classify_body(content_type, body, url=url),
            "kinds": list(pipeline.BODY_KINDS)}


def _run_pipeline_analyzers(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import pipeline

    specs = [spec.to_dict() for spec in pipeline.registered()]
    return {"count": len(specs), "analyzers": specs, "unavailable": dict(pipeline.builtin_errors())}


# --------------------------------------------------------------------------- security_headers

def _security_header_signals(params: Mapping[str, Any]) -> List[Any]:
    from raven.analyzers import security_headers

    return security_headers.analyze_security_headers(
        _pairs(params.get("headers")),
        url=_http_url(params.get("url"), required=False),
        is_html=params.get("is_html"),
    )


def _run_security_headers(params: Dict[str, Any], ctx: OpContext) -> Any:
    return _signals(_security_header_signals(params))


def _run_security_headers_grade(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import security_headers

    return security_headers.grade_security_headers(_security_header_signals(params))


_SECURITY_HEADER_CHOICES = ("strict-transport-security", "permissions-policy", "referrer-policy")


def _run_security_headers_parse(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import security_headers

    header, value = params["header"], params["value"]
    if header == "strict-transport-security":
        parsed = security_headers.parse_hsts(value).to_dict()
    elif header == "permissions-policy":
        parsed = security_headers.parse_permissions_policy(value).to_dict()
    else:
        effective, recognised, unrecognised = security_headers.effective_referrer_policy(value)
        parsed = {"effective": effective, "recognised": list(recognised)[:20],
                  "unrecognised": [clip(token, 80) for token in list(unrecognised)[:20]]}
    return {"header": header, "parsed": parsed}


# --------------------------------------------------------------------------- csp

def _run_csp(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import csp

    policy, headers = params.get("policy"), params.get("headers")
    if (policy is None) == (headers is None):
        raise ValueError("give exactly one of policy or headers")
    report_only, meta = bool(params.get("report_only")), bool(params.get("meta"))
    if headers is not None:
        if report_only or meta:
            raise ValueError("report_only and meta describe a bare policy, not response headers")
        return _signals(csp.analyze_csp(_pairs(headers)))
    return _signals(csp.analyze_csp(policy, report_only=report_only, meta=meta))


def _run_csp_parse(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import csp

    policy = params["policy"]
    report_only, meta = bool(params.get("report_only")), bool(params.get("meta"))
    if meta:
        policies = [csp.parse_csp(policy, report_only=report_only, meta=True)]
    else:
        policies = csp.parse_csp_header_list(policy, report_only=report_only)
    return {"count": len(policies), "policies": [item.to_dict() for item in policies]}


# --------------------------------------------------------------------------- cookies

def _run_cookies(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import cookies

    listed, headers = params.get("set_cookie"), params.get("headers")
    if listed is None and headers is None:
        raise ValueError("give set_cookie values or response headers")
    values = list(listed or []) + _header_values(_pairs(headers), "set-cookie")
    return _signals(cookies.analyze_cookies(
        values, url=_http_url(params.get("url"), required=False), now=_clock(params, ctx)))


def _run_cookies_parse(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import cookies

    return cookies.parse_set_cookie(params["value"]).to_dict()


def _run_cookies_parse_request(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import cookies

    pairs = cookies.parse_cookie_header(params["value"])
    listed = [{"name": clip(name, 200), "value": redact(value), "value_length": len(value),
               "class": cookies.classify_cookie_name(name)}
              for name, value in pairs[:_COOKIE_PAIRS_LISTED]]
    return {"count": len(pairs), "listed": len(listed), "cookies": listed}


# --------------------------------------------------------------------------- cors

_CORS_KEYS = ("url", "request_origin", "response_headers", "method", "status",
              "request_had_credentials")


def _cors_observation(item: Mapping[str, Any], where: str) -> Any:
    from raven.analyzers import cors

    credentials = item.get("request_had_credentials")
    if credentials is not None and not isinstance(credentials, bool):
        raise ValueError(f"{where}: 'request_had_credentials' must be true or false")
    return cors.CorsObservation(
        url=_http_url(_text_field(item, "url", where, required=True), f"{where} url"),
        request_origin=_text_field(item, "request_origin", where),
        response_headers=_header_field(item, "response_headers", where),
        method=_text_field(item, "method", where, limit=16) or "GET",
        status=_status_field(item, where),
        request_had_credentials=bool(credentials),
    )


def _run_cors(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import cors

    single = ("url", "request_origin", "response_headers", "status")
    if params.get("observations") is not None:
        if any(params.get(name) is not None for name in single):
            raise ValueError("give either observations or one exchange (url, response_headers), not both")
        items = _objects(params["observations"], "observations", _CORS_OBSERVATIONS, _CORS_KEYS)
        observations = [_cors_observation(item, f"observations[{index}]")
                        for index, item in enumerate(items)]
    else:
        if params.get("url") is None or params.get("response_headers") is None:
            raise ValueError("give url and response_headers, or observations")
        observations = [cors.CorsObservation(
            url=_http_url(params.get("url")),
            request_origin=params.get("request_origin"),
            response_headers=_pairs(params.get("response_headers"), "response_headers"),
            method=params.get("method") or "GET",
            status=_status(params),
            request_had_credentials=bool(params.get("request_had_credentials")),
        )]
    return _signals(cors.analyze_cors(observations))


def _run_cors_plan_probes(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import cors

    return cors.plan_cors_probes(_http_url(params.get("url")))


# --------------------------------------------------------------------------- cache_analysis

def _run_cache_analysis(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import cache_analysis

    request_headers = params.get("request_headers")
    # The analyzer copies the URL into each signal's location as given and only
    # reads its path, so userinfo and the query string are dropped here.
    return _signals(cache_analysis.analyze_caching(
        _bare_url(_http_url(params.get("url"))),
        _status(params),
        _pairs(params.get("headers")),
        request_headers=None if request_headers is None else _pairs(request_headers, "request_headers"),
        body_looks_personal=params.get("body_looks_personal"),
        set_cookie=bool(params.get("set_cookie")),
    ))


def _run_cache_analysis_state(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import cache_analysis

    pairs = _pairs(params.get("headers"))
    status = _status(params)
    out: Dict[str, Any] = {
        "cache_state": cache_analysis.cache_state(pairs).to_dict(),
        "cache_control": cache_analysis.parse_cache_control(
            ", ".join(_header_values(pairs, "cache-control"))),
        "shared_cache_may_store": None,
        "reasons": [],
    }
    if status is None:
        out["reasons"] = ["status not given, so storability was not judged"]
    else:
        storable, reasons = cache_analysis.is_cacheable_by_shared_cache(
            status, pairs, params.get("method") or "GET")
        out["shared_cache_may_store"] = bool(storable)
        out["reasons"] = list(reasons)
    return out


def _run_cache_analysis_path_variants(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import cache_analysis

    variants = list(cache_analysis.deception_path_variants(_http_url(params.get("url"))))
    return {"count": len(variants), "variants": variants, "sent": False}


# --------------------------------------------------------------------------- redirects

_HOP_KEYS = ("url", "status", "headers", "body")


def _run_redirects(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import redirects

    return _signals(redirects.analyze_redirect(
        _http_url(params.get("url")),
        _status(params),
        _pairs(params.get("headers")),
        params.get("body") or "",
        request_body_params=params.get("request_body") or None,
    ))


def _run_redirects_chain(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import redirects

    hops = []
    for index, item in enumerate(_objects(params["hops"], "hops", _CHAIN_HOPS, _HOP_KEYS)):
        where = f"hops[{index}]"
        hops.append(redirects.Hop(
            url=_http_url(_text_field(item, "url", where, required=True), f"{where} url"),
            status=_status_field(item, where, required=True),
            headers=_header_field(item, "headers", where),
            body=_text_field(item, "body", where, limit=_BODY_CHARS) or "",
        ))
    return redirects.analyze_chain(hops).to_dict()


def _run_redirects_param_candidates(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import redirects

    urls = params["urls"]
    if not urls:
        raise ValueError("urls must not be empty")
    if len(urls) > _CANDIDATE_URLS:
        raise _too_large(f"urls has too many items (limit {_CANDIDATE_URLS})")
    candidates = redirects.redirect_param_candidates(list(urls))
    return {"count": len(candidates), "candidates": candidates}


def _run_redirects_parse_location(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import redirects

    return redirects.parse_location(_http_url(params.get("url")), params["location"]).to_dict()


# --------------------------------------------------------------------------- error_leak

def _error_signals(params: Mapping[str, Any]) -> List[Any]:
    from raven.analyzers import error_leak

    return error_leak.scan_errors(
        params["body"],
        status=_status(params),
        content_type=params.get("content_type") or "",
        url=_label(params.get("url")),
    )


def _run_error_leak(params: Dict[str, Any], ctx: OpContext) -> Any:
    return _signals(_error_signals(params))


def _run_error_leak_summary(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import error_leak

    return error_leak.summarize_errors(_error_signals(params))


# --------------------------------------------------------------------------- secrets

def _run_secrets(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import secrets

    return _signals(secrets.scan_secrets(params["text"], source=_label(params.get("source"))))


# --------------------------------------------------------------------------- pii_scan

_PII_PARAMS: Tuple[Param, ...] = (
    Param("text", "text", required=True, max_chars=_BODY_CHARS,
          description="Captured response body to scan."),
    Param("source", "string", max_chars=_URL_CHARS,
          description="Label for the report, usually the URL; a query string is dropped."),
    Param("salt", "string", max_chars=256,
          description="Fingerprint key to correlate one run; a random per-call salt is used when absent."),
    Param("max_matches_per_type", "integer", default=200,
          description=f"Detailed matches kept per type (0 to {_PII_MAX_MATCHES})."),
)


def _pii_report(params: Mapping[str, Any]) -> Any:
    from raven.analyzers import pii_scan

    return pii_scan.scan_pii(
        params["text"],
        source=_label(params.get("source")),
        salt=params.get("salt"),
        max_matches_per_type=_int_range(params, "max_matches_per_type", 0, _PII_MAX_MATCHES),
    )


def _run_pii_scan(params: Dict[str, Any], ctx: OpContext) -> Any:
    return _pii_report(params).to_dict()


def _run_pii_scan_signals(params: Dict[str, Any], ctx: OpContext) -> Any:
    return _signals(_pii_report(params).to_signals())


def _run_pii_scan_impact(params: Dict[str, Any], ctx: OpContext) -> Any:
    return _pii_report(params).impact_statement()


# --------------------------------------------------------------------------- jwt_inspect

_JWT_TOKEN_CHARS = 128 * 1024

_P_TOKEN = Param("token", "string", required=True, max_chars=_JWT_TOKEN_CHARS,
                 description="Compact JWT from your own authorised test account.")


def _decoded_jwt(token: str) -> Any:
    from raven.analyzers import jwt_inspect

    try:
        return jwt_inspect.decode_jwt(token)
    except jwt_inspect.JweError:
        raise ValueError("token is an encrypted JWE; its payload cannot be read offline") from None
    except jwt_inspect.JwtError as exc:
        raise ValueError(f"not a compact JWT: {clip(exc, 120)}") from None


def _run_jwt_inspect(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import jwt_inspect

    try:
        return _signals(jwt_inspect.analyze_jwt(params["token"], now=_clock(params, ctx)))
    except jwt_inspect.JwtError as exc:
        raise ValueError(f"not a compact JWT: {clip(exc, 120)}") from None


def _run_jwt_inspect_decode(params: Dict[str, Any], ctx: OpContext) -> Any:
    return _decoded_jwt(params["token"]).to_dict()


def _run_jwt_inspect_find(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import jwt_inspect

    found = jwt_inspect.find_jwts(params["text"])
    listed = []
    for token in found[:_JWT_LISTED]:
        entry: Dict[str, Any] = {"token": redact(token), "length": len(token),
                                 "alg": None, "typ": None, "claims": []}
        try:
            decoded = jwt_inspect.decode_jwt(token)
        except jwt_inspect.JweError:
            entry["note"] = "encrypted (JWE)"
        except jwt_inspect.JwtError as exc:
            entry["note"] = clip(exc, 120)
        else:
            entry["alg"] = None if decoded.alg is None else clip(decoded.alg, 40)
            entry["typ"] = None if decoded.typ is None else clip(decoded.typ, 40)
            entry["claims"] = sorted(clip(key, 64) for key in decoded.payload)[:50]
        listed.append(entry)
    return {"count": len(found), "listed": len(listed), "tokens": listed}


def _run_jwt_inspect_check_secret(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import jwt_inspect

    candidates = list(params["candidates"])
    if not candidates:
        raise ValueError("candidates must not be empty")
    if len(candidates) > _HMAC_CANDIDATES:
        raise _too_large(f"candidates has too many items (limit {_HMAC_CANDIDATES})")
    decoded = _decoded_jwt(params["token"])
    try:
        secret = jwt_inspect.check_hmac_secret(params["token"], candidates)
    except jwt_inspect.JwtError as exc:
        raise ValueError(f"not a compact JWT: {clip(exc, 120)}") from None
    out: Dict[str, Any] = {
        "algorithm": None if decoded.alg is None else clip(decoded.alg, 40),
        "hmac_algorithm": str(decoded.alg).upper() in ("HS256", "HS384", "HS512"),
        "candidates_checked": len(candidates),
        "matched": secret is not None,
        "secret": None, "candidate_index": None, "source": None,
    }
    if secret is not None:
        out["secret"] = redact(secret)
        if secret in candidates:
            out["candidate_index"] = candidates.index(secret) + 1
            out["source"] = "candidates"
        else:
            out["source"] = "built-in placeholder list"
    return out


# --------------------------------------------------------------------------- oauth_oidc

_OAUTH_URL_CHARS = 65_536


def _run_oauth_authorization_request(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import oauth_oidc

    return _signals(oauth_oidc.analyze_authorization_request(
        params["url"],
        known_redirects=params.get("known_redirects") or None,
        public_client=params.get("public_client"),
    ))


def _run_oauth_callback(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import oauth_oidc

    return _signals(oauth_oidc.analyze_callback(
        params["url"],
        sent_state=params.get("sent_state"),
        expected_issuer=params.get("expected_issuer"),
        sent_nonce=params.get("sent_nonce"),
    ))


def _run_oauth_token_response(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import oauth_oidc

    response = params["response"]
    if not isinstance(response, (Mapping, str)):
        raise ValueError("response must be a JSON object")
    headers = params.get("headers")
    return _signals(oauth_oidc.analyze_token_response(
        response,
        headers=None if headers is None else _pairs(headers),
        public_client=params.get("public_client"),
        sent_nonce=params.get("sent_nonce"),
        expected_issuer=params.get("expected_issuer"),
    ))


def _run_oauth_discovery(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import oauth_oidc

    metadata = params["metadata"]
    if not isinstance(metadata, (Mapping, str)):
        raise ValueError("metadata must be a JSON object")
    return _signals(oauth_oidc.analyze_discovery(
        metadata, source_url=_http_url(params.get("source_url"), "source_url", required=False) or None))


# --------------------------------------------------------------------------- saml_inspect

_SAML_BINDINGS = ("auto", "redirect", "post", "xml")

_SAML_PARAMS: Tuple[Param, ...] = (
    Param("message", "text", required=True, max_chars=_BODY_CHARS,
          description="SAMLRequest or SAMLResponse value (base64, DEFLATE+base64 or plain XML)."),
    Param("binding", "enum", choices=_SAML_BINDINGS, default="auto",
          description="How the value is encoded; auto detects it."),
)


def _saml_message(params: Mapping[str, Any]) -> Any:
    from raven.analyzers import saml_inspect

    decoded = saml_inspect.decode_saml(params["message"], binding=params.get("binding") or "auto")
    return saml_inspect.parse_saml(decoded)


def _run_saml_inspect(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import saml_inspect

    return _signals(saml_inspect.analyze_saml(
        _saml_message(params),
        now=_clock(params, ctx),
        expected_audience=params.get("expected_audience") or None,
        expected_destination=params.get("expected_destination") or None,
    ))


def _run_saml_inspect_parse(params: Dict[str, Any], ctx: OpContext) -> Any:
    return _saml_message(params).to_dict()


def _run_saml_inspect_extract(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import saml_inspect

    found = saml_inspect.extract_from_request(params["request"])
    return {"count": len(found), "messages": [item.to_dict() for item in found]}


# --------------------------------------------------------------------------- x509_inspect

_PEM_CHARS = 1_000_000

_P_PEM = Param("pem", "text", required=True, max_chars=_PEM_CHARS,
               description="Certificate(s) as PEM text or unarmoured base64 DER.")


def _certificates(params: Mapping[str, Any]) -> List[Any]:
    from raven.analyzers import x509_inspect

    certificates = x509_inspect.parse_certificates(params["pem"])
    if not certificates:
        raise ValueError("no certificate found in the input")
    return certificates


def _run_x509_inspect(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import x509_inspect

    certificate = x509_inspect.parse_certificate(params["pem"])
    return _signals(x509_inspect.analyze_certificate(
        certificate, hostname=params.get("hostname") or None, now=_clock(params, ctx)))


def _run_x509_inspect_parse(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import x509_inspect

    certificates = _certificates(params)
    scan = x509_inspect.scan_pem(params["pem"])
    return {
        "count": len(certificates),
        "listed": min(len(certificates), _CERTS_LISTED),
        "certificates": [item.to_dict() for item in certificates[:_CERTS_LISTED]],
        "private_key_blocks": scan.private_key_blocks,
        "malformed_blocks": scan.malformed_blocks,
        "signature_verified": False,
    }


def _run_x509_inspect_hostnames(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import x509_inspect

    return x509_inspect.hostnames_from_certificates(
        _certificates(params), scope=getattr(ctx, "scope", None))


def _run_x509_inspect_chain(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import x509_inspect

    chain = x509_inspect.describe_chain(_certificates(params))
    return {"count": len(chain), "chain": chain, "signature_verified": False}


# --------------------------------------------------------------------------- rate_limit

_RATE_KEYS = ("ts", "url", "method", "status", "headers")

_P_OBSERVATIONS = Param(
    "observations", "json", required=True,
    description="Captured series: array of {ts, url, method, status, headers} objects.")


def _rate_observations(params: Mapping[str, Any]) -> List[Dict[str, Any]]:
    items = _objects(params["observations"], "observations", _RATE_OBSERVATIONS, _RATE_KEYS)
    for index, item in enumerate(items):
        where = f"observations[{index}]"
        _text_field(item, "url", where)
        item["headers"] = _header_field(item, "headers", where)
    return items


def _rate_tracker(params: Mapping[str, Any]) -> Any:
    from raven.analyzers import rate_limit

    tracker = rate_limit.RateTracker()
    tracker.extend(_rate_observations(params))
    return tracker


def _run_rate_limit_parse_headers(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import rate_limit

    return rate_limit.parse_rate_headers(_pairs(params.get("headers")), now=_clock(params, ctx)).to_dict()


def _run_rate_limit(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import rate_limit

    return _signals(rate_limit.analyze_rate_limiting(
        _rate_observations(params),
        min_auth_responses=_int_range(params, "min_auth_responses", 1, 10_000),
    ))


def _run_rate_limit_report(params: Dict[str, Any], ctx: OpContext) -> Any:
    return _rate_tracker(params).to_dict()


def _run_rate_limit_pacing_plan(params: Dict[str, Any], ctx: OpContext) -> Any:
    from raven.analyzers import rate_limit

    for name in ("program_max_rps", "current_rps"):
        value = params.get(name)
        if value is not None and not 0.0 <= value <= 1_000_000.0:
            raise ValueError(f"{name} must be a non-negative request rate")
    return rate_limit.pacing_plan(
        _rate_tracker(params),
        program_max_rps=params.get("program_max_rps"),
        current_rps=params.get("current_rps"),
        now=_clock(params, ctx),
    )


# --------------------------------------------------------------------------- examples

_EXAMPLE_SESSION = "f3a9c1e07b2d4c68a5e1"          # a made-up session id, not a credential format

_EXAMPLE_HTML_HEADERS = {
    "Content-Type": "text/html; charset=utf-8",
    "Strict-Transport-Security": "max-age=300",
    "X-Frame-Options": "ALLOWALL",
    "Server": "nginx/1.18.0",
}

_EXAMPLE_ERROR_BODY = (
    "<h1>Server Error (500)</h1><pre>Traceback (most recent call last):\n"
    '  File "/srv/app/views.py", line 12, in profile\n'
    "    cursor.execute(query)\n"
    'psycopg2.errors.SyntaxError: syntax error at or near "\'"\n'
    "</pre>"
)

_EXAMPLE_SAML = (
    '<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"'
    ' xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0"'
    ' IssueInstant="2026-01-01T00:00:00Z" Destination="https://sp.example.com/acs">'
    "<saml:Issuer>https://idp.example.com</saml:Issuer>"
    '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
    '<saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">'
    "<saml:Issuer>https://idp.example.com</saml:Issuer>"
    "<saml:Subject>"
    '<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">'
    "tester@example.com</saml:NameID>"
    '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
    '<saml:SubjectConfirmationData Recipient="https://sp.example.com/acs"'
    ' NotOnOrAfter="2026-01-01T00:05:00Z"/></saml:SubjectConfirmation></saml:Subject>'
    '<saml:Conditions NotBefore="2026-01-01T00:00:00Z" NotOnOrAfter="2026-01-01T00:05:00Z">'
    "<saml:AudienceRestriction><saml:Audience>https://sp.example.com</saml:Audience>"
    "</saml:AudienceRestriction></saml:Conditions>"
    "</saml:Assertion></samlp:Response>"
)

# A throwaway certificate for www.example.com made for this example. Its key was
# never stored; the block holds public data only.
_EXAMPLE_CERTIFICATE = "\n".join((
    "-----BEGIN CERTIFICATE-----",
    "MIIBpDCCAVagAwIBAgICEAEwBQYDK2VwMDExFTATBgNVBAoMDEV4YW1wbGUgVGVz",
    "dDEYMBYGA1UEAwwPRXhhbXBsZSBUZXN0IENBMB4XDTI2MDEwMTAwMDAwMFoXDTI3",
    "MDEwMTAwMDAwMFowMTEVMBMGA1UECgwMRXhhbXBsZSBUZXN0MRgwFgYDVQQDDA93",
    "d3cuZXhhbXBsZS5jb20wKjAFBgMrZXADIQDZhz9EdXE0lKAsCLoYgK1N9if/QvK7",
    "v7ixZ9pCZziTmqOBkTCBjjBIBgNVHREEQTA/gg93d3cuZXhhbXBsZS5jb22CESou",
    "YXBpLmV4YW1wbGUuY29tghNzdGFnaW5nLmV4YW1wbGUub3JnhwTAAAIKMAwGA1Ud",
    "EwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwEwHwYDVR0jBBgwFoAUwfbG1DcU",
    "ZS80grTQ0RLGh+RiooswBQYDK2VwA0EA/y5LKcpXL2qSnViDCOnuBBqsDHotYxaz",
    "HEUpHGf0fYdIH6NETmUHWBZB8DR98ZTuqDDBVgvg1Vk5L72pdN8RAA==",
    "-----END CERTIFICATE-----",
    "",
))

_EXAMPLE_HMAC_SECRET = "example-signing-secret"


def _example_jwt() -> str:
    """A demonstration token assembled at run time; it is valid nowhere."""
    compact = {"separators": (",", ":")}
    header = _b64url(json.dumps({"alg": "HS256", "typ": "JWT"}, **compact).encode("ascii"))
    payload = _b64url(json.dumps(
        {"sub": "user-1001", "role": "admin", "iss": "https://idp.example.com", "exp": 1700000000},
        **compact).encode("ascii"))
    signature = hmac.new(_EXAMPLE_HMAC_SECRET.encode("ascii"),
                         f"{header}.{payload}".encode("ascii"), hashlib.sha256).digest()
    return ".".join((header, payload, _b64url(signature)))


def _example_rate_series() -> List[Dict[str, Any]]:
    series = []
    for index in range(6):
        throttled = index >= 4
        headers = {"X-RateLimit-Limit": "4", "X-RateLimit-Remaining": str(max(0, 3 - index)),
                   "X-RateLimit-Reset": "60"}
        if throttled:
            headers["Retry-After"] = "30"
        series.append({"ts": 1700000000 + index, "url": "https://api.example.com/v1/login",
                       "method": "POST", "status": 429 if throttled else 200, "headers": headers})
    return series


def _example_pii_body() -> str:
    people = [{"id": index, "phone": "+1 415 555 01%02d" % index} for index in range(1, 7)]
    return json.dumps({"users": people}, separators=(",", ":"))


# --------------------------------------------------------------------------- catalogue

def _op(name: str, title: str, summary: str, run: _Run, params: Tuple[Param, ...], *,
        returns: str, tags: Tuple[str, ...], example: Mapping[str, Any]) -> Operation:
    return Operation(id=f"{_GROUP}.{name}", title=title, summary=summary, run=run, params=params,
                     returns=returns, tags=tags, example=example)


def operations() -> List[Operation]:
    """The operations this module adds to the toolkit registry."""
    jwt_token = _example_jwt()
    rate_series = _example_rate_series()
    pii_body = _example_pii_body()
    secret_text = 'const config = { awsKeyId: "%s", region: "eu-west-1" };' % (
        "AK" + "IA" + "Z7Q2M4X8K1P5W9R3")
    exchange_example = {
        "url": "https://app.example.com/account",
        "status": 500,
        "request_headers": {"Origin": "https://partner.example.net"},
        "response_headers": {
            "Content-Type": "text/html; charset=utf-8",
            "Set-Cookie": f"sessionid={_EXAMPLE_SESSION}; Path=/",
            "Access-Control-Allow-Origin": "https://partner.example.net",
            "Access-Control-Allow-Credentials": "true",
        },
        "body": _EXAMPLE_ERROR_BODY,
    }
    authz_url = ("https://idp.example.com/authorize?response_type=token&client_id=web-app"
                 "&redirect_uri=http%3A%2F%2Fapp.example.com%2Fcb&scope=openid%20profile&state=abc")

    ops: List[Operation] = [
        # ---- pipeline
        _op("pipeline", "Analyze one exchange",
            "Runs every applicable passive analyzer over one captured request/response pair, "
            "offline, and returns sorted review signals with per-analyzer statistics.",
            _run_pipeline, _EXCHANGE_PARAMS, returns="json",
            tags=("pipeline", "http", "passive", "triage"), example=exchange_example),
        _op("pipeline_summary", "Summarize one exchange",
            "Runs the passive pipeline over one captured exchange, offline, and returns a short "
            "text summary of the review signals.",
            _run_pipeline_summary,
            _EXCHANGE_PARAMS + (Param("max_lines", "integer", default=5,
                                      description="Signals listed in the text (1 to 50)."),),
            returns="text", tags=("pipeline", "http", "summary"), example=exchange_example),
        _op("pipeline_classify_body", "Classify a body",
            "Names the kind of a captured response body (html, javascript, json, xml, text or "
            "binary) from its Content-Type, content and URL, offline.",
            _run_pipeline_classify_body,
            (Param("content_type", "string", max_chars=256, description="Declared Content-Type."),
             _p_body("Captured response body."),
             _p_url("URL the body came from, for the file extension.", required=False)),
            returns="json", tags=("pipeline", "content-type", "body"),
            example={"content_type": "text/plain", "body": '{"user": {"id": 7}}'}),
        _op("pipeline_analyzers", "List pipeline analyzers",
            "Lists the analyzers the single-exchange pipeline can run and any that failed to "
            "import; reads the registry only, offline.",
            _run_pipeline_analyzers, (), returns="json",
            tags=("pipeline", "inventory"), example={}),

        # ---- security_headers
        _op("security_headers", "Security headers",
            "Reviews the browser hardening headers of one captured response, offline, and "
            "returns review signals.",
            _run_security_headers,
            (_p_headers("Response headers."),
             _p_url("Response URL; tells HTTPS from HTTP for the HSTS checks.", required=False),
             Param("is_html", "boolean",
                   description="Whether the response is an HTML document; inferred when absent.")),
            returns="signals", tags=("headers", "hsts", "hardening"),
            example={"url": "https://www.example.com/", "headers": _EXAMPLE_HTML_HEADERS}),
        _op("security_headers_grade", "Security headers grade",
            "Turns the security-header review of one captured response into a letter grade with "
            "reasons, offline; a configuration summary, not an assessment.",
            _run_security_headers_grade,
            (_p_headers("Response headers."),
             _p_url("Response URL; tells HTTPS from HTTP for the HSTS checks.", required=False),
             Param("is_html", "boolean",
                   description="Whether the response is an HTML document; inferred when absent.")),
            returns="json", tags=("headers", "grade", "hardening"),
            example={"url": "https://www.example.com/", "headers": _EXAMPLE_HTML_HEADERS}),
        _op("security_headers_parse", "Parse a security header",
            "Parses one Strict-Transport-Security, Permissions-Policy or Referrer-Policy value "
            "into its structured form, offline.",
            _run_security_headers_parse,
            (Param("header", "enum", required=True, choices=_SECURITY_HEADER_CHOICES,
                   description="Which header the value belongs to."),
             Param("value", "string", required=True, max_chars=16_384, description="Header value.")),
            returns="json", tags=("headers", "hsts", "parse"),
            example={"header": "strict-transport-security",
                     "value": "max-age=31536000; includeSubDomains; preload"}),

        # ---- csp
        _op("csp", "Content-Security-Policy",
            "Evaluates a captured Content-Security-Policy value or the CSP headers of a response, "
            "offline, and returns review signals.",
            _run_csp,
            (Param("policy", "text", max_chars=65_536, description="One policy value."),
             _p_headers("Response headers, instead of a bare policy.", required=False),
             Param("report_only", "boolean", default=False,
                   description="The policy came from the Report-Only header."),
             Param("meta", "boolean", default=False,
                   description="The policy came from a meta element.")),
            returns="signals", tags=("csp", "headers", "xss"),
            example={"policy": "default-src 'self'; script-src 'self' 'unsafe-inline' "
                               "https://cdn.example.com; object-src 'none'"}),
        _op("csp_parse", "Parse a CSP",
            "Parses a Content-Security-Policy value into directives and their fallbacks, offline, "
            "with nonces and URL secrets redacted.",
            _run_csp_parse,
            (Param("policy", "text", required=True, max_chars=65_536,
                   description="Header value; may hold several comma-separated policies."),
             Param("report_only", "boolean", default=False,
                   description="The policy came from the Report-Only header."),
             Param("meta", "boolean", default=False,
                   description="The policy came from a meta element (parsed as one policy).")),
            returns="json", tags=("csp", "headers", "parse"),
            example={"policy": "default-src 'self'; img-src https: data:, frame-ancestors 'none'"}),

        # ---- cookies
        _op("cookies", "Set-Cookie review",
            "Reviews the Set-Cookie values of one captured response, offline, and returns review "
            "signals with cookie values redacted.",
            _run_cookies,
            (Param("set_cookie", "list", description="Set-Cookie header values, one per item."),
             _p_headers("Response headers, instead of bare Set-Cookie values.", required=False),
             _p_url("Response URL; enables the HTTPS and Domain checks.", required=False),
             _P_NOW),
            returns="signals", tags=("cookies", "session", "headers"),
            example={"url": "https://app.example.com/login",
                     "set_cookie": [f"sessionid={_EXAMPLE_SESSION}; Path=/; Domain=.example.com"]}),
        _op("cookies_parse", "Parse Set-Cookie",
            "Parses one Set-Cookie header value with browser rules, offline; the cookie value is "
            "redacted.",
            _run_cookies_parse,
            (Param("value", "string", required=True, max_chars=16_400,
                   description="One Set-Cookie header value."),),
            returns="json", tags=("cookies", "parse"),
            example={"value": f"sessionid={_EXAMPLE_SESSION}; Path=/; Secure; HttpOnly; "
                              "SameSite=Lax; Max-Age=3600"}),
        _op("cookies_parse_request", "Parse a Cookie header",
            "Splits a request Cookie header into names with a naming-convention class, offline; "
            "every value is redacted.",
            _run_cookies_parse_request,
            (Param("value", "text", required=True, max_chars=262_144,
                   description="Request Cookie header value."),),
            returns="json", tags=("cookies", "parse", "request"),
            example={"value": f"sessionid={_EXAMPLE_SESSION}; csrftoken=1b2c3d4e5f60; theme=dark"}),

        # ---- cors
        _op("cors", "CORS policy",
            "Reviews captured CORS behaviour (the Origin a request carried and the response "
            "headers that came back), offline, and returns review signals.",
            _run_cors,
            (_p_url("URL of the captured request.", required=False),
             Param("request_origin", "string", max_chars=2_048,
                   description="Origin header the request carried, if any."),
             _p_headers("Response headers.", required=False, name="response_headers"),
             Param("method", "string", default="GET", max_chars=16, description="Request method."),
             _p_status(),
             Param("request_had_credentials", "boolean", default=False,
                   description="The captured request carried cookies or HTTP authentication."),
             Param("observations", "json",
                   description="Several exchanges instead of one: array of objects with the "
                               "same keys as the parameters above.")),
            returns="signals", tags=("cors", "headers", "origin"),
            example={"url": "https://api.example.com/v1/me",
                     "request_origin": "https://partner.example.net",
                     "response_headers": {"Access-Control-Allow-Origin": "https://partner.example.net",
                                          "Access-Control-Allow-Credentials": "true"},
                     "request_had_credentials": True}),
        _op("cors_plan_probes", "CORS manual check list",
            "Describes Origin values worth trying by hand against a URL of your authorised target; "
            "offline text only, nothing is sent.",
            _run_cors_plan_probes,
            (_p_url("URL of the endpoint under review."),),
            returns="json", tags=("cors", "manual", "checklist"),
            example={"url": "https://api.example.com/v1/me"}),

        # ---- cache_analysis
        _op("cache_analysis", "Caching review",
            "Reviews how one captured response describes its cacheability and whether a shared "
            "cache served it, offline, and returns review signals.",
            _run_cache_analysis,
            (_p_url("URL of the captured request; userinfo and the query string are dropped."),
             _p_status(required=True),
             _p_headers("Response headers."),
             _p_headers("Request headers; enables the Authorization rule and reflection checks.",
                        required=False, name="request_headers"),
             Param("body_looks_personal", "boolean",
                   description="Your hint that the body is user-specific."),
             Param("set_cookie", "boolean", default=False,
                   description="Your hint that the response set a cookie.")),
            returns="signals", tags=("cache", "headers", "cdn"),
            example={"url": "https://app.example.com/account/profile", "status": 200,
                     "headers": {"Cache-Control": "public, max-age=600", "Age": "30", "X-Cache": "HIT"},
                     "body_looks_personal": True}),
        _op("cache_analysis_state", "Cache state",
            "Reads Cache-Control and the cache markers of one captured response, offline: whether "
            "a shared cache appears to have served it and whether it may store it.",
            _run_cache_analysis_state,
            (_p_headers("Response headers."),
             _p_status("HTTP status code; needed to judge storability."),
             Param("method", "string", default="GET", max_chars=16, description="Request method.")),
            returns="json", tags=("cache", "headers", "parse"),
            example={"status": 200,
                     "headers": {"Cache-Control": "public, max-age=600", "Age": "30", "X-Cache": "HIT"}}),
        _op("cache_analysis_path_variants", "Cache path check list",
            "Describes path variants of a captured URL for a manual web-cache-deception check on "
            "your authorised target; offline text only, nothing is sent.",
            _run_cache_analysis_path_variants,
            (_p_url("Captured URL of a user-specific page."),),
            returns="json", tags=("cache", "manual", "checklist"),
            example={"url": "https://app.example.com/account/profile"}),

        # ---- redirects
        _op("redirects", "Redirect review",
            "Reviews one captured response for redirect behaviour worth a manual look (Location, "
            "Refresh, reflected parameters), offline, and returns review signals.",
            _run_redirects,
            (_p_url("URL of the captured request."),
             _p_status(required=True),
             _p_headers("Response headers."),
             _p_body("Captured response body excerpt."),
             Param("request_body", "text", max_chars=65_536,
                   description="Form-encoded request body, to compare its parameters with the target.")),
            returns="signals", tags=("redirects", "location", "headers"),
            example={"url": "https://app.example.com/login?next=https://partner.example.net/welcome",
                     "status": 302,
                     "headers": {"Location": "https://partner.example.net/welcome"}}),
        _op("redirects_chain", "Redirect chain",
            "Summarizes an ordered chain of captured responses (loops, downgrades, HSTS, where a "
            "third party enters), offline.",
            _run_redirects_chain,
            (Param("hops", "json", required=True,
                   description="Ordered array of {url, status, headers, body} objects."),),
            returns="json", tags=("redirects", "chain", "hsts"),
            example={"hops": [
                {"url": "http://example.com/", "status": 301,
                 "headers": {"Location": "https://example.com/"}},
                {"url": "https://example.com/", "status": 302,
                 "headers": {"Location": "https://www.example.com/home"}},
                {"url": "https://www.example.com/home", "status": 200, "headers": {}}]}),
        _op("redirects_param_candidates", "Redirect parameters",
            "Ranks parameters in already-seen URLs that look like redirect targets, offline, for "
            "manual review; no test values are built.",
            _run_redirects_param_candidates,
            (Param("urls", "list", required=True, description="URLs already seen, one per item."),),
            returns="json", tags=("redirects", "parameters", "triage"),
            example={"urls": ["https://app.example.com/login?next=/home&id=4",
                              "https://app.example.com/out?url=https%3A%2F%2Fwww.example.org%2F"]}),
        _op("redirects_parse_location", "Resolve a Location",
            "Resolves a Location value against the request URL the way a browser reads it, "
            "offline, with credential-like values redacted.",
            _run_redirects_parse_location,
            (_p_url("URL of the captured request."),
             Param("location", "string", required=True, max_chars=_URL_CHARS,
                   description="Location header value (or another redirect target).")),
            returns="json", tags=("redirects", "location", "parse"),
            example={"url": "https://app.example.com/a/b",
                     "location": "//other.example.net\\@app.example.com/x"}),

        # ---- error_leak
        _op("error_leak", "Error text",
            "Scans a captured response body for stack traces, database errors, debug pages and "
            "internal paths, offline, and returns redacted review signals.",
            _run_error_leak,
            (_p_body("Captured response body.", required=True),
             _p_status("HTTP status code; only nudges confidence."),
             Param("content_type", "string", max_chars=256,
                   description="Content-Type; static assets get lower confidence."),
             _p_url("URL the body came from; a query string is dropped.", required=False)),
            returns="signals", tags=("errors", "stack-trace", "disclosure"),
            example={"body": _EXAMPLE_ERROR_BODY, "status": 500, "content_type": "text/html"}),
        _op("error_leak_summary", "Error text summary",
            "Scans a captured response body for error text, offline, and rolls the review signals "
            "up into technologies, categories and versions.",
            _run_error_leak_summary,
            (_p_body("Captured response body.", required=True),
             _p_status("HTTP status code; only nudges confidence."),
             Param("content_type", "string", max_chars=256,
                   description="Content-Type; static assets get lower confidence."),
             _p_url("URL the body came from; a query string is dropped.", required=False)),
            returns="json", tags=("errors", "summary", "disclosure"),
            example={"body": _EXAMPLE_ERROR_BODY, "status": 500, "content_type": "text/html"}),

        # ---- secrets
        _op("secrets", "Secret patterns",
            "Scans captured JavaScript or a response body for credential-shaped values, offline; "
            "matches are returned redacted with a short fingerprint and are not validated.",
            _run_secrets,
            (Param("text", "text", required=True, max_chars=_BODY_CHARS,
                   description="Captured JavaScript or response body."),
             Param("source", "string", max_chars=_URL_CHARS,
                   description="Label for the signals, usually the URL; a query string is dropped.")),
            returns="signals", tags=("secrets", "credentials", "javascript"),
            example={"text": secret_text, "source": "https://app.example.com/static/app.js"}),

        # ---- pii_scan
        _op("pii_scan", "Personal data report",
            "Detects kinds and amounts of personal data in a captured response body, offline; "
            "returns counts, locations and masked samples, never a raw value.",
            _run_pii_scan, _PII_PARAMS, returns="json",
            tags=("pii", "privacy", "impact"),
            example={"text": pii_body, "source": "https://api.example.com/v1/users"}),
        _op("pii_scan_signals", "Personal data signals",
            "Detects personal data in a captured response body, offline, and returns one masked "
            "review signal per data type.",
            _run_pii_scan_signals, _PII_PARAMS, returns="signals",
            tags=("pii", "privacy", "signals"),
            example={"text": pii_body, "source": "https://api.example.com/v1/users"}),
        _op("pii_scan_impact", "Personal data impact text",
            "Detects personal data in a captured response body, offline, and returns a masked "
            "impact paragraph for a report draft.",
            _run_pii_scan_impact, _PII_PARAMS, returns="text",
            tags=("pii", "privacy", "report"),
            example={"text": pii_body, "source": "https://api.example.com/v1/users"}),

        # ---- jwt_inspect
        _op("jwt_inspect", "JWT review",
            "Audits a JSON Web Token you hold from your own test account, offline, and returns "
            "review signals; the token and its signature are never echoed.",
            _run_jwt_inspect, (_P_TOKEN, _P_NOW), returns="signals",
            tags=("jwt", "token", "auth"), example={"token": jwt_token, "now": 1750000000}),
        _op("jwt_inspect_decode", "Decode a JWT",
            "Decodes the header and claims of a compact JWT you supply, offline; the claims are "
            "shown as they are, the signature is left out and nothing is verified.",
            _run_jwt_inspect_decode, (_P_TOKEN,), returns="json",
            tags=("jwt", "token", "decode"), example={"token": jwt_token}),
        _op("jwt_inspect_find", "Find JWTs",
            "Locates JWT-shaped tokens in captured text, offline, and lists each one redacted "
            "with its algorithm and claim names.",
            _run_jwt_inspect_find,
            (Param("text", "text", required=True, max_chars=_BODY_CHARS,
                   description="Captured text (headers, a body, a log excerpt)."),),
            returns="json", tags=("jwt", "token", "search"),
            example={"text": f"Authorization: Bearer {jwt_token}"}),
        _op("jwt_inspect_check_secret", "Check a JWT HMAC secret",
            "Checks offline whether the HMAC signature of a token you hold validates against a "
            "short list of candidate secrets you supply; a match is reported redacted.",
            _run_jwt_inspect_check_secret,
            (_P_TOKEN,
             Param("candidates", "list", required=True,
                   description=f"Candidate secrets, one per item (at most {_HMAC_CANDIDATES}).")),
            returns="json", tags=("jwt", "hmac", "weak-secret"),
            example={"token": jwt_token, "candidates": ["changeme", _EXAMPLE_HMAC_SECRET]}),

        # ---- oauth_oidc
        _op("oauth_oidc_authorization_request", "OAuth authorization request",
            "Reviews a captured OAuth 2.0 / OIDC authorization request URL (response type, state, "
            "PKCE, nonce, redirect_uri), offline, and returns review signals.",
            _run_oauth_authorization_request,
            (Param("url", "text", required=True, max_chars=_OAUTH_URL_CHARS,
                   description="Authorization request URL or bare parameter string."),
             Param("known_redirects", "list",
                   description="Expected redirect URLs, hosts or *.host patterns."),
             Param("public_client", "boolean",
                   description="Whether the client is public, when known.")),
            returns="signals", tags=("oauth", "oidc", "auth"), example={"url": authz_url}),
        _op("oauth_oidc_callback", "OAuth callback",
            "Reviews a captured OAuth 2.0 / OIDC redirect callback (tokens in the URL, state, "
            "issuer), offline, and returns redacted review signals.",
            _run_oauth_callback,
            (Param("url", "text", required=True, max_chars=_OAUTH_URL_CHARS,
                   description="Callback URL (query and fragment) or form_post body."),
             Param("sent_state", "string", max_chars=2_048,
                   description="The state of the matching authorization request."),
             Param("expected_issuer", "string", max_chars=2_048,
                   description="Issuer expected in the iss parameter."),
             Param("sent_nonce", "string", max_chars=2_048,
                   description="The nonce of the matching authorization request.")),
            returns="signals", tags=("oauth", "oidc", "callback"),
            example={"url": "https://app.example.com/cb#access_token="
                            + "demo" + "0123456789abcdefghij" + "&token_type=bearer&state=abc",
                     "sent_state": "xyz"}),
        _op("oauth_oidc_token_response", "OAuth token response",
            "Reviews a captured token endpoint response and its cache headers, offline, and "
            "returns redacted review signals.",
            _run_oauth_token_response,
            (Param("response", "json", required=True, description="Token response JSON."),
             _p_headers("Response headers; enables the cache-header checks.", required=False),
             Param("public_client", "boolean",
                   description="Whether the client is public, when known."),
             Param("sent_nonce", "string", max_chars=2_048,
                   description="The nonce of the matching authorization request."),
             Param("expected_issuer", "string", max_chars=2_048,
                   description="Issuer expected in the id_token.")),
            returns="signals", tags=("oauth", "oidc", "token"),
            example={"response": {"access_token": "demo" + "0123456789abcdefghij",
                                  "token_type": "bearer", "expires_in": 31536000},
                     "headers": {"Cache-Control": "public, max-age=60"}}),
        _op("oauth_oidc_discovery", "OIDC discovery document",
            "Reviews an OIDC discovery / RFC 8414 metadata document you captured for weak options "
            "it advertises, offline, and returns review signals.",
            _run_oauth_discovery,
            (Param("metadata", "json", required=True, description="Discovery document JSON."),
             _p_url("URL the document was read from; compared with the issuer.",
                    required=False, name="source_url")),
            returns="signals", tags=("oauth", "oidc", "discovery"),
            example={"metadata": {
                "issuer": "https://idp.example.com",
                "authorization_endpoint": "https://idp.example.com/authorize",
                "token_endpoint": "https://idp.example.com/token",
                "response_types_supported": ["code", "token"],
                "id_token_signing_alg_values_supported": ["none", "RS256"],
                "code_challenge_methods_supported": ["plain"]},
                "source_url": "https://idp.example.com/.well-known/openid-configuration"}),

        # ---- saml_inspect
        _op("saml_inspect", "SAML review",
            "Decodes a SAML message captured from your own test session and returns review "
            "signals, offline; signatures are described, never verified.",
            _run_saml_inspect,
            _SAML_PARAMS + (
                _P_NOW,
                Param("expected_audience", "list", description="Audience values you expect."),
                Param("expected_destination", "list", description="Destination URLs you expect.")),
            returns="signals", tags=("saml", "sso", "auth"),
            example={"message": _EXAMPLE_SAML, "binding": "xml"}),
        _op("saml_inspect_parse", "Parse a SAML message",
            "Decodes and parses a SAML message or metadata document into its structure, offline; "
            "NameID, attribute and session values are redacted.",
            _run_saml_inspect_parse, _SAML_PARAMS, returns="json",
            tags=("saml", "sso", "parse"),
            example={"message": _EXAMPLE_SAML, "binding": "xml"}),
        _op("saml_inspect_extract", "Find SAML parameters",
            "Finds and decodes SAMLRequest / SAMLResponse parameters in a captured URL, form body "
            "or raw request, offline; the decoded XML is not returned.",
            _run_saml_inspect_extract,
            (Param("request", "text", required=True, max_chars=_BODY_CHARS,
                   description="URL, URL-encoded form body or raw HTTP request."),),
            returns="json", tags=("saml", "sso", "extract"),
            example={"request": "SAMLResponse="
                                + base64.b64encode(_EXAMPLE_SAML.encode("utf-8")).decode("ascii")
                                .replace("+", "%2B").replace("/", "%2F").replace("=", "%3D")
                                + "&RelayState=home"}),

        # ---- x509_inspect
        _op("x509_inspect", "Certificate review",
            "Parses a certificate you already hold (PEM or base64 DER) and returns review signals, "
            "offline; no connection is made and no signature is verified.",
            _run_x509_inspect,
            (_P_PEM,
             Param("hostname", "string", max_chars=253,
                   description="Name the certificate was presented for, when known."),
             _P_NOW),
            returns="signals", tags=("x509", "tls", "certificate"),
            example={"pem": _EXAMPLE_CERTIFICATE, "hostname": "app.example.com",
                     "now": 1780000000}),
        _op("x509_inspect_parse", "Parse certificates",
            "Parses every certificate in a PEM bundle into its fields, offline; private-key "
            "blocks are only counted and nothing is verified.",
            _run_x509_inspect_parse, (_P_PEM,), returns="json",
            tags=("x509", "tls", "parse"), example={"pem": _EXAMPLE_CERTIFICATE}),
        _op("x509_inspect_hostnames", "Certificate host names",
            "Builds a candidate host inventory from certificate SANs and common names, offline; "
            "with an active scope, names it does not allow are listed apart.",
            _run_x509_inspect_hostnames, (_P_PEM,), returns="json",
            tags=("x509", "hosts", "inventory"), example={"pem": _EXAMPLE_CERTIFICATE}),
        _op("x509_inspect_chain", "Certificate chain",
            "Orders a PEM bundle leaf to root by names and key identifiers, offline; a "
            "description of how the certificates claim to link, not a validation.",
            _run_x509_inspect_chain, (_P_PEM,), returns="json",
            tags=("x509", "tls", "chain"), example={"pem": _EXAMPLE_CERTIFICATE}),

        # ---- rate_limit
        _op("rate_limit_parse_headers", "Rate-limit headers",
            "Reads the rate-limit and Retry-After headers of one captured response into limits, "
            "remaining budget and reset times, offline.",
            _run_rate_limit_parse_headers,
            (_p_headers("Response headers."), _P_NOW),
            returns="json", tags=("rate-limit", "headers", "pacing"),
            example={"headers": {"RateLimit-Limit": "100", "RateLimit-Remaining": "3",
                                 "RateLimit-Reset": "30", "Retry-After": "20"}}),
        _op("rate_limit", "Rate-limit review",
            "Reviews a captured, time-ordered series of responses for advertised limits and "
            "throttling, offline, and returns low-priority review signals.",
            _run_rate_limit,
            (_P_OBSERVATIONS,
             Param("min_auth_responses", "integer", default=20,
                   description="Responses an authentication endpoint needs before a missing "
                               "limit is noted.")),
            returns="signals", tags=("rate-limit", "throttling", "pacing"),
            example={"observations": rate_series}),
        _op("rate_limit_report", "Rate-limit report",
            "Reports, per host and endpoint family, the limit, remaining trend and throttling seen "
            "in a captured series, offline.",
            _run_rate_limit_report, (_P_OBSERVATIONS,), returns="json",
            tags=("rate-limit", "report", "pacing"), example={"observations": rate_series}),
        _op("rate_limit_pacing_plan", "Pacing plan",
            "Turns a captured series into a per-host request rate that never exceeds the "
            "programme's stated maximum, offline; it only ever lowers the rate or pauses.",
            _run_rate_limit_pacing_plan,
            (_P_OBSERVATIONS,
             Param("program_max_rps", "number",
                   description="Maximum request rate the programme states."),
             Param("current_rps", "number", description="Your current request rate."),
             _P_NOW),
            returns="json", tags=("rate-limit", "pacing", "politeness"),
            example={"observations": rate_series, "program_max_rps": 5, "now": 1700000010}),
    ]
    return ops
