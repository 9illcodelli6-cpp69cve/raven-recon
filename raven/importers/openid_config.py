"""Offline OpenID Connect / OAuth2 discovery-document importer.

Reads the JSON metadata a researcher already captured from an authorized,
in-scope target's ``/.well-known/openid-configuration`` or
``/.well-known/oauth-authorization-server`` endpoint and turns it into an
endpoint inventory with ready-to-edit GET request templates for manual
authorization-flow review.

Everything this importer reports is a review priority for a human, never a
verdict: signals are review priorities, never verdicts. An advertised flow,
algorithm or missing field is only a place a human looks first; the running
authorization server may or may not behave the way its metadata declares, which
is always "to be confirmed" by hand.

Limits, stated plainly:

* Parse only. Nothing is fetched and nothing is sent. Every endpoint URL is a
  label for a request template (data for the Repeater), never opened. The
  ``issuer`` and ``jwks_uri`` are treated as text and not followed.
* The JSON is untrusted input: its size, the number of values kept per list
  field and the length of each value are all bounded; anything past a cap is
  dropped.
* Defensive: this importer never raises. Malformed JSON, a non-object document,
  an oversize document or a document with no endpoints is recorded in the
  returned :class:`ImportResult` (a warning and a ``skipped`` entry) instead of
  being raised.
* Templates carry no credentials: userinfo in an endpoint address is dropped and
  recorded in redacted form, and secret-looking path segments and query values
  are masked by the base helpers.
* A scope decides which endpoint URLs become request templates; an out-of-scope
  URL stays in the inventory but produces no template.
* Distinct from the OpenAPI, WSDL and GraphQL importers: this reads only the
  OIDC / OAuth2 metadata document, not a full API specification.
"""
from __future__ import annotations

import json
from typing import Any, Optional
from urllib.parse import unquote, urlsplit

from ..analyzers.base import clip, redact
from .base import ImportResult, ImportedRequest, MAX_IMPORT_BYTES, in_scope

__all__ = [
    "SOURCE",
    "MAX_DOC_CHARS",
    "MAX_LIST_ITEMS",
    "MAX_VALUE_CHARS",
    "MAX_URL_CHARS",
    "ENDPOINT_FIELDS",
    "import_openid_config",
]

SOURCE = "openid-config"

MAX_DOC_CHARS = min(4 * 1024 * 1024, MAX_IMPORT_BYTES)
MAX_LIST_ITEMS = 200               # values kept per list metadata field
MAX_VALUE_CHARS = 300              # characters kept per scalar value
MAX_URL_CHARS = 4_000

# Endpoint metadata fields, in a fixed order so the import is deterministic.
ENDPOINT_FIELDS = (
    "authorization_endpoint",
    "token_endpoint",
    "userinfo_endpoint",
    "jwks_uri",
    "registration_endpoint",
    "revocation_endpoint",
    "introspection_endpoint",
    "end_session_endpoint",
    "device_authorization_endpoint",
)

REDACTED = "REDACTED"

_SENSITIVE_SUFFIXES = (
    "password", "passwd", "pwd", "passphrase", "secret", "clientsecret", "token",
    "apikey", "privatekey", "accesskey", "secretkey", "authorization",
    "credential", "credentials", "sessionid", "cookie", "signature",
)
_SENSITIVE_EXACT = frozenset({"auth", "key", "pin", "otp", "jwt", "sid", "pass"})
# Pagination cursors end in "token" but are not credentials.
_NOT_SENSITIVE_SUFFIXES = ("pagetoken", "nexttoken", "continuationtoken", "synctoken")
_SECRET_PREFIXES = (
    "sk_live_", "sk_test_", "rk_live_", "AKIA", "ASIA", "ghp_", "gho_", "ghs_",
    "ghu_", "github_pat_", "glpat-", "xoxb-", "xoxp-", "xoxa-",
)


# --------------------------------------------------------------------------- credentials

def _is_sensitive_name(name: Any) -> bool:
    if not isinstance(name, str):
        return False
    norm = "".join(c for c in name[:100].lower() if c.isalnum())
    if norm.endswith(_NOT_SENSITIVE_SUFFIXES):
        return False
    return norm in _SENSITIVE_EXACT or norm.endswith(_SENSITIVE_SUFFIXES)


def _looks_secret(value: Any) -> bool:
    if not isinstance(value, str) or len(value) < 16:
        return False
    if value.startswith("eyJ") and value.count(".") == 2:     # a JWT-shaped value
        return True
    return value.startswith(_SECRET_PREFIXES)


def _clean_query(query: str) -> str:
    pairs = []
    for pair in query.split("&"):
        key, equals, value = pair.partition("=")
        if equals and value and (_is_sensitive_name(unquote(key)) or _looks_secret(unquote(value))):
            value = REDACTED
        pairs.append(f"{key}{equals}{value}")
    return "&".join(pairs)


def _clean_path(path: str) -> str:
    return "/".join(REDACTED if _looks_secret(unquote(segment)) else segment
                    for segment in path.split("/"))


# --------------------------------------------------------------------------- URLs

def _endpoint_url(raw: Any) -> tuple[str, str]:
    """(usable request URL without credentials, redacted userinfo); ("", "") when unusable."""
    if not isinstance(raw, str):
        return "", ""
    text = "".join(c for c in raw.strip()[:MAX_URL_CHARS] if c.isprintable())
    if not text:
        return "", ""
    try:
        parts = urlsplit(text)
        host = parts.hostname
        parts.port  # raises ValueError when the port is not numeric
    except ValueError:  # includes UnicodeEncodeError for lone surrogates
        return "", ""
    if parts.scheme.lower() not in ("http", "https") or not host:
        return "", ""
    if any(c in host for c in "{}<>\"'|^`"):
        return "", ""
    userinfo, at, netloc = parts.netloc.rpartition("@")
    out = f"{parts.scheme.lower()}://{netloc}{_clean_path(parts.path)}"
    if parts.query:
        out += f"?{_clean_query(parts.query)}"
    return out[:MAX_URL_CHARS], (redact(userinfo) if at else "")


def _display_issuer(raw: Any) -> str:
    """The issuer identifier as safe text: a cleaned URL when it is one, masked otherwise."""
    if not isinstance(raw, str):
        return ""
    usable, _creds = _endpoint_url(raw)
    if usable:
        return clip(usable, MAX_VALUE_CHARS)
    return REDACTED if _looks_secret(raw) else clip(raw, MAX_VALUE_CHARS)


# --------------------------------------------------------------------------- values

def _str_list(value: Any) -> Optional[list]:
    """A bounded list of the string values in ``value`` ("" items dropped); None when absent."""
    if not isinstance(value, list):
        return None
    out: list = []
    for item in value[:MAX_LIST_ITEMS]:
        if isinstance(item, str) and item:
            out.append(clip(item, MAX_VALUE_CHARS))
    return out


def _tag(field: str) -> str:
    suffix = "_endpoint"
    return field[: -len(suffix)] if field.endswith(suffix) else field


# --------------------------------------------------------------------------- loading

def _load(text: Any) -> tuple[Optional[dict], Optional[str]]:
    """(document, None) on success, (None, message) on any problem. Never raises."""
    if isinstance(text, dict):
        return text, None
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_DOC_CHARS:
            return None, f"discovery document exceeds {MAX_DOC_CHARS} bytes"
        try:
            text = bytes(text).decode("utf-8-sig")
        except UnicodeDecodeError:
            return None, "discovery document is not valid UTF-8 text"
    elif not isinstance(text, str):
        return None, (
            "expected discovery-document text (str or bytes) or a parsed object, "
            f"got {type(text).__name__}")
    if len(text) > MAX_DOC_CHARS:
        return None, f"discovery document exceeds {MAX_DOC_CHARS} characters"
    if text.startswith("\ufeff"):
        text = text[1:]
    if not text.strip():
        return None, "discovery document is empty"
    try:
        doc = json.loads(text)
    except (ValueError, RecursionError) as exc:
        return None, "discovery document is not valid JSON: " + clip(exc, 200)
    if not isinstance(doc, dict):
        return None, f"discovery document root must be a JSON object, got {type(doc).__name__}"
    return doc, None


# --------------------------------------------------------------------------- review summary

def _review_summary(doc: dict) -> dict:
    """A neutral review summary of what the discovery document advertises.

    Every entry is a review note derived from the document, never a verdict.
    """
    response_types = _str_list(doc.get("response_types_supported")) or []
    grant_types = _str_list(doc.get("grant_types_supported")) or []
    pkce = _str_list(doc.get("code_challenge_methods_supported")) or []
    token_auth = _str_list(doc.get("token_endpoint_auth_methods_supported")) or []
    signing_algs = _str_list(doc.get("id_token_signing_alg_values_supported")) or []
    return {
        "issuer": _display_issuer(doc.get("issuer")),
        "response_types_supported": response_types,
        "grant_types_supported": grant_types,
        "code_challenge_methods_supported": pkce,
        "pkce_advertised": bool(pkce),
        "token_endpoint_auth_methods_supported": token_auth,
        "id_token_signing_alg_values_supported": signing_algs,
        "id_token_signing_alg_none_advertised": any(a.lower() == "none" for a in signing_algs),
    }


# --------------------------------------------------------------------------- import

def import_openid_config(text: Any, *, scope: Any = None) -> ImportResult:
    """Import an OIDC / OAuth2 discovery document into an endpoint inventory.

    ``text`` is the discovery JSON as text / bytes, or an already-decoded
    ``dict``. One GET :class:`ImportedRequest` is produced per discovered
    endpoint URL (``authorization_endpoint``, ``token_endpoint``,
    ``userinfo_endpoint``, ``jwks_uri``, ``registration_endpoint``,
    ``revocation_endpoint``, ``introspection_endpoint``,
    ``end_session_endpoint``, ``device_authorization_endpoint``), subject to
    ``scope``: an out-of-scope URL is listed in ``skipped`` and left out of
    ``requests`` but stays in ``meta["endpoints"]``. ``meta["review"]`` carries a
    neutral summary (issuer, advertised flows, whether PKCE is advertised, token
    endpoint auth methods and id_token signing algs); two neutral review notes —
    PKCE not advertised, and the ``none`` id_token signing alg present — are
    recorded in ``warnings``. Nothing is fetched or sent.

    This importer is defensive and never raises: malformed JSON, a non-object
    document, an oversize document or a document with no endpoints are recorded
    in the returned :class:`ImportResult` instead of raising.
    """
    result = ImportResult(source=SOURCE)
    doc, error = _load(text)
    if error is not None:
        result.warnings.append(error)
        result.skip("document", "discovery document could not be read")
        return result

    review = _review_summary(doc)
    result.meta["format"] = "openid-configuration"
    result.meta["review"] = review
    if not review["pkce_advertised"]:
        result.warnings.append(
            "PKCE is not advertised (code_challenge_methods_supported absent or empty); "
            "to be confirmed against the running authorization server")
    if review["id_token_signing_alg_none_advertised"]:
        result.warnings.append(
            "id_token_signing_alg_values_supported advertises 'none'; review hint, to be confirmed")

    endpoints_meta: dict = {}
    imported = 0
    out_of_scope = 0
    for field in ENDPOINT_FIELDS:
        raw = doc.get(field)
        if raw is None:
            continue
        url, credentials = _endpoint_url(raw)
        if not url:
            result.skip(field, "endpoint value is not an absolute http(s) URL")
            continue
        if credentials:
            result.warnings.append(f"credentials removed from {field} ({credentials})")
        endpoints_meta[field] = url
        if not in_scope(url, scope):
            out_of_scope += 1
            result.skip(f"GET {url}", "out of scope")
            continue
        result.requests.append(ImportedRequest(
            method="GET", url=url, headers={}, body=None,
            name=field, source=SOURCE, tags=("oidc", _tag(field))))
        imported += 1

    result.meta["endpoints"] = endpoints_meta
    result.meta["counts"] = {
        "endpoints": len(endpoints_meta),
        "imported": imported,
        "out_of_scope": out_of_scope,
    }
    if not endpoints_meta:
        result.warnings.append("no OpenID/OAuth2 endpoint URLs found in the discovery document")
    return result
