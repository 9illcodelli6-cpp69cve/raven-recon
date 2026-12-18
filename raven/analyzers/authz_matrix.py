"""Offline access-control matrix over responses the operator already captured.

A bug-bounty hunter who replays the same requests under several of their own
test identities (owner, second user, low-privilege user, anonymous) ends up
with a pile of responses.  This module lines them up: one row per request key
(method + canonical URL with volatile query parameters dropped), one cell per
identity, and a ranked list of the cells a person should read first.

What is measured, per cell: status, body length, a short digest of the
normalised body, content type and similarity to the row's reference identity
(the declared owner when captured, otherwise the baseline).  JSON bodies are
compared with ``raven.analyzers.json_diff``; anything else with a bounded
token-overlap ratio.

Limits, stated plainly:

* The result is a **measurement that ranks reading order**.  Identical bodies
  never prove an access-control flaw and different bodies never prove its
  absence.  Every review candidate needs a person to check it by hand.
* The module sends nothing and builds no requests.  It never suggests values
  to try; "what to verify" is a neutral description of a manual check.
* Only the last capture per request key and identity is used.
* Ownership, roles and "anonymous" come from the operator's labels (or simple
  name heuristics).  Wrong labels give wrong rankings.
* A 2xx response that carries a soft denial in its body is labelled by body
  similarity only; the module does not interpret application messages.
* Object-identifier and personal-field detection are name/shape heuristics.
* Credential-like query values are masked in keys, so two requests that
  differ only in such a value share one row.  Header values are never placed
  in output (only header names, without credential headers).
* Work is bounded: 5,000 observations, 12 identities, 2,000 keys, 200,000
  compared characters per body and a total body budget.  ``truncated`` and
  ``truncations`` say when a bound was hit.

Offline and pure: no network, no filesystem, no subprocesses.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass
from itertools import islice
from typing import Any, Mapping, Optional
from urllib.parse import urlsplit

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals
from raven.analyzers.json_diff import DiffOptions, diff_json, parse_json_lenient
from raven.importers.base import SENSITIVE_HEADERS, in_scope
from raven.scope import Scope, canonical_url

__all__ = [
    "ANALYZER",
    "CANDIDATE_KINDS",
    "LABELS",
    "MAX_BODY_CHARS",
    "MAX_IDENTITIES",
    "MAX_KEYS",
    "MAX_OBSERVATIONS",
    "Candidate",
    "CoverageGap",
    "MatrixCell",
    "MatrixResult",
    "MatrixRow",
    "Observation",
    "build_matrix",
    "normalise_request_key",
    "render_markdown",
    "to_signals",
]

ANALYZER = "authz_matrix"

MAX_OBSERVATIONS = 5_000
MAX_IDENTITIES = 12
MAX_KEYS = 2_000
MAX_BODY_CHARS = 200_000
MAX_TOTAL_BODY_CHARS = 50_000_000   # compared characters across the whole matrix
MAX_CANDIDATES = 300
MAX_GAPS = 500
MAX_SIGNALS = 200
EXCERPT_CHARS = 120

LABELS = (
    "baseline",
    "same-as-baseline",
    "similar-to-baseline",
    "different",
    "denied",
    "redirect-to-login",
    "redirect",
    "error",
    "empty",
    "no-baseline",
    "not-compared",
    "not-captured",
)
CANDIDATE_KINDS = (
    "cross-identity-match",
    "anonymous-match",
    "state-change-accepted",
    "inconsistent-denial",
)
MEASURED = (
    "Status, body length, normalised-body digest, content type and similarity to the "
    "reference identity for each captured request key and identity."
)
STATEMENT = (
    "Identical or similar bodies never prove an access-control flaw, and different "
    "bodies never prove its absence."
)
LIMITS = (
    STATEMENT,
    "Review candidates rank reading order only; a person checks each one by hand.",
    "Only the last capture per request key and identity is used.",
    "Ownership, roles and anonymous identities come from the operator's labels or name "
    "heuristics.",
    f"Bodies are compared up to {MAX_BODY_CHARS:,} characters each; a 2xx response that "
    "carries a soft denial in its body is not recognised as a denial.",
    "Credential-like query values are masked in request keys; header values are never "
    "placed in output.",
)

_NAME_CHARS = 64
_MAX_URL_DISPLAY = 512
_MAX_HEADERS = 200
_SCAN_CHARS = 2_000
_MAX_TOKENS = 50_000
_MAX_JSON_NODES = 20_000
_MAX_PERSONAL = 8
_MAX_EXAMPLES = 5
_MAX_CANDIDATE_CELLS = 6
_DENIED_STATUSES = frozenset({401, 403, 404})
_STATE_CHANGING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_METHOD_RE = re.compile(r"[A-Z]{1,16}\Z")
_MEDIA_TYPE_RE = re.compile(r"[a-z0-9!#$&^_.+-]{1,60}/[a-z0-9!#$&^_.+-]{1,60}\Z")
_DIFF_OPTIONS = DiffOptions(max_entries=1, max_nodes=200_000)
_NO_JSON = object()

_ANONYMOUS_NAMES = frozenset({
    "anonymous", "anon", "unauthenticated", "unauth", "guest", "public", "none",
    "noauth", "no-auth", "no_auth", "loggedout", "logged-out", "logged_out",
})
_ROLE_RANK = {
    "superadmin": 4, "admin": 4, "administrator": 4, "owner": 4, "root": 4,
    "manager": 3, "staff": 3, "moderator": 3, "editor": 3, "support": 3,
    "member": 2, "user": 2, "customer": 2, "standard": 2,
    "viewer": 1, "readonly": 1, "read-only": 1, "limited": 1, "low": 1, "lowpriv": 1,
    "low-privilege": 1,
}

# Query parameters that change on every request and carry no meaning for the key.
_VOLATILE_PARAMS = frozenset({
    "_", "cb", "cachebust", "cachebuster", "nocache", "rnd", "rand", "random", "ts",
    "timestamp", "bust", "dc", "requestid", "traceid", "nonce",
})
_CREDENTIAL_PARAMS = frozenset({
    "key", "auth", "sig", "sid", "code", "jwt", "pwd", "pass", "otp", "csrf", "xsrf",
})
_CREDENTIAL_PARAM_PARTS = (
    "token", "secret", "password", "passwd", "signature", "apikey", "session",
    "authorization", "credential", "csrf", "xsrf",
)
_MASK = "REDACTED"

_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_OBJECT_ID_RE = re.compile(
    r"(?:[0-9]{1,20}"
    r"|[0-9a-fA-F]{16,64}"
    r"|[0-9A-HJKMNP-TV-Z]{26}"
    r"|[A-Za-z]{1,16}[-_][0-9]{2,20})\Z"
)
_OPAQUE_ID_RE = re.compile(r"[A-Za-z0-9_-]{20,128}\Z")
_ID_PARAM_RE = re.compile(r"(?:(?:^|[_\-.\[])(?i:id|uuid|guid|uid)\]?|[a-z](?:Id|ID|Uuid|UUID))\Z")
_LOGIN_RE = re.compile(
    r"(?:^|[/?=&._-])(?:login|log-in|logon|signin|sign-in|sign_in|sso|oauth2?|saml"
    r"|authorize|authenticate|auth|cas)(?:$|[/?=&._-])"
)
_TOKEN_RE = re.compile(r"\w{1,64}")
_EMAIL_DOMAIN_RE = re.compile(r"[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,6}\.[A-Za-z]{2,24}")
_EMAIL_LOCAL_TAIL_RE = re.compile(r"[A-Za-z0-9._%+-]{1,64}\Z")

_PERSONAL_KEYS = {
    "email": "email", "emailaddress": "email", "mail": "email", "useremail": "email",
    "contactemail": "email",
    "phone": "phone", "phonenumber": "phone", "mobile": "phone", "mobilenumber": "phone",
    "msisdn": "phone", "telephone": "phone", "tel": "phone",
    "firstname": "name", "lastname": "name", "fullname": "name", "surname": "name",
    "givenname": "name", "familyname": "name", "displayname": "name",
    "address": "address", "streetaddress": "address", "street": "address",
    "addressline1": "address", "postalcode": "address", "postcode": "address",
    "zipcode": "address", "zip": "address", "billingaddress": "address",
    "shippingaddress": "address", "homeaddress": "address",
    "dob": "birth-date", "dateofbirth": "birth-date", "birthdate": "birth-date",
    "birthday": "birth-date",
    "ssn": "national-id", "nationalid": "national-id", "passport": "national-id",
    "passportnumber": "national-id", "taxid": "national-id", "idnumber": "national-id",
    "driverlicense": "national-id", "drivinglicense": "national-id",
    "iban": "payment", "cardnumber": "payment", "accountnumber": "payment",
    "bankaccount": "payment", "creditcard": "payment", "pan": "payment",
}
_KEY_STRIP = {code: None for code in range(128) if not chr(code).isalnum()}

# Credential shapes masked in the optional body excerpt.  Bounded quantifiers only.
_EXCERPT_SECRET_RE = re.compile(
    r"(?P<hk>(?i:(?:set-)?cookie|(?:proxy-)?authorization)[\"']?\s{0,4}[:=]\s{0,4}[\"']?)"
    r"(?P<hv>[^\r\n\"']{1,2000})"
    r"|(?P<kk>(?i:password|passwd|pwd|secret|token|api[_-]?key|session|sid|signature|jwt"
    r"|csrf|xsrf|otp|pin|cvv|ssn)[A-Za-z0-9_.-]{0,20}[\"']?\s{0,4}[:=]\s{0,4})"
    r"(?:\"(?P<kq>(?:[^\"\\\r\n]|\\.){0,2000})\"?"
    r"|'(?P<ks>(?:[^'\\\r\n]|\\.){0,2000})'?"
    r"|(?P<kv>[^\s\"'&,;<>{}]{1,2000}))"
    r"|eyJ[A-Za-z0-9_-]{8,2000}\.[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{0,1000}"
    r"|(?i:bearer|basic)\s{1,4}[A-Za-z0-9._~+/=-]{8,2000}"
    r"|(?:AKIA|ASIA)[0-9A-Z]{16}"
    r"|gh[pousr]_[A-Za-z0-9]{20,255}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,255}"
    r"|sk_(?:live|test)_[A-Za-z0-9]{10,255}"
    r"|(?P<mail>[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190})"
    r"|(?P<gen>[A-Za-z0-9_+/-]{32,2000})={0,2}"
)


# ---------------------------------------------------------------------------
# Input and result types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Observation:
    """One captured response for one identity.

    ``headers`` may mix request and response headers; only ``Content-Type``
    and ``Location`` are read, and no header value is ever placed in output.
    ``owner`` names the identity that owns the requested object, when known.
    """

    identity: str
    method: str
    url: str
    status: Optional[int] = None
    body: Any = None
    headers: Any = None
    owner: str = ""
    role: str = ""

    def to_dict(self) -> dict:
        """Display-safe view: no body text and no header values."""
        try:
            url = _key_info(_method(self.method), self.url).url
        except (ValueError, TypeError, AttributeError):
            url = "[url not accepted]"
        names = sorted({
            clip(name, _NAME_CHARS) for name, _ in islice(_header_items(self.headers), _MAX_HEADERS)
            if isinstance(name, str) and name.lower() not in SENSITIVE_HEADERS
        })
        return {
            "identity": clip(self.identity, _NAME_CHARS),
            "method": clip(self.method, 16),
            "url": url,
            "status": self.status if isinstance(self.status, int) else None,
            "body_length": _raw_length(self.body),
            "header_names": names,
            "owner": clip(self.owner, _NAME_CHARS),
            "role": clip(self.role, _NAME_CHARS),
        }


@dataclass(frozen=True)
class MatrixCell:
    """What one identity received for one request key."""

    identity: str
    label: str
    status: Optional[int] = None
    body_length: int = 0
    digest: str = ""
    content_type: str = ""
    body_kind: str = ""              # json | text | empty | ""
    similarity: Optional[float] = None
    similarity_method: str = ""      # digest | json | tokens | ""
    compared_to: str = ""
    captures: int = 0
    is_reference: bool = False
    body_clipped: bool = False
    excerpt: str = ""                # only with include_excerpts=True; clipped and redacted

    def to_dict(self) -> dict:
        return {
            "identity": self.identity,
            "label": self.label,
            "status": self.status,
            "body_length": self.body_length,
            "digest": self.digest,
            "content_type": self.content_type,
            "body_kind": self.body_kind,
            "similarity": self.similarity,
            "similarity_method": self.similarity_method,
            "compared_to": self.compared_to,
            "captures": self.captures,
            "is_reference": self.is_reference,
            "body_clipped": self.body_clipped,
            "excerpt": self.excerpt,
        }


@dataclass(frozen=True)
class MatrixRow:
    """One request key with one cell per identity (in ``MatrixResult.identities`` order)."""

    key: str
    method: str
    url: str
    resource: str
    reference: str = ""
    owner: str = ""
    has_object_id: bool = False
    personal_fields: tuple = ()
    state_changing: bool = False
    in_scope: Optional[bool] = None
    cells: tuple = ()

    def cell(self, identity: str) -> Optional[MatrixCell]:
        for cell in self.cells:
            if cell.identity == identity:
                return cell
        return None

    def to_dict(self) -> dict:
        return {
            "key": self.key,
            "method": self.method,
            "url": self.url,
            "resource": self.resource,
            "reference": self.reference,
            "owner": self.owner,
            "has_object_id": self.has_object_id,
            "personal_fields": list(self.personal_fields),
            "state_changing": self.state_changing,
            "in_scope": self.in_scope,
            "cells": [cell.to_dict() for cell in self.cells],
        }


@dataclass(frozen=True)
class Candidate:
    """A cell (or group of cells) a person should read first.  Never a verdict."""

    kind: str
    priority: str                    # high | medium | low (reading order)
    score: int
    key: str
    identity: str
    reason: str
    verify: str
    confidence: float = 0.5          # how sure the measurement is, not the conclusion
    cells: tuple = ()                # ({"key", "identity", "status", "label", "similarity"}, ...)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "priority": self.priority,
            "score": self.score,
            "key": self.key,
            "identity": self.identity,
            "reason": self.reason,
            "verify": self.verify,
            "confidence": self.confidence,
            "cells": [dict(cell) for cell in self.cells],
        }


@dataclass(frozen=True)
class CoverageGap:
    """Something not yet captured, so the operator sees what is still untested."""

    kind: str
    identity: str = ""
    key: str = ""
    count: int = 0
    examples: tuple = ()
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "identity": self.identity,
            "key": self.key,
            "count": self.count,
            "examples": list(self.examples),
            "detail": self.detail,
        }


@dataclass(frozen=True)
class MatrixResult:
    """The matrix, the ranked review candidates and the coverage gaps."""

    identities: tuple = ()
    baseline: str = ""
    baseline_source: str = "none"    # given | owner-field | role | most-2xx | none
    anonymous: tuple = ()
    roles: tuple = ()                # ((identity, role), ...)
    rows: tuple = ()
    candidates: tuple = ()
    gaps: tuple = ()
    coverage: tuple = ()             # ((name, count), ...)
    skipped: tuple = ()              # ((reason, count), ...)
    truncated: bool = False
    truncations: tuple = ()
    notes: tuple = (STATEMENT,)
    limits: tuple = LIMITS
    measured: str = MEASURED

    def row(self, key: str) -> Optional[MatrixRow]:
        for row in self.rows:
            if row.key == key:
                return row
        return None

    def to_dict(self) -> dict:
        return {
            "analyzer": ANALYZER,
            "measured": self.measured,
            "identities": list(self.identities),
            "baseline": self.baseline,
            "baseline_source": self.baseline_source,
            "anonymous": list(self.anonymous),
            "roles": {name: role for name, role in self.roles},
            "rows": [row.to_dict() for row in self.rows],
            "candidates": [candidate.to_dict() for candidate in self.candidates],
            "gaps": [gap.to_dict() for gap in self.gaps],
            "coverage": {name: count for name, count in self.coverage},
            "skipped": {reason: count for reason, count in self.skipped},
            "truncated": self.truncated,
            "truncations": list(self.truncations),
            "notes": list(self.notes),
            "limits": list(self.limits),
        }

    def to_markdown(self, *, max_rows: int = 50) -> str:
        return render_markdown(self, max_rows=max_rows)


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

def _name(value: Any, what: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{what} must be a string")
    text = value.strip()
    if not text or len(text) > _NAME_CHARS or not text.isprintable():
        raise ValueError(f"{what} must be 1 to {_NAME_CHARS} printable characters")
    return text


def _optional_name(value: Any, what: str) -> str:
    if value is None or value == "":
        return ""
    return _name(value, what)


def _method(value: Any) -> str:
    if not isinstance(value, str):
        raise ValueError("method must be a string")
    text = value.strip().upper()
    if not _METHOD_RE.match(text):
        raise ValueError("method must be 1 to 16 letters")
    return text


def _status(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) == 3:
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, int) or not 100 <= value <= 599:
        raise ValueError("status must be an integer from 100 to 599 or null")
    return value


def _coerce_observation(item: Any, index: int) -> Observation:
    try:
        if isinstance(item, Observation):
            source = {
                "identity": item.identity, "method": item.method, "url": item.url,
                "status": item.status, "body": item.body, "headers": item.headers,
                "owner": item.owner, "role": item.role,
            }
        elif isinstance(item, Mapping):
            source = item
        else:
            raise ValueError("expected an object")
        url = source.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ValueError("url must be a non-empty string")
        body = source.get("body")
        if body is not None and not isinstance(body, (str, bytes, bytearray)):
            raise ValueError("body must be a string, bytes or null")
        headers = source.get("headers")
        if headers is None:
            headers = source.get("response_headers")
        if headers is not None and not isinstance(headers, (Mapping, list, tuple)):
            raise ValueError("headers must be an object or a list")
        return Observation(
            identity=_name(source.get("identity"), "identity"),
            method=_method(source.get("method")),
            url=url,
            status=_status(source.get("status")),
            body=body,
            headers=headers,
            owner=_optional_name(source.get("owner"), "owner"),
            role=_optional_name(source.get("role"), "role").lower(),
        )
    except ValueError as exc:
        raise ValueError(f"observation {index}: {exc}") from None


def _coerce_scope(scope: Any) -> Any:
    """Accept a ``Scope``, a mapping describing one, or ``None``.  Never edits the input."""
    if scope is None or isinstance(scope, Scope):
        return scope
    if isinstance(scope, Mapping):
        include = scope.get("include")
        exclude = scope.get("exclude") or []
        ports = scope.get("ports") or [80, 443]
        for value in (include, exclude, ports):
            if not isinstance(value, (list, tuple)):
                raise ValueError("scope include, exclude and ports must be lists")
        if not all(isinstance(v, str) for v in list(include) + list(exclude)):
            raise ValueError("scope rules must be strings")
        return Scope(include=list(include), exclude=list(exclude), ports=list(ports))
    if callable(getattr(scope, "allows_url", None)):
        return scope
    raise ValueError("scope must be a raven.scope.Scope, an object with 'include', or null")


def _name_list(value: Any, what: str) -> list:
    if value is None:
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise ValueError(f"{what} must be a list of names")
    if len(value) > 4 * MAX_IDENTITIES:
        raise ValueError(f"{what} lists too many names")
    out = []
    for item in value:
        name = _name(item, what)
        if name not in out:
            out.append(name)
    return out


# ---------------------------------------------------------------------------
# Request keys
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _KeyInfo:
    key: str
    method: str
    url: str            # display form: canonical, volatile parameters dropped, credentials masked
    resource: str       # scheme://authority/path
    canonical: str      # for scope checks only, never placed in output
    has_object_id: bool


def _short_digest(text: str, length: int = 8) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:length]


def _mixed(text: str) -> bool:
    return any(c.isdigit() for c in text) and any(c.isalpha() for c in text)


def _is_object_id(segment: str) -> bool:
    if not segment or len(segment) > 128:
        return False
    if _OBJECT_ID_RE.match(segment) or _UUID_RE.match(segment):
        return True
    return bool(_OPAQUE_ID_RE.match(segment)) and _mixed(segment)


def _display_segment(segment: str) -> str:
    """Mask a path segment that is shaped like a token rather than a name or an id."""
    if segment.startswith("eyJ") and segment.count(".") >= 2:
        return f"{redact(segment)}~{_short_digest(segment)}"
    if len(segment) > 48 and not _UUID_RE.match(segment):
        return f"{redact(segment)}~{_short_digest(segment)}"
    return segment


def _norm_param(name: str) -> str:
    return name[:96].lower().translate(_KEY_STRIP)


def _is_credential_param(norm: str) -> bool:
    return norm in _CREDENTIAL_PARAMS or any(part in norm for part in _CREDENTIAL_PARAM_PARTS)


def _key_info(method: str, url: str) -> _KeyInfo:
    canonical = canonical_url(url)
    parts = urlsplit(canonical)
    segments = parts.path.split("/")
    has_id = any(_is_object_id(seg) for seg in segments)
    path = "/".join(_display_segment(seg) for seg in segments)
    params = []
    for position, piece in enumerate(parts.query.split("&") if parts.query else ()):
        if not piece:
            continue
        name, _, value = piece.partition("=")
        norm = _norm_param(name)
        if name == "_" or norm in _VOLATILE_PARAMS:
            continue
        if _is_credential_param(norm) or value.startswith("eyJ") or (
                len(value) >= 40 and _mixed(value) and not _UUID_RE.match(value)):
            value = _MASK
        elif value and _ID_PARAM_RE.search(name[:96]):
            has_id = True
        if len(name) > 96:
            name = f"{name[:32]}~{_short_digest(name)}"
        params.append((name, position, value))
    # Sorted by name so parameter order does not split a row; repeated names keep their order.
    params.sort(key=lambda p: (p[0], p[1]))
    query = "&".join(f"{name}={value}" if value else name for name, _, value in params)
    resource = f"{parts.scheme}://{parts.netloc}{path}"
    display = f"{resource}?{query}" if query else resource
    if len(display) > _MAX_URL_DISPLAY:
        display = f"{display[:_MAX_URL_DISPLAY - 32]}…~{_short_digest(display)}"
    if len(resource) > _MAX_URL_DISPLAY:
        resource = f"{resource[:_MAX_URL_DISPLAY - 32]}…~{_short_digest(resource)}"
    return _KeyInfo(
        key=f"{method} {display}", method=method, url=display, resource=resource,
        canonical=canonical, has_object_id=has_id,
    )


def normalise_request_key(method: str, url: str) -> str:
    """Row key for a request: method + canonical URL without volatile query parameters.

    Cache busters are dropped, credential-like query values and token-shaped
    path segments are masked, parameters are sorted by name.  Raises
    ``ValueError`` for a method or URL that is not accepted.
    """
    if not isinstance(url, str):
        raise ValueError("url must be a string")
    return _key_info(_method(method), url).key


# ---------------------------------------------------------------------------
# Bodies
# ---------------------------------------------------------------------------

def _raw_length(body: Any) -> int:
    return len(body) if isinstance(body, (str, bytes, bytearray)) else 0


def _header_items(headers: Any):
    """(name, value) pairs from a mapping, a list of pairs or HAR-style name/value objects."""
    if isinstance(headers, Mapping):
        yield from headers.items()
    elif isinstance(headers, (list, tuple)):
        for item in headers:
            if isinstance(item, Mapping):
                yield item.get("name"), item.get("value")
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                yield item[0], item[1]


def _read_headers(headers: Any) -> tuple:
    """(media type, location) - the only two header values the module reads."""
    media = location = ""
    for name, value in islice(_header_items(headers), _MAX_HEADERS):
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        lowered = name.strip().lower()
        if lowered == "content-type" and not media:
            candidate = value[:200].split(";", 1)[0].strip().lower()
            if _MEDIA_TYPE_RE.match(candidate):
                media = candidate
        elif lowered == "location" and not location:
            location = value[:2048]
    return media, location


def _excerpt_mask(match: "re.Match") -> str:
    if match.group("hv") is not None:
        return match.group("hk") + redact(match.group("hv"), keep=0)
    if match.group("kk") is not None:
        value = match.group("kq") or match.group("ks") or match.group("kv") or ""
        return match.group("kk") + redact(value, keep=0)
    if match.group("mail") is not None:
        return "[email]"
    generic = match.group("gen")
    if generic is not None and (not _mixed(generic) or _UUID_RE.match(generic)):
        return match.group(0)
    return redact(match.group(0))


def _excerpt(text: str) -> str:
    return clip(_EXCERPT_SECRET_RE.sub(_excerpt_mask, text[:_SCAN_CHARS]), EXCERPT_CHARS)


def _has_email(text: str) -> bool:
    """Whether an e-mail-shaped value appears (checked around the first few '@' only)."""
    position = -1
    for _ in range(50):
        position = text.find("@", position + 1)
        if position < 0:
            return False
        local = _EMAIL_LOCAL_TAIL_RE.search(text[max(0, position - 64):position])
        if local and _EMAIL_DOMAIN_RE.match(text[position + 1:position + 256]):
            return True
    return False


def _is_email_value(item: Any) -> bool:
    return isinstance(item, str) and "@" in item and len(item) <= 320 and _has_email(item)


def _personal_from_json(value: Any) -> set:
    found: set = set()
    stack = [value]
    visited = 0
    while stack and visited < _MAX_JSON_NODES:
        node = stack.pop()
        visited += 1
        if isinstance(node, dict):
            for key, item in node.items():
                label = _PERSONAL_KEYS.get(key[:64].lower().translate(_KEY_STRIP))
                if label and item not in (None, "", [], {}):
                    found.add(label)
                if isinstance(item, (dict, list)):
                    stack.append(item)
                elif _is_email_value(item):
                    found.add("email")
        elif isinstance(node, list):
            for item in islice(node, _MAX_JSON_NODES):
                if isinstance(item, (dict, list)):
                    stack.append(item)
                elif _is_email_value(item):
                    found.add("email")
    return found


class _Body:
    """Working data for one captured cell.  Never serialised."""

    __slots__ = ("status", "text", "length", "clipped", "compared", "parsed", "digest", "kind",
                 "media", "login", "captures", "_tokens", "_personal")

    def __init__(self, obs: Observation, captures: int, allowance: int):
        self.status = obs.status
        self.captures = captures
        self.length = _raw_length(obs.body)
        limit = max(0, min(MAX_BODY_CHARS, allowance))
        self.text = bound(obs.body, limit) if obs.body is not None else ""
        self.clipped = self.length > limit
        # False when the total body budget left nothing to compare for a non-empty body.
        self.compared = not (self.length > 0 and limit == 0)
        self.media, location = _read_headers(obs.headers)
        self.login = bool(location) and bool(_LOGIN_RE.search(location.lower()))
        self.parsed = _NO_JSON
        self._tokens = None
        self._personal = None
        stripped = self.text.strip()
        if not stripped:
            self.kind = "empty" if self.compared else ""
            self.digest = ""
            return
        normalised = None
        try:
            value = parse_json_lenient(self.text)
            if isinstance(value, (dict, list)):
                normalised = json.dumps(value, sort_keys=True, separators=(",", ":"))
                self.parsed = value
        except (ValueError, RecursionError, TypeError):
            self.parsed = _NO_JSON
            normalised = None
        if normalised is None:
            self.kind = "text"
            normalised = " ".join(stripped.split())
        else:
            self.kind = "json"
        self.digest = hashlib.sha256(normalised.encode("utf-8", "replace")).hexdigest()[:12]

    @property
    def ok(self) -> bool:
        return self.status is not None and 200 <= self.status <= 299

    @property
    def comparable(self) -> bool:
        return self.ok and self.compared and self.kind in ("json", "text")

    def tokens(self) -> Counter:
        if self._tokens is None:
            self._tokens = Counter(
                m.group(0).lower() for m in islice(_TOKEN_RE.finditer(self.text), _MAX_TOKENS)
            )
        return self._tokens

    def personal(self) -> set:
        if self._personal is None:
            if self.parsed is not _NO_JSON:
                self._personal = _personal_from_json(self.parsed)
            else:
                self._personal = {"email"} if _has_email(self.text) else set()
        return self._personal


def _similarity(a: _Body, b: _Body) -> tuple:
    """(similarity 0..1, method, identical) for two comparable bodies."""
    if a.digest == b.digest:
        return 1.0, "digest", True
    if a.parsed is not _NO_JSON and b.parsed is not _NO_JSON:
        try:
            diff = diff_json(a.parsed, b.parsed, options=_DIFF_OPTIONS)
        except (ValueError, RecursionError):
            diff = None
        if diff is not None:
            identical = bool(diff.identical)
            value = max(0.0, min(1.0, float(diff.similarity)))
            if not identical:
                value = min(value, 0.9999)
            return round(value, 4), "json", identical
    ta, tb = a.tokens(), b.tokens()
    union = sum((ta | tb).values())
    if not union:
        return 0.0, "tokens", False
    return round(min(sum((ta & tb).values()) / union, 0.9999), 4), "tokens", False


def _status_label(body: _Body) -> str:
    """Label decided by the status alone, or '' when the body has to be compared."""
    status = body.status
    if status is None:
        return "error"
    if status in _DENIED_STATUSES:
        return "denied"
    if 300 <= status <= 399:
        return "redirect-to-login" if body.login else "redirect"
    if not 200 <= status <= 299:
        return "error"
    if not body.compared:
        return "not-compared"
    if body.kind == "empty":
        return "empty"
    return ""


# ---------------------------------------------------------------------------
# Building the matrix
# ---------------------------------------------------------------------------

def _priority(score: int) -> str:
    return "high" if score >= 80 else "medium" if score >= 60 else "low"


def _cell_ref(row_key: str, cell: MatrixCell) -> dict:
    return {
        "key": row_key,
        "identity": cell.identity,
        "status": cell.status,
        "label": cell.label,
        "similarity": cell.similarity,
    }


def _relation(identity: str, row: MatrixRow, ranks: dict, anonymous: frozenset) -> str:
    """How ``identity`` relates to the row's owner/reference, or '' when not of interest."""
    if identity in anonymous:
        return "anonymous"
    mine = ranks.get(identity)
    if row.owner:
        if identity == row.owner:
            return ""
        theirs = ranks.get(row.owner)
        if mine is not None and theirs is not None and mine > theirs:
            return ""
        return "non-owner"
    if not row.reference or identity == row.reference:
        return ""
    theirs = ranks.get(row.reference)
    if mine is not None and theirs is not None:
        if mine > theirs:
            return ""
        if mine < theirs:
            return "lower-privilege"
    return "other-identity"


_RELATION_TEXT = {
    "non-owner": "is not the declared owner",
    "lower-privilege": "has a lower-privilege role than the reference identity",
    "other-identity": "is a different identity from the reference (ownership not declared)",
    "anonymous": "is unauthenticated",
}


def build_matrix(
    observations: Any,
    *,
    baseline: Optional[str] = None,
    scope: Any = None,
    identities: Any = None,
    anonymous: Any = None,
    include_excerpts: bool = False,
    similar_threshold: float = 0.9,
) -> MatrixResult:
    """Line captured observations up as a request-key x identity matrix.

    ``observations`` is a list of dicts (``identity``, ``method``, ``url``,
    ``status``, ``body``, optional ``headers``, ``owner``, ``role``) or
    ``Observation`` objects.  ``baseline`` names the owner / most privileged
    identity; without it one is chosen from ``owner`` fields, roles, or the
    identity with most 2xx captures.  ``identities`` declares the identities
    the operator intends to test, so one with no captures shows as a gap.
    ``anonymous`` names unauthenticated identities (common names are
    recognised).  ``scope`` only labels rows ``in_scope`` and keeps
    out-of-scope rows out of the candidates.

    Raises ``ValueError`` for input of the wrong shape.  URLs that
    ``raven.scope.canonical_url`` does not accept are skipped and counted.
    """
    if not isinstance(observations, (list, tuple)):
        raise ValueError("observations must be a list")
    if isinstance(similar_threshold, bool) or not isinstance(similar_threshold, (int, float)) \
            or not 0.5 <= similar_threshold <= 1.0:
        raise ValueError("similar_threshold must be a number from 0.5 to 1.0")
    scope = _coerce_scope(scope)
    given_baseline = _optional_name(baseline, "baseline")
    declared = _name_list(identities, "identities")
    declared_anonymous = set(_name_list(anonymous, "anonymous"))

    truncations: list = []
    notes: list = [STATEMENT]
    skipped: Counter = Counter()
    if len(observations) > MAX_OBSERVATIONS:
        truncations.append("observations")
        notes.append(f"Only the first {MAX_OBSERVATIONS:,} observations were read.")

    # -- ingest ------------------------------------------------------------
    accepted = []
    url_cache: dict = {}
    for index, item in enumerate(islice(observations, MAX_OBSERVATIONS)):
        obs = _coerce_observation(item, index)
        cache_key = (obs.method, obs.url)
        info = url_cache.get(cache_key)
        if info is None:
            try:
                info = _key_info(obs.method, obs.url)
            except ValueError:
                info = False
            url_cache[cache_key] = info
        if info is False:
            skipped["url-not-accepted"] += 1
            continue
        accepted.append((obs, info))

    order: list = []
    seen: set = set()
    for name in ([given_baseline] if given_baseline else []) + declared + \
            [obs.identity for obs, _ in accepted]:
        if name not in seen:
            seen.add(name)
            order.append(name)
    if len(order) > MAX_IDENTITIES:
        truncations.append("identities")
        notes.append(f"Only the first {MAX_IDENTITIES} identities were kept.")
    kept = set(order[:MAX_IDENTITIES])

    infos: dict = {}
    selected: dict = {}
    captures: Counter = Counter()
    owners: dict = {}
    role_votes: dict = {}
    keys_dropped = False
    for obs, info in accepted:
        if obs.identity not in kept:
            skipped["identity-over-cap"] += 1
            continue
        if info.key not in infos:
            if len(infos) >= MAX_KEYS:
                keys_dropped = True
                skipped["key-over-cap"] += 1
                continue
            infos[info.key] = info
        selected[(info.key, obs.identity)] = obs      # last capture wins
        captures[(info.key, obs.identity)] += 1
        if obs.owner:
            owners.setdefault(info.key, Counter())[obs.owner] += 1
        if obs.role:
            role_votes.setdefault(obs.identity, Counter())[obs.role] += 1
    if keys_dropped:
        truncations.append("keys")
        notes.append(f"Only the first {MAX_KEYS:,} request keys were kept.")

    roles = {
        name: sorted(votes.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        for name, votes in role_votes.items()
    }
    ranks = {name: _ROLE_RANK[role] for name, role in roles.items() if role in _ROLE_RANK}
    anonymous_set = {
        name for name in kept
        if name in declared_anonymous or name.lower() in _ANONYMOUS_NAMES
        or roles.get(name, "") in _ANONYMOUS_NAMES
    }
    anonymous_set.discard(given_baseline)

    row_owner: dict = {}
    owner_conflicts = 0
    for key, votes in owners.items():
        if len(votes) == 1:
            row_owner[key] = next(iter(votes))
        else:
            owner_conflicts += 1
    if owner_conflicts:
        notes.append(f"{owner_conflicts} request key(s) declare more than one owner; "
                     "ownership was not used for them.")

    # -- baseline ----------------------------------------------------------
    captured_identities = {identity for _, identity in selected}
    if given_baseline:
        baseline_name, baseline_source = given_baseline, "given"
    else:
        ok_counts: Counter = Counter()
        for (key, identity), obs in selected.items():
            if obs.status is not None and 200 <= obs.status <= 299:
                ok_counts[identity] += 1
        owner_counts = Counter(name for name in row_owner.values() if name in kept)
        pool = sorted(
            (name for name in captured_identities if name not in anonymous_set),
            key=lambda n: (-owner_counts[n], -ranks.get(n, -1), -ok_counts[n], n),
        )
        if pool:
            baseline_name = pool[0]
            baseline_source = ("owner-field" if owner_counts[baseline_name]
                               else "role" if baseline_name in ranks else "most-2xx")
        else:
            baseline_name, baseline_source = "", "none"
            if selected:
                notes.append("No authenticated identity was captured; no baseline was chosen.")

    identity_order = tuple(
        ([baseline_name] if baseline_name in kept else [])
        + sorted(n for n in kept if n != baseline_name and n not in anonymous_set)
        + sorted(n for n in kept if n != baseline_name and n in anonymous_set)
    )

    # -- rows --------------------------------------------------------------
    remaining = MAX_TOTAL_BODY_CHARS
    budget_hit = False
    rows: list = []
    bodies_by_row: dict = {}
    for key in sorted(infos, key=lambda k: (infos[k].url, infos[k].method)):
        info = infos[key]
        bodies: dict = {}
        for identity in identity_order:
            obs = selected.get((key, identity))
            if obs is None:
                continue
            body = _Body(obs, captures[(key, identity)], remaining)
            remaining -= len(body.text)
            if not body.compared:
                budget_hit = True
            bodies[identity] = body
        owner = row_owner.get(key, "")
        reference = baseline_name
        if owner in bodies and bodies[owner].comparable:
            reference = owner
        ref_body = bodies.get(reference)
        usable = ref_body is not None and ref_body.comparable
        personal: set = set()
        cells = []
        for identity in identity_order:
            body = bodies.get(identity)
            if body is None:
                cells.append(MatrixCell(identity=identity, label="not-captured",
                                        is_reference=identity == reference))
                continue
            label = _status_label(body)
            similarity = None
            method = ""
            compared_to = ""
            if body.ok and body.compared:
                personal |= body.personal()
            if not label:
                if identity == reference:
                    label = "baseline"
                elif not usable:
                    label = "no-baseline"
                else:
                    similarity, method, identical = _similarity(ref_body, body)
                    compared_to = reference
                    label = ("same-as-baseline" if identical
                             else "similar-to-baseline" if similarity >= similar_threshold
                             else "different")
            cells.append(MatrixCell(
                identity=identity, label=label, status=body.status, body_length=body.length,
                digest=body.digest, content_type=body.media, body_kind=body.kind,
                similarity=similarity, similarity_method=method, compared_to=compared_to,
                captures=body.captures, is_reference=identity == reference,
                body_clipped=body.clipped,
                excerpt=_excerpt(body.text) if include_excerpts and body.text else "",
            ))
        row = MatrixRow(
            key=key, method=info.method, url=info.url, resource=info.resource,
            reference=reference, owner=owner, has_object_id=info.has_object_id,
            personal_fields=tuple(sorted(personal))[:_MAX_PERSONAL],
            state_changing=info.method in _STATE_CHANGING,
            in_scope=None if scope is None else bool(in_scope(info.canonical, scope)),
            cells=tuple(cells),
        )
        rows.append(row)
        bodies_by_row[key] = bodies
    if budget_hit:
        truncations.append("body-budget")
        notes.append("The total body budget was used up; some cells are labelled not-compared.")
    out_of_scope = sum(1 for row in rows if row.in_scope is False)
    if out_of_scope:
        notes.append(f"{out_of_scope} request key(s) are outside the given scope and are "
                     "left out of the review candidates.")
    if skipped["url-not-accepted"]:
        notes.append(f"{skipped['url-not-accepted']} observation(s) had a URL that was not "
                     "accepted and were skipped.")

    frozen_anonymous = frozenset(anonymous_set)
    candidates = _find_candidates(rows, bodies_by_row, ranks, frozen_anonymous,
                                  similar_threshold)
    if len(candidates) > MAX_CANDIDATES:
        truncations.append("candidates")
        candidates = candidates[:MAX_CANDIDATES]
    gaps, coverage = _coverage(rows, identity_order, captured_identities)
    if len(gaps) > MAX_GAPS:
        truncations.append("gaps")
        gaps = gaps[:MAX_GAPS]

    return MatrixResult(
        identities=identity_order,
        baseline=baseline_name,
        baseline_source=baseline_source,
        anonymous=tuple(n for n in identity_order if n in anonymous_set),
        roles=tuple((n, roles[n]) for n in identity_order if n in roles),
        rows=tuple(rows),
        candidates=tuple(candidates),
        gaps=tuple(gaps),
        coverage=tuple(coverage),
        skipped=tuple(sorted(skipped.items())),
        truncated=bool(truncations),
        truncations=tuple(truncations),
        notes=tuple(notes),
    )


def _find_candidates(rows: list, bodies_by_row: dict, ranks: dict, anonymous: frozenset,
                     threshold: float) -> list:
    found: list = []
    by_resource: dict = {}
    for row in rows:
        if row.in_scope is False:
            continue
        by_resource.setdefault(row.resource, []).append(row)
        bodies = bodies_by_row[row.key]
        ref_cell = row.cell(row.reference) if row.reference else None
        context = []
        if row.has_object_id:
            context.append("the request key carries an object identifier")
        if row.personal_fields:
            context.append("personal-looking fields are present ("
                           + ", ".join(row.personal_fields) + ")")
        bonus = (15 if row.has_object_id else 0) + (15 if row.personal_fields else 0)
        for cell in row.cells:
            if cell.label == "not-captured":
                continue
            relation = _relation(cell.identity, row, ranks, anonymous)
            if not relation:
                continue
            ok = cell.status is not None and 200 <= cell.status <= 299
            matched = cell.label in ("same-as-baseline", "similar-to-baseline")

            # A different identity received the reference identity's content.
            if matched and relation != "anonymous" and context and ref_cell is not None:
                same = cell.label == "same-as-baseline"
                score = 40 + (20 if same else 10) + bonus + \
                    {"non-owner": 15, "lower-privilege": 10}.get(relation, 0)
                score = min(score, 100)
                found.append(Candidate(
                    kind="cross-identity-match", priority=_priority(score), score=score,
                    key=row.key, identity=cell.identity,
                    reason=(f"Identity '{cell.identity}' {_RELATION_TEXT[relation]} and its "
                            f"response is {cell.label} (reference '{row.reference}'); "
                            + "; ".join(context) + "."),
                    verify=("Compare the two captured responses by hand and check whether this "
                            "identity is meant to read this object under the application's "
                            "rules."),
                    confidence=0.9 if same else 0.7,
                    cells=(_cell_ref(row.key, ref_cell), _cell_ref(row.key, cell)),
                ))

            # An unauthenticated identity received content similar to an authenticated one.
            if relation == "anonymous" and ok:
                body = bodies.get(cell.identity)
                partner = None
                same = False
                if matched and ref_cell is not None:
                    partner, same = ref_cell, cell.label == "same-as-baseline"
                elif body is not None and body.comparable:
                    for other in row.cells:
                        other_body = bodies.get(other.identity)
                        if other.identity in anonymous or other.identity == cell.identity \
                                or other_body is None or not other_body.comparable:
                            continue
                        value, _, identical = _similarity(other_body, body)
                        if identical or value >= threshold:
                            partner, same = other, identical
                            break
                if partner is not None:
                    score = min(30 + (20 if same else 10) + bonus, 100)
                    found.append(Candidate(
                        kind="anonymous-match", priority=_priority(score), score=score,
                        key=row.key, identity=cell.identity,
                        reason=(f"Unauthenticated identity '{cell.identity}' received a 2xx "
                                f"response {'equal' if same else 'similar'} to the one for "
                                f"authenticated identity '{partner.identity}'"
                                + ("; " + "; ".join(context) if context else "") + "."),
                        verify=("Check by hand whether this resource is meant to be public; "
                                "compare the unauthenticated and the authenticated response "
                                "field by field."),
                        confidence=0.9 if same else 0.7,
                        cells=(_cell_ref(row.key, partner), _cell_ref(row.key, cell)),
                    ))

            # A state-changing request was answered 2xx for an identity that is not the owner.
            if row.state_changing and ok:
                score = 45 + (15 if row.has_object_id else 0) + {
                    "anonymous": 25, "non-owner": 20, "lower-privilege": 15,
                }.get(relation, 5)
                cells = (_cell_ref(row.key, cell),)
                if ref_cell is not None and ref_cell.label != "not-captured" \
                        and ref_cell.identity != cell.identity:
                    cells = (_cell_ref(row.key, ref_cell),) + cells
                found.append(Candidate(
                    kind="state-change-accepted", priority=_priority(score), score=score,
                    key=row.key, identity=cell.identity,
                    reason=(f"{row.method} was answered {cell.status} for identity "
                            f"'{cell.identity}', which {_RELATION_TEXT[relation]}"
                            + ("; the request key carries an object identifier"
                               if row.has_object_id else "") + "."),
                    verify=("Check by hand, as the owner, whether the object's state changed "
                            "after this captured request; a 2xx status alone does not show "
                            "that the change was applied."),
                    confidence=0.6,
                    cells=cells,
                ))

    # Denied for one method, 2xx for a sibling method on the same resource path.
    for resource in sorted(by_resource):
        group = by_resource[resource]
        if len(group) < 2:
            continue
        identities = [cell.identity for cell in group[0].cells]
        for identity in identities:
            denied, allowed = [], []
            for row in group:
                # The owner's (or a more privileged identity's) own access is not of interest.
                if not _relation(identity, row, ranks, anonymous):
                    continue
                cell = row.cell(identity)
                if cell is None or cell.label == "not-captured":
                    continue
                if cell.label in ("denied", "redirect-to-login"):
                    denied.append((row, cell))
                elif cell.status is not None and 200 <= cell.status <= 299 \
                        and row.method != "OPTIONS":
                    allowed.append((row, cell))
            denied_methods = {row.method for row, _ in denied}
            allowed = [(row, cell) for row, cell in allowed if row.method not in denied_methods]
            if not denied or not allowed:
                continue
            changing = any(row.state_changing for row, _ in allowed)
            has_id = any(row.has_object_id for row, _ in denied + allowed)
            score = 45 + (25 if changing else 10) + (10 if has_id else 0)
            pairs = (denied + allowed)[:_MAX_CANDIDATE_CELLS]
            found.append(Candidate(
                kind="inconsistent-denial", priority=_priority(score), score=score,
                key=allowed[0][0].key, identity=identity,
                reason=(f"Identity '{identity}' was denied for "
                        f"{', '.join(sorted(denied_methods))} but answered 2xx for "
                        f"{', '.join(sorted({row.method for row, _ in allowed}))} on the same "
                        "resource path."),
                verify=("Read the captured responses for each method by hand and check "
                        "whether the access rule for this resource is meant to differ by "
                        "method."),
                confidence=0.6,
                cells=tuple(_cell_ref(row.key, cell) for row, cell in pairs),
            ))
    found.sort(key=lambda c: (-c.score, c.kind, c.key, c.identity))
    return found


def _coverage(rows: list, identity_order: tuple, captured: set) -> tuple:
    gaps: list = []
    total_cells = len(rows) * len(identity_order)
    missing: dict = {name: [] for name in identity_order}
    single = []
    no_reference = []
    no_owner = []
    captured_cells = 0
    for row in rows:
        present = [cell.identity for cell in row.cells if cell.label != "not-captured"]
        captured_cells += len(present)
        for cell in row.cells:
            if cell.label == "not-captured":
                missing[cell.identity].append(row.key)
        if len(present) == 1:
            single.append((row.key, present[0]))
        if row.owner and row.owner not in present:
            no_owner.append(row)
        elif row.reference and row.reference not in present:
            no_reference.append(row)
    for name in identity_order:
        if name not in captured:
            gaps.append(CoverageGap(
                kind="identity-without-captures", identity=name, count=len(rows),
                detail=f"No request was captured for identity '{name}'.",
            ))
    for name in identity_order:
        keys = missing[name]
        if keys and name in captured:
            gaps.append(CoverageGap(
                kind="identity-missing-keys", identity=name, count=len(keys),
                examples=tuple(keys[:_MAX_EXAMPLES]),
                detail=f"{len(keys)} request key(s) were not captured for identity '{name}'.",
            ))
    for key, identity in single:
        gaps.append(CoverageGap(
            kind="single-identity-key", identity=identity, key=key, count=1,
            detail=f"Captured for identity '{identity}' only; nothing to compare with.",
        ))
    for row in no_owner:
        gaps.append(CoverageGap(
            kind="owner-not-captured", identity=row.owner, key=row.key, count=1,
            detail=f"The declared owner '{row.owner}' has no capture for this request key.",
        ))
    for row in no_reference:
        gaps.append(CoverageGap(
            kind="reference-not-captured", identity=row.reference, key=row.key, count=1,
            detail=f"The reference identity '{row.reference}' has no capture for this "
                   "request key.",
        ))
    coverage = [
        ("keys", len(rows)),
        ("identities", len(identity_order)),
        ("cells", total_cells),
        ("cells_captured", captured_cells),
        ("cells_not_captured", total_cells - captured_cells),
        ("single_identity_keys", len(single)),
        ("identities_without_captures", sum(1 for n in identity_order if n not in captured)),
    ]
    return gaps, coverage


# ---------------------------------------------------------------------------
# Rendering and signals
# ---------------------------------------------------------------------------

def _as_result(result: Any) -> MatrixResult:
    if isinstance(result, MatrixResult):
        return result
    if isinstance(result, (list, tuple)):
        return build_matrix(result)
    raise ValueError("expected a MatrixResult or a list of observations")


def _bounded_int(value: Any, what: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{what} must be an integer")
    return max(low, min(value, high))


_MD_ESCAPES = (("\\", "\\\\"), ("|", "\\|"), ("`", "'"), ("<", "&lt;"), (">", "&gt;"),
               ("[", "\\["), ("]", "\\]"))


def _md(value: Any, limit: int) -> str:
    text = clip(value, limit)
    for old, new in _MD_ESCAPES:
        text = text.replace(old, new)
    return text


def render_markdown(result: Any, *, max_rows: int = 50) -> str:
    """Markdown table of the matrix: one line per request key, one column per identity.

    Bounded to ``max_rows`` (1..500) rows; cell text is status, label and
    similarity only, never body or header content.
    """
    result = _as_result(result)
    max_rows = _bounded_int(max_rows, "max_rows", 1, 500)
    header = ["request"] + [
        _md(name, 40) + (" (baseline)" if name == result.baseline else "")
        for name in result.identities
    ]
    lines = [
        "| " + " | ".join(header) + " |",
        "| " + " | ".join(["---"] * len(header)) + " |",
    ]
    for row in result.rows[:max_rows]:
        cells = [_md(row.key, 100) + (" (out of scope)" if row.in_scope is False else "")]
        for cell in row.cells:
            if cell.label == "not-captured":
                cells.append("not-captured")
                continue
            text = f"{cell.status if cell.status is not None else '-'} {cell.label}"
            if cell.similarity is not None:
                text += f" {cell.similarity:.2f}"
            cells.append(text)
        lines.append("| " + " | ".join(cells) + " |")
    hidden = len(result.rows) - min(len(result.rows), max_rows)
    lines.append("")
    if not result.rows:
        lines.append("No request keys captured.")
    if hidden > 0:
        lines.append(f"{hidden} more request key(s) not shown.")
    lines.append(f"{len(result.candidates)} review candidate(s), {len(result.gaps)} coverage "
                 "gap(s).")
    lines.append(STATEMENT)
    return "\n".join(lines)


_KIND_TITLES = {
    "cross-identity-match": "response matches the reference identity's",
    "anonymous-match": "unauthenticated response matches an authenticated one",
    "state-change-accepted": "state-changing request answered 2xx",
    "inconsistent-denial": "denied for one method, 2xx for a sibling method",
}


def to_signals(result: Any, *, max_signals: int = 50) -> list:
    """Bounded, sorted review signals: one per candidate plus a coverage summary.

    Severity is the reading priority of the candidate, never a verdict.
    """
    result = _as_result(result)
    max_signals = _bounded_int(max_signals, "max_signals", 1, MAX_SIGNALS)
    signals = []
    for candidate in result.candidates[:MAX_SIGNALS]:
        evidence = "; ".join(
            f"{ref['identity']} {ref['status'] if ref['status'] is not None else '-'} "
            f"{ref['label']}"
            + (f" (similarity {ref['similarity']})" if ref["similarity"] is not None else "")
            for ref in candidate.cells
        )
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.{candidate.kind}",
            title=clip(f"Review candidate for identity '{candidate.identity}': "
                       f"{_KIND_TITLES[candidate.kind]} on {candidate.key}", 240),
            severity=candidate.priority,
            confidence=candidate.confidence,
            evidence=evidence,
            location=clip(f"{candidate.key} [{candidate.identity}]", 300),
            detail={
                "score": candidate.score,
                "reason": candidate.reason,
                "verify": candidate.verify,
                "cells": [dict(ref) for ref in candidate.cells],
                "note": STATEMENT,
            },
        ))
    if result.gaps:
        kinds = Counter(gap.kind for gap in result.gaps)
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.coverage-gaps",
            title=f"Coverage gaps observed: {len(result.gaps)} item(s) not yet captured",
            severity="info",
            confidence=0.9,
            evidence=", ".join(f"{kind}: {count}" for kind, count in sorted(kinds.items())),
            location="matrix",
            detail={"kinds": dict(sorted(kinds.items())),
                    "coverage": {name: count for name, count in result.coverage}},
        ))
    if result.truncated:
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.truncated",
            title="Matrix is partial: an input bound was reached",
            severity="info",
            confidence=1.0,
            evidence=", ".join(result.truncations),
            location="matrix",
            detail={"truncations": list(result.truncations)},
        ))
    return sort_signals(signals)[:max_signals]
