"""Object property gap review from captured API exchanges.

A reviewer looking at object-property-level authorisation (excessive data
exposure and mass assignment in the OWASP API list) first needs to know, per
resource, which properties a client *sends* when it creates or updates an
object and which properties the server *returns* for it. This module derives
that comparison from exchanges the operator already captured and ranks the
properties worth reading by hand. It is offline and pure: it sends nothing,
builds no requests and proposes no values to send.

``review_property_gaps(exchanges, documented_fields=None)`` takes a list of
dicts ``{method, url, request_body, request_content_type, status,
response_body, identity}`` and returns a ``PropertyGapReport``:

* exchanges are grouped per resource (path template with numeric, UUID, hex and
  token-shaped segments collapsed to ``{id}``; a trailing ``{id}`` is dropped so
  ``POST /users`` and ``PATCH /users/7`` describe the same resource),
* JSON bodies are flattened to field paths (``user.role``, ``items[].price``)
  with the JSON type of each value,
* per resource it lists fields sent in write requests, fields returned,
  response-only and request-only fields, fields reflected with the sent value,
  fields sent with a 2xx answer that the response did not include, and the
  difference between the create and the update request shape,
* field names are sorted into neutral review classes by name pattern, and
* ``ReviewCandidate`` rows say what to read first and what to verify by hand.

Limits, stated plainly:

* Everything is a *review candidate* built from names and from what the capture
  contains. Nothing here is a statement about server behaviour, and "not seen"
  only means the capture does not hold it.
* "Response-only" does not show whether the server would accept or ignore the
  property; that is a manual check.
* Reflection is compared inside one exchange. A 2xx answer without the field
  does not show whether the value was stored.
* Exchanges about different objects of one resource are merged, so identity
  comparisons are per resource, not per object.
* Only 2xx responses contribute response fields. An exchange without a status
  is never counted as accepted.
* Envelope keys (``data``, ``items``, a key named after the resource ...) are
  unwrapped; paths are relative to the unwrapped object.
* Query parameters, headers, multipart and XML bodies are not analysed.
* Values are compared in memory and never stored. Samples are off by default;
  when enabled they are clipped to 40 characters, and never produced for
  credential-named fields or credential-shaped values. A secret written inside
  ordinary prose in a free-text field is not recognised.
* Work is bounded: ``MAX_EXCHANGES`` exchanges, ``MAX_RESOURCES`` resources,
  ``MAX_FIELDS_PER_RESOURCE`` field paths per resource, ``MAX_BODY_CHARS``
  characters per body and ``MAX_DEPTH`` nesting levels. What was cut is reported
  through ``truncated`` flags and notes.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import islice
from typing import Any, Mapping, Optional
from urllib.parse import parse_qsl, urlsplit

from raven.analyzers.base import Signal, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CANDIDATE_KINDS",
    "MAX_BODY_CHARS",
    "MAX_CANDIDATES",
    "MAX_DEPTH",
    "MAX_EXCHANGES",
    "MAX_FIELDS_PER_RESOURCE",
    "MAX_RESOURCES",
    "MAX_SAMPLE_CHARS",
    "MAX_SIGNALS",
    "REVIEW_CLASSES",
    "FieldClass",
    "FieldObservation",
    "PropertyGapReport",
    "ResourceReview",
    "ReviewCandidate",
    "classify_field",
    "flatten_fields",
    "resource_template",
    "review_property_gaps",
    "to_markdown",
    "to_signals",
]

ANALYZER = "mass_assignment"

MAX_EXCHANGES = 2_000
MAX_RESOURCES = 500
MAX_FIELDS_PER_RESOURCE = 2_000
MAX_BODY_CHARS = 500_000
MAX_DEPTH = 12
MAX_SAMPLE_CHARS = 40
MAX_CANDIDATES = 1_000
MAX_SIGNALS = 200
MAX_SUPPORT = 20                  # exchange indexes kept per observation
MAX_DOC_FIELDS = 2_000
MAX_NODES_PER_BODY = 20_000       # JSON nodes visited in one body
MAX_TOTAL_NODES = 2_000_000       # JSON nodes visited in one review
MAX_TOTAL_BODY_CHARS = 50_000_000
MAX_KEYS_PER_OBJECT = 2_000
MAX_ARRAY_ITEMS = 200
MAX_VALUES_PER_PATH = 50
MAX_FORM_FIELDS = 2_000
MAX_URL_CHARS = 8_192
MAX_PATH_SEGMENTS = 24
MAX_SEGMENT_CHARS = 80
MAX_NAME_CHARS = 80
MAX_PATH_CHARS = 400
MAX_LABEL_CHARS = 64
MAX_IDENTITIES = 50
MAX_TABLE_ROWS = 60
MAX_TABLE_RESOURCES = 50

REVIEW_CLASSES = (
    "privilege", "ownership", "state", "money", "security", "personal", "audit", "neutral",
)
_CLASS_RANK = {name: rank for rank, name in enumerate(REVIEW_CLASSES)}
_CLASS_LABEL = {
    "privilege": "privilege",
    "ownership": "ownership/tenancy",
    "state": "state/workflow",
    "money": "money/limits",
    "security": "identity/security",
    "personal": "personal data",
    "audit": "audit/internal",
    "neutral": "neutral",
}
# Classes whose response-only members look server-controlled.
_CONTROLLED = frozenset({"privilege", "ownership", "state", "money"})

KIND_RESPONSE_ONLY = "response-only-on-writable"
KIND_SENSITIVE = "sensitive-value-returned"
KIND_PERSONAL = "personal-data-returned"
KIND_DOC_READ_ONLY = "documented-read-only-sent"
KIND_CREATE_ONLY = "create-only-field"
KIND_UPDATE_ONLY = "update-only-field"
KIND_REFLECTED = "client-value-reflected"
CANDIDATE_KINDS = (
    KIND_RESPONSE_ONLY, KIND_SENSITIVE, KIND_PERSONAL, KIND_DOC_READ_ONLY,
    KIND_CREATE_ONLY, KIND_UPDATE_ONLY, KIND_REFLECTED,
)
_KIND_CONFIDENCE = {
    KIND_RESPONSE_ONLY: 0.4,
    KIND_SENSITIVE: 0.5,
    KIND_PERSONAL: 0.3,
    KIND_DOC_READ_ONLY: 0.6,
    KIND_CREATE_ONLY: 0.3,
    KIND_UPDATE_ONLY: 0.3,
    KIND_REFLECTED: 0.5,
}
_PRIORITIES = ("info", "low", "medium", "high")

_REFERENCES = (
    "https://owasp.org/API-Security/editions/2023/en/"
    "0xa3-broken-object-property-level-authorization/",
)

_MEASURED = (
    "Field paths sent in captured POST/PUT/PATCH request bodies compared with field paths "
    "returned in captured 2xx JSON responses, grouped per path template."
)
_LIMITS = (
    "Field classes come from name patterns only; a class sets a reading order and says "
    "nothing about server behaviour.",
    "'Response-only' means the capture holds no write request with that field; it does not "
    "show whether the server would accept or ignore it.",
    "Reflection compares the request and the response of one exchange; a 2xx answer without "
    "the field does not show whether the value was stored.",
    "Exchanges about different objects of one resource are merged, so identity comparisons "
    "are per resource, not per object.",
    "Only 2xx responses contribute response fields; an exchange without a status is not "
    "counted as accepted.",
    "Envelope keys such as data/items and a key named after the resource are unwrapped; "
    "field paths are relative to the unwrapped object.",
    "Query parameters, headers, multipart and XML bodies are not analysed.",
    "Nothing was sent to any host; the review describes captured data only.",
)

_WRITE_METHODS = frozenset({"POST", "PUT", "PATCH"})
_NO_BODY_METHODS = frozenset({"HEAD", "OPTIONS"})

_METHOD = re.compile(r"[A-Z]{1,12}")
_NUMERIC = re.compile(r"[0-9]{1,40}")
_UUID = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_HEX = re.compile(r"[0-9a-fA-F]{8,64}")
_OPAQUE = re.compile(r"[A-Za-z0-9_\-+=.~]{20,4096}")
_BASE64 = re.compile(r"[A-Za-z0-9+/]{32,4096}={0,2}")
_CAMEL = re.compile(r"([a-z0-9])([A-Z])")
_NON_ALNUM = re.compile(r"[^a-z0-9]+")
_BRACKET = re.compile(r"\[([^\[\]]{0,80})\]")
_DOC_INDEX = re.compile(r"\[(?:[0-9]{0,6}|\*)\]")
_FORM_SHAPE = re.compile(r"[A-Za-z0-9_.\[\]%+\-]{1,80}=")

# Built from pieces so no credential-shaped literal exists in this file.
_CRED_PREFIXES = (
    "sk" + "_", "pk" + "_", "rk" + "_", "gh" + "p_", "gh" + "o_", "gh" + "s_", "gh" + "u_",
    "github" + "_pat_", "glpat" + "-", "xo" + "x", "AK" + "IA", "AS" + "IA", "AI" + "za",
    "ey" + "J",
)
_AUTH_SCHEMES = ("Bearer ", "Basic ", "Token ")

_ENVELOPE_ANY = frozenset({"data", "result", "payload", "response"})
_ENVELOPE_RESPONSE = frozenset({"results", "items", "records", "rows", "objects", "list"})
_META_KEYS = frozenset({
    "meta", "metadata", "pagination", "paging", "page", "pages", "per_page", "page_size",
    "total", "total_count", "count", "links", "_links", "next", "previous", "prev", "cursor",
    "next_cursor", "has_more", "limit", "offset", "success", "ok", "status", "code",
    "message", "error", "errors", "included", "jsonapi", "request_id",
})

# ---------------------------------------------------------------------------
# field classification
# ---------------------------------------------------------------------------

_SEC_PREFIX = (
    "password", "passwd", "pwd", "mfa", "totp", "secret", "token", "credential", "apikey",
    "passphrase",
)
_SEC_TOKENS = frozenset({
    "otp", "jwt", "cookie", "cookies", "session", "sessions", "sessionid", "sid", "bearer",
    "pin", "cvv", "cvc", "salt", "signature", "hmac", "authorization", "2fa",
})
_SEC_PAIRS = (
    "api_key", "access_key", "secret_key", "private_key", "signing_key", "auth_key",
    "encryption_key", "recovery_code", "backup_code", "security_answer", "two_factor",
    "card_number", "credit_card",
)
_SEC_STATE_SUFFIX = frozenset({
    "enabled", "disabled", "required", "verified", "enforced", "active", "set", "exists",
    "configured", "confirmed", "status", "state",
})
_SEC_STATE_PREFIX = frozenset({"has", "is", "requires", "needs"})
_SEC_META_SUFFIX = frozenset({
    "type", "count", "expires", "expiry", "at", "in", "length", "policy", "ttl", "hint",
    "url", "uri", "endpoint", "algorithm", "alg", "age", "name", "label", "prefix", "last4",
})
_AUDIT_SUFFIX = frozenset({"at", "by", "on", "ts", "timestamp"})
_AUDIT_NAMES = frozenset({
    "id", "uuid", "guid", "v", "etag", "rev", "revision", "version", "created", "updated",
    "modified",
})
_AUDIT_TOKENS = frozenset({
    "internal", "debug", "flags", "trace", "feature", "features", "experiment", "experiments",
})
_PRIV_TOKENS = frozenset({
    "role", "roles", "admin", "administrator", "superuser", "superadmin", "staff",
    "permission", "permissions", "scope", "scopes", "group", "groups", "privilege",
    "privileges", "acl", "acls", "capability", "capabilities", "entitlement", "entitlements",
    "sudo", "moderator", "grants",
})
_PRIV_NAMES = frozenset({"user_type", "account_type", "access_level", "user_level", "auth_level"})
_OWNER_TOKENS = frozenset({"owner", "owners", "tenant", "tenants", "tenancy"})
_OWNER_SUBJECTS = frozenset({
    "user", "account", "org", "organization", "organisation", "tenant", "team", "customer",
    "workspace", "company", "merchant", "owner", "member",
})
_OWNER_SUFFIX = frozenset({"id", "ids", "uuid", "guid", "ref"})
_STATE_TOKENS = frozenset({
    "status", "state", "verified", "approved", "enabled", "disabled", "locked", "unlocked",
    "active", "inactive", "banned", "suspended", "kyc", "confirmed", "activated", "blocked",
    "archived", "published", "deleted", "stage", "workflow", "moderated", "trusted",
    "frozen", "approval", "verification",
})
_MONEY_TOKENS = frozenset({
    "price", "prices", "amount", "amounts", "balance", "credit", "credits", "discount",
    "discounts", "quota", "quotas", "plan", "tier", "fee", "fees", "cost", "costs", "total",
    "subtotal", "limit", "limits", "coupon", "refund", "payout", "tax", "subscription",
    "paid", "salary", "wallet", "billing", "currency", "premium", "trial",
})
_PERSONAL_TOKENS = frozenset({
    "email", "emails", "phone", "mobile", "telephone", "msisdn", "address", "addresses",
    "street", "zip", "zipcode", "postcode", "postal", "dob", "birthdate", "birthday",
    "birth", "ssn", "sin", "nin", "passport", "iban", "firstname", "lastname", "surname",
    "fullname", "gender", "latitude", "longitude", "nationality",
})
_PERSONAL_PAIRS = (
    "first_name", "last_name", "full_name", "tax_id", "national_id", "social_security",
    "date_of_birth",
)


@dataclass(frozen=True)
class FieldClass:
    """Review class of one field name, with the name pattern that put it there."""

    review_class: str = "neutral"
    reason: str = ""
    sensitive_name: bool = False      # values of this field are never output
    metadata_like: bool = False       # name reads as data *about* a credential

    def to_dict(self) -> dict:
        return {
            "review_class": self.review_class,
            "label": _CLASS_LABEL[self.review_class],
            "reason": self.reason,
            "sensitive_name": self.sensitive_name,
            "metadata_like": self.metadata_like,
        }


_NEUTRAL = FieldClass()


def _first_hit(tokens: list, words: frozenset) -> str:
    for token in tokens:
        if token in words:
            return token
    return ""


@lru_cache(maxsize=4096)
def _classify_name(name: str) -> FieldClass:
    raw = name[:MAX_NAME_CHARS]
    norm = _NON_ALNUM.sub("_", _CAMEL.sub(r"\1_\2", raw).lower()).strip("_")
    if not norm:
        return _NEUTRAL
    tokens = norm.split("_")

    hit = ""
    for token in tokens:
        if token in _SEC_TOKENS or token.startswith(_SEC_PREFIX):
            hit = token
            break
    if not hit:
        for pair in _SEC_PAIRS:
            if pair in norm:
                hit = pair
                break
    if hit:
        if tokens[-1] in _SEC_STATE_SUFFIX or tokens[0] in _SEC_STATE_PREFIX:
            return FieldClass("state", f"name reads as a flag about a credential ('{hit}')",
                              sensitive_name=True)
        if len(tokens) > 1 and tokens[-1] in _SEC_META_SUFFIX:
            return FieldClass("security", f"name reads as data about a credential ('{hit}')",
                              sensitive_name=True, metadata_like=True)
        return FieldClass("security", f"name matches a credential pattern ('{hit}')",
                          sensitive_name=True)

    if len(tokens) > 1 and tokens[-1] in _AUDIT_SUFFIX:
        return FieldClass("audit", f"timestamp or actor suffix ('_{tokens[-1]}')")
    hit = _first_hit(tokens, _PRIV_TOKENS)
    if hit or norm in _PRIV_NAMES:
        return FieldClass("privilege", f"name matches a privilege pattern ('{hit or norm}')")
    hit = _first_hit(tokens, _OWNER_TOKENS)
    if hit:
        return FieldClass("ownership", f"name matches an ownership pattern ('{hit}')")
    if len(tokens) > 1 and tokens[-1] in _OWNER_SUFFIX and tokens[-2] in _OWNER_SUBJECTS:
        return FieldClass(
            "ownership", f"name matches an ownership pattern ('{tokens[-2]}_{tokens[-1]}')")
    hit = _first_hit(tokens, _STATE_TOKENS)
    if hit:
        return FieldClass("state", f"name matches a state pattern ('{hit}')")
    hit = _first_hit(tokens, _MONEY_TOKENS)
    if hit:
        return FieldClass("money", f"name matches a money or limit pattern ('{hit}')")
    hit = _first_hit(tokens, _PERSONAL_TOKENS)
    if not hit:
        for pair in _PERSONAL_PAIRS:
            if pair in norm:
                hit = pair
                break
    if hit:
        return FieldClass("personal", f"name matches a personal-data pattern ('{hit}')")
    if raw.startswith("_"):
        return FieldClass("audit", "leading underscore")
    if norm in _AUDIT_NAMES:
        return FieldClass("audit", f"identifier or revision name ('{norm}')")
    hit = _first_hit(tokens, _AUDIT_TOKENS)
    if hit:
        return FieldClass("audit", f"name matches an internal pattern ('{hit}')")
    return _NEUTRAL


def _path_names(path: str) -> list:
    names = []
    for part in path[:MAX_PATH_CHARS].split("."):
        part = part.replace("[]", "")
        if part:
            names.append(part)
    return names


def classify_field(path: Any) -> FieldClass:
    """Review class of a field path, decided by name patterns only.

    The last name of the path decides. When it is neutral or audit-like and an
    ancestor is a privilege or credential container (``permissions[].id``,
    ``credentials.value``), the ancestor's class is inherited.
    """
    if not isinstance(path, str):
        raise ValueError("field path must be a string")
    names = _path_names(path)
    if not names:
        return _NEUTRAL
    leaf = _classify_name(names[-1])
    if leaf.review_class not in ("neutral", "audit"):
        return leaf
    for ancestor in reversed(names[-7:-1]):
        found = _classify_name(ancestor)
        if found.review_class == "security" and not found.metadata_like:
            return FieldClass("security", f"nested under '{clip(ancestor, 40)}'",
                              sensitive_name=True,
                              metadata_like=leaf.review_class == "audit")
        if found.review_class == "privilege":
            return FieldClass("privilege", f"nested under '{clip(ancestor, 40)}'")
    return leaf


# ---------------------------------------------------------------------------
# small helpers
# ---------------------------------------------------------------------------

def _has_digit_and_letter(text: str) -> bool:
    return any(c.isdigit() for c in text) and any(c.isalpha() for c in text)


def _credential_shaped(value: Any) -> bool:
    """True when ``value`` has the shape of a token, key or other credential."""
    text = str(value)[:4096].strip()
    if len(text) < 8:
        return False
    if text.startswith("-----BEGIN"):
        return True
    for scheme in _AUTH_SCHEMES:
        if text.startswith(scheme):
            rest = text[len(scheme):]
            return len(rest) >= 8 and " " not in rest
    if len(text) >= 12 and text.startswith(_CRED_PREFIXES) and " " not in text:
        return True
    if _OPAQUE.fullmatch(text) and _has_digit_and_letter(text):
        return True
    return bool(_BASE64.fullmatch(text)) and _has_digit_and_letter(text)


def _dynamic_token(text: str) -> bool:
    """True for a path segment or JSON key that is an identifier or token, not a name.

    Stricter than ``_credential_shaped`` so long descriptive names with one digit
    (``address_line_1_secondary``) stay readable.
    """
    if _NUMERIC.fullmatch(text) or _UUID.fullmatch(text):
        return True
    if _HEX.fullmatch(text) and any(c.isdigit() for c in text):
        return True
    if text.startswith("-----BEGIN"):
        return True
    if not (_OPAQUE.fullmatch(text) or _BASE64.fullmatch(text)):
        return False
    digits = sum(c.isdigit() for c in text)
    if text.startswith(_CRED_PREFIXES) and digits:
        return True
    uppers = sum(c.isupper() for c in text)
    lowers = sum(c.islower() for c in text)
    return digits >= 4 or (digits >= 2 and uppers >= 3 and lowers >= 3)


def _field_name(key: Any) -> str:
    """Printable, bounded field name; identifier-shaped keys collapse to ``{key}``."""
    text = clip(key if isinstance(key, str) else str(key)[:MAX_NAME_CHARS * 4], MAX_NAME_CHARS)
    if not text:
        return "(empty)"
    if _dynamic_token(text):
        return "{key}"
    return text


def _json_type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "integer"
    if isinstance(value, float):
        return "number"
    if isinstance(value, str):
        return "string"
    if isinstance(value, Mapping):
        return "object"
    if isinstance(value, (list, tuple)):
        return "array"
    return "other"


def _as_text(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _scalar_equal(left: Any, right: Any) -> bool:
    if type(left) is type(right):
        return left == right
    numeric = (int, float)
    if (isinstance(left, numeric) and isinstance(right, numeric)
            and not isinstance(left, bool) and not isinstance(right, bool)):
        return left == right
    # A form-encoded "5" and a JSON 5 describe the same sent value.
    return _as_text(left) == _as_text(right)


class _Leaf:
    __slots__ = ("types", "values", "comparable")

    def __init__(self) -> None:
        self.types: set = set()
        self.values: list = []
        self.comparable = True


def _same_values(left: _Leaf, right: _Leaf) -> bool:
    if len(left.values) != len(right.values):
        return False
    return all(_scalar_equal(a, b) for a, b in zip(left.values, right.values))


def _flatten(root: Any, max_depth: int, max_nodes: int) -> tuple:
    """Flatten parsed JSON to ``{path: _Leaf}``; returns (fields, nodes visited, truncated)."""
    fields: dict = {}
    truncated = False
    nodes = 0
    stack = [(root, "", 0)]
    while stack:
        node, path, depth = stack.pop()
        nodes += 1
        if nodes > max_nodes:
            truncated = True
            break
        kind = _json_type(node)
        if kind == "object":
            if depth >= max_depth:
                truncated = True
                kind = "object"
            elif node:
                children = list(islice(node.items(), MAX_KEYS_PER_OBJECT + 1))
                if len(children) > MAX_KEYS_PER_OBJECT:
                    truncated = True
                    children.pop()
                for key, child in reversed(children):
                    name = _field_name(key)
                    stack.append((child, f"{path}.{name}" if path else name, depth + 1))
                continue
        elif kind == "array":
            path = path + "[]"
            if depth >= max_depth:
                truncated = True
            elif node:
                if len(node) > MAX_ARRAY_ITEMS:
                    truncated = True
                for child in reversed(node[:MAX_ARRAY_ITEMS]):
                    stack.append((child, path, depth + 1))
                continue
        if not path or len(path) > MAX_PATH_CHARS:
            truncated = truncated or bool(path)
            continue
        leaf = fields.get(path)
        if leaf is None:
            leaf = fields[path] = _Leaf()
        leaf.types.add(kind)
        if kind in ("object", "array", "other"):
            leaf.comparable = leaf.comparable and kind != "other"
        elif len(leaf.values) < MAX_VALUES_PER_PATH:
            leaf.values.append(node)
        else:
            leaf.comparable = False
    return fields, nodes, truncated


def _strip_list_prefix(fields: dict) -> dict:
    out: dict = {}
    for path, leaf in fields.items():
        if path.startswith("[]."):
            path = path[3:]
        elif path.startswith("[]"):
            path = path[2:]
        if not path:
            continue
        known = out.get(path)
        if known is None:
            out[path] = leaf
        else:
            known.types |= leaf.types
            known.comparable = False
    return out


def flatten_fields(value: Any, *, max_depth: int = MAX_DEPTH,
                   max_fields: int = MAX_FIELDS_PER_RESOURCE) -> dict:
    """Field paths of a JSON value mapped to the sorted JSON types seen at each path.

    ``value`` is parsed JSON or JSON text. Values are not returned. Raises
    ``ValueError`` for text that is not JSON or is longer than ``MAX_BODY_CHARS``.
    """
    if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 1:
        raise ValueError("max_depth must be a positive integer")
    if not isinstance(max_fields, int) or isinstance(max_fields, bool) or max_fields < 1:
        raise ValueError("max_fields must be a positive integer")
    if isinstance(value, (bytes, bytearray)):
        value = bytes(value[:MAX_BODY_CHARS * 4 + 1]).decode("utf-8", "replace")
    if isinstance(value, str):
        if len(value) > MAX_BODY_CHARS:
            raise ValueError("JSON text is longer than MAX_BODY_CHARS")
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            raise ValueError("text is not valid JSON") from None
    fields, _, _ = _flatten(value, min(max_depth, MAX_DEPTH), MAX_NODES_PER_BODY)
    return {path: tuple(sorted(fields[path].types)) for path in sorted(fields)[:max_fields]}


def _segment(segment: str) -> str:
    if len(segment) > MAX_SEGMENT_CHARS or _dynamic_token(segment):
        return "{id}"
    return clip(segment, MAX_SEGMENT_CHARS) or "{id}"


def _split_url(url: Any) -> Optional[tuple]:
    """(host, template segments) of a URL or bare path; ``None`` when unusable."""
    if not isinstance(url, str):
        return None
    text = url[:MAX_URL_CHARS].strip()
    if not text:
        return None
    try:
        parts = urlsplit(text)
        host = (parts.hostname or "").lower()
        try:
            port = parts.port
        except ValueError:
            port = None
    except ValueError:
        return None
    if port is not None:
        host = f"{host}:{port}"
    raw = [part for part in parts.path.split("/") if part]
    segments = [_segment(part) for part in raw[:MAX_PATH_SEGMENTS]]
    if len(raw) > MAX_PATH_SEGMENTS:
        segments.append("{rest}")
    return clip(host, 255), segments


def resource_template(url: Any) -> str:
    """Path template of a URL or path: numeric, UUID, hex and token-shaped segments become ``{id}``.

    The query string and host are dropped. Raises ``ValueError`` for input that
    is not a usable URL or path.
    """
    split = _split_url(url)
    if split is None:
        raise ValueError("url must be a non-empty URL or path string")
    return "/" + "/".join(split[1])


def _resource_path(segments: list) -> tuple:
    """Resource path (trailing ``{id}`` dropped) and whether the URL named one object."""
    kept = list(segments)
    is_item = False
    while kept and kept[-1] == "{id}":
        kept.pop()
        is_item = True
    return "/" + "/".join(kept), is_item


def _nouns(path: str) -> frozenset:
    """Lower-case names an envelope key may carry for this resource (``users`` -> ``user``)."""
    for segment in reversed(path.split("/")):
        if segment and not segment.startswith("{"):
            word = segment.lower()[:MAX_NAME_CHARS]
            out = {word}
            if word.endswith("ies") and len(word) > 4:
                out.add(word[:-3] + "y")
            elif word.endswith("s") and len(word) > 2:
                out.add(word[:-1])
            return frozenset(out)
    return frozenset()


def _unwrap(body: Any, nouns: frozenset, is_response: bool) -> Any:
    """Remove up to two envelope levels (``{"data": {...}, "meta": ...}``)."""
    names = _ENVELOPE_ANY | nouns
    if is_response:
        names = names | _ENVELOPE_RESPONSE
    for _ in range(2):
        if not isinstance(body, Mapping) or not 0 < len(body) <= 32:
            break
        inner = [key for key, value in body.items()
                 if isinstance(key, str) and key.lower() in names
                 and isinstance(value, (Mapping, list))]
        if len(inner) != 1:
            break
        if any(not (isinstance(key, str) and key.lower() in _META_KEYS)
               for key in body if key != inner[0]):
            break
        body = body[inner[0]]
    return body


def _form_key_path(key: str) -> str:
    key = key[:MAX_PATH_CHARS]
    cut = key.find("[")
    base, rest = (key, "") if cut < 0 else (key[:cut], key[cut:])
    names = [_field_name(part) for part in base.split(".")[:MAX_DEPTH] if part]
    path = ".".join(names) or "(empty)"
    for part in _BRACKET.findall(rest)[:MAX_DEPTH]:
        if not part or part.isdigit():
            path += "[]"
        else:
            path += "." + _field_name(part)
    return path


def _form_fields(text: str, nouns: frozenset) -> tuple:
    truncated = False
    try:
        pairs = parse_qsl(text, keep_blank_values=True, max_num_fields=MAX_FORM_FIELDS)
    except ValueError:
        truncated = True
        kept = "&".join(text.split("&", MAX_FORM_FIELDS)[:MAX_FORM_FIELDS])
        try:
            pairs = parse_qsl(kept, keep_blank_values=True)
        except ValueError:
            pairs = []
    fields: dict = {}
    for key, value in pairs:
        path = _form_key_path(key)
        leaf = fields.get(path)
        if leaf is None:
            leaf = fields[path] = _Leaf()
        leaf.types.add("string")
        if len(leaf.values) < MAX_VALUES_PER_PATH:
            leaf.values.append(value)
        else:
            leaf.comparable = False
    # ``user[role]=...`` on /users is the same envelope a JSON ``{"user": {...}}`` is.
    heads = {path.split(".", 1)[0] for path in fields}
    if len(heads) == 1 and all("." in path for path in fields):
        head = next(iter(heads))
        if head.lower() in (_ENVELOPE_ANY | nouns):
            fields = {path.split(".", 1)[1]: leaf for path, leaf in fields.items()}
    return fields, truncated


def _md(text: Any) -> str:
    return str(text).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'")


# ---------------------------------------------------------------------------
# result types
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class FieldObservation:
    """What the capture shows about one field path of one resource."""

    path: str
    review_class: str
    class_reason: str
    relation: str                     # both | response-only | request-only
    request_types: tuple = ()
    response_types: tuple = ()
    sent: int = 0                     # write requests carrying the field
    sent_2xx: int = 0                 # ... that were answered 2xx
    returned: int = 0                 # 2xx responses carrying the field
    in_create: bool = False
    in_update: bool = False
    reflection: str = ""              # equal | differs | mixed | not-reflected | reflected | ""
    documented: str = ""              # read-only | writable | ""
    redacted: bool = False            # values of this field are never output
    sample: Optional[str] = None
    exchanges: tuple = ()

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "review_class": self.review_class,
            "class_label": _CLASS_LABEL.get(self.review_class, self.review_class),
            "class_reason": self.class_reason,
            "relation": self.relation,
            "request_types": list(self.request_types),
            "response_types": list(self.response_types),
            "sent": self.sent,
            "sent_2xx": self.sent_2xx,
            "returned": self.returned,
            "in_create": self.in_create,
            "in_update": self.in_update,
            "reflection": self.reflection,
            "documented": self.documented,
            "redacted": self.redacted,
            "sample": self.sample,
            "exchanges": list(self.exchanges),
        }


@dataclass(frozen=True)
class ReviewCandidate:
    """One property to read by hand. A reading priority, never a verdict."""

    resource: str
    field: str
    review_class: str
    kind: str
    score: int
    priority: str                     # info | low | medium | high
    reason: str
    verify: str                       # what a human could check, in neutral words
    exchanges: tuple = ()
    list_endpoint: bool = False
    cross_identity: bool = False

    def to_dict(self) -> dict:
        return {
            "resource": self.resource,
            "field": self.field,
            "review_class": self.review_class,
            "class_label": _CLASS_LABEL.get(self.review_class, self.review_class),
            "kind": self.kind,
            "score": self.score,
            "priority": self.priority,
            "reason": self.reason,
            "verify": self.verify,
            "exchanges": list(self.exchanges),
            "list_endpoint": self.list_endpoint,
            "cross_identity": self.cross_identity,
        }


@dataclass(frozen=True)
class ResourceReview:
    """Request and response field shapes observed for one resource."""

    resource: str                     # host + path template, or the template alone
    host: str
    path: str
    methods: tuple = ()
    identities: tuple = ()
    writer_identities: tuple = ()
    exchange_count: int = 0
    write_count: int = 0
    write_2xx_count: int = 0
    create_count: int = 0             # 2xx create requests with a parsed body
    update_count: int = 0             # 2xx update requests with a parsed body
    response_count: int = 0           # 2xx responses with parsed fields
    list_response_count: int = 0
    skipped_bodies: int = 0
    exchanges: tuple = ()
    fields: tuple = ()
    request_fields: tuple = ()
    response_fields: tuple = ()
    response_only: tuple = ()
    request_only: tuple = ()
    echoed: tuple = ()
    not_reflected: tuple = ()
    value_differs: tuple = ()
    create_only: tuple = ()
    update_only: tuple = ()
    candidates: tuple = ()
    truncated: bool = False
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {
            "resource": self.resource,
            "host": self.host,
            "path": self.path,
            "methods": list(self.methods),
            "identities": list(self.identities),
            "writer_identities": list(self.writer_identities),
            "exchange_count": self.exchange_count,
            "write_count": self.write_count,
            "write_2xx_count": self.write_2xx_count,
            "create_count": self.create_count,
            "update_count": self.update_count,
            "response_count": self.response_count,
            "list_response_count": self.list_response_count,
            "skipped_bodies": self.skipped_bodies,
            "exchanges": list(self.exchanges),
            "fields": [item.to_dict() for item in self.fields],
            "request_fields": list(self.request_fields),
            "response_fields": list(self.response_fields),
            "response_only": list(self.response_only),
            "request_only": list(self.request_only),
            "echoed": list(self.echoed),
            "not_reflected": list(self.not_reflected),
            "value_differs": list(self.value_differs),
            "create_only": list(self.create_only),
            "update_only": list(self.update_only),
            "candidates": [item.to_dict() for item in self.candidates],
            "truncated": self.truncated,
            "notes": list(self.notes),
        }

    def to_markdown(self, max_rows: int = MAX_TABLE_ROWS) -> str:
        """Compact Markdown table of the fields of this resource (no values unless sampled)."""
        rows = max(1, min(int(max_rows), MAX_FIELDS_PER_RESOURCE))
        ordered = sorted(self.fields, key=lambda f: (_CLASS_RANK.get(f.review_class, 99), f.path))
        with_samples = any(item.sample is not None for item in ordered)
        lines = [
            f"### `{_md(self.resource)}`",
            "",
            f"{self.exchange_count} exchange(s): {self.write_count} write request(s), "
            f"{self.write_2xx_count} answered 2xx, {self.response_count} parsed response(s), "
            f"{self.list_response_count} list response(s).",
            "",
        ]
        header = ["field", "class", "request type", "response type", "relation", "reflection",
                  "documented"]
        if with_samples:
            header.append("sample")
        lines.append("| " + " | ".join(header) + " |")
        lines.append("|" + "|".join(" --- " for _ in header) + "|")
        for item in ordered[:rows]:
            cells = [
                f"`{_md(item.path)}`",
                _CLASS_LABEL.get(item.review_class, item.review_class),
                ", ".join(item.request_types) or "-",
                ", ".join(item.response_types) or "-",
                item.relation,
                item.reflection or "-",
                item.documented or "-",
            ]
            if with_samples:
                if item.redacted:
                    cells.append("[redacted]")
                else:
                    cells.append(_md(item.sample) if item.sample is not None else "-")
            lines.append("| " + " | ".join(cells) + " |")
        if len(ordered) > rows:
            lines.append("")
            lines.append(f"{len(ordered) - rows} more field(s) not shown.")
        if self.truncated:
            lines.append("")
            lines.append("Truncated: a cap was hit for this resource.")
        return "\n".join(lines)


@dataclass(frozen=True)
class PropertyGapReport:
    """Result of ``review_property_gaps``: per-resource shapes and ranked review candidates."""

    measured: str = _MEASURED
    resources: tuple = ()
    candidates: tuple = ()
    stats: dict = field(default_factory=dict)
    truncated: bool = False
    truncated_reasons: tuple = ()
    notes: tuple = ()
    limits: tuple = _LIMITS

    def to_dict(self) -> dict:
        return {
            "analyzer": ANALYZER,
            "measured": self.measured,
            "resources": [item.to_dict() for item in self.resources],
            "candidates": [item.to_dict() for item in self.candidates],
            "stats": dict(self.stats),
            "truncated": self.truncated,
            "truncated_reasons": list(self.truncated_reasons),
            "notes": list(self.notes),
            "limits": list(self.limits),
        }

    def to_markdown(self, max_resources: int = MAX_TABLE_RESOURCES,
                    max_rows: int = MAX_TABLE_ROWS) -> str:
        return to_markdown(self, max_resources=max_resources, max_rows=max_rows)

    def to_signals(self, max_signals: int = MAX_SIGNALS) -> list:
        return to_signals(self, max_signals=max_signals)


# ---------------------------------------------------------------------------
# accumulation
# ---------------------------------------------------------------------------

class _Hits:
    __slots__ = ("count", "idx")

    def __init__(self) -> None:
        self.count = 0
        self.idx: list = []

    def add(self, index: int) -> None:
        self.count += 1
        if len(self.idx) < MAX_SUPPORT:
            self.idx.append(index)


class _FieldAcc:
    __slots__ = ("cls", "req_types", "resp_types", "sent", "sent_2xx", "returned", "create",
                 "update", "same", "diff", "unreflected", "reflected", "list_hits",
                 "identities", "sample")

    def __init__(self, cls: FieldClass) -> None:
        self.cls = cls
        self.req_types: set = set()
        self.resp_types: set = set()
        self.sent = _Hits()
        self.sent_2xx = _Hits()
        self.returned = _Hits()
        self.create = _Hits()
        self.update = _Hits()
        self.same = _Hits()
        self.diff = _Hits()
        self.unreflected = _Hits()
        self.reflected = _Hits()
        self.list_hits = _Hits()
        self.identities: set = set()
        self.sample: Optional[str] = None


class _ResourceAcc:
    def __init__(self, host: str, path: str) -> None:
        self.host = host
        self.path = path
        self.nouns = _nouns(path)
        self.methods: set = set()
        self.identities: set = set()
        self.writers: set = set()
        self.fields: dict = {}
        self.seen = _Hits()
        self.writes = _Hits()
        self.writes_2xx = _Hits()
        self.creates = _Hits()
        self.updates = _Hits()
        self.responses = _Hits()
        self.lists = _Hits()
        self.skipped = 0
        self.truncated = False

    def field(self, path: str) -> Optional[_FieldAcc]:
        acc = self.fields.get(path)
        if acc is None:
            if len(self.fields) >= MAX_FIELDS_PER_RESOURCE:
                self.truncated = True
                return None
            acc = self.fields[path] = _FieldAcc(classify_field(path))
        return acc


class _Shape:
    __slots__ = ("fields", "is_list")

    def __init__(self, fields: dict, is_list: bool) -> None:
        self.fields = fields
        self.is_list = is_list


def _safe_sample(cls: FieldClass, value: Any) -> Optional[str]:
    if cls.sensitive_name or cls.review_class == "security":
        return None
    text = _as_text(value)
    if _credential_shaped(text) or any(_credential_shaped(word) for word in text[:400].split()):
        return redact(text, keep=0)
    if cls.review_class == "personal":
        return redact(text, keep=2)
    return clip(text, MAX_SAMPLE_CHARS)


class _Run:
    def __init__(self, include_samples: bool) -> None:
        self.include_samples = include_samples
        self.resources: dict = {}
        self.aliases: dict = {}
        self.nodes_left = MAX_TOTAL_NODES
        self.chars_left = MAX_TOTAL_BODY_CHARS
        self.reasons: list = []
        self.stats = {
            "exchanges_total": 0,
            "exchanges_used": 0,
            "invalid_items": 0,
            "dropped_by_resource_cap": 0,
            "write_requests": 0,
            "responses_used": 0,
            "responses_not_2xx": 0,
            "status_missing": 0,
            "form_request_bodies": 0,
            "non_json_request_bodies": 0,
            "non_json_response_bodies": 0,
            "oversized_bodies": 0,
            "bodies_cut_short": 0,
        }

    def flag(self, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)

    def label(self, value: Any) -> str:
        if isinstance(value, bool) or not isinstance(value, (str, int)):
            return ""
        text = clip(value, MAX_LABEL_CHARS)
        if not text:
            return ""
        if _credential_shaped(str(value)):
            # An operator may paste a token as the label; it must not travel to the output.
            key = str(value)[:4096]
            if key not in self.aliases:
                self.aliases[key] = f"redacted-identity-{len(self.aliases) + 1}"
            return self.aliases[key]
        return text

    def shape(self, raw: Any, content_type: str, is_request: bool,
              res: _ResourceAcc) -> Optional[_Shape]:
        """Parse and flatten one body; ``None`` when there is nothing usable."""
        side = "request" if is_request else "response"
        fields: Optional[dict] = None
        is_list = False
        truncated = False
        if raw is None:
            return None
        if isinstance(raw, (bytes, bytearray)):
            if len(raw) > MAX_BODY_CHARS * 4:
                raw = "x" * (MAX_BODY_CHARS + 1)
            else:
                raw = bytes(raw).decode("utf-8", "replace")
        if isinstance(raw, str):
            if len(raw) > MAX_BODY_CHARS:
                self.stats["oversized_bodies"] += 1
                res.skipped += 1
                res.truncated = True
                self.flag("a body longer than MAX_BODY_CHARS was skipped")
                return None
            if self.chars_left < len(raw):
                res.skipped += 1
                res.truncated = True
                self.flag("the total body budget was used up; later bodies were skipped")
                return None
            self.chars_left -= len(raw)
            text = raw.strip()
            if not text:
                return None
            parsed: Any = None
            kind = "non-json"
            if is_request and "x-www-form-urlencoded" in content_type:
                kind = "form"
            elif text[0] in "{[":
                try:
                    parsed = json.loads(text)
                    kind = "json"
                except (ValueError, RecursionError):
                    kind = "non-json"
            elif (is_request and "json" not in content_type and "xml" not in content_type
                  and _FORM_SHAPE.match(text) and not any(c.isspace() for c in text[:2000])):
                kind = "form"
            if kind == "form":
                self.stats["form_request_bodies"] += 1
                fields, truncated = _form_fields(text, res.nouns)
            elif kind == "json":
                raw = parsed
            else:
                self.stats[f"non_json_{side}_bodies"] += 1
                res.skipped += 1
                return None
        if fields is None:
            if not isinstance(raw, (Mapping, list, tuple)):
                return None          # a bare JSON scalar carries no field
            if isinstance(raw, tuple):
                raw = list(raw)
            body = _unwrap(raw, res.nouns, not is_request)
            if isinstance(body, tuple):
                body = list(body)
            is_list = isinstance(body, list)
            budget = min(MAX_NODES_PER_BODY, self.nodes_left)
            if budget <= 0:
                res.skipped += 1
                res.truncated = True
                self.flag("the total JSON node budget was used up; later bodies were skipped")
                return None
            fields, nodes, truncated = _flatten(body, MAX_DEPTH, budget)
            self.nodes_left -= nodes
            if is_list:
                fields = _strip_list_prefix(fields)
        if truncated:
            self.stats["bodies_cut_short"] += 1
            res.truncated = True
            self.flag("a body was deeper or larger than the per-body caps and was cut short")
        return _Shape(fields, is_list)

    def add(self, index: int, item: Any) -> None:
        if not isinstance(item, Mapping):
            self.stats["invalid_items"] += 1
            return
        split = _split_url(item.get("url"))
        if split is None:
            self.stats["invalid_items"] += 1
            return
        host, segments = split
        path, is_item = _resource_path(segments)
        key = (host, path)
        res = self.resources.get(key)
        if res is None:
            if len(self.resources) >= MAX_RESOURCES:
                self.stats["dropped_by_resource_cap"] += 1
                self.flag("more than MAX_RESOURCES resources; later resources were dropped")
                return
            res = self.resources[key] = _ResourceAcc(host, path)

        method = item.get("method")
        method = method.strip().upper()[:16] if isinstance(method, str) else ""
        if not _METHOD.fullmatch(method):
            method = "?"
        status = item.get("status")
        if isinstance(status, str) and status.strip().isdigit() and len(status.strip()) <= 3:
            status = int(status.strip())
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            status = None
        ok = status is not None and 200 <= status <= 299
        identity = self.label(item.get("identity"))
        content_type = item.get("request_content_type")
        content_type = content_type[:200].lower() if isinstance(content_type, str) else ""

        self.stats["exchanges_used"] += 1
        res.seen.add(index)
        res.methods.add(method)
        if identity and len(res.identities) < MAX_IDENTITIES:
            res.identities.add(identity)

        request: Optional[_Shape] = None
        if method in _WRITE_METHODS:
            self.stats["write_requests"] += 1
            res.writes.add(index)
            if ok:
                res.writes_2xx.add(index)
                if identity and len(res.writers) < MAX_IDENTITIES:
                    res.writers.add(identity)
            request = self.shape(item.get("request_body"), content_type, True, res)

        response: Optional[_Shape] = None
        if status is None:
            self.stats["status_missing"] += 1
        elif not ok:
            self.stats["responses_not_2xx"] += 1
        elif method not in _NO_BODY_METHODS:
            response = self.shape(item.get("response_body"), "", False, res)

        if request is not None and request.fields:
            is_create = method == "POST" and not is_item
            if ok:
                (res.creates if is_create else res.updates).add(index)
            for name, leaf in request.fields.items():
                acc = res.field(name)
                if acc is None:
                    continue
                acc.req_types |= leaf.types
                acc.sent.add(index)
                if ok:
                    acc.sent_2xx.add(index)
                    (acc.create if is_create else acc.update).add(index)
                if self.include_samples and acc.sample is None and leaf.values:
                    acc.sample = _safe_sample(acc.cls, leaf.values[0])

        if response is not None and response.fields:
            self.stats["responses_used"] += 1
            res.responses.add(index)
            if response.is_list:
                res.lists.add(index)
            for name, leaf in response.fields.items():
                acc = res.field(name)
                if acc is None:
                    continue
                acc.resp_types |= leaf.types
                acc.returned.add(index)
                if response.is_list:
                    acc.list_hits.add(index)
                if identity and len(acc.identities) < MAX_IDENTITIES:
                    acc.identities.add(identity)
                if self.include_samples and acc.sample is None and leaf.values:
                    acc.sample = _safe_sample(acc.cls, leaf.values[0])
            if request is not None and request.fields:
                comparable = not request.is_list and not response.is_list
                for name, leaf in request.fields.items():
                    acc = res.fields.get(name)
                    if acc is None:
                        continue
                    other = response.fields.get(name)
                    if other is None:
                        acc.unreflected.add(index)
                    elif not (comparable and leaf.comparable and other.comparable):
                        acc.reflected.add(index)
                    elif _same_values(leaf, other):
                        acc.same.add(index)
                    else:
                        acc.diff.add(index)


# ---------------------------------------------------------------------------
# documentation field list
# ---------------------------------------------------------------------------

_READ_ONLY_WORDS = frozenset({"read-only", "readonly", "read_only", "ro", "r", "read"})
_WRITABLE_WORDS = frozenset({
    "writable", "writeable", "read-write", "readwrite", "read_write", "rw", "write", "w",
})
_GROUP_KEYS = {
    "read_only": "read-only", "readonly": "read-only", "read-only": "read-only",
    "writable": "writable", "writeable": "writable", "read_write": "writable",
}


def _doc_access(marker: Any) -> str:
    if isinstance(marker, bool):
        return "writable" if marker else "read-only"
    if isinstance(marker, str):
        word = marker.strip().lower()[:32]
        if word in _READ_ONLY_WORDS:
            return "read-only"
        if word in _WRITABLE_WORDS:
            return "writable"
    raise ValueError("documented field access must be 'read-only' or 'writable'")


def _doc_path(path: Any) -> str:
    if not isinstance(path, str) or not path.strip():
        raise ValueError("documented field path must be a non-empty string")
    text = path.strip()[:MAX_PATH_CHARS]
    if text.startswith("$."):
        text = text[2:]
    text = _DOC_INDEX.sub("[]", text).replace(".*", "[]")
    return clip(text, MAX_PATH_CHARS)


def _doc_entry(entry: Any) -> tuple:
    """(path, access, resource path or "") from one documentation entry."""
    if isinstance(entry, (list, tuple)) and len(entry) == 2:
        return _doc_path(entry[0]), _doc_access(entry[1]), ""
    if not isinstance(entry, Mapping):
        raise ValueError("documented field entries must be dicts or (path, access) pairs")
    path = entry.get("path", entry.get("field", entry.get("name")))
    if "access" in entry:
        access = _doc_access(entry["access"])
    elif "read_only" in entry or "readOnly" in entry:
        flag = entry.get("read_only", entry.get("readOnly"))
        if not isinstance(flag, bool):
            raise ValueError("read_only must be a boolean")
        access = "read-only" if flag else "writable"
    elif "writable" in entry:
        if not isinstance(entry["writable"], bool):
            raise ValueError("writable must be a boolean")
        access = "writable" if entry["writable"] else "read-only"
    else:
        raise ValueError("documented field entry needs 'access', 'read_only' or 'writable'")
    resource = entry.get("resource", "")
    if resource is None:
        resource = ""
    if not isinstance(resource, str):
        raise ValueError("documented field resource must be a string")
    if resource.strip():
        split = _split_url(resource)
        if split is None:
            raise ValueError("documented field resource must be a path or URL")
        resource = _resource_path(split[1])[0]
    return _doc_path(path), access, resource


def _read_documented(documented: Any) -> tuple:
    """Normalise the documentation field list to (entries, truncated)."""
    if documented is None:
        return [], False
    raw: list = []
    if isinstance(documented, Mapping):
        grouped = [key for key in documented if isinstance(key, str) and key in _GROUP_KEYS
                   and isinstance(documented[key], (list, tuple))]
        if grouped:
            if len(grouped) != len(documented):
                raise ValueError("documented_fields mixes group keys with other keys")
            for key in grouped:
                raw.extend((path, _GROUP_KEYS[key]) for path in
                           islice(documented[key], MAX_DOC_FIELDS + 1))
        else:
            raw.extend(islice(documented.items(), MAX_DOC_FIELDS + 1))
    elif isinstance(documented, (list, tuple)):
        raw.extend(islice(documented, MAX_DOC_FIELDS + 1))
    else:
        raise ValueError("documented_fields must be a list or a dict")
    truncated = len(raw) > MAX_DOC_FIELDS
    return [_doc_entry(entry) for entry in raw[:MAX_DOC_FIELDS]], truncated


# ---------------------------------------------------------------------------
# finalisation
# ---------------------------------------------------------------------------

def _priority(score: int) -> str:
    if score >= 85:
        return "high"
    if score >= 60:
        return "medium"
    if score >= 35:
        return "low"
    return "info"


def _merge(*groups: list) -> tuple:
    out: list = []
    for group in groups:
        for index in group:
            if index not in out:
                out.append(index)
    return tuple(sorted(out)[:MAX_SUPPORT])


def _reflection(acc: _FieldAcc) -> str:
    if acc.same.count and acc.diff.count:
        return "mixed"
    if acc.same.count:
        return "equal"
    if acc.diff.count:
        return "differs"
    if acc.reflected.count:
        return "reflected"
    if acc.unreflected.count:
        return "not-reflected"
    return ""


def _finish_resource(res: _ResourceAcc, docs: list) -> ResourceReview:
    name = f"{res.host}{res.path}" if res.host else res.path
    doc_map: dict = {}
    for path, access, resource in docs:
        if not resource or resource == res.path:
            # read-only wins when documentation entries disagree
            if doc_map.get(path) != "read-only":
                doc_map[path] = access

    both_shapes = bool(res.creates.count and res.updates.count)
    observations = []
    candidates = []

    def candidate(path: str, acc: _FieldAcc, kind: str, score: int, reason: str, verify: str,
                  exchanges: tuple, list_endpoint: bool = False,
                  cross_identity: bool = False) -> None:
        score = max(0, min(int(score), 100))
        candidates.append(ReviewCandidate(
            resource=name, field=path, review_class=acc.cls.review_class, kind=kind,
            score=score, priority=_priority(score), reason=reason, verify=verify,
            exchanges=exchanges, list_endpoint=list_endpoint, cross_identity=cross_identity))

    for path in sorted(res.fields):
        acc = res.fields[path]
        cls = acc.cls
        label = _CLASS_LABEL[cls.review_class]
        sent, returned = acc.sent.count > 0, acc.returned.count > 0
        relation = "both" if sent and returned else ("request-only" if sent else "response-only")
        reflection = _reflection(acc)
        documented = doc_map.get(path, "")
        redacted = cls.sensitive_name or cls.review_class == "security"
        observations.append(FieldObservation(
            path=path, review_class=cls.review_class, class_reason=cls.reason,
            relation=relation, request_types=tuple(sorted(acc.req_types)),
            response_types=tuple(sorted(acc.resp_types)), sent=acc.sent.count,
            sent_2xx=acc.sent_2xx.count, returned=acc.returned.count,
            in_create=acc.create.count > 0, in_update=acc.update.count > 0,
            reflection=reflection, documented=documented, redacted=redacted,
            sample=None if redacted else acc.sample,
            exchanges=_merge(acc.sent.idx, acc.returned.idx)))

        in_list = acc.list_hits.count > 0
        cross = bool(res.writers) and bool(acc.identities - res.writers)
        extra = (10 if in_list else 0) + (10 if cross else 0)
        context = ""
        if in_list:
            context += " It appears in a list response."
        if cross:
            context += " It was returned to an identity label that made no 2xx write here."

        parsed_writes = res.creates.count + res.updates.count
        if relation == "response-only" and cls.review_class in _CONTROLLED and parsed_writes:
            base = {"privilege": 80, "ownership": 70, "money": 65, "state": 60}[cls.review_class]
            candidate(
                path, acc, KIND_RESPONSE_ONLY, base,
                f"Server-controlled-looking {label} property on a writable resource: returned "
                f"in {acc.returned.count} response(s), not seen in any of the "
                f"{parsed_writes} parsed 2xx write request(s).",
                "Check by hand whether the write endpoint ignores this property when a client "
                "supplies it.",
                _merge(acc.returned.idx[:10], res.writes_2xx.idx[:10]), in_list, cross)

        if returned and cls.review_class == "security":
            flag_like = cls.metadata_like or (
                bool(acc.resp_types) and acc.resp_types <= {"boolean", "null"})
            base = 30 if flag_like else 75
            what = ("name reads as data about a credential" if flag_like
                    else "sensitive value returned")
            candidate(
                path, acc, KIND_SENSITIVE, base + extra,
                f"Excessive data exposure candidate ({what}): {label} field observed in "
                f"{acc.returned.count} response(s); the value is redacted here.{context}",
                "Read the captured response by hand and check whether this identity is meant "
                "to receive this value; compare the response for another identity by hand.",
                _merge(acc.returned.idx), in_list, cross)
        elif returned and cls.review_class == "personal" and (in_list or cross):
            candidate(
                path, acc, KIND_PERSONAL, 35 + extra,
                f"Excessive data exposure candidate: {label} field observed in "
                f"{acc.returned.count} response(s).{context}",
                "Read the captured response by hand and check whether each identity is meant "
                "to see this property of other objects.",
                _merge(acc.list_hits.idx, acc.returned.idx), in_list, cross)

        if documented == "read-only" and acc.sent_2xx.count:
            outcome = {
                "equal": "the response reflected the sent value",
                "mixed": "the response reflected the sent value in some exchanges",
                "differs": "the response value differs from the sent value",
                "not-reflected": "the response did not include the field",
                "reflected": "the response included the field (values not compared)",
            }.get(reflection, "no response field was available to compare")
            base = 85 if reflection in ("equal", "mixed") else 70
            if cls.review_class in _CONTROLLED:
                base += 5
            candidate(
                path, acc, KIND_DOC_READ_ONLY, base,
                f"Documentation marks this field read-only; {acc.sent_2xx.count} captured "
                f"write request(s) sent it and were answered 2xx; {outcome}.",
                "Compare the documented contract with the captured exchange by hand and check "
                "whether the stored value changed.",
                _merge(acc.sent_2xx.idx))

        if (reflection == "equal" and cls.review_class in _CONTROLLED and acc.sent_2xx.count
                and documented != "writable"):
            base = 50 if cls.review_class in ("privilege", "ownership") else 45
            candidate(
                path, acc, KIND_REFLECTED, base,
                f"Client-sent {label} property was answered 2xx and the response carried the "
                f"same value in {acc.same.count} exchange(s).",
                "Check by hand whether this property is intended to be client-writable for "
                "this identity.",
                _merge(acc.same.idx))

        if both_shapes and (acc.create.count > 0) != (acc.update.count > 0):
            on_create = acc.create.count > 0
            base = 25 + (20 if cls.review_class in _CONTROLLED else 0)
            base += 10 if cls.review_class == "security" else 0
            seen_in, missing_in = ("create", "update") if on_create else ("update", "create")
            candidate(
                path, acc, KIND_CREATE_ONLY if on_create else KIND_UPDATE_ONLY, base,
                f"Field observed in 2xx {seen_in} request(s) but not seen in any of the "
                f"captured 2xx {missing_in} request shapes ({res.creates.count} create, "
                f"{res.updates.count} update). Partial updates make this weak evidence.",
                "Compare the create and update request shapes by hand and check whether the "
                "difference is intended.",
                _merge((acc.create if on_create else acc.update).idx[:10],
                       (res.updates if on_create else res.creates).idx[:5]))

    candidates.sort(key=_candidate_key)
    notes = []
    if res.writes.count and not (res.creates.count or res.updates.count):
        notes.append("Write requests were observed but no 2xx write body could be parsed; "
                     "request fields are incomplete.")
    if res.writes_2xx.count and not res.responses.count:
        notes.append("No 2xx JSON response was parsed for this resource.")
    if res.skipped:
        notes.append(f"{res.skipped} body(ies) were counted and skipped (non-JSON or over a cap).")
    if res.truncated:
        notes.append("A cap was hit for this resource; the field list is partial.")

    def paths(test) -> tuple:
        return tuple(item.path for item in observations if test(item))

    return ResourceReview(
        resource=name, host=res.host, path=res.path,
        methods=tuple(sorted(res.methods)),
        identities=tuple(sorted(res.identities)),
        writer_identities=tuple(sorted(res.writers)),
        exchange_count=res.seen.count, write_count=res.writes.count,
        write_2xx_count=res.writes_2xx.count, create_count=res.creates.count,
        update_count=res.updates.count, response_count=res.responses.count,
        list_response_count=res.lists.count, skipped_bodies=res.skipped,
        exchanges=tuple(res.seen.idx), fields=tuple(observations),
        request_fields=paths(lambda f: f.sent > 0),
        response_fields=paths(lambda f: f.returned > 0),
        response_only=paths(lambda f: f.relation == "response-only"),
        request_only=paths(lambda f: f.relation == "request-only"),
        echoed=paths(lambda f: f.reflection == "equal"),
        not_reflected=paths(lambda f: f.reflection == "not-reflected"),
        value_differs=paths(lambda f: f.reflection in ("differs", "mixed")),
        create_only=paths(lambda f: both_shapes and f.in_create and not f.in_update),
        update_only=paths(lambda f: both_shapes and f.in_update and not f.in_create),
        candidates=tuple(candidates), truncated=res.truncated, notes=tuple(notes))


def _candidate_key(item: ReviewCandidate) -> tuple:
    return (-item.score, item.resource, item.field, item.kind)


def review_property_gaps(exchanges: Any, documented_fields: Any = None, *,
                         include_samples: bool = False) -> PropertyGapReport:
    """Compare sent and returned object properties per resource and rank what to read.

    ``exchanges`` is a list of dicts with ``method``, ``url``, ``request_body``,
    ``request_content_type``, ``status``, ``response_body`` and an optional
    ``identity`` label. Bodies may be text, bytes or parsed JSON; form-encoded
    request bodies are parsed too. Items that are not dicts or have no usable
    ``url`` are counted in ``stats['invalid_items']`` and skipped.

    ``documented_fields`` is an optional field list from documentation: a list of
    ``{"path": ..., "access": "read-only" | "writable", "resource": ...}`` dicts
    (``read_only`` / ``readOnly`` / ``writable`` booleans also work), a list of
    ``(path, access)`` pairs, a ``{path: access}`` dict or
    ``{"read_only": [...], "writable": [...]}``.

    With ``include_samples`` a clipped sample (at most 40 characters) is kept for
    fields that are neither credential-named nor credential-shaped; personal-data
    samples are masked. Raises ``ValueError`` for input of the wrong type.
    """
    if isinstance(exchanges, (str, bytes, bytearray, Mapping)) or not isinstance(
            exchanges, (list, tuple)):
        raise ValueError("exchanges must be a list of exchange dicts")
    if not isinstance(include_samples, bool):
        raise ValueError("include_samples must be a boolean")
    docs, docs_truncated = _read_documented(documented_fields)

    run = _Run(include_samples)
    run.stats["exchanges_total"] = len(exchanges)
    if len(exchanges) > MAX_EXCHANGES:
        run.flag("more than MAX_EXCHANGES exchanges; later exchanges were ignored")
    if docs_truncated:
        run.flag("more than MAX_DOC_FIELDS documented fields; later entries were ignored")
    for index, item in enumerate(exchanges[:MAX_EXCHANGES]):
        run.add(index, item)

    resources = tuple(_finish_resource(run.resources[key], docs) for key in sorted(run.resources))
    if any(item.truncated for item in resources):
        run.flag("a per-resource cap was hit; see the truncated resources")
    candidates = sorted((cand for item in resources for cand in item.candidates),
                        key=_candidate_key)
    if len(candidates) > MAX_CANDIDATES:
        run.flag("more than MAX_CANDIDATES review candidates; the lowest ranked were dropped")
        candidates = candidates[:MAX_CANDIDATES]

    stats = run.stats
    stats["resources"] = len(resources)
    stats["documented_fields"] = len(docs)
    notes = []
    if stats["invalid_items"]:
        notes.append(f"{stats['invalid_items']} item(s) were not exchange dicts with a usable "
                     "url and were skipped.")
    skipped = stats["non_json_request_bodies"] + stats["non_json_response_bodies"]
    if skipped:
        notes.append(f"{skipped} non-JSON body(ies) were counted and skipped "
                     f"({stats['non_json_request_bodies']} request, "
                     f"{stats['non_json_response_bodies']} response).")
    if stats["form_request_bodies"]:
        notes.append(f"{stats['form_request_bodies']} form-encoded request body(ies) were "
                     "parsed; every form value has the type string.")
    if stats["status_missing"]:
        notes.append(f"{stats['status_missing']} exchange(s) had no usable status; their "
                     "responses were not used and their requests do not count as accepted.")
    if stats["responses_not_2xx"]:
        notes.append(f"{stats['responses_not_2xx']} response(s) outside 2xx were not used for "
                     "response fields.")
    if run.aliases:
        notes.append(f"{len(run.aliases)} identity label(s) had the shape of a credential and "
                     "were replaced with an alias.")
    if not resources:
        notes.append("No usable exchange was found; nothing was compared.")
    return PropertyGapReport(
        resources=resources, candidates=tuple(candidates), stats=stats,
        truncated=bool(run.reasons), truncated_reasons=tuple(run.reasons), notes=tuple(notes))


# ---------------------------------------------------------------------------
# output
# ---------------------------------------------------------------------------

def _candidate_from_dict(item: Any) -> ReviewCandidate:
    if not isinstance(item, Mapping):
        raise ValueError("candidates must be dicts")
    kind = item.get("kind")
    priority = item.get("priority")
    if kind not in CANDIDATE_KINDS:
        raise ValueError("unknown candidate kind")
    if priority not in _PRIORITIES:
        raise ValueError("unknown candidate priority")
    review_class = item.get("review_class")
    if review_class not in _CLASS_RANK:
        raise ValueError("unknown review class")
    score = item.get("score", 0)
    if isinstance(score, bool) or not isinstance(score, int):
        raise ValueError("candidate score must be an integer")
    exchanges = item.get("exchanges", ())
    if not isinstance(exchanges, (list, tuple)):
        raise ValueError("candidate exchanges must be a list")
    return ReviewCandidate(
        resource=clip(item.get("resource", ""), 400),
        field=clip(item.get("field", ""), MAX_PATH_CHARS),
        review_class=review_class, kind=kind, score=max(0, min(score, 100)),
        priority=priority, reason=clip(item.get("reason", ""), 600),
        verify=clip(item.get("verify", ""), 400),
        exchanges=tuple(i for i in exchanges[:MAX_SUPPORT]
                        if isinstance(i, int) and not isinstance(i, bool)),
        list_endpoint=bool(item.get("list_endpoint", False)),
        cross_identity=bool(item.get("cross_identity", False)))


def _coerce(report: Any) -> tuple:
    """(candidates, truncated, reasons) from a report, its ``to_dict()`` form or exchanges."""
    if isinstance(report, (list, tuple)):
        report = review_property_gaps(report)
    if isinstance(report, PropertyGapReport):
        return list(report.candidates), report.truncated, list(report.truncated_reasons)
    if isinstance(report, Mapping):
        raw = report.get("candidates")
        if not isinstance(raw, (list, tuple)):
            raise ValueError("report dict needs a 'candidates' list")
        candidates = [_candidate_from_dict(item) for item in raw[:MAX_CANDIDATES]]
        candidates.sort(key=_candidate_key)
        reasons = report.get("truncated_reasons", ())
        reasons = [clip(r, 200) for r in reasons[:20]] if isinstance(reasons, (list, tuple)) else []
        return candidates, bool(report.get("truncated", False)), reasons
    raise ValueError("expected a PropertyGapReport, its dict form or a list of exchanges")


def _title(item: ReviewCandidate) -> str:
    label = _CLASS_LABEL.get(item.review_class, item.review_class)
    name, where = item.field, item.resource
    if item.kind == KIND_RESPONSE_ONLY:
        text = f"response-only {label} field '{name}' observed on writable resource {where}"
    elif item.kind == KIND_SENSITIVE:
        text = f"credential-named field '{name}' observed in responses of {where}"
    elif item.kind == KIND_PERSONAL:
        text = f"personal-data field '{name}' observed in list or cross-identity responses of {where}"
    elif item.kind == KIND_DOC_READ_ONLY:
        text = f"field '{name}' documented read-only was sent and answered 2xx on {where}"
    elif item.kind == KIND_CREATE_ONLY:
        text = f"field '{name}' seen in create requests, not seen in update requests on {where}"
    elif item.kind == KIND_UPDATE_ONLY:
        text = f"field '{name}' seen in update requests, not seen in create requests on {where}"
    else:
        text = f"client-sent {label} field '{name}' reflected unchanged on {where}"
    return clip("Review candidate: " + text, 240)


def to_signals(report: Any, *, max_signals: int = MAX_SIGNALS) -> list:
    """Review candidates as a bounded, sorted list of ``Signal`` objects.

    ``report`` is a ``PropertyGapReport``, its ``to_dict()`` form or a list of
    exchanges. Signals are reading priorities; none is a finding.
    """
    if isinstance(max_signals, bool) or not isinstance(max_signals, int) or max_signals < 1:
        raise ValueError("max_signals must be a positive integer")
    limit = min(max_signals, MAX_SIGNALS)
    candidates, truncated, reasons = _coerce(report)
    cut = len(candidates) > limit or truncated
    keep = limit - 1 if cut else limit
    signals = []
    for item in candidates[:max(keep, 0)]:
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.{item.kind}",
            title=_title(item),
            severity=item.priority,
            confidence=_KIND_CONFIDENCE[item.kind],
            evidence=f"{item.field}: {item.reason}",
            location=clip(f"{item.resource}#{item.field}", 400),
            detail=item.to_dict(),
            references=_REFERENCES,
        ))
    if cut:
        dropped = max(len(candidates) - max(keep, 0), 0)
        signals.append(Signal(
            analyzer=ANALYZER,
            kind=f"{ANALYZER}.truncated",
            title="Property gap review is partial: a cap was hit",
            severity="info",
            confidence=1.0,
            evidence="; ".join(reasons) or f"{dropped} review candidate(s) not shown",
            location="",
            detail={"candidates_not_shown": dropped, "truncated_reasons": list(reasons)},
        ))
    return sort_signals(signals)


def to_markdown(report: Any, *, max_resources: int = MAX_TABLE_RESOURCES,
                max_rows: int = MAX_TABLE_ROWS) -> str:
    """Markdown summary: one compact field table per resource, then the top review candidates."""
    if isinstance(report, (list, tuple)):
        report = review_property_gaps(report)
    if not isinstance(report, PropertyGapReport):
        raise ValueError("expected a PropertyGapReport or a list of exchanges")
    count = max(1, min(int(max_resources), MAX_RESOURCES))
    lines = ["## Object property gap review", "", report.measured, ""]
    for item in report.resources[:count]:
        lines.append(item.to_markdown(max_rows))
        lines.append("")
    if len(report.resources) > count:
        lines.append(f"{len(report.resources) - count} more resource(s) not shown.")
        lines.append("")
    if report.candidates:
        lines.append("### Review candidates")
        lines.append("")
        lines.append("| priority | resource | field | class | kind | exchanges |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for cand in report.candidates[:MAX_TABLE_ROWS]:
            lines.append(
                f"| {cand.priority} | `{_md(cand.resource)}` | `{_md(cand.field)}` | "
                f"{_CLASS_LABEL.get(cand.review_class, cand.review_class)} | {cand.kind} | "
                f"{', '.join(str(i) for i in cand.exchanges) or '-'} |")
        if len(report.candidates) > MAX_TABLE_ROWS:
            lines.append("")
            lines.append(f"{len(report.candidates) - MAX_TABLE_ROWS} more candidate(s) not shown.")
        lines.append("")
    for note in report.notes:
        lines.append(f"- Note: {_md(note)}")
    if report.truncated:
        lines.append(f"- Truncated: {_md('; '.join(report.truncated_reasons))}")
    for limit in report.limits:
        lines.append(f"- Limit: {limit}")
    return "\n".join(lines).rstrip() + "\n"
