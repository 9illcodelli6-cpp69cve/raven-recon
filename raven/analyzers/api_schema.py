"""Infer the shape of JSON APIs from captured response samples.

Purpose
    RAVEN already holds response bodies it captured through its scoped egress
    path. This module turns decoded JSON samples into a compact schema (types,
    string formats, required/optional keys, value ranges), merges many samples
    of the same endpoint family, exports a JSON Schema (draft 2020-12) view and
    raises *review signals*: sensitive field names, wide objects, user
    identifiers in list items, integer identifiers and inconsistent types.
    ``compare_identities`` lines up the schema seen by two identities so a
    reviewer knows where to verify access control by hand.

Limits (all deliberate)
    * Offline and pure: nothing here performs I/O. Input is hostile,
      target-controlled data, so every walk is bounded: recursion depth
      (``max_depth``, hard ceiling ``HARD_MAX_DEPTH``), keys per object
      (``MAX_OBJECT_KEYS``, lexicographically smallest kept), items sampled per
      array (``MAX_ARRAY_ITEMS``, leading items) and values visited per sample
      (``MAX_NODES_PER_SAMPLE``). A node that hit a cap carries
      ``truncated=True``; requiredness below it is then approximate.
    * No secret values are kept. A field whose name is classified as sensitive
      (and everything below it) never stores examples or enum values; for the
      credentials, personal and financial categories the numeric range is
      dropped as well. The ``internal`` category keeps its numeric range because
      the integer-identifier signal needs it. Independently of names, strings
      that look like JWTs, e-mail addresses, phone numbers, hex/base64 blobs or
      long mixed tokens are never stored as examples. A short secret under an
      innocent name (``"value": "hunter2"``) cannot be recognised; examples are
      clipped to ``MAX_EXAMPLE_CHARS`` to limit the damage.
    * Format guesses are cheap heuristics on single values, not validation.
    * ``merge_schemas`` is commutative and associative for schemas produced by
      this module, including at the key cap (smallest keys win in any grouping).
    * Signals are review priorities for a human, never vulnerability verdicts.
"""
from __future__ import annotations

import heapq
import itertools
import json
import math
import re
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterator, Optional

from .base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "DEFAULT_MAX_DEPTH",
    "HARD_MAX_DEPTH",
    "MAX_ARRAY_ITEMS",
    "MAX_NODES_PER_SAMPLE",
    "MAX_OBJECT_KEYS",
    "SENSITIVE_CATEGORIES",
    "SchemaDiff",
    "SchemaInferer",
    "SchemaNode",
    "analyze_schema",
    "classify_field_name",
    "compare_identities",
    "diff_schemas",
    "endpoint_family",
    "flatten",
    "guess_format",
    "infer_schema",
    "merge_schemas",
]

ANALYZER = "api_schema"

DEFAULT_MAX_DEPTH = 24
HARD_MAX_DEPTH = 64
MAX_OBJECT_KEYS = 512
MAX_KEY_SCAN = 8192            # keys looked at per object before the cap applies
MAX_ARRAY_ITEMS = 256
MAX_NODES_PER_SAMPLE = 50_000
MAX_KEY_CHARS = 128
MAX_FORMAT_CHARS = 8192        # longer strings get no format guess
MAX_ENUM_VALUES = 12
MAX_ENUM_CHARS = 64
MIN_ENUM_OBSERVATIONS = 4
MAX_EXAMPLES = 3
MAX_EXAMPLE_CHARS = 64
MAX_INT_BITS = 128             # larger integers are typed but not ranged
MAX_WALK_NODES = 50_000
MAX_SIGNALS = 500
MAX_LISTED_PATHS = 50
WIDE_OBJECT_KEYS = 40
VERY_WIDE_OBJECT_KEYS = 100
MAX_FAMILIES = 1024
MAX_SAMPLES_PER_FAMILY = 5000
MAX_SCHEMA_NODES = 250_000     # per endpoint family, across all samples

_TYPE_ORDER = ("null", "boolean", "integer", "number", "string", "array", "object", "unknown")
_TYPE_RANK = {name: rank for rank, name in enumerate(_TYPE_ORDER)}

SUPPRESS_NONE = 0
SUPPRESS_EXAMPLES = 1          # no examples, no enum values
SUPPRESS_VALUES = 2            # additionally no numeric range
_SUPPRESS_NAMES = {SUPPRESS_NONE: "", SUPPRESS_EXAMPLES: "examples", SUPPRESS_VALUES: "values"}

SENSITIVE_CATEGORIES = ("credentials", "financial", "personal", "internal")
_CATEGORY_RANK = {"": 0, "internal": 1, "personal": 2, "financial": 3, "credentials": 4}
_CATEGORY_SUPPRESSION = {
    "": SUPPRESS_NONE,
    "internal": SUPPRESS_EXAMPLES,
    "personal": SUPPRESS_VALUES,
    "financial": SUPPRESS_VALUES,
    "credentials": SUPPRESS_VALUES,
}

_REF_BOLA = "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"
_REF_BOPLA = (
    "https://owasp.org/API-Security/editions/2023/en/"
    "0xa3-broken-object-property-level-authorization/"
)
_JSON_SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema"

# --------------------------------------------------------------------------- #
# String format guesses. Every pattern is anchored and runs on a length-gated
# string; repeated groups always start with a literal the inner class excludes,
# so matching stays linear.
# --------------------------------------------------------------------------- #
_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\Z"
)
_DATE_RE = re.compile(r"[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])\Z")
_DATETIME_RE = re.compile(
    r"[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])[Tt ]"
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9](?::[0-6][0-9](?:\.[0-9]{1,9})?)?"
    r"(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):?[0-5][0-9])?\Z"
)
_IPV4_RE = re.compile(r"([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\Z")
_NUMERIC_RE = re.compile(r"-?[0-9]{1,40}(?:\.[0-9]{1,20})?\Z")
_PHONE_RE = re.compile(r"\+?[0-9(][0-9 ().\-]{5,24}[0-9]\Z")
_PHONE_SEPARATOR_RE = re.compile(r"[ (\-]")
_EMAIL_RE = re.compile(
    r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){1,8}\Z"
)
_URL_RE = re.compile(r"(?:https?|wss?|ftp)://\S+\Z", re.IGNORECASE)
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{5,}(?:\.[A-Za-z0-9_\-]*){2,4}\Z")
_HEX_RE = re.compile(r"(?:0x)?[0-9a-fA-F]{16,}\Z")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}\Z")
_DIGIT_RE = re.compile(r"[0-9]")
_UPPER_RE = re.compile(r"[A-Z]")
_LOWER_RE = re.compile(r"[a-z]")
_ALPHA_RE = re.compile(r"[A-Za-z]")
_SPACE_RE = re.compile(r"\s")
_B64_SPECIAL_RE = re.compile(r"[+/=]")

_STANDARD_FORMATS = {
    "uuid": "uuid",
    "email": "email",
    "url": "uri",
    "date-time": "date-time",
    "date": "date",
    "ipv4": "ipv4",
}
# Formats whose values are personal data or likely secrets: never kept as examples.
_NO_EXAMPLE_FORMATS = frozenset({"jwt", "email", "phone-like", "base64", "hex"})


def guess_format(text: str) -> str:
    """Best-effort format label for one string, or ``""`` when nothing fits.

    Labels: uuid, date-time, date, ipv4, numeric-string, phone-like, email, url,
    jwt, hex, base64. Strings longer than ``MAX_FORMAT_CHARS`` are not inspected.
    """
    if not isinstance(text, str):
        return ""
    size = len(text)
    if size == 0 or size > MAX_FORMAT_CHARS:
        return ""
    if size == 36 and _UUID_RE.match(text):
        return "uuid"
    first = text[0]
    if first in "0123456789+-(":
        if size == 10 and _DATE_RE.match(text):
            return "date"
        if 16 <= size <= 40 and text[4] == "-" and _DATETIME_RE.match(text):
            return "date-time"
        if 7 <= size <= 15:
            octets = _IPV4_RE.match(text)
            if octets and all(int(part) <= 255 for part in octets.groups()):
                return "ipv4"
        if size <= 64 and _NUMERIC_RE.match(text):
            return "numeric-string"
        if size <= 26 and _PHONE_RE.match(text):
            digits = len(_DIGIT_RE.findall(text))
            if 7 <= digits <= 15 and (first == "+" or _PHONE_SEPARATOR_RE.search(text)):
                return "phone-like"
    if size <= 254 and "@" in text and _EMAIL_RE.match(text):
        return "email"
    if "://" in text[:8] and _URL_RE.match(text):
        return "url"
    if size >= 16:
        if text.startswith("eyJ") and _JWT_RE.match(text):
            return "jwt"
        if _HEX_RE.match(text):
            return "hex"
        if size % 4 == 0 and _BASE64_RE.match(text):
            mixed = bool(_UPPER_RE.search(text) and _LOWER_RE.search(text))
            if (mixed and _DIGIT_RE.search(text)) or _B64_SPECIAL_RE.search(text):
                return "base64"
    return ""


def _token_like(text: str) -> bool:
    """Long, space-free, letters-and-digits strings are treated as possible secrets."""
    if len(text) < 20:
        return False
    head = text[:256]
    return bool(
        not _SPACE_RE.search(head) and _DIGIT_RE.search(head) and _ALPHA_RE.search(head)
    )


def _example_for(text: str, fmt: str) -> Optional[str]:
    """Clipped example for a string, or ``None`` when it must not be stored."""
    if not text or fmt in _NO_EXAMPLE_FORMATS:
        return None
    if fmt == "url":
        head = text[:512].split("?", 1)[0].split("#", 1)[0]
        parts = head.split("/")
        if len(parts) > 2 and "@" in parts[2]:
            return None
        if any(_token_like(part) or guess_format(part) in _NO_EXAMPLE_FORMATS
               for part in parts[3:35]):
            return None
        return clip(head, MAX_EXAMPLE_CHARS)
    if fmt == "" and _token_like(text):
        return None
    return clip(text, MAX_EXAMPLE_CHARS)


# --------------------------------------------------------------------------- #
# Field-name classification
# --------------------------------------------------------------------------- #
_NAME_TOKEN_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")

_CATEGORY_TERMS = {
    "credentials": (
        "password", "passwd", "pwd", "passphrase", "hash", "salt", "secret", "token",
        "apikey", "accesskey", "secretkey", "privatekey", "signingkey", "encryptionkey",
        "credential", "otp", "totp", "jwt", "cookie", "sessionid", "authorization",
        "bearer", "pin", "mnemonic", "recoverycode",
    ),
    "financial": (
        "iban", "bic", "swift", "card", "cardnumber", "creditcard", "pan", "cvv", "cvc",
        "cvv2", "balance", "salary", "bank", "bankaccount", "accountnumber",
        "routingnumber", "sortcode", "income",
    ),
    "personal": (
        "email", "phone", "mobile", "msisdn", "telephone", "ssn", "socialsecurity", "dob",
        "birthdate", "birthday", "dateofbirth", "address", "street", "postcode",
        "postalcode", "zipcode", "zip", "nationalid", "nationalidnumber", "idnumber",
        "passport", "passportnumber", "taxid", "driverlicense", "drivinglicense",
        "firstname", "lastname", "surname", "fullname", "gender",
    ),
    "internal": (
        "internal", "debug", "admin", "isadmin", "superuser", "issuperuser", "staff",
        "isstaff", "role", "permission", "privilege", "tenant", "tenantid", "owner",
        "ownerid", "acl", "stacktrace", "traceback", "impersonate",
    ),
}
_TERM_CATEGORY = {
    term: category for category, terms in _CATEGORY_TERMS.items() for term in terms
}

_USER_SUBJECTS = frozenset({
    "user", "owner", "account", "customer", "member", "author", "creator", "profile",
    "person", "employee", "client", "patient",
})
_ID_WORDS = frozenset({"id", "ids", "uuid", "guid"})
_USER_ID_JOINED = frozenset({
    "userid", "uid", "ownerid", "accountid", "customerid", "memberid", "authorid",
    "createdby", "updatedby", "modifiedby", "ownedby", "deletedby", "assignedto",
})
_ID_JOINED = frozenset({
    "id", "ids", "pk", "uid", "userid", "ownerid", "tenantid", "accountid", "customerid",
    "orderid", "memberid", "authorid",
})


def _name_tokens(name: str) -> tuple:
    return tuple(token.lower() for token in _NAME_TOKEN_RE.findall(name[:MAX_KEY_CHARS]))


def _singular(word: str) -> tuple:
    if word.endswith("es") and len(word) > 3:
        return (word, word[:-1], word[:-2])
    if word.endswith("s") and len(word) > 2:
        return (word, word[:-1])
    return (word,)


@lru_cache(maxsize=4096)
def _classify_bounded(name: str) -> tuple:
    tokens = _name_tokens(name)
    best = ("", "")
    best_key = (0, 0, "")
    for width in (1, 2, 3):
        for start in range(0, len(tokens) - width + 1):
            for candidate in _singular("".join(tokens[start:start + width])):
                category = _TERM_CATEGORY.get(candidate)
                if not category:
                    continue
                key = (_CATEGORY_RANK[category], -start, candidate)
                if key[0] > best_key[0] or (key[0] == best_key[0] and key[1:] > best_key[1:]):
                    best, best_key = (category, candidate), key
    return best


def classify_field_name(name: Any) -> tuple:
    """Return ``(category, matched_term)`` for a JSON key, ``("", "")`` if unclassified.

    Categories: credentials, financial, personal, internal. Matching is on
    camelCase / snake_case / kebab-case word boundaries, so ``hashtag`` is not
    ``hash`` and ``panel`` is not ``pan``.
    """
    if not isinstance(name, str) or not name:
        return ("", "")
    return _classify_bounded(name[:MAX_KEY_CHARS])


@lru_cache(maxsize=4096)
def _id_traits(name: str) -> tuple:
    """``(is identifier name, is user-identifier name)`` for a bounded key."""
    tokens = _name_tokens(name)
    if not tokens:
        return (False, False)
    joined = "".join(tokens)
    is_id = tokens[-1] in _ID_WORDS or joined in _ID_JOINED
    user_id = joined in _USER_ID_JOINED or (
        len(tokens) >= 2 and tokens[-1] in _ID_WORDS and tokens[-2] in _USER_SUBJECTS
    )
    return (is_id or user_id, user_id)


# --------------------------------------------------------------------------- #
# Schema node
# --------------------------------------------------------------------------- #
def _num_low(a: Any, b: Any) -> Any:
    # Ties (1 vs 1.0) resolve by type and repr so merging stays order-independent.
    return min((a, b), key=lambda x: (x, not isinstance(x, int), repr(x)))


def _num_high(a: Any, b: Any) -> Any:
    return max((a, b), key=lambda x: (x, isinstance(x, int), repr(x)))


def _opt_min(a: Any, b: Any) -> Any:
    if a is None:
        return b
    return a if b is None else _num_low(a, b)


def _opt_max(a: Any, b: Any) -> Any:
    if a is None:
        return b
    return a if b is None else _num_high(a, b)


@dataclass
class SchemaNode:
    """Observed shape of one JSON position, accumulated over any number of samples."""

    type_counts: dict = field(default_factory=dict)     # type name -> observations
    formats: dict = field(default_factory=dict)         # string format -> observations
    enum_values: set = field(default_factory=set)       # distinct safe string values
    enum_overflow: bool = False                         # too many / unsafe values seen
    examples: list = field(default_factory=list)        # sorted, clipped, never sensitive
    num_min: Any = None
    num_max: Any = None
    len_min: Optional[int] = None                       # string length range
    len_max: Optional[int] = None
    items_min: Optional[int] = None                     # array length range
    items_max: Optional[int] = None
    items: Optional["SchemaNode"] = None                # merged schema of array items
    properties: dict = field(default_factory=dict)      # key -> SchemaNode
    sensitive: str = ""                                 # category from this key's own name
    sensitive_term: str = ""
    suppression: int = SUPPRESS_NONE                    # own or inherited value suppression
    truncated: bool = False                             # a depth/size cap applied here

    @property
    def count(self) -> int:
        """Number of observations of this position (for a key: times it was present)."""
        return sum(self.type_counts.values())

    @property
    def types(self) -> tuple:
        return tuple(sorted(self.type_counts, key=lambda t: (_TYPE_RANK.get(t, 99), str(t))))

    @property
    def nullable(self) -> bool:
        return "null" in self.type_counts

    def required_keys(self) -> list:
        """Keys present in every object observed at this position."""
        objects = self.type_counts.get("object", 0)
        if objects <= 0:
            return []
        return sorted(k for k, child in self.properties.items() if child.count >= objects)

    def optional_keys(self) -> list:
        required = set(self.required_keys())
        return sorted(k for k in self.properties if k not in required)

    def enum_candidates(self) -> tuple:
        """Sorted distinct values when the string looks low-cardinality, else ``()``."""
        strings = self.type_counts.get("string", 0)
        if self.suppression or self.enum_overflow or strings < MIN_ENUM_OBSERVATIONS:
            return ()
        values = sorted(self.enum_values)
        if not values or len(values) > MAX_ENUM_VALUES or len(values) * 2 > strings:
            return ()
        return tuple(values)

    def single_format(self) -> str:
        """The format shared by every string observed here, or ``""``."""
        strings = self.type_counts.get("string", 0)
        if strings and len(self.formats) == 1:
            name, seen = next(iter(self.formats.items()))
            if seen == strings:
                return name
        return ""

    def type_summary(self) -> str:
        """Compact text such as ``null|string<uuid>`` or ``array``; ``empty`` if unobserved."""
        names = list(self.types)
        if not names:
            return "empty"
        fmt = self.single_format()
        return "|".join(f"string<{fmt}>" if (n == "string" and fmt) else n for n in names)

    def to_dict(self) -> dict:
        return _node_to_dict(self, 0)

    def to_json_schema(self, *, title: str = "", strict_enums: bool = False) -> dict:
        """JSON Schema (draft 2020-12) document for this node.

        Observation statistics live under ``x-observed`` and enum candidates under
        ``x-enumCandidates`` so the schema does not reject values that merely were
        not sampled. ``strict_enums=True`` emits a real ``enum`` for string-only
        (optionally nullable) positions.
        """
        document = {"$schema": _JSON_SCHEMA_DIALECT}
        if title:
            document["title"] = clip(title, 200)
        document.update(_node_to_json_schema(self, 0, bool(strict_enums)))
        return document


def _node_to_dict(node: SchemaNode, depth: int) -> dict:
    out: dict = {
        "types": list(node.types),
        "type_counts": {t: node.type_counts[t] for t in node.types},
        "count": node.count,
        "nullable": node.nullable,
    }
    if node.formats:
        out["formats"] = {k: node.formats[k] for k in sorted(node.formats)}
    enum = node.enum_candidates()
    if enum:
        out["enum"] = list(enum)
    if node.examples and not node.suppression:
        out["examples"] = list(node.examples)
    for name, value in (
        ("minimum", node.num_min), ("maximum", node.num_max),
        ("min_length", node.len_min), ("max_length", node.len_max),
        ("min_items", node.items_min), ("max_items", node.items_max),
    ):
        if value is not None:
            out[name] = value
    if node.sensitive:
        out["sensitive"] = node.sensitive
    if node.suppression:
        out["suppressed"] = _SUPPRESS_NAMES.get(node.suppression, "values")
    if node.truncated:
        out["truncated"] = True
    if depth > HARD_MAX_DEPTH:
        if node.items is not None or node.properties:
            out["truncated"] = True
        return out
    if node.items is not None:
        out["items"] = _node_to_dict(node.items, depth + 1)
    if node.properties:
        out["properties"] = {
            key: _node_to_dict(node.properties[key], depth + 1)
            for key in sorted(node.properties)
        }
        out["required"] = node.required_keys()
        out["optional"] = node.optional_keys()
    return out


def _node_to_json_schema(node: SchemaNode, depth: int, strict_enums: bool) -> dict:
    out: dict = {}
    names = [t for t in node.types]
    if names and "unknown" not in names:
        if "integer" in names and "number" in names:
            names.remove("integer")
        out["type"] = names[0] if len(names) == 1 else names
    fmt = node.single_format()
    if fmt in _STANDARD_FORMATS:
        out["format"] = _STANDARD_FORMATS[fmt]
    elif fmt:
        out["x-format"] = fmt
    enum = node.enum_candidates()
    if enum:
        if strict_enums and set(node.types) <= {"string", "null"}:
            out["enum"] = list(enum) + ([None] if node.nullable else [])
        else:
            out["x-enumCandidates"] = list(enum)
    if node.examples and not node.suppression:
        out["examples"] = list(node.examples)
    observed: dict = {"count": node.count}
    for name, value in (
        ("minimum", node.num_min), ("maximum", node.num_max),
        ("minLength", node.len_min), ("maxLength", node.len_max),
        ("minItems", node.items_min), ("maxItems", node.items_max),
    ):
        if value is not None:
            observed[name] = value
    if node.count:
        out["x-observed"] = observed
    if node.sensitive:
        out["x-sensitive"] = node.sensitive
    if node.truncated:
        out["x-truncated"] = True
    if depth > HARD_MAX_DEPTH:
        return out
    if node.items is not None:
        out["items"] = _node_to_json_schema(node.items, depth + 1, strict_enums)
    if node.properties:
        out["properties"] = {
            key: _node_to_json_schema(node.properties[key], depth + 1, strict_enums)
            for key in sorted(node.properties)
        }
        required = node.required_keys()
        if required:
            out["required"] = required
    return out


# --------------------------------------------------------------------------- #
# Inference
# --------------------------------------------------------------------------- #
class _Budget:
    """Per-sample work allowance shared by the whole walk."""

    __slots__ = ("max_depth", "remaining", "created")

    def __init__(self, max_depth: int):
        self.max_depth = max_depth
        self.remaining = MAX_NODES_PER_SAMPLE
        self.created = 0


def _check_depth(max_depth: Any) -> int:
    if isinstance(max_depth, bool) or not isinstance(max_depth, int):
        raise TypeError("max_depth must be an integer")
    if max_depth < 0:
        raise ValueError("max_depth must not be negative")
    return min(max_depth, HARD_MAX_DEPTH)


def _safe_key(key: Any) -> str:
    """Printable, bounded property name; keys that look like secrets are redacted."""
    if isinstance(key, str):
        text = key
    elif key is None or isinstance(key, (bool, int, float)):
        try:
            text = json.dumps(key)
        except (ValueError, TypeError, OverflowError):
            text = "<number>"
    else:
        text = "<" + type(key).__name__[:32] + ">"
    size = len(text)
    if size >= 16:
        # Ordinary camelCase names can resemble base64, so only JWT-shaped keys and
        # long token-like keys are masked.
        probe = text[:MAX_FORMAT_CHARS]
        fmt = guess_format(probe)
        if fmt == "jwt" or (size > 48 and (fmt == "base64" or _token_like(probe))):
            return redact(probe)
    if size > MAX_KEY_CHARS or not text.isprintable():
        text = clip(text, MAX_KEY_CHARS)
    return text


def _new_child(parent: SchemaNode, key: str, budget: _Budget) -> SchemaNode:
    category, term = classify_field_name(key)
    budget.created += 1
    return SchemaNode(
        sensitive=category,
        sensitive_term=term,
        suppression=max(parent.suppression, _CATEGORY_SUPPRESSION[category]),
    )


def _observe_string(node: SchemaNode, text: str) -> None:
    size = len(text)
    node.len_min = size if node.len_min is None else min(node.len_min, size)
    node.len_max = size if node.len_max is None else max(node.len_max, size)
    fmt = guess_format(text)
    if fmt:
        node.formats[fmt] = node.formats.get(fmt, 0) + 1
    if node.suppression:
        return
    example = _example_for(text, fmt)
    if example is not None and example not in node.examples:
        if len(node.examples) < MAX_EXAMPLES or example < node.examples[-1]:
            node.examples.append(example)
            node.examples.sort()
            del node.examples[MAX_EXAMPLES:]
    if node.enum_overflow:
        return
    if size and (example is None or example != text or size > MAX_ENUM_CHARS):
        node.enum_overflow = True
        node.enum_values.clear()
        return
    node.enum_values.add(text)
    if len(node.enum_values) > MAX_ENUM_VALUES:
        node.enum_overflow = True
        node.enum_values.clear()


def _observe_number(node: SchemaNode, value: Any) -> None:
    if node.suppression >= SUPPRESS_VALUES:
        return
    if isinstance(value, int):
        if value.bit_length() > MAX_INT_BITS:
            return
    elif not math.isfinite(value):
        return
    node.num_min = _opt_min(node.num_min, value)
    node.num_max = _opt_max(node.num_max, value)


def _observe_array(node: SchemaNode, seq: Any, depth: int, budget: _Budget) -> None:
    size = len(seq)
    node.items_min = size if node.items_min is None else min(node.items_min, size)
    node.items_max = size if node.items_max is None else max(node.items_max, size)
    if size == 0:
        return
    if depth >= budget.max_depth:
        node.truncated = True
        return
    limit = min(size, MAX_ARRAY_ITEMS)
    if size > limit:
        node.truncated = True
    for index in range(limit):
        if budget.remaining <= 0:
            node.truncated = True
            return
        if node.items is None:
            budget.created += 1
            node.items = SchemaNode(suppression=node.suppression)
        _observe(node.items, seq[index], depth + 1, budget)


def _observe_object(node: SchemaNode, obj: dict, depth: int, budget: _Budget) -> None:
    if not obj:
        return
    if depth >= budget.max_depth:
        node.truncated = True
        return
    if len(obj) > MAX_KEY_SCAN:
        node.truncated = True
    by_safe: dict = {}
    for raw in itertools.islice(obj, MAX_KEY_SCAN):
        by_safe.setdefault(_safe_key(raw), raw)
    chosen = list(by_safe)
    if len(chosen) > MAX_OBJECT_KEYS:
        chosen = heapq.nsmallest(MAX_OBJECT_KEYS, chosen)
        node.truncated = True
    props = node.properties
    fresh = [key for key in chosen if key not in props]
    if len(props) + len(fresh) > MAX_OBJECT_KEYS:
        # Keep the smallest keys of the union so the result does not depend on
        # the order samples arrived in.
        keep = set(heapq.nsmallest(MAX_OBJECT_KEYS, list(props) + fresh))
        for key in [k for k in props if k not in keep]:
            del props[key]
        chosen = [key for key in chosen if key in keep]
        node.truncated = True
    for key in chosen:
        if budget.remaining <= 0:
            node.truncated = True
            return
        child = props.get(key)
        if child is None:
            child = props[key] = _new_child(node, key, budget)
        _observe(child, obj[by_safe[key]], depth + 1, budget)


def _observe(node: SchemaNode, value: Any, depth: int, budget: _Budget) -> None:
    budget.remaining -= 1
    counts = node.type_counts
    if value is None:
        name = "null"
    elif isinstance(value, bool):
        name = "boolean"
    elif isinstance(value, int):
        name = "integer"
        _observe_number(node, value)
    elif isinstance(value, float):
        name = "number"
        _observe_number(node, value)
    elif isinstance(value, str):
        name = "string"
        _observe_string(node, value)
    elif isinstance(value, (list, tuple)):
        name = "array"
        _observe_array(node, value, depth, budget)
    elif isinstance(value, dict):
        name = "object"
        _observe_object(node, value, depth, budget)
    else:
        name = "unknown"
    counts[name] = counts.get(name, 0) + 1


def infer_schema(value: Any, *, max_depth: int = DEFAULT_MAX_DEPTH) -> SchemaNode:
    """Infer the schema of one decoded JSON value.

    ``value`` is the result of ``json.loads`` (``dict``/``list``/``str``/numbers/
    ``bool``/``None``); tuples count as arrays and any other Python object is
    typed ``unknown``. Containers deeper than ``max_depth`` (clamped to
    ``HARD_MAX_DEPTH``) are typed but not descended into.

    Raises ``TypeError``/``ValueError`` for a non-integer or negative ``max_depth``.
    """
    budget = _Budget(_check_depth(max_depth))
    node = SchemaNode()
    _observe(node, value, 0, budget)
    return node


# --------------------------------------------------------------------------- #
# Merging
# --------------------------------------------------------------------------- #
def _require_node(value: Any, name: str) -> SchemaNode:
    if not isinstance(value, SchemaNode):
        raise TypeError(f"{name} must be a SchemaNode")
    return value


def _copy(node: SchemaNode, depth: int) -> SchemaNode:
    out = SchemaNode(
        type_counts=dict(node.type_counts),
        formats=dict(node.formats),
        enum_values=set(node.enum_values),
        enum_overflow=node.enum_overflow,
        examples=list(node.examples),
        num_min=node.num_min,
        num_max=node.num_max,
        len_min=node.len_min,
        len_max=node.len_max,
        items_min=node.items_min,
        items_max=node.items_max,
        sensitive=node.sensitive,
        sensitive_term=node.sensitive_term,
        suppression=node.suppression,
        truncated=node.truncated,
    )
    if depth > HARD_MAX_DEPTH:
        if node.items is not None or node.properties:
            out.truncated = True
        return out
    if node.items is not None:
        out.items = _copy(node.items, depth + 1)
    out.properties = {key: _copy(child, depth + 1) for key, child in node.properties.items()}
    return out


def _add_counts(a: dict, b: dict) -> dict:
    out = dict(a)
    for key, value in b.items():
        out[key] = out.get(key, 0) + value
    return out


def _merge(a: SchemaNode, b: SchemaNode, depth: int) -> SchemaNode:
    out = SchemaNode(
        type_counts=_add_counts(a.type_counts, b.type_counts),
        formats=_add_counts(a.formats, b.formats),
        len_min=_opt_min(a.len_min, b.len_min),
        len_max=_opt_max(a.len_max, b.len_max),
        items_min=_opt_min(a.items_min, b.items_min),
        items_max=_opt_max(a.items_max, b.items_max),
        suppression=max(a.suppression, b.suppression),
        truncated=a.truncated or b.truncated,
    )
    out.sensitive, out.sensitive_term = min(
        ((a.sensitive, a.sensitive_term), (b.sensitive, b.sensitive_term)),
        key=lambda pair: (-_CATEGORY_RANK.get(pair[0], 0), pair[1]),
    )
    if out.suppression < SUPPRESS_VALUES:
        out.num_min = _opt_min(a.num_min, b.num_min)
        out.num_max = _opt_max(a.num_max, b.num_max)
    if not out.suppression:
        out.examples = sorted(set(a.examples) | set(b.examples))[:MAX_EXAMPLES]
        out.enum_overflow = a.enum_overflow or b.enum_overflow
        if not out.enum_overflow:
            out.enum_values = set(a.enum_values) | set(b.enum_values)
            if len(out.enum_values) > MAX_ENUM_VALUES:
                out.enum_overflow = True
                out.enum_values = set()
    if depth > HARD_MAX_DEPTH:
        if a.items is not None or b.items is not None or a.properties or b.properties:
            out.truncated = True
        return out
    if a.items is not None and b.items is not None:
        out.items = _merge(a.items, b.items, depth + 1)
    elif a.items is not None or b.items is not None:
        out.items = _copy(a.items if a.items is not None else b.items, depth + 1)
    keys = set(a.properties) | set(b.properties)
    if len(keys) > MAX_OBJECT_KEYS:
        keys = set(heapq.nsmallest(MAX_OBJECT_KEYS, keys))
        out.truncated = True
    for key in sorted(keys):
        left, right = a.properties.get(key), b.properties.get(key)
        if left is not None and right is not None:
            out.properties[key] = _merge(left, right, depth + 1)
        else:
            out.properties[key] = _copy(left if left is not None else right, depth + 1)
    return out


def merge_schemas(a: SchemaNode, b: SchemaNode) -> SchemaNode:
    """Union of two schemas of the same position; inputs are not modified.

    Type and format counts add up, ranges widen, and a key becomes optional when
    it is missing from some observed object. Commutative and associative for
    schemas produced by this module (see the module limits).
    """
    return _merge(_require_node(a, "a"), _require_node(b, "b"), 0)


# --------------------------------------------------------------------------- #
# Flatten and diff
# --------------------------------------------------------------------------- #
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}\Z")


def _segment(key: Any) -> str:
    text = key if isinstance(key, str) else _safe_key(key)
    if _IDENT_RE.match(text):
        return "." + text
    return "[" + json.dumps(clip(text, MAX_KEY_CHARS)) + "]"


def _walk(schema: SchemaNode) -> Iterator[tuple]:
    """Yield ``(path, node, required, in_list, key)`` in a stable pre-order.

    ``required`` is ``None`` for the root and for array items. ``key`` is the
    nearest property name (array items carry the name of their array).
    """
    stack = [("$", schema, None, False, "", 0)]
    seen = 0
    while stack:
        path, node, required, in_list, key, depth = stack.pop()
        seen += 1
        if seen > MAX_WALK_NODES:
            return
        yield path, node, required, in_list, key
        if depth > HARD_MAX_DEPTH:
            continue
        children = []
        if isinstance(node.items, SchemaNode):
            children.append((path + "[]", node.items, None, True, key, depth + 1))
        objects = node.type_counts.get("object", 0)
        for name in sorted(k for k in node.properties if isinstance(k, str)):
            child = node.properties[name]
            if not isinstance(child, SchemaNode):
                continue
            children.append((
                path + _segment(name), child, objects > 0 and child.count >= objects,
                in_list, name, depth + 1,
            ))
        stack.extend(reversed(children))


def flatten(schema: SchemaNode) -> list:
    """``[(json_path, type_summary), ...]`` for every position, root first.

    Paths look like ``$``, ``$.user.email``, ``$.items[]``, ``$["odd key"]``.
    At most ``MAX_WALK_NODES`` positions are returned.
    """
    _require_node(schema, "schema")
    return [(path, node.type_summary()) for path, node, _, _, _ in _walk(schema)]


@dataclass(frozen=True)
class SchemaDiff:
    """Structural difference between two schemas."""

    only_in_a: tuple = ()
    only_in_b: tuple = ()
    type_changes: tuple = ()        # (path, type_summary_a, type_summary_b)
    required_changes: tuple = ()    # (path, required_in_a, required_in_b)

    @property
    def changed(self) -> bool:
        return bool(
            self.only_in_a or self.only_in_b or self.type_changes or self.required_changes
        )

    def to_dict(self) -> dict:
        return {
            "only_in_a": list(self.only_in_a),
            "only_in_b": list(self.only_in_b),
            "type_changes": [
                {"path": path, "a": left, "b": right}
                for path, left, right in self.type_changes
            ],
            "required_changes": [
                {"path": path, "a": left, "b": right}
                for path, left, right in self.required_changes
            ],
            "changed": self.changed,
        }


def _index(schema: SchemaNode) -> dict:
    return {path: (node, required) for path, node, required, _, _ in _walk(schema)}


def diff_schemas(a: SchemaNode, b: SchemaNode) -> SchemaDiff:
    """Paths present on one side only, and type or requiredness changes on shared paths."""
    left = _index(_require_node(a, "a"))
    right = _index(_require_node(b, "b"))
    type_changes = []
    required_changes = []
    for path in sorted(set(left) & set(right)):
        node_a, required_a = left[path]
        node_b, required_b = right[path]
        summary_a, summary_b = node_a.type_summary(), node_b.type_summary()
        if summary_a != summary_b:
            type_changes.append((path, summary_a, summary_b))
        if required_a is not None and required_b is not None and required_a != required_b:
            required_changes.append((path, required_a, required_b))
    return SchemaDiff(
        only_in_a=tuple(sorted(set(left) - set(right))),
        only_in_b=tuple(sorted(set(right) - set(left))),
        type_changes=tuple(type_changes),
        required_changes=tuple(required_changes),
    )


# --------------------------------------------------------------------------- #
# Endpoint labels
# --------------------------------------------------------------------------- #
_METHOD_RE = re.compile(r"[A-Za-z]{1,16}\Z")
_DIGITS_RE = re.compile(r"[0-9]{1,40}\Z")


def _safe_endpoint(endpoint: Any) -> str:
    """Printable endpoint label without query string, fragment or URL userinfo."""
    if endpoint is None:
        return ""
    text = bound(endpoint, 2048).split("?", 1)[0].split("#", 1)[0]
    scheme, sep, rest = text.partition("://")
    if sep:
        authority, slash, path = rest.partition("/")
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        text = scheme + sep + authority + slash + path
    return clip(text, 200)


def _family_segment(segment: str) -> str:
    if not segment:
        return ""
    if _DIGITS_RE.match(segment):
        return "{id}"
    fmt = guess_format(segment[:MAX_FORMAT_CHARS])
    if fmt == "uuid":
        return "{uuid}"
    if fmt == "hex":
        return "{hex}"
    if fmt in _NO_EXAMPLE_FORMATS or _token_like(segment):
        return "{token}"
    return clip(segment, 64)


def endpoint_family(url_or_path: Any, method: str = "") -> str:
    """Group key for samples: ``GET /users/{id}/orders/{uuid}``.

    Scheme, host, query and fragment are dropped; numeric, UUID, hex and
    token-like path segments become placeholders so identifiers and secrets in
    paths do not create one family per value.
    """
    text = bound(url_or_path if url_or_path is not None else "", 2048)
    text = text.split("?", 1)[0].split("#", 1)[0]
    _, sep, rest = text.partition("://")
    if sep:
        text = "/" + rest.partition("/")[2]
    path = "/".join(_family_segment(part) for part in text.split("/")[:64])
    verb = method.upper() if isinstance(method, str) and _METHOD_RE.match(method) else ""
    return clip(f"{verb} {path}" if verb else path, 300)


# --------------------------------------------------------------------------- #
# Review signals
# --------------------------------------------------------------------------- #
_CATEGORY_TITLES = {
    "credentials": "Credential-like field name observed in API response schema",
    "financial": "Financial field name observed in API response schema",
    "personal": "Personal-data field name observed in API response schema",
    "internal": "Internal or authorisation-related field name observed in API response schema",
}
_CATEGORY_SEVERITY = {
    "credentials": "medium",
    "financial": "low",
    "personal": "low",
    "internal": "low",
}


def _signal(kind: str, title: str, severity: str, confidence: float, evidence: str,
            path: str, detail: dict, references: tuple = ()) -> Signal:
    return Signal(
        analyzer=ANALYZER,
        kind=f"{ANALYZER}.{kind}",
        title=title,
        severity=severity,
        confidence=confidence,
        evidence=evidence,
        location=clip(path, 300),
        detail=detail,
        references=references,
    )


def _base_detail(endpoint: str, path: str, node: SchemaNode, required: Any) -> dict:
    return {
        "endpoint": endpoint,
        "path": clip(path, 400),
        "types": list(node.types),
        "observations": node.count,
        "required": required,
    }


def _reportable_sensitive(node: SchemaNode) -> bool:
    """A sensitive name on a pure boolean flag (``emailVerified``) is noise, except
    for the internal category where the flag itself (``isAdmin``) is the point."""
    if not node.sensitive or node.sensitive not in _CATEGORY_RANK:
        return False
    if node.sensitive == "internal":
        return True
    kinds = set(node.type_counts) - {"null"}
    return kinds != {"boolean"}


def _sensitive_signal(endpoint: str, path: str, node: SchemaNode, required: Any) -> Signal:
    detail = _base_detail(endpoint, path, node, required)
    detail.update(category=node.sensitive, term=clip(node.sensitive_term, 40))
    only_null = set(node.type_counts) <= {"null"}
    return _signal(
        f"sensitive-field.{node.sensitive}",
        _CATEGORY_TITLES[node.sensitive],
        _CATEGORY_SEVERITY[node.sensitive],
        0.35 if only_null else 0.6,
        f"{path}: {node.type_summary()}",
        path,
        detail,
        (_REF_BOPLA,),
    )


def _mixed_types(node: SchemaNode) -> list:
    """Type names that genuinely disagree (null and integer/number pairs do not)."""
    names = [t for t in node.types if t != "null"]
    if "integer" in names and "number" in names:
        names.remove("integer")
    return names if len(names) > 1 else []


def _id_signal(endpoint: str, path: str, node: SchemaNode, required: Any) -> Optional[Signal]:
    integers = node.type_counts.get("integer", 0)
    numeric_strings = node.formats.get("numeric-string", 0)
    if not integers and not numeric_strings:
        return None
    detail = _base_detail(endpoint, path, node, required)
    detail.update(integer_observations=integers, numeric_string_observations=numeric_strings)
    low, high = node.num_min, node.num_max
    ranged = integers > 0 and isinstance(low, int) and isinstance(high, int)
    if ranged:
        detail.update(minimum=low, maximum=high)
        span = high - low + 1
        if integers >= 3 and low >= 0 and 2 <= span <= integers * 8:
            return _signal(
                "sequential-id",
                "Sequential-looking integer identifiers observed "
                "(authorisation boundary review candidate)",
                "low", 0.6,
                f"{path}: {integers} integers in range {low}..{high}",
                path, detail, (_REF_BOLA,),
            )
    if integers:
        title = "Integer identifier field observed (authorisation boundary review candidate)"
        confidence = 0.4 if ranged and 0 <= low and high < 2 ** 53 else 0.3
        evidence = f"{path}: {integers} integer observations"
        if ranged:
            evidence += f", range {low}..{high}"
    else:
        title = (
            "Numeric string identifier field observed "
            "(authorisation boundary review candidate)"
        )
        confidence = 0.3
        evidence = f"{path}: {numeric_strings} numeric string observations"
    return _signal("integer-id", title, "low", confidence, evidence, path, detail, (_REF_BOLA,))


def analyze_schema(schema: SchemaNode, *, endpoint: str = "") -> list:
    """Review signals for one inferred schema, highest priority first.

    Signals name field paths and types only; no sampled value other than the
    numeric range of an identifier field is ever placed in the output. At most
    ``MAX_SIGNALS`` are returned.
    """
    _require_node(schema, "schema")
    label = _safe_endpoint(endpoint)
    signals: list = []
    truncated_paths: list = []
    for path, node, required, in_list, key in _walk(schema):
        if node.truncated and len(truncated_paths) < MAX_LISTED_PATHS:
            truncated_paths.append(clip(path, 200))
        if _reportable_sensitive(node):
            signals.append(_sensitive_signal(label, path, node, required))
        mixed = _mixed_types(node)
        if mixed:
            detail = _base_detail(label, path, node, required)
            detail["type_counts"] = {t: node.type_counts[t] for t in node.types}
            signals.append(_signal(
                "inconsistent-types",
                "Inconsistent value types observed across samples",
                "info", 0.7,
                f"{path}: " + ", ".join(f"{t} x{node.type_counts[t]}" for t in node.types),
                path, detail,
            ))
        width = len(node.properties)
        if width >= WIDE_OBJECT_KEYS:
            sensitive = sum(1 for child in node.properties.values() if child.sensitive)
            detail = _base_detail(label, path, node, required)
            detail.update(properties=width, sensitive_properties=sensitive,
                          truncated=node.truncated)
            signals.append(_signal(
                "wide-object",
                "Very wide object observed (possible over-exposure of properties)",
                "low" if (width >= VERY_WIDE_OBJECT_KEYS or sensitive) else "info",
                0.5,
                f"{path}: {width} properties, {sensitive} with sensitive names",
                path, detail, (_REF_BOPLA,),
            ))
        if key:
            is_id, is_user_id = _id_traits(key[:MAX_KEY_CHARS])
            scalar = {"integer", "number", "string"} & set(node.type_counts)
            if is_user_id and in_list and scalar:
                signals.append(_signal(
                    "user-identifier-in-list",
                    "User identifier field observed in list items "
                    "(possible exposure of other users' identifiers)",
                    "low", 0.4,
                    f"{path}: {node.type_summary()}",
                    path, _base_detail(label, path, node, required), (_REF_BOLA, _REF_BOPLA),
                ))
            if is_id:
                found = _id_signal(label, path, node, required)
                if found is not None:
                    signals.append(found)
    if truncated_paths:
        signals.append(_signal(
            "truncated",
            "Schema inference was truncated by size limits",
            "info", 0.9,
            f"{len(truncated_paths)} position(s) hit a depth or size cap",
            truncated_paths[0],
            {"endpoint": label, "paths": truncated_paths},
        ))
    return sort_signals(signals)[:MAX_SIGNALS]


def compare_identities(schema_owner: SchemaNode, schema_other: SchemaNode, *,
                       endpoint: str = "") -> list:
    """Signals from lining up one endpoint's schema as seen by two identities.

    ``schema_owner`` comes from the identity the resource belongs to and
    ``schema_other`` from a second identity requesting the same endpoint.
    Reported: sensitive fields present in the second identity's responses, an
    identical sensitive structure on both sides, and a note when the structures
    differ. These are candidates for manual access-control verification, never
    a verdict: equal shapes do not prove that equal data was returned.
    """
    _require_node(schema_owner, "schema_owner")
    _require_node(schema_other, "schema_other")
    if not schema_owner.count or not schema_other.count:
        return []
    label = _safe_endpoint(endpoint)
    owner = _index(schema_owner)
    other = _index(schema_other)
    sens_owner = {
        path: (node.sensitive, node.type_summary())
        for path, (node, _) in owner.items() if _reportable_sensitive(node)
    }
    sens_other = {
        path: (node.sensitive, node.type_summary())
        for path, (node, _) in other.items() if _reportable_sensitive(node)
    }
    signals: list = []
    for path in sorted(sens_other):
        node, required = other[path]
        shared = path in owner
        detail = _base_detail(label, path, node, required)
        detail.update(
            category=node.sensitive,
            term=clip(node.sensitive_term, 40),
            in_owner_schema=shared,
            owner_types=list(owner[path][0].types) if shared else [],
        )
        signals.append(_signal(
            f"identity.sensitive-field-visible.{node.sensitive}",
            "Sensitive field present in a second identity's response "
            "(manual access-control verification candidate)",
            _CATEGORY_SEVERITY[node.sensitive],
            0.5 if shared else 0.4,
            f"{path}: {node.type_summary()}"
            + (" (also in owner schema)" if shared else " (not in owner schema)"),
            path, detail, (_REF_BOLA, _REF_BOPLA),
        ))
    diff = diff_schemas(schema_owner, schema_other)
    if sens_owner and sens_owner == sens_other:
        paths = sorted(sens_owner)
        categories: dict = {}
        for category, _ in sens_owner.values():
            categories[category] = categories.get(category, 0) + 1
        signals.append(_signal(
            "identity.identical-sensitive-structure",
            "Identical sensitive structure observed for two identities "
            "(manual access-control verification candidate)",
            "medium", 0.4,
            f"{len(paths)} sensitive path(s) with identical types: " + ", ".join(paths[:6]),
            "$",
            {
                "endpoint": label,
                "paths": [clip(p, 200) for p in paths[:MAX_LISTED_PATHS]],
                "path_count": len(paths),
                "categories": {k: categories[k] for k in sorted(categories)},
                "whole_schema_identical": not diff.changed,
            },
            (_REF_BOLA,),
        ))
    if diff.changed:
        signals.append(_signal(
            "identity.structure-differs",
            "Response structure differs between the two identities",
            "info", 0.7,
            f"{len(diff.only_in_a)} path(s) only for owner, {len(diff.only_in_b)} only for "
            f"second identity, {len(diff.type_changes)} type change(s)",
            "$",
            {
                "endpoint": label,
                "only_owner": [clip(p, 200) for p in diff.only_in_a[:MAX_LISTED_PATHS]],
                "only_other": [clip(p, 200) for p in diff.only_in_b[:MAX_LISTED_PATHS]],
                "type_changes": [
                    {"path": clip(p, 200), "owner": x, "other": y}
                    for p, x, y in diff.type_changes[:MAX_LISTED_PATHS]
                ],
                "required_changes": len(diff.required_changes),
            },
        ))
    return sort_signals(signals)[:MAX_SIGNALS]


# --------------------------------------------------------------------------- #
# Multi-sample inference per endpoint family
# --------------------------------------------------------------------------- #
class _Family:
    __slots__ = ("node", "samples", "rejected", "created")

    def __init__(self) -> None:
        self.node = SchemaNode()
        self.samples = 0
        self.rejected = 0
        self.created = 1


class SchemaInferer:
    """Accumulate response samples per endpoint family and export their schema.

    ``add`` takes decoded JSON, ``add_json`` takes response text. Both return
    ``False`` (and count a rejection) when the sample is not usable or a bound
    is reached: ``max_samples`` per family, ``max_families`` in total, or
    ``MAX_SCHEMA_NODES`` schema positions in one family.
    """

    def __init__(self, *, max_depth: int = DEFAULT_MAX_DEPTH,
                 max_samples: int = MAX_SAMPLES_PER_FAMILY,
                 max_families: int = MAX_FAMILIES) -> None:
        self._max_depth = _check_depth(max_depth)
        for name, value in (("max_samples", max_samples), ("max_families", max_families)):
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"{name} must be a positive integer")
        self._max_samples = min(max_samples, 1_000_000)
        self._max_families = min(max_families, MAX_FAMILIES)
        self._families: dict = {}
        self.rejected = 0           # samples refused before reaching a family

    def _family(self, endpoint: Any, create: bool) -> Optional[_Family]:
        label = _safe_endpoint(endpoint)
        family = self._families.get(label)
        if family is None and create and len(self._families) < self._max_families:
            family = self._families[label] = _Family()
        return family

    def add(self, value: Any, *, endpoint: str = "") -> bool:
        """Fold one decoded JSON sample into the schema of ``endpoint``."""
        family = self._family(endpoint, True)
        if family is None:
            self.rejected += 1
            return False
        if family.samples >= self._max_samples or family.created >= MAX_SCHEMA_NODES:
            family.rejected += 1
            return False
        budget = _Budget(self._max_depth)
        _observe(family.node, value, 0, budget)
        family.created += budget.created
        family.samples += 1
        return True

    def add_json(self, text: Any, *, endpoint: str = "") -> bool:
        """Parse response text (``str`` or ``bytes``) and fold it in.

        Oversized (more than ``MAX_INPUT_CHARS``), malformed or too deeply
        nested text is rejected, never raised.
        """
        if not isinstance(text, (str, bytes, bytearray)):
            return self._reject(endpoint)
        body = bound(text, MAX_INPUT_CHARS + 1)
        if len(body) > MAX_INPUT_CHARS:
            return self._reject(endpoint)
        try:
            value = json.loads(body)
        except (ValueError, RecursionError):
            return self._reject(endpoint)
        return self.add(value, endpoint=endpoint)

    def _reject(self, endpoint: Any) -> bool:
        family = self._family(endpoint, False)
        if family is None:
            self.rejected += 1
        else:
            family.rejected += 1
        return False

    def endpoints(self) -> list:
        return sorted(self._families)

    def sample_count(self, endpoint: str = "") -> int:
        family = self._family(endpoint, False)
        return family.samples if family else 0

    def schema(self, endpoint: str = "") -> SchemaNode:
        """Independent copy of the merged schema (an empty node if nothing was added)."""
        family = self._family(endpoint, False)
        return _copy(family.node, 0) if family else SchemaNode()

    def to_json_schema(self, endpoint: str = "", *, strict_enums: bool = False) -> dict:
        family = self._family(endpoint, False)
        node = family.node if family else SchemaNode()
        return node.to_json_schema(title=_safe_endpoint(endpoint), strict_enums=strict_enums)

    def signals(self, endpoint: Optional[str] = None) -> list:
        """Review signals for one endpoint family, or for all when ``endpoint`` is ``None``."""
        if endpoint is not None:
            family = self._family(endpoint, False)
            return analyze_schema(family.node, endpoint=endpoint) if family else []
        found: list = []
        for label in self.endpoints():
            found.extend(analyze_schema(self._families[label].node, endpoint=label))
        return sort_signals(found)[:MAX_SIGNALS]

    def to_dict(self) -> dict:
        return {
            "endpoints": {
                label: {
                    "samples": self._families[label].samples,
                    "rejected": self._families[label].rejected,
                    "schema": self._families[label].node.to_dict(),
                }
                for label in self.endpoints()
            },
            "rejected": self.rejected,
            "limits": {
                "max_depth": self._max_depth,
                "max_samples": self._max_samples,
                "max_families": self._max_families,
                "max_object_keys": MAX_OBJECT_KEYS,
                "max_array_items": MAX_ARRAY_ITEMS,
                "max_nodes_per_sample": MAX_NODES_PER_SAMPLE,
            },
        }
