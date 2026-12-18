"""Offline classifier of object identifiers seen in captured traffic.

Purpose
    A hunter reading captured URLs, JSON bodies and headers sees many object
    references. This module answers three questions about each one: what kind of
    identifier is it, what does its format encode (a timestamp, a counter, a
    name), and how does the format look in terms of predictability. The answer
    ranks which object references deserve a manual access-control review first.

What it does not do
    * It never generates candidate identifiers, never enumerates and never
      builds or sends a request. It only describes values that were supplied.
    * It never decodes with guesses: hashids-looking strings are reported by
      shape only, JWT-shaped values are reported as tokens and left undecoded,
      hex digests are reported by length only.
    * A predictability label describes the *format* of what was observed. It is
      a review priority, never a statement that an identifier can be guessed and
      never a statement about the access control of the target.

Safety properties
    * Pure and offline: no clock unless ``now`` is injected, no I/O.
    * All input is treated as hostile: lengths are bounded before any pattern
      work, integers longer than 40 digits are never converted, nesting depth
      and item counts are capped and a ``truncated`` flag is set when a cap hits.
    * Credential-looking values (session cookies, bearer tokens, API keys,
      JWT-shaped strings) are masked with ``redact`` and never classified in
      clear. Long random-looking values are masked too because they may be
      bearer capabilities rather than identifiers.
"""
from __future__ import annotations

import base64
import binascii
import json
import math
import re
from itertools import islice
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Optional
from urllib.parse import parse_qsl, unquote, urlsplit

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals
from raven.importers.base import SENSITIVE_HEADERS, ImportedRequest

__all__ = [
    "ANALYZER",
    "KINDS",
    "PREDICTABILITY",
    "MAX_VALUE_CHARS",
    "MAX_INT_DIGITS",
    "MAX_SAMPLES",
    "MAX_ITEMS",
    "MAX_OBSERVATIONS",
    "MAX_FIELDS",
    "MAX_SIGNALS",
    "IdentifierResult",
    "ExtractedIdentifier",
    "ExtractionResult",
    "SampleAnalysis",
    "FieldSummary",
    "Summary",
    "classify_identifier",
    "extract_identifiers",
    "analyze_samples",
    "summarize",
    "to_signals",
]

ANALYZER = "id_patterns"

KINDS = (
    "integer", "numeric-string", "uuid", "ulid", "objectid", "snowflake", "ksuid",
    "random-string", "hex-digest", "hex-string", "base64-data", "hashid-like",
    "jwt-shaped", "credential-like", "email", "slug", "empty", "unknown",
)
PREDICTABILITY = ("sequential", "time-ordered", "structured", "random-looking", "unknown")

MAX_VALUE_CHARS = 8192        # one identifier; anything longer is reported as oversize
MAX_INT_DIGITS = 40           # longer digit runs are never passed to int()
MAX_SAMPLES = 10_000          # analyze_samples input cap
MAX_ITEMS = 500               # extract_identifiers output cap
MAX_OBSERVATIONS = 5_000      # summarize input cap
MAX_FIELDS = 2_000            # summarize output rows cap
MAX_SIGNALS = 100             # to_signals output cap
MAX_DEPTH = 8                 # JSON nesting followed by extract_identifiers

_MAX_URL_CHARS = 8192
_MAX_PATH_SEGMENTS = 40
_MAX_QUERY_PAIRS = 200
_MAX_HEADERS = 200
_MAX_NODES = 20_000           # JSON nodes visited per body
_MAX_ARRAY_ITEMS = 100        # elements read per JSON array
_MAX_SAMPLES_PER_FIELD = 200
_MAX_KEY_CHARS = 120
_MASK_FROM_LENGTH = 32        # random-looking values this long are masked in display

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_WINDOW_MIN_MS = 946_684_800_000      # 2000-01-01T00:00:00Z
_WINDOW_MAX_MS = 4_102_444_800_000    # 2100-01-01T00:00:00Z
_DAY_MS = 86_400_000

_UUID_GREGORIAN_OFFSET = 0x01B21DD213814000   # 100 ns ticks from 1582-10-15 to 1970-01-01
_KSUID_EPOCH_S = 1_400_000_000
_SNOWFLAKE_EPOCHS = (("twitter", 1_288_834_974_657), ("discord", 1_420_070_400_000))

_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_ALNUM = frozenset("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_URLSAFE = _ALNUM | frozenset("-_")
_B64_STD = _ALNUM | frozenset("+/")
_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CROCKFORD_INDEX = {c: i for i, c in enumerate(_CROCKFORD)}
_BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
_BASE62_INDEX = {c: i for i, c in enumerate(_BASE62)}
_DIGEST_SHAPES = {32: "md5", 40: "sha1", 56: "sha224", 64: "sha256", 96: "sha384", 128: "sha512"}

# Built from pieces so no credential-shaped literal exists in this file.
_CREDENTIAL_PREFIXES = (
    "sk_" + "live_", "sk_" + "test_", "rk_" + "live_", "rk_" + "test_",
    "gh" + "p_", "gh" + "o_", "gh" + "u_", "gh" + "s_", "gh" + "r_", "github" + "_pat_",
    "xox" + "b-", "xox" + "p-", "xox" + "a-", "xox" + "s-",
    "gl" + "pat-", "AK" + "IA", "AS" + "IA", "AI" + "za", "ya" + "29.",
)
_CREDENTIAL_BODY = _URLSAFE | frozenset("./+=")
_PEM_PREFIX = "-----" + "BEGIN"

_EMAIL_RE = re.compile(
    r"\A[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9\-]{1,63}(?:\.[A-Za-z0-9\-]{1,63}){1,8}\Z"
)
_KEY_TOKEN_RE = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+")
_TEXT_SPLIT_RE = re.compile(r"[:|,;=&/\s]+")

_CREDENTIAL_TOKENS = frozenset({
    "token", "tokens", "secret", "secrets", "password", "passwd", "pwd", "pass",
    "passcode", "apikey", "auth", "authorization", "session", "sess", "sid",
    "cookie", "cookies", "csrf", "xsrf", "signature", "sig", "bearer", "jwt",
    "credential", "credentials", "otp", "pin", "hmac", "private", "key", "keys",
})
_CODE_COMPANIONS = frozenset({
    "auth", "authorization", "verification", "verify", "reset", "access", "otp",
    "login", "invite", "recovery", "confirmation", "confirm", "mfa", "sms",
})
_ID_TOKENS = frozenset({
    "id", "ids", "uuid", "uuids", "guid", "guids", "pk", "ref", "no", "num", "number",
    "aid", "cid", "eid", "fid", "gid", "mid", "nid", "oid", "pid", "rid", "tid",
    "uid", "vid", "xid", "zid", "handle",
})
_ID_STEMS = frozenset({
    "user", "account", "order", "customer", "client", "tenant", "org", "owner",
    "member", "group", "team", "project", "item", "product", "invoice", "doc",
    "document", "file", "message", "msg", "post", "comment", "thread", "device",
    "profile", "payment", "transaction", "txn", "ticket", "task", "job", "company",
    "parent", "object", "entity", "record", "resource", "cart", "booking",
})
_HEADER_ID_TOKENS = _ID_TOKENS | frozenset({
    "user", "account", "tenant", "org", "organization", "customer", "client",
    "project", "workspace", "team", "member", "profile", "trace", "request",
    "correlation", "impersonate",
})
_PATH_SUFFIXES = frozenset({"json", "xml", "html", "htm", "pdf", "csv", "txt", "png", "jpg", "jpeg"})

_ID_KINDS = frozenset({
    "integer", "numeric-string", "uuid", "ulid", "objectid", "snowflake", "ksuid",
    "random-string", "hex-digest", "hex-string", "base64-data", "hashid-like", "email",
})
_SECRET_KINDS = frozenset({"jwt-shaped", "credential-like"})

_LIMIT_FORMAT = "Describes the format of the supplied value only; says nothing about access control."
_LIMIT_SINGLE = "One value cannot show how the target allocates identifiers."


# --------------------------------------------------------------------------- results


@dataclass(frozen=True)
class IdentifierResult:
    """What one value looks like. ``display`` is masked for credential-looking values."""

    kind: str
    predictability: str
    reason: str
    display: str
    length: int
    masked: bool = False
    confidence: float = 0.8
    facts: dict = field(default_factory=dict)
    notes: tuple = ()
    measured: str = "format of one supplied value"
    # Embedded timestamp in Unix milliseconds when one was decoded, else None.
    epoch_ms: Optional[int] = None

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "predictability": self.predictability,
            "reason": self.reason,
            "display": self.display,
            "length": self.length,
            "masked": self.masked,
            "confidence": round(self.confidence, 3),
            "facts": _plain(self.facts),
            "notes": list(self.notes),
            "measured": self.measured,
            "epoch_ms": self.epoch_ms,
        }


@dataclass(frozen=True)
class ExtractedIdentifier:
    """One identifier-looking value and where it was seen."""

    location: str          # path | query | body | header | response
    key: str               # key name or flattened key path, e.g. ``items[].ownerId``
    kind: str
    predictability: str
    display: str
    masked: bool = False
    reason: str = ""
    facts: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "location": self.location,
            "key": self.key,
            "kind": self.kind,
            "predictability": self.predictability,
            "display": self.display,
            "masked": self.masked,
            "reason": self.reason,
            "facts": _plain(self.facts),
        }


@dataclass(frozen=True)
class ExtractionResult:
    """Identifier-looking values found in one request or response."""

    items: tuple = ()
    host: str = ""
    path_template: str = ""
    masked_count: int = 0
    truncated: bool = False
    notes: tuple = ()
    measured: str = "identifier-looking values in the supplied URL, body and headers"
    # Raw values aligned with ``items`` (None for masked ones); never serialised.
    _raw: tuple = field(default=(), repr=False, compare=False)

    def to_dict(self) -> dict:
        return {
            "measured": self.measured,
            "host": self.host,
            "path_template": self.path_template,
            "items": [item.to_dict() for item in self.items],
            "masked_count": self.masked_count,
            "truncated": self.truncated,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class SampleAnalysis:
    """What several observed values of the same field have in common."""

    count: int = 0
    skipped: int = 0
    distinct: int = 0
    kinds: dict = field(default_factory=dict)
    same_kind: bool = False
    dominant_kind: str = "unknown"
    predictability: str = "unknown"
    reason: str = ""
    integers: dict = field(default_factory=dict)
    timestamps: dict = field(default_factory=dict)
    truncated: bool = False
    notes: tuple = ()
    measured: str = "kinds, ordering, gaps and embedded timestamps of the supplied values"

    def to_dict(self) -> dict:
        return {
            "measured": self.measured,
            "count": self.count,
            "skipped": self.skipped,
            "distinct": self.distinct,
            "kinds": dict(self.kinds),
            "same_kind": self.same_kind,
            "dominant_kind": self.dominant_kind,
            "predictability": self.predictability,
            "reason": self.reason,
            "integers": _plain(self.integers),
            "timestamps": _plain(self.timestamps),
            "truncated": self.truncated,
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class FieldSummary:
    """Identifier format used by one (endpoint path template, location, key)."""

    host: str
    path_template: str
    location: str
    key: str
    kinds: dict
    dominant_kind: str
    predictability: str
    reason: str
    observations: int
    distinct_values: int
    methods: tuple
    returns: str               # object | collection | other | none | unknown
    review_candidate: bool
    score: int

    def to_dict(self) -> dict:
        return {
            "host": self.host,
            "path_template": self.path_template,
            "location": self.location,
            "key": self.key,
            "kinds": dict(self.kinds),
            "dominant_kind": self.dominant_kind,
            "predictability": self.predictability,
            "reason": self.reason,
            "observations": self.observations,
            "distinct_values": self.distinct_values,
            "methods": list(self.methods),
            "returns": self.returns,
            "review_candidate": self.review_candidate,
            "score": self.score,
        }


@dataclass(frozen=True)
class Summary:
    """Identifier formats per endpoint field, review candidates first."""

    fields: tuple = ()
    observations: int = 0
    skipped: int = 0
    masked_values: int = 0
    truncated: bool = False
    notes: tuple = ()
    measured: str = "identifier kind and format label per endpoint path template and key"

    def to_dict(self) -> dict:
        return {
            "measured": self.measured,
            "fields": [row.to_dict() for row in self.fields],
            "observations": self.observations,
            "skipped": self.skipped,
            "masked_values": self.masked_values,
            "truncated": self.truncated,
            "notes": list(self.notes),
        }


# --------------------------------------------------------------------------- helpers


def _plain(value: Any) -> Any:
    """Copy nested facts into plain JSON-serialisable containers."""
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return value


def _window(now: Any) -> tuple[int, int]:
    """Plausibility window in Unix milliseconds; ``now`` only tightens the upper bound."""
    if now is None:
        return _WINDOW_MIN_MS, _WINDOW_MAX_MS
    if isinstance(now, bool):
        raise ValueError("now must be a datetime or epoch seconds")
    if isinstance(now, datetime):
        moment = now if now.tzinfo is not None else now.replace(tzinfo=timezone.utc)
        now_ms = (moment - _EPOCH) // timedelta(milliseconds=1)
    elif isinstance(now, (int, float)):
        if not math.isfinite(now) or abs(now) > 1e11:
            raise ValueError("now is out of range")
        now_ms = int(now * 1000)
    else:
        raise ValueError("now must be a datetime or epoch seconds")
    return _WINDOW_MIN_MS, max(_WINDOW_MIN_MS, min(_WINDOW_MAX_MS, now_ms + _DAY_MS))


def _iso(ms: int) -> str:
    """ISO 8601 UTC text for a millisecond timestamp already checked against the window."""
    moment = _EPOCH + timedelta(milliseconds=ms)
    return moment.strftime("%Y-%m-%dT%H:%M:%S") + ".%03dZ" % (ms % 1000)


def _all_in(text: str, allowed: frozenset) -> bool:
    return all(c in allowed for c in text)


def _char_classes(text: str) -> tuple[bool, bool, bool, bool]:
    lower = upper = digit = other = False
    for c in text:
        if "a" <= c <= "z":
            lower = True
        elif "A" <= c <= "Z":
            upper = True
        elif "0" <= c <= "9":
            digit = True
        else:
            other = True
    return lower, upper, digit, other


def _make(kind: str, text: str, predictability: str, reason: str, *, facts: Optional[dict] = None,
          notes: tuple = (), confidence: float = 0.8, masked: bool = False,
          display: Optional[str] = None, epoch_ms: Optional[int] = None) -> IdentifierResult:
    if display is None:
        display = redact(text[:MAX_VALUE_CHARS], keep=4) if masked else clip(text, 80)
    return IdentifierResult(
        kind=kind,
        predictability=predictability,
        reason=reason,
        display=display,
        length=len(text),
        masked=masked,
        confidence=confidence,
        facts=facts or {},
        notes=tuple(notes) + (_LIMIT_FORMAT,),
        epoch_ms=epoch_ms,
    )


# --------------------------------------------------------------------------- classifiers


def _looks_jwt(text: str) -> bool:
    if not text.startswith("eyJ") or len(text) < 20:
        return False
    parts = text.split(".", 5)
    if len(parts) not in (3, 5):
        return False
    if len(parts[0]) < 8 or (len(parts) == 3 and len(parts[1]) < 2):
        return False
    return all(_all_in(part, _URLSAFE) for part in parts)


def _looks_credential(text: str) -> bool:
    lowered = text[:8].lower()
    if lowered.startswith("bearer ") or lowered.startswith("basic "):
        return True
    if text.startswith(_PEM_PREFIX):
        return True
    for prefix in _CREDENTIAL_PREFIXES:
        if text.startswith(prefix):
            rest = text[len(prefix):]
            return len(rest) >= 12 and _all_in(rest, _CREDENTIAL_BODY)
    return False


def _classify_email(text: str) -> Optional[IdentifierResult]:
    if "@" not in text or len(text) > 320 or not _EMAIL_RE.match(text):
        return None
    local, _, domain = text.rpartition("@")
    return _make(
        "email", text, "structured",
        "An email address is a chosen name rather than a generated identifier.",
        facts={"domain": clip(domain.lower(), 80), "local_length": len(local), "plus_tag": "+" in local},
        display=local[:1] + "***@" + clip(domain.lower(), 80),
        masked=True,
        confidence=0.9,
    )


def _uuid_hex(text: str) -> Optional[str]:
    body = text
    if body[:9].lower() == "urn:uuid:":
        body = body[9:]
    if len(body) == 38 and body[0] == "{" and body[-1] == "}":
        body = body[1:-1]
    if len(body) != 36 or not (body[8] == body[13] == body[18] == body[23] == "-"):
        return None
    hexa = body.replace("-", "")
    if len(hexa) != 32 or not _all_in(hexa, _HEX_CHARS):
        return None
    return hexa.lower()


def _uuid_layout(hexa: str) -> tuple[str, Optional[int]]:
    """Variant name and version (version only when the variant is RFC 4122/9562)."""
    nibble = int(hexa[16], 16)
    if nibble < 8:
        return "ncs", None
    if nibble < 12:
        return "rfc4122", int(hexa[12], 16)
    if nibble < 14:
        return "microsoft", None
    return "reserved", None


def _dashed(hexa: str) -> str:
    return "-".join((hexa[0:8], hexa[8:12], hexa[12:16], hexa[16:20], hexa[20:32]))


def _classify_uuid(text: str, lo: int, hi: int) -> Optional[IdentifierResult]:
    hexa = _uuid_hex(text)
    if hexa is None:
        return None
    if hexa == "0" * 32 or hexa == "f" * 32:
        special = "nil" if hexa[0] == "0" else "max"
        return _make("uuid", text, "structured", "The %s UUID is a fixed constant." % special,
                     facts={"version": None, "variant": None, "special": special},
                     display=_dashed(hexa), confidence=0.95)
    variant, version = _uuid_layout(hexa)
    facts: dict = {"version": version, "variant": variant}
    display = _dashed(hexa)
    notes: list = []
    epoch_ms: Optional[int] = None
    if version in (1, 6):
        if version == 1:
            ticks = (int(hexa[13:16], 16) << 48) | (int(hexa[8:12], 16) << 32) | int(hexa[0:8], 16)
        else:
            ticks = (int(hexa[0:8], 16) << 28) | (int(hexa[8:12], 16) << 12) | int(hexa[13:16], 16)
        epoch_ms = (ticks - _UUID_GREGORIAN_OFFSET) // 10_000
        # The low bit of the first node octet marks a randomly chosen node.
        random_node = bool(int(hexa[20:22], 16) & 1)
        facts["node_present"] = True
        facts["node_kind"] = "random (multicast bit set)" if random_node else "possibly a hardware address"
        facts["clock_sequence_present"] = True
        display = _dashed(hexa[:20] + "*" * 12)
        notes.append("The node field is masked in display; it may identify the generating host.")
    elif version == 7:
        epoch_ms = int(hexa[0:12], 16)
        facts["random_bits"] = 74
    if version in (1, 6, 7):
        if epoch_ms is not None and lo <= epoch_ms <= hi:
            facts["timestamp"] = _iso(epoch_ms)
            pred = "time-ordered"
            reason = "UUID version %d embeds its creation time, so values sort by when they were issued." % version
            notes.append("The remaining bits (clock sequence, node or random part) are not described by the timestamp.")
        else:
            facts["timestamp"] = "unknown"
            epoch_ms = None
            pred = "unknown"
            reason = "The version field says time-based but the embedded time is outside the plausibility window."
            notes.append("The version nibble may be coincidental; treat the layout as unverified.")
        return _make("uuid", text, pred, reason, facts=facts, notes=tuple(notes),
                     display=display, epoch_ms=epoch_ms, confidence=0.9)
    if version == 4:
        facts["random_bits"] = 122
        return _make("uuid", text, "random-looking",
                     "UUID version 4 carries 122 bits that the format defines as random.",
                     facts=facts, display=display, confidence=0.9,
                     notes=("The format cannot show the quality of the generator that produced it.",))
    if version in (3, 5):
        facts["name_based"] = True
        return _make("uuid", text, "structured",
                     "UUID version %d is a hash of a namespace and a name, so the same name gives the same value." % version,
                     facts=facts, display=display, confidence=0.9,
                     notes=("The namespace and the name are not recoverable from the value.",))
    if version == 2:
        return _make("uuid", text, "structured",
                     "UUID version 2 (DCE security) embeds a local domain and identifier next to a coarse time.",
                     facts=facts, display=display, confidence=0.7)
    reason = ("UUID version 8 is vendor-defined; its layout is not described by the standard."
              if version == 8 else "UUID-shaped value with a variant or version that has no standard layout.")
    return _make("uuid", text, "unknown", reason, facts=facts, display=display, confidence=0.6)


def _classify_decimal(text: str, lo: int, hi: int) -> Optional[IdentifierResult]:
    negative = text[0] == "-"
    digits = text[1:] if negative else text
    if not digits or not digits.isascii() or not digits.isdigit():
        return None
    if len(digits) > MAX_INT_DIGITS:
        return _make("numeric-string", text, "unknown",
                     "Digit run longer than %d characters; it was not converted to a number." % MAX_INT_DIGITS,
                     facts={"digits": len(digits), "converted": False}, confidence=0.6)
    number = int(digits)
    facts: dict = {"digits": len(digits), "negative": negative}
    if len(digits) > 1 and digits[0] == "0":
        facts["leading_zeros"] = True
    if negative:
        return _make("integer", text, "unknown", "Negative integer; no common identifier scheme issues these.",
                     facts=facts, confidence=0.6)
    if 17 <= len(digits) <= 19 and number < (1 << 63) and digits[0] != "0":
        candidates = []
        for name, epoch in _SNOWFLAKE_EPOCHS:
            stamp = (number >> 22) + epoch
            if lo <= stamp <= hi:
                candidates.append({"epoch": name, "timestamp": _iso(stamp)})
        if candidates:
            first = (number >> 22) + next(e for n, e in _SNOWFLAKE_EPOCHS if n == candidates[0]["epoch"])
            facts.update({"layout": "41-bit time, 10-bit worker, 12-bit sequence (assumed)",
                          "timestamp_candidates": candidates, "sequence_field": "present (not interpreted)"})
            return _make("snowflake", text, "time-ordered",
                         "A 64-bit Snowflake-style layout puts a millisecond timestamp in the high bits, "
                         "so values sort by when they were issued.",
                         facts=facts, epoch_ms=first, confidence=0.6,
                         notes=("The epoch is not part of the value; each listed timestamp is a candidate.",
                                "A large integer from another scheme has the same shape."))
        facts["snowflake_timestamp"] = "unknown"
        facts["magnitude"] = "large"
        return _make("integer", text, "unknown",
                     "Large integer with a Snowflake-like length, but no common epoch gives a plausible date.",
                     facts=facts, confidence=0.6, notes=(_LIMIT_SINGLE,))
    if len(digits) <= 9:
        facts["magnitude"] = "small"
        return _make("integer", text, "sequential",
                     "Short decimal integers are commonly allocated in increasing order.",
                     facts=facts, confidence=0.6,
                     notes=(_LIMIT_SINGLE, "Sequential-looking is a format remark; gaps and ordering need several samples."))
    facts["magnitude"] = "large"
    if len(digits) == 10 and lo <= number * 1000 <= hi:
        facts["unix_seconds_candidate"] = _iso(number * 1000)
    elif len(digits) == 13 and lo <= number <= hi:
        facts["unix_milliseconds_candidate"] = _iso(number)
    return _make("integer", text, "unknown",
                 "Large decimal integer; its length alone does not show whether it is a counter, a time or random.",
                 facts=facts, confidence=0.6, notes=(_LIMIT_SINGLE,))


def _mask_long(text: str) -> tuple[bool, Optional[str]]:
    if len(text) >= _MASK_FROM_LENGTH:
        return True, redact(text, keep=6)
    return False, None


def _classify_hex(text: str, lo: int, hi: int) -> Optional[IdentifierResult]:
    size = len(text)
    if size < 8 or not _all_in(text, _HEX_CHARS):
        return None
    if size == 24:
        stamp = int(text[:8], 16) * 1000
        if lo <= stamp <= hi:
            return _make("objectid", text, "time-ordered",
                         "A MongoDB ObjectId starts with a 4-byte creation time in seconds, followed by a "
                         "per-process value and a counter.",
                         facts={"timestamp": _iso(stamp), "process_field": "present (5 bytes, not shown)",
                                "counter": "present (3 bytes, not shown)"},
                         epoch_ms=stamp, confidence=0.8,
                         notes=("Any 24-character hex string with a plausible leading time has this shape.",))
    masked, display = _mask_long(text)
    shape = _DIGEST_SHAPES.get(size)
    if shape is not None:
        facts: dict = {"shape": shape + "-shaped", "bits": size * 4, "shape_only": True}
        if size == 32 and text[12] in "12345678" and text[16] in "89abAB":
            facts["also_consistent_with"] = "UUID written without dashes"
        return _make("hex-digest", text, "random-looking",
                     "Hex string with the length of a %s digest (shape only)." % shape,
                     facts=facts, masked=masked, display=display, confidence=0.6,
                     notes=("A digest of a low-entropy input is not random; the format cannot show the input.",
                            "The length matches the digest; the algorithm is not verified."))
    return _make("hex-string", text, "random-looking",
                 "Hex string with no recognised layout; %d bits if every digit is random." % (size * 4),
                 facts={"bits": size * 4}, masked=masked, display=display, confidence=0.5,
                 notes=("The format cannot show how the value was generated.",))


def _classify_ulid(text: str, lo: int, hi: int) -> Optional[IdentifierResult]:
    if len(text) != 26 or not text.isascii() or not (text.isupper() or text.islower()):
        return None
    upper = text.upper()
    if upper[0] > "7" or any(c not in _CROCKFORD_INDEX for c in upper):
        return None
    stamp = 0
    for c in upper[:10]:
        stamp = stamp * 32 + _CROCKFORD_INDEX[c]
    if not lo <= stamp <= hi:
        return None
    return _make("ulid", text, "time-ordered",
                 "A ULID starts with a 48-bit millisecond timestamp, so values sort by when they were issued.",
                 facts={"timestamp": _iso(stamp), "random_bits": 80}, epoch_ms=stamp, confidence=0.85,
                 notes=("The trailing 80 bits are defined as random and are not described by the timestamp.",))


def _classify_ksuid(text: str, lo: int, hi: int, tight: bool) -> Optional[IdentifierResult]:
    if len(text) != 27 or any(c not in _BASE62_INDEX for c in text):
        return None
    number = 0
    for c in text:
        number = number * 62 + _BASE62_INDEX[c]
    if number >= (1 << 160):
        return None
    stamp = ((number >> 128) + _KSUID_EPOCH_S) * 1000
    if not lo <= stamp <= hi:
        return None
    return _make("ksuid", text, "time-ordered",
                 "A KSUID starts with a 32-bit timestamp in seconds, so values sort by when they were issued.",
                 facts={"timestamp": _iso(stamp), "random_bits": 128}, epoch_ms=stamp,
                 confidence=0.6 if tight else 0.45,
                 notes=("Many random 27-character base62 strings also decode to a plausible time; treat as a candidate.",
                        "Pass now= to tighten the plausibility window."))


def _decode_base64(text: str) -> Optional[str]:
    """Decoded text when ``text`` is base64/base64url of printable UTF-8, else None."""
    body = text.rstrip("=")
    padding = len(text) - len(body)
    if padding > 2 or len(body) < 8 or len(body) % 4 == 1:
        return None
    if _all_in(body, _B64_STD):
        altchars = None
    elif _all_in(body, _URLSAFE):
        altchars = b"-_"
    else:
        return None
    if padding and (len(body) + padding) % 4:
        return None
    padded = body + "=" * (-len(body) % 4)
    try:
        raw = base64.b64decode(padded.encode("ascii"), altchars=altchars, validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, ValueError):
        return None
    if len(decoded) < 4 or not any(c.isalnum() for c in decoded):
        return None
    if not all(c.isprintable() or c in "\t\r\n" for c in decoded):
        return None
    return decoded


def _scalar_kind(value: Any, lo: int, hi: int) -> str:
    if isinstance(value, bool):
        return "boolean"
    if value is None:
        return "null"
    if isinstance(value, float):
        return "number"
    if isinstance(value, dict):
        return "object"
    if isinstance(value, list):
        return "array"
    if isinstance(value, (int, str)):
        return _classify_value(value, lo, hi, False, nested=True)[0].kind
    return "unknown"


def _text_mask(text: str) -> str:
    out = []
    for c in text[:60]:
        if "a" <= c <= "z":
            out.append("a")
        elif "A" <= c <= "Z":
            out.append("A")
        elif c.isdigit():
            out.append("9")
        elif c.isalpha():
            out.append("a")
        elif c.isprintable() and not c.isspace():
            out.append(c)
        else:
            out.append(" ")
    return "".join(out) + ("…" if len(text) > 60 else "")


def _decoded_shape(decoded: str, lo: int, hi: int) -> dict:
    """Shape of decoded content. Key names and value kinds only; values are never copied."""
    facts: dict = {"decoded_length": len(decoded), "values": "redacted"}
    parsed: Any = None
    stripped = decoded.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            parsed = json.loads(decoded)
        except (ValueError, RecursionError):
            parsed = None
    inner: list = []
    if isinstance(parsed, dict):
        names = sorted(str(k) for k in parsed)[:20]
        kinds = {clip(name, 40): _scalar_kind(parsed.get(name), lo, hi) for name in names}
        facts.update({"decoded": "json-object", "keys": [clip(n, 40) for n in names],
                      "value_kinds": kinds, "keys_truncated": len(parsed) > 20})
        inner = list(kinds.values())
    elif isinstance(parsed, list):
        inner = [_scalar_kind(v, lo, hi) for v in parsed[:20]]
        facts.update({"decoded": "json-array", "elements": len(parsed),
                      "element_kinds": sorted(set(inner))})
    else:
        tokens = [t for t in _TEXT_SPLIT_RE.split(decoded[:2048]) if t][:16]
        inner = [_classify_text(t, lo, hi, False, nested=True).kind for t in tokens]
        facts.update({"decoded": "text", "mask": _text_mask(decoded),
                      "token_kinds": sorted(set(inner))})
    facts["contains_identifier"] = any(k in _ID_KINDS and k != "email" for k in inner)
    facts["contains_email_like"] = "email" in inner
    return facts


def _classify_base64(text: str, lo: int, hi: int) -> Optional[IdentifierResult]:
    if len(text) > 4096:
        return None
    decoded = _decode_base64(text)
    if decoded is None:
        return None
    masked, display = _mask_long(text)
    return _make("base64-data", text, "structured",
                 "The value is an encoding of readable data, so its content follows the encoded fields.",
                 facts=_decoded_shape(decoded, lo, hi), masked=masked, display=display, confidence=0.7,
                 notes=("Only key names, value kinds and a character mask are reported; decoded values are not shown.",
                        "Readable content does not show whether the server trusts it."))


def _classify_slug(text: str, lo: int, hi: int) -> Optional[IdentifierResult]:
    if len(text) > 200 or not text.isascii() or text != text.lower():
        return None
    parts = re.split(r"[-_]", text)
    if any(not part or not part.isalnum() for part in parts):
        return None
    if len(parts) == 1:
        if len(text) < 2 or not text.isalpha():
            return None
    elif not any(part.isalpha() and len(part) >= 2 for part in parts):
        return None
    facts: dict = {"words": len(parts)}
    last = parts[-1]
    if len(parts) > 1 and any(c.isdigit() for c in last):
        facts["suffix_kind"] = _classify_text(last, lo, hi, False, nested=True).kind
    return _make("slug", text, "structured",
                 "A slug is derived from a name or title rather than generated.",
                 facts=facts, confidence=0.6,
                 notes=("A plain word may be a route name rather than an object reference.",))


def _looks_hashid(text: str) -> bool:
    if not 4 <= len(text) <= 16 or not _all_in(text, _ALNUM):
        return False
    lower, upper, digit, _ = _char_classes(text)
    if not digit or not (lower or upper):
        return False
    if text[0] in "vV" and text[1].isdigit():
        return False  # version tokens such as v2beta1
    if lower and upper:
        return True
    switches = sum(1 for a, b in zip(text, text[1:]) if a.isdigit() != b.isdigit())
    return switches >= 2


def _classify_random(text: str) -> Optional[IdentifierResult]:
    if not _all_in(text, _URLSAFE):
        return None
    lower, upper, digit, _ = _char_classes(text)
    classes = int(lower) + int(upper) + int(digit)
    separators = "-" in text or "_" in text
    if classes < 2 or not (len(text) >= 17 or (len(text) >= 8 and separators)):
        return None
    alphabet = 26 * int(lower) + 26 * int(upper) + 10 * int(digit) + (2 if separators else 0)
    bits = round(len(text) * math.log2(alphabet), 1)
    masked, display = _mask_long(text)
    return _make("random-string", text, "random-looking",
                 "No timestamp, counter or readable structure was recognised; the character classes allow "
                 "about %s bits if every character is uniformly random." % bits,
                 facts={"alphabet_size": alphabet, "entropy_bits_estimate": bits, "url_safe_alphabet": separators},
                 masked=masked, display=display, confidence=0.5,
                 notes=("The estimate assumes uniform generation, which one value cannot show.",
                        "A value this shape may be a bearer capability rather than an identifier."))


def _classify_text(text: str, lo: int, hi: int, tight: bool, nested: bool = False) -> IdentifierResult:
    total = len(text)
    if total > MAX_VALUE_CHARS:
        return _make("unknown", "", "unknown", "Value is longer than the classifier accepts.",
                     facts={"oversize": True, "length_at_least": MAX_VALUE_CHARS},
                     display=redact(text[:64], keep=4), masked=True, confidence=0.3)
    value = text.strip()
    if not value:
        return _make("empty", "", "unknown", "Empty value.", confidence=1.0)
    if _looks_jwt(value):
        return _make("jwt-shaped", value, "unknown", "Token, not an identifier; it was not decoded.",
                     facts={"segments": value.count(".") + 1}, masked=True, confidence=0.85,
                     notes=("Use the JWT inspector on a token you are authorised to hold.",))
    if _looks_credential(value):
        return _make("credential-like", value, "unknown",
                     "Value has the shape of a credential; it was masked and not classified further.",
                     masked=True, confidence=0.7)
    if any(c.isspace() or not c.isprintable() for c in value):
        return _make("unknown", value, "unknown", "Value contains whitespace or control characters.",
                     facts={"whitespace": True}, confidence=0.3)
    result = (_classify_email(value) or _classify_uuid(value, lo, hi)
              or _classify_decimal(value, lo, hi) or _classify_hex(value, lo, hi)
              or _classify_ulid(value, lo, hi) or _classify_ksuid(value, lo, hi, tight))
    if result is None and not nested:
        result = _classify_base64(value, lo, hi)
    if result is None:
        result = _classify_slug(value, lo, hi)
    if result is not None:
        return result
    if _looks_hashid(value):
        return _make("hashid-like", value, "unknown",
                     "Short mixed alphanumeric string; it may be a reversible encoding of a number or a "
                     "random token, and the shape cannot tell which.",
                     facts={"shape_only": True, "decoded": False}, confidence=0.4,
                     notes=("Not decoded; no salt or alphabet is assumed.", _LIMIT_SINGLE))
    result = _classify_random(value)
    if result is not None:
        return result
    lower, upper, digit, other = _char_classes(value)
    return _make("unknown", value, "unknown", "No identifier format was recognised.",
                 facts={"letters": lower or upper, "digits": digit, "other_characters": other},
                 confidence=0.3)


def _classify_value(value: Any, lo: int, hi: int, tight: bool,
                    nested: bool = False) -> tuple[IdentifierResult, str]:
    """Classify a str/bytes/int; return the result and the text that was classified."""
    if isinstance(value, bool) or value is None:
        raise ValueError("value must be a string or an integer")
    if isinstance(value, int):
        # 40 decimal digits fit in 133 bits; anything far beyond that is never stringified.
        if value.bit_length() > 140:
            return _make("numeric-string", "", "unknown",
                         "Integer longer than %d digits; it was not converted to text." % MAX_INT_DIGITS,
                         facts={"converted": False, "bits": min(value.bit_length(), 1_000_000)},
                         display="[integer too long]", confidence=0.6), ""
        text = str(value)
    elif isinstance(value, (bytes, bytearray)):
        text = bound(value, MAX_VALUE_CHARS + 1)
    elif isinstance(value, str):
        text = value
    else:
        raise ValueError("value must be a string or an integer")
    return _classify_text(text, lo, hi, tight, nested), text


def classify_identifier(value: Any, *, now: Any = None) -> IdentifierResult:
    """Classify one identifier-looking value by format.

    ``value`` is a string, bytes or an integer. ``now`` (datetime or epoch
    seconds) only tightens the upper plausibility bound for embedded timestamps;
    without it the window is 2000-01-01 to 2100-01-01 and no clock is read.
    Raises ``ValueError`` for other types.
    """
    lo, hi = _window(now)
    return _classify_value(value, lo, hi, now is not None)[0]


# --------------------------------------------------------------------------- extraction


def _key_tokens(name: str) -> list:
    return [t.lower() for t in _KEY_TOKEN_RE.findall(name[:_MAX_KEY_CHARS])]


def _credential_key(name: str) -> bool:
    tokens = _key_tokens(name)
    if not tokens:
        return False
    if _CREDENTIAL_TOKENS.intersection(tokens):
        return True
    joined = "".join(tokens)
    if joined in ("apikey", "accesskey", "secretkey", "sessionid", "authtoken", "accesstoken"):
        return True
    if "code" in tokens:
        return tokens == ["code"] or bool(_CODE_COMPANIONS.intersection(tokens))
    return False


def _id_like_key(name: str, vocabulary: frozenset = _ID_TOKENS) -> bool:
    tokens = _key_tokens(name)
    if vocabulary.intersection(tokens):
        return True
    return any(t.endswith("id") and t[:-2] in _ID_STEMS for t in tokens)


class _Collector:
    """Accumulates extracted items under the output cap."""

    def __init__(self, lo: int, hi: int, tight: bool, max_items: int):
        self.lo, self.hi, self.tight = lo, hi, tight
        self.max_items = max_items
        self.items: list = []
        self.raw: list = []
        self.seen: set = set()
        self.masked = 0
        self.truncated = False
        self.notes: list = []

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def _add(self, item: ExtractedIdentifier, raw: Any) -> None:
        marker = (item.location, item.key, item.kind, item.display)
        if marker in self.seen:
            return
        if len(self.items) >= self.max_items:
            self.truncated = True
            return
        self.seen.add(marker)
        self.items.append(item)
        self.raw.append(raw)
        if item.masked and item.kind in ("credential", "jwt-shaped", "credential-like"):
            self.masked += 1

    def mask(self, location: str, key: str, value: Any, kind: str = "credential",
             keep: int = 0) -> str:
        # keep=0 for values known only by their key name (a password has no format
        # prefix worth showing); a short prefix is kept where it marks the scheme.
        if isinstance(value, (dict, list)):
            display = "[redacted]"
        else:
            text = bound(value, MAX_VALUE_CHARS)
            if not text:
                return kind
            display = redact(text, keep=keep)
        self._add(ExtractedIdentifier(
            location=location, key=key, kind=kind, predictability="unknown", display=display,
            masked=True, reason="Credential-looking value; masked and not classified."), None)
        return kind

    def consider(self, location: str, key: str, name: str, value: Any, *,
                 positional: bool = False, vocabulary: frozenset = _ID_TOKENS,
                 need_key: bool = False) -> Optional[str]:
        """Classify one scalar; return the kind when it was recorded, else None.

        The raw value is kept next to the item for ``summarize`` only; it is
        never placed in an output field.
        """
        if isinstance(value, (bool, float)) or value is None:
            return None
        if not isinstance(value, (str, int)):
            return None
        if _credential_key(name):
            return self.mask(location, key, value)
        result = _classify_value(value, self.lo, self.hi, self.tight)[0]
        if result.kind in _SECRET_KINDS:
            return self.mask(location, key, value, result.kind, keep=4)
        if result.kind not in _ID_KINDS:
            return None
        weak = (result.kind in ("integer", "numeric-string", "hashid-like")
                or (result.kind == "hex-string" and result.length < 16))
        if (need_key or (weak and not positional)) and not _id_like_key(name, vocabulary):
            return None
        self._add(ExtractedIdentifier(
            location=location, key=key, kind=result.kind, predictability=result.predictability,
            display=result.display, masked=result.masked, reason=result.reason,
            facts=result.facts), value)
        return result.kind


def _scan_url(url: str, box: _Collector) -> tuple[str, str]:
    """Record identifiers in the path and query; return (host, path template)."""
    if len(url) > _MAX_URL_CHARS:
        box.truncated = True
        box.note("URL longer than %d characters was cut before parsing." % _MAX_URL_CHARS)
        url = url[:_MAX_URL_CHARS]
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").lower()
        raw_path, query = parts.path, parts.query
    except ValueError:
        box.note("URL could not be parsed; path and query were not scanned.")
        return "", ""
    segments = [s for s in raw_path.split("/") if s]
    if len(segments) > _MAX_PATH_SEGMENTS:
        box.truncated = True
        segments = segments[:_MAX_PATH_SEGMENTS]
    template: list = []
    previous = ""
    for index, segment in enumerate(segments):
        text = unquote(segment[:MAX_VALUE_CHARS])
        stem, dot, suffix = text.rpartition(".")
        candidate = stem if dot and stem and suffix.lower() in _PATH_SUFFIXES else text
        key = previous or "segment[%d]" % index
        # The preceding segment names the value, so /tokens/<x> is masked like a token field.
        kind = box.consider("path", key, previous, candidate, positional=True)
        if kind is None:
            previous = clip(text, 60)
            template.append(previous)
        else:
            # An identifier does not name the segment after it.
            previous = ""
            template.append("{%s}" % kind)
    try:
        pairs = parse_qsl(query, keep_blank_values=False)
    except ValueError:
        pairs = []
        box.note("Query string could not be parsed.")
    if len(pairs) > _MAX_QUERY_PAIRS:
        box.truncated = True
        pairs = pairs[:_MAX_QUERY_PAIRS]
    for name, value in pairs:
        box.consider("query", clip(name, _MAX_KEY_CHARS), name, value)
    return clip(host, 255), "/" + "/".join(template)


def _load_json(body: Any, box: Optional[_Collector], label: str) -> Any:
    """Parsed JSON for text bodies; containers pass through; None when not JSON."""
    if body is None or isinstance(body, (dict, list)):
        return body
    if not isinstance(body, (str, bytes, bytearray)):
        raise ValueError("%s must be JSON text, a dict, a list or None" % label)
    if len(body) > MAX_INPUT_CHARS and box is not None:
        box.truncated = True
        box.note("%s longer than %d characters was cut before parsing." % (label, MAX_INPUT_CHARS))
    text = bound(body).strip()
    if not text:
        return None
    if text[0] not in "{[":
        if box is not None:
            box.note("%s is not a JSON object or array; it was not scanned." % label)
        return None
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        if box is not None:
            box.note("%s is not valid JSON; it was not scanned." % label)
        return None


def _scan_json(root: Any, location: str, box: _Collector, max_depth: int) -> None:
    """Iterative walk over parsed JSON with depth, node and per-array caps."""
    stack = [(root, "", "", 0)]
    visited = 0
    while stack:
        node, path, name, depth = stack.pop()
        visited += 1
        if visited > _MAX_NODES:
            box.truncated = True
            box.note("JSON body has more than %d nodes; the rest was not scanned." % _MAX_NODES)
            return
        if isinstance(node, (dict, list)):
            if name and _credential_key(name):
                box.mask(location, path, node)
                continue
            if depth >= max_depth:
                box.truncated = True
                box.note("JSON nesting deeper than %d levels was not scanned." % max_depth)
                continue
            if isinstance(node, dict):
                children = []
                for raw_key, child in islice(node.items(), _MAX_NODES):
                    child_name = clip(raw_key, 80)
                    child_path = (path + "." + child_name) if path else child_name
                    children.append((child, child_path[:_MAX_KEY_CHARS * 2], child_name, depth + 1))
            else:
                if len(node) > _MAX_ARRAY_ITEMS:
                    box.truncated = True
                    box.note("Arrays longer than %d elements were read only up to that many." % _MAX_ARRAY_ITEMS)
                child_path = (path + "[]")[:_MAX_KEY_CHARS * 2]
                children = [(child, child_path, name, depth + 1) for child in node[:_MAX_ARRAY_ITEMS]]
            # Reversed so the stack yields children in document order.
            stack.extend(reversed(children))
            continue
        box.consider(location, path or "(root)", name, node)


def _header_pairs(headers: Any) -> list:
    if headers is None:
        return []
    if isinstance(headers, dict):
        pairs = list(headers.items())
    elif isinstance(headers, (list, tuple)):
        pairs = []
        for entry in headers:
            if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                raise ValueError("headers must be a dict or a list of (name, value) pairs")
            pairs.append((entry[0], entry[1]))
    else:
        raise ValueError("headers must be a dict or a list of (name, value) pairs")
    return pairs


def _scan_headers(headers: Any, box: _Collector) -> None:
    pairs = _header_pairs(headers)
    if len(pairs) > _MAX_HEADERS:
        box.truncated = True
        pairs = pairs[:_MAX_HEADERS]
    for raw_name, raw_value in pairs:
        name = clip(raw_name, 80)
        if raw_value is None or isinstance(raw_value, (dict, list)):
            continue
        value = bound(raw_value, MAX_VALUE_CHARS + 1).strip()
        if name.lower() in SENSITIVE_HEADERS or _credential_key(name):
            box.mask("header", name, value)
            continue
        if _id_like_key(name, _HEADER_ID_TOKENS):
            box.consider("header", name, name, value, vocabulary=_HEADER_ID_TOKENS, need_key=True)
            continue
        # Other headers are only checked so a credential-shaped value is counted as masked.
        if _looks_jwt(value) or _looks_credential(value):
            box.mask("header", name, value, "credential-like", keep=4)


def _check_caps(max_items: Any, max_depth: Any) -> tuple[int, int]:
    for label, number in (("max_items", max_items), ("max_depth", max_depth)):
        if isinstance(number, bool) or not isinstance(number, int) or number < 1:
            raise ValueError("%s must be a positive integer" % label)
    return min(max_items, MAX_ITEMS), min(max_depth, 32)


def _extract(url: Any, body: Any, headers: Any, response_body: Any, now: Any,
             max_items: int, max_depth: int) -> ExtractionResult:
    lo, hi = _window(now)
    max_items, max_depth = _check_caps(max_items, max_depth)
    if url is not None and not isinstance(url, str):
        raise ValueError("url must be a string or None")
    box = _Collector(lo, hi, now is not None, max_items)
    host = template = ""
    if url:
        host, template = _scan_url(url, box)
    parsed = _load_json(body, box, "body")
    if parsed is not None:
        _scan_json(parsed, "body", box, max_depth)
    _scan_headers(headers, box)
    answer = _load_json(response_body, box, "response body")
    if answer is not None:
        _scan_json(answer, "response", box, max_depth)
    if box.truncated:
        box.note("A cap was reached; the list is incomplete.")
    box.note("Plain words and slugs are not listed because they may be route names.")
    box.note("Kinds are format matches; a listed value is a review candidate, not a finding.")
    return ExtractionResult(
        items=tuple(box.items), host=host, path_template=template, masked_count=box.masked,
        truncated=box.truncated, notes=tuple(box.notes), _raw=tuple(box.raw))


def extract_identifiers(url: Optional[str] = None, body: Any = None, headers: Any = None, *,
                        now: Any = None, max_items: int = MAX_ITEMS,
                        max_depth: int = MAX_DEPTH) -> ExtractionResult:
    """Pull identifier-looking values from a URL, a JSON body and headers.

    ``body`` is JSON text or an already parsed dict/list; other bodies are not
    scanned. ``headers`` is a dict or a list of ``(name, value)`` pairs. Values
    under credential-looking names, sensitive headers and credential-shaped
    values are masked with ``redact`` and never classified in clear.
    Integers and short ambiguous strings in a query or body are listed only
    under an id-like key name; in the path they are listed by position.
    """
    return _extract(url, body, headers, None, now, max_items, max_depth)


# --------------------------------------------------------------------------- samples


def _order(values: list) -> str:
    if len(values) < 2:
        return "single"
    pairs = list(zip(values, values[1:]))
    if all(a == b for a, b in pairs):
        return "constant"
    if all(a < b for a, b in pairs):
        return "increasing"
    if all(a <= b for a, b in pairs):
        return "non-decreasing"
    if all(a > b for a, b in pairs):
        return "decreasing"
    if all(a >= b for a, b in pairs):
        return "non-increasing"
    return "unordered"


def _median(ordered: list) -> Any:
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    total = ordered[middle - 1] + ordered[middle]
    return total // 2 if total % 2 == 0 else total / 2


def _gaps(numbers: list) -> Optional[dict]:
    distinct = sorted(set(numbers))
    if len(distinct) < 2:
        return None
    deltas = sorted(b - a for a, b in zip(distinct, distinct[1:]))
    return {"min_delta": deltas[0], "median_delta": _median(deltas), "max_delta": deltas[-1]}


def _cluster_label(span_seconds: float) -> str:
    if span_seconds <= 60:
        return "within-1-minute"
    if span_seconds <= 3600:
        return "within-1-hour"
    if span_seconds <= 86_400:
        return "within-1-day"
    return "spread"


def analyze_samples(values: Any, *, now: Any = None) -> SampleAnalysis:
    """Compare several observed values of the same field.

    Reports the kinds seen, whether integers are monotonic in the order given,
    the gaps between distinct integers (min/median/max delta) and whether
    embedded timestamps cluster. At most ``MAX_SAMPLES`` values are read.
    Raises ``ValueError`` when ``values`` is not a list or tuple.
    """
    if not isinstance(values, (list, tuple)):
        raise ValueError("values must be a list or tuple")
    lo, hi = _window(now)
    truncated = len(values) > MAX_SAMPLES
    results: list = []
    numbers: list = []
    seen: set = set()
    skipped = 0
    for value in values[:MAX_SAMPLES]:
        try:
            result, text = _classify_value(value, lo, hi, now is not None)
        except ValueError:
            skipped += 1
            continue
        results.append(result)
        seen.add(text[:MAX_VALUE_CHARS + 1])
        if result.kind in ("integer", "snowflake"):
            numbers.append(int(text.strip()))
    counts: dict = {}
    for result in results:
        counts[result.kind] = counts.get(result.kind, 0) + 1
    kinds = dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))
    dominant = next(iter(kinds), "unknown")
    same_kind = len(kinds) == 1

    integers: dict = {}
    if numbers:
        integers = {"count": len(numbers), "distinct": len(set(numbers)), "order": _order(numbers),
                    "min": min(numbers), "max": max(numbers)}
        integers.update(_gaps(numbers) or {})

    stamps = [r.epoch_ms for r in results if r.epoch_ms is not None]
    timestamps: dict = {}
    if stamps:
        first, last = min(stamps), max(stamps)
        span = (last - first) / 1000
        timestamps = {"count": len(stamps), "order": _order(stamps), "span_seconds": span,
                      "cluster": _cluster_label(span) if len(stamps) > 1 else "single"}
        if lo <= first and last <= hi:
            timestamps["earliest"] = _iso(first)
            timestamps["latest"] = _iso(last)
        gaps = _gaps(stamps)
        if gaps:
            timestamps["median_gap_seconds"] = gaps["median_delta"] / 1000

    notes = [
        "Order is the order the values were supplied in, which may differ from the order they were issued.",
        "A sample describes what was observed; it cannot show values that were not captured.",
        _LIMIT_FORMAT,
    ]
    if truncated:
        notes.insert(0, "Only the first %d values were read." % MAX_SAMPLES)
    if not results:
        predictability, reason = "unknown", "No classifiable values were supplied."
    elif not same_kind:
        predictability = "unknown"
        reason = "Mixed kinds observed in one field (%s)." % ", ".join(kinds)
    elif dominant == "integer" and integers.get("distinct", 0) >= 3:
        median = integers["median_delta"]
        if median <= 100:
            predictability = "sequential"
            reason = ("Observed integers are close together (median gap %s across %d distinct values)."
                      % (median, integers["distinct"]))
        else:
            predictability = "unknown"
            reason = "Observed integers have wide gaps (median gap %s); allocation order is not shown." % median
    elif stamps and len(stamps) == len(results):
        predictability = "time-ordered"
        reason = ("Every value embeds a timestamp; the %d observed span %s seconds (%s)."
                  % (len(stamps), timestamps["span_seconds"], timestamps["cluster"]))
    else:
        labels = sorted({r.predictability for r in results})
        if len(labels) == 1:
            predictability, reason = labels[0], results[0].reason
        else:
            predictability = "unknown"
            reason = "Same kind but different sub-formats (%s)." % ", ".join(labels)
    return SampleAnalysis(
        count=len(results), skipped=skipped, distinct=len(seen), kinds=kinds, same_kind=same_kind,
        dominant_kind=dominant, predictability=predictability, reason=reason, integers=integers,
        timestamps=timestamps, truncated=truncated, notes=tuple(notes))


# --------------------------------------------------------------------------- summary

_PREDICTABILITY_SCORE = {"sequential": 50, "time-ordered": 40, "structured": 20, "unknown": 15, "random-looking": 5}
_RETURNS_SCORE = {"object": 30, "collection": 20, "unknown": 10, "other": 5, "none": 0}
_RETURNS_RANK = {"object": 4, "collection": 3, "unknown": 2, "other": 1, "none": 0}


def _returns(status: Any, response_body: Any, explicit: Any) -> tuple[str, Any]:
    """What the route returned, and the parsed response when it is JSON."""
    try:
        parsed = _load_json(response_body, None, "response body")
    except ValueError:
        parsed = None
    if isinstance(explicit, bool):
        return ("object" if explicit else "none"), parsed
    if isinstance(status, int) and not isinstance(status, bool) and not 200 <= status < 300:
        return "none", parsed
    if response_body is None:
        return "unknown", parsed
    if isinstance(parsed, dict) and parsed:
        return "object", parsed
    if isinstance(parsed, list) and parsed and isinstance(parsed[0], dict):
        return "collection", parsed
    if parsed is None and isinstance(response_body, (str, bytes, bytearray)) and len(response_body) > 0:
        return "other", parsed
    return "none", parsed


def _observation(item: Any) -> Optional[dict]:
    if isinstance(item, ImportedRequest):
        item = {"url": item.url, "method": item.method, "headers": item.headers, "body": item.body,
                "status": item.response_status, "response_body": item.response_body}
    if not isinstance(item, dict):
        return None
    url = item.get("url")
    if not isinstance(url, str) or not url.strip():
        return None
    status = item.get("status", item.get("response_status"))
    method = item.get("method")
    return {
        "url": url,
        "method": clip(method, 12).upper() if isinstance(method, str) and method else "",
        "headers": item.get("headers"),
        "body": item.get("body"),
        "response_body": item.get("response_body"),
        "status": status,
        "returns_object": item.get("returns_object"),
    }


def summarize(observations: Any, *, now: Any = None) -> Summary:
    """Per (endpoint path template, location, key): identifier kind and format label.

    Each observation is a dict with ``url`` and optionally ``method``,
    ``headers``, ``body``, ``status``, ``response_body`` and ``returns_object``,
    or an ``ImportedRequest``. Rows where a sequential or time-ordered identifier
    is sent by the client on a route that returned an object come first and are
    flagged ``review_candidate``. Raises ``ValueError`` when ``observations`` is
    not a list or tuple; malformed entries are counted in ``skipped``.
    """
    if not isinstance(observations, (list, tuple)):
        raise ValueError("observations must be a list or tuple")
    _window(now)
    truncated = len(observations) > MAX_OBSERVATIONS
    groups: dict = {}
    used = skipped = masked = 0
    for entry in observations[:MAX_OBSERVATIONS]:
        seen = _observation(entry)
        if seen is None:
            skipped += 1
            continue
        try:
            returns, answer = _returns(seen["status"], seen["response_body"], seen["returns_object"])
            found = _extract(seen["url"], seen["body"], seen["headers"], answer, now, MAX_ITEMS, MAX_DEPTH)
        except ValueError:
            skipped += 1
            continue
        used += 1
        masked += found.masked_count
        truncated = truncated or found.truncated
        for item, raw in zip(found.items, found._raw):
            if item.kind not in _ID_KINDS:
                continue
            marker = (found.host, found.path_template, item.location, item.key)
            group = groups.get(marker)
            if group is None:
                if len(groups) >= MAX_FIELDS:
                    truncated = True
                    continue
                group = groups[marker] = {"values": [], "count": 0, "methods": set(), "returns": "none"}
            group["count"] += 1
            if raw is not None and len(group["values"]) < _MAX_SAMPLES_PER_FIELD:
                group["values"].append(raw)
            if seen["method"]:
                group["methods"].add(seen["method"])
            if _RETURNS_RANK[returns] > _RETURNS_RANK[group["returns"]]:
                group["returns"] = returns
    rows = []
    for (host, template, location, key), group in groups.items():
        sample = analyze_samples(group["values"], now=now)
        client_sent = location != "response"
        candidate = (sample.predictability in ("sequential", "time-ordered")
                     and group["returns"] in ("object", "collection") and client_sent)
        score = (_PREDICTABILITY_SCORE[sample.predictability] + _RETURNS_SCORE[group["returns"]]
                 + (10 if client_sent else 0))
        rows.append(FieldSummary(
            host=host, path_template=template, location=location, key=key, kinds=sample.kinds,
            dominant_kind=sample.dominant_kind, predictability=sample.predictability,
            reason=sample.reason, observations=group["count"], distinct_values=sample.distinct,
            methods=tuple(sorted(group["methods"])), returns=group["returns"],
            review_candidate=candidate, score=score))
    rows.sort(key=lambda r: (not r.review_candidate, -r.score, r.host, r.path_template, r.location, r.key))
    notes = [
        "A review candidate is a place to compare responses for two authorised identities by hand.",
        "Labels describe identifier formats in the captured data; they are not statements about access control.",
        "Routes are grouped by a path template inferred from the values, which can merge or split real routes.",
    ]
    if truncated:
        notes.insert(0, "A cap was reached; the summary is incomplete.")
    return Summary(fields=tuple(rows), observations=used, skipped=skipped, masked_values=masked,
                   truncated=truncated, notes=tuple(notes))


def to_signals(summary: Any, *, now: Any = None, max_signals: int = MAX_SIGNALS) -> list:
    """Turn a ``Summary`` (or a list of observations) into a bounded, sorted list of signals."""
    if isinstance(max_signals, bool) or not isinstance(max_signals, int) or max_signals < 0:
        raise ValueError("max_signals must be a non-negative integer")
    if isinstance(summary, (list, tuple)):
        summary = summarize(summary, now=now)
    if not isinstance(summary, Summary):
        raise ValueError("summary must be a Summary or a list of observations")
    limit = min(max_signals, MAX_SIGNALS)
    signals: list = []
    for row in summary.fields:
        where = "%s%s" % (row.host, row.path_template)
        evidence = "%s %s: %s" % (row.location, row.key, ", ".join(row.kinds))
        detail = row.to_dict()
        if row.review_candidate:
            detail["manual_check"] = ("Compare the response for a second authorised identity by hand; "
                                      "this is a format observation only.")
            signals.append(Signal(
                analyzer=ANALYZER, kind="%s.%s-reference" % (ANALYZER, row.predictability),
                title="Review candidate: %s %s identifier observed in the %s of a route that returned %s"
                      % (row.predictability, row.dominant_kind, row.location,
                         "an object" if row.returns == "object" else "a collection"),
                severity="low", confidence=0.6 if row.distinct_values >= 3 else 0.4,
                evidence=evidence, location=where, detail=detail))
        elif len(row.kinds) > 1:
            signals.append(Signal(
                analyzer=ANALYZER, kind="%s.mixed-kinds" % ANALYZER,
                title="Mixed identifier kinds observed in one field", severity="info",
                confidence=0.5, evidence=evidence, location=where, detail=detail))
        else:
            signals.append(Signal(
                analyzer=ANALYZER, kind="%s.identifier-format" % ANALYZER,
                title="Identifier format observed: %s (%s)" % (row.dominant_kind, row.predictability),
                severity="info", confidence=0.4, evidence=evidence, location=where, detail=detail))
    if summary.masked_values:
        signals.append(Signal(
            analyzer=ANALYZER, kind="%s.credential-values-masked" % ANALYZER,
            title="Credential-looking values were masked and not classified", severity="info",
            confidence=0.7, evidence="%d value(s) masked" % summary.masked_values,
            detail={"masked_values": summary.masked_values}))
    return sort_signals(signals)[:limit]
