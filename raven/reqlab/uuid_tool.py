"""Offline UUID inspector to help an analyst judge identifier predictability.

Signals are review priorities, never verdicts: this bench emits no signals and
makes no security claim — it is a plain parser/inspector. Like
:mod:`raven.reqlab.encoders` and :mod:`raven.reqlab.time_tool` it only reads a
value the researcher ALREADY captured against an authorized, in-scope target: an
object id in a URL, a session or record identifier, a token-like path segment.
Nothing is sent, resolved, read from disk, written, or crafted.

The golden rule for this bench

* **Inspect only, from a supplied value.** :func:`inspect` parses one supplied
  UUID string and reports neutral, structural facts: whether it is a UUID, its
  canonical form, its version and variant, and — for the time-based versions —
  the UTC instant embedded IN THE VALUE. It decides nothing. In particular it
  NEVER reads the system clock, so it can never say a time-ordered id is "next"
  or an embedded stamp is recent: the embedded instant is decoded purely from the
  value, with ``datetime(1970, 1, 1, tz=timezone.utc)`` plus a ``timedelta`` built
  from the value's own fields. That judgement stays with the researcher.
* **Redact the node.** A version-1/6 UUID embeds a 48-bit node (historically a
  MAC address). The bench reports only that a node field is present and its bit
  length — never the raw node value.
* **Neutral wording, a review note not a verdict.** Where a version embeds a
  timestamp or node, the bench attaches a short note that time-ordered or
  sequential ids "may be guessable — review". It is phrased as something for a
  human to check, never as a claim that the identifier is weak.

Limits, by design

* Pure standard library (``re``, ``datetime``, ``dataclasses``, ``typing``) plus
  :func:`raven.analyzers.base.clip`. No sockets, no filesystem, no subprocess, no
  ``eval``/``exec``, no ``pickle``, no network, and no reading of the system clock.
* Input is bounded: a value longer than :data:`MAX_INPUT` characters is not
  parsed; :func:`inspect` returns ``is_uuid=False`` with a clean note instead.
* Bad input never crashes. An empty, oversized, malformed, binary or non-string
  value yields ``is_uuid=False`` and a neutral note — no exception is raised.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Optional

from raven.analyzers.base import clip

__all__ = [
    "MAX_INPUT",
    "NODE_BITS",
    "UuidInfo",
    "inspect",
]

MAX_INPUT = 256                 # characters accepted for one supplied value
NODE_BITS = 48                  # size of the version-1/6 node field (value redacted)

# 100-nanosecond intervals between the Gregorian epoch (1582-10-15) and the Unix
# epoch (1970-01-01). Used to turn a version-1/6 60-bit stamp into a UTC instant.
_GREGORIAN_OFFSET_100NS = 0x01B21DD213814000

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_UTC = timezone.utc

# Canonical 8-4-4-4-12 and the bare 32-hex form, after lower-casing and stripping.
_HYPHENATED_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_PLAIN_RE = re.compile(r"[0-9a-f]{32}")
_URN_PREFIX = "urn:uuid:"

_VARIANTS = ("NCS (reserved)", "RFC 4122", "Microsoft (reserved)", "future (reserved)")


@dataclass(frozen=True)
class UuidInfo:
    """Neutral, structural facts about one supplied identifier.

    ``is_uuid`` is the only claim made; every other field is a decoded fact or
    ``None``. ``node_present``/``node_length_bits`` stand in for the raw node,
    which is never reported. ``predictability_note`` is a review note, not a verdict.
    """

    is_uuid: bool
    canonical: str                     # lower-case 8-4-4-4-12 form, "" when not a UUID
    version: Optional[int]             # 1-8 when defined, else None (nil / undefined)
    variant: Optional[str]             # RFC 4122 / NCS / Microsoft / future, or None
    timestamp: Optional[str]           # UTC ISO-8601 instant embedded in a v1/v6/v7 value
    node_present: bool                 # a node identifier field is present (v1/v6)
    node_length_bits: Optional[int]    # its bit length; the value itself is redacted
    clock_seq: Optional[int]           # v1/v6 clock sequence (not a secret)
    note: str                          # one neutral human line
    predictability_note: Optional[str] # review note where a timestamp/node is embedded

    def to_dict(self) -> dict:
        """JSON-ready view of every reported fact."""
        return {
            "is_uuid": self.is_uuid,
            "canonical": self.canonical,
            "version": self.version,
            "variant": self.variant,
            "timestamp": self.timestamp,
            "node_present": self.node_present,
            "node_length_bits": self.node_length_bits,
            "clock_seq": self.clock_seq,
            "note": self.note,
            "predictability_note": self.predictability_note,
        }


def _not_uuid(note: str) -> UuidInfo:
    """A clean, crash-free result for anything that is not a UUID."""
    return UuidInfo(
        is_uuid=False,
        canonical="",
        version=None,
        variant=None,
        timestamp=None,
        node_present=False,
        node_length_bits=None,
        clock_seq=None,
        note=note,
        predictability_note=None,
    )


def _as_text(value: object) -> Optional[str]:
    """Lenient text view of a supplied value; ``None`` for an unusable type."""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    try:
        return str(value)
    except Exception:  # pragma: no cover - str() of a hostile object
        return None


def _normalize(text: str) -> Optional[str]:
    """Return the bare 32 lower-case hex digits of a UUID, or ``None``."""
    stripped = text.strip().lower()
    if stripped.startswith(_URN_PREFIX):
        stripped = stripped[len(_URN_PREFIX):].strip()
    if len(stripped) >= 2 and stripped[0] == "{" and stripped[-1] == "}":
        stripped = stripped[1:-1].strip()
    if _HYPHENATED_RE.fullmatch(stripped):
        return stripped.replace("-", "")
    if _PLAIN_RE.fullmatch(stripped):
        return stripped
    return None


def _canonical(hexstr: str) -> str:
    """Insert the 8-4-4-4-12 hyphens into bare hex digits."""
    return f"{hexstr[0:8]}-{hexstr[8:12]}-{hexstr[12:16]}-{hexstr[16:20]}-{hexstr[20:32]}"


def _variant(hexstr: str) -> str:
    """Name the variant from the high bits of the 9th octet (RFC 9562)."""
    nibble = int(hexstr[16], 16)
    if nibble < 0x8:            # 0xxx
        return _VARIANTS[0]
    if nibble < 0xC:           # 10xx
        return _VARIANTS[1]
    if nibble < 0xE:           # 110x
        return _VARIANTS[2]
    return _VARIANTS[3]        # 111x


def _iso(delta: timedelta) -> Optional[str]:
    """Canonical UTC ISO-8601 for an offset from the Unix epoch, or ``None`` if out of range."""
    try:
        moment = _EPOCH + delta
    except (OverflowError, ValueError):
        return None
    return moment.isoformat().replace("+00:00", "Z")


def _v1_timestamp(hexstr: str) -> Optional[str]:
    """Decode the 60-bit version-1 stamp embedded in the value to a UTC instant."""
    time_low = int(hexstr[0:8], 16)
    time_mid = int(hexstr[8:12], 16)
    time_hi = int(hexstr[12:16], 16) & 0x0FFF
    ticks = (time_hi << 48) | (time_mid << 32) | time_low
    micros = (ticks - _GREGORIAN_OFFSET_100NS) // 10
    return _iso(timedelta(microseconds=micros))


def _v6_timestamp(hexstr: str) -> Optional[str]:
    """Decode the 60-bit version-6 stamp (time-ordered layout) to a UTC instant."""
    time_high = int(hexstr[0:8], 16)
    time_mid = int(hexstr[8:12], 16)
    time_low = int(hexstr[12:16], 16) & 0x0FFF
    ticks = (time_high << 28) | (time_mid << 12) | time_low
    micros = (ticks - _GREGORIAN_OFFSET_100NS) // 10
    return _iso(timedelta(microseconds=micros))


def _v7_timestamp(hexstr: str) -> Optional[str]:
    """Decode the 48-bit unix-millisecond stamp embedded in a version-7 value."""
    millis = int(hexstr[0:12], 16)
    return _iso(timedelta(milliseconds=millis))


def _clock_seq(hexstr: str) -> int:
    """The 14-bit clock sequence of a version-1/6 value (variant bits masked off)."""
    return ((int(hexstr[16:18], 16) & 0x3F) << 8) | int(hexstr[18:20], 16)


def inspect(value: object) -> UuidInfo:
    """Inspect a supplied UUID string and return a :class:`UuidInfo`.

    Tolerates the canonical hyphenated form, a bare 32-hex form, a ``urn:uuid:``
    prefix, surrounding braces and upper case. Reports ``is_uuid``, the canonical
    form, the version (1-8 or ``None``), the variant, and version-specific neutral
    facts: a UTC instant decoded from the value for the time-based versions (1, 6,
    7), the presence (not the value) of a node field for versions 1 and 6, and a
    review note where a timestamp or node is embedded. It makes no security claim
    and reads no system clock. Any non-UUID, empty, oversized or binary input
    yields ``is_uuid=False`` with a clean note rather than raising.
    """
    text = _as_text(value)
    if text is None:
        return _not_uuid("value is not a string timestamp or identifier")
    if not text.strip():
        return _not_uuid("empty value: expected a UUID string")
    if len(text) > MAX_INPUT:
        return _not_uuid(
            f"value is longer than {MAX_INPUT} characters: {clip(text, 48)}"
        )

    hexstr = _normalize(text)
    if hexstr is None:
        return _not_uuid(f"not a UUID: {clip(text, 60)}")

    canonical = _canonical(hexstr)
    variant = _variant(hexstr)
    raw_version = int(hexstr[12], 16)

    # The nil UUID (all bits zero) and the max UUID (all bits set) are special
    # all-ones/zeros labels with no version of their own.
    if hexstr == "0" * 32:
        return UuidInfo(
            is_uuid=True, canonical=canonical, version=None, variant=variant,
            timestamp=None, node_present=False, node_length_bits=None,
            clock_seq=None, note="the nil UUID (all bits zero)",
            predictability_note=None,
        )
    if hexstr == "f" * 32:
        return UuidInfo(
            is_uuid=True, canonical=canonical, version=None, variant=variant,
            timestamp=None, node_present=False, node_length_bits=None,
            clock_seq=None, note="the max UUID (all bits set)",
            predictability_note=None,
        )

    version = raw_version if 1 <= raw_version <= 8 else None

    timestamp: Optional[str] = None
    node_present = False
    node_length_bits: Optional[int] = None
    clock_seq: Optional[int] = None
    predictability_note: Optional[str] = None

    if version in (1, 6):
        timestamp = _v1_timestamp(hexstr) if version == 1 else _v6_timestamp(hexstr)
        node_present = True
        node_length_bits = NODE_BITS
        clock_seq = _clock_seq(hexstr)
        note = (
            f"version {version}, variant {variant}; embeds a timestamp "
            f"and a {NODE_BITS}-bit node identifier (value redacted)"
        )
        predictability_note = (
            "embeds a timestamp and a node identifier; time-ordered or "
            "sequential ids may be guessable — review"
        )
    elif version == 7:
        timestamp = _v7_timestamp(hexstr)
        note = f"version {version}, variant {variant}; embeds a unix-millisecond timestamp"
        predictability_note = (
            "embeds a unix-millisecond timestamp; time-ordered ids may be "
            "guessable — review"
        )
    elif version == 4:
        note = f"version {version}, variant {variant}; random-based, no timestamp or node embedded"
    elif version is not None:
        note = f"version {version}, variant {variant}"
    else:
        note = (
            f"version field {raw_version} is not a defined UUID version (1-8); "
            f"variant {variant}"
        )

    return UuidInfo(
        is_uuid=True,
        canonical=canonical,
        version=version,
        variant=variant,
        timestamp=timestamp,
        node_present=node_present,
        node_length_bits=node_length_bits,
        clock_seq=clock_seq,
        note=note,
        predictability_note=predictability_note,
    )
