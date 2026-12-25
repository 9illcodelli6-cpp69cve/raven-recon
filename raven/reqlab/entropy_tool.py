"""Offline token-strength inspector: measure the diversity of a SUPPLIED value.

Golden rule
    Signals are review priorities, never verdicts. This bench emits no signals
    and makes no security claim — it is a plain calculator. It only measures a
    value the researcher ALREADY captured against an authorized, in-scope target
    (a session id, a CSRF token, a password-reset token) so a human reviewer can
    judge, for themselves, whether that value looks weak or predictable. A high
    or low diversity reading is an arithmetic fact about the characters handed
    in, never a vulnerability, never proof that a token is guessable, and never a
    security verdict.

Purpose
    A pure data tool, in the spirit of :mod:`raven.reqlab.encoders` and
    :mod:`raven.reqlab.time_tool`. :func:`entropy` takes one supplied string and
    returns a frozen :class:`EntropyResult` carrying, computed purely from that
    string: its length; the Shannon entropy per character (bits/char); an
    estimated total entropy (bits/char times length); which character classes
    are present (lowercase, uppercase, digits, symbols); the single best-fit
    character set of the whole value (digits / hex / base64 / mixed); the count
    of distinct characters; and a neutral descriptive band ("appears low /
    moderate / high diversity") derived from the bits-per-char reading and the
    length. The band is phrased as a description of the characters, not as a
    verdict and not as a security claim.

Redaction — the value is never echoed
    The supplied value itself is NEVER emitted. :meth:`EntropyResult.to_dict`
    carries statistics and a redacted ``preview`` (produced by
    :func:`raven.analyzers.base.redact`) only, so a captured credential cannot
    leak back out through this tool. The raw value never appears in the result.

Limits, by design
    * Pure and offline: standard library (``math``, ``re``, ``dataclasses``,
      ``typing``) plus ``raven.analyzers.base`` only. No sockets, no filesystem,
      no subprocess, no ``eval``/``exec``, no ``open``, no XML, no ``pickle``,
      no network.
    * Input is bounded to :data:`MAX` characters. A longer value is measured by
      its leading characters only and ``truncated`` records that, so a reading is
      never silently taken over a cut value.
    * Defensive: :func:`entropy` never raises. An empty, oversized, byte or
      non-text value is coerced or bounded, never crashed on.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Union

from raven.analyzers.base import clip, redact

__all__ = [
    "MAX",
    "BANDS",
    "CHARSETS",
    "CLASS_NAMES",
    "EntropyResult",
    "entropy",
]

Value = Union[str, bytes, bytearray, None]

# Largest value measured in full; a longer value is read by its leading chars.
MAX = 4096

# Neutral descriptive bands (descriptions of the characters, never verdicts).
_LOW = "appears low diversity"
_MODERATE = "appears moderate diversity"
_HIGH = "appears high diversity"
BANDS = (_LOW, _MODERATE, _HIGH)

# Single best-fit character set label for the whole value, in precedence order.
CHARSETS = ("empty", "digits", "hex", "base64", "mixed")

# Present-class labels, reported in this fixed order for determinism.
CLASS_NAMES = ("lowercase", "uppercase", "digits", "symbols")

# Thresholds (bits per character) for the descriptive band; a very short value
# never reads above low, because a handful of characters shows little.
_MIN_MEANINGFUL_LEN = 8
_MODERATE_BPC = 2.0
_HIGH_BPC = 3.5

_DIGITS_RE = re.compile(r"[0-9]+")
_HEX_RE = re.compile(r"[0-9A-Fa-f]+")
_BASE64_RE = re.compile(r"[A-Za-z0-9+/=_-]+")
_LOWER_RE = re.compile(r"[a-z]")
_UPPER_RE = re.compile(r"[A-Z]")
_DIGIT_RE = re.compile(r"[0-9]")
_SYMBOL_RE = re.compile(r"[^A-Za-z0-9]")

_NOTE = (
    "character-diversity statistics for reviewer context; "
    "a description of the supplied characters, not a strength or security claim"
)


# --------------------------------------------------------------------------
# Input helpers (never raise)
# --------------------------------------------------------------------------

def _coerce(value: Value) -> str:
    """A text view of ``value`` that never raises; bytes are decoded leniently."""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", "replace")
    if value is None:
        return ""
    try:
        return str(value)
    except Exception:
        try:
            return repr(value)
        except Exception:
            return ""


def _bound(text: str) -> tuple:
    """(bounded text, truncated?). Keep the head so a reading is reproducible."""
    if len(text) > MAX:
        return text[:MAX], True
    return text, False


# --------------------------------------------------------------------------
# Measurements (pure)
# --------------------------------------------------------------------------

def _shannon_bits_per_char(text: str) -> float:
    """Shannon entropy per character in bits; 0.0 for the empty string."""
    n = len(text)
    if n == 0:
        return 0.0
    freq: dict = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    total = 0.0
    for count in freq.values():
        p = count / n
        total -= p * math.log2(p)
    return total


def _present_classes(text: str) -> tuple:
    """Present character categories, in :data:`CLASS_NAMES` order."""
    present = []
    if _LOWER_RE.search(text):
        present.append("lowercase")
    if _UPPER_RE.search(text):
        present.append("uppercase")
    if _DIGIT_RE.search(text):
        present.append("digits")
    if _SYMBOL_RE.search(text):
        present.append("symbols")
    return tuple(present)


def _charset(text: str) -> str:
    """Single best-fit character set of the whole value, most specific first."""
    if not text:
        return "empty"
    if _DIGITS_RE.fullmatch(text):
        return "digits"
    if _HEX_RE.fullmatch(text):
        return "hex"
    if _BASE64_RE.fullmatch(text):
        return "base64"
    return "mixed"


def _band(bits_per_char: float, length: int) -> str:
    """Neutral descriptive band from the bits-per-char reading and the length."""
    if length < _MIN_MEANINGFUL_LEN or bits_per_char < _MODERATE_BPC:
        return _LOW
    if bits_per_char < _HIGH_BPC:
        return _MODERATE
    return _HIGH


# --------------------------------------------------------------------------
# Result shape
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class EntropyResult:
    """Diversity statistics for one supplied value; the value is never kept."""

    length: int                 # characters measured (after bounding)
    distinct: int               # count of distinct characters
    bits_per_char: float        # Shannon entropy per character, in bits
    total_bits: float           # estimated total entropy: bits_per_char * length
    classes: tuple              # present categories, in CLASS_NAMES order
    charset: str                # best-fit whole-value label, one of CHARSETS
    band: str                   # neutral description, one of BANDS
    preview: str                # redacted preview; never the raw value
    truncated: bool             # the supplied value was longer than MAX
    note: str                   # neutral one-liner

    def to_dict(self) -> dict:
        """JSON-ready view. Carries statistics and the redacted preview only."""
        return {
            "length": self.length,
            "distinct": self.distinct,
            "bits_per_char": self.bits_per_char,
            "total_bits": self.total_bits,
            "classes": list(self.classes),
            "charset": self.charset,
            "band": self.band,
            "preview": self.preview,
            "truncated": self.truncated,
            "note": self.note,
        }


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def entropy(value: Value = "") -> EntropyResult:
    """Measure the character diversity of one supplied ``value``.

    ``value`` is a string the researcher already captured (a session id, a CSRF
    or reset token, etc.); bytes are decoded leniently and any other type is
    coerced to text, so this never raises. The returned :class:`EntropyResult`
    carries, computed purely from the (bounded) value: ``length``, the count of
    ``distinct`` characters, the Shannon ``bits_per_char``, the estimated
    ``total_bits`` (``bits_per_char`` times ``length``), the present character
    ``classes``, the best-fit ``charset`` label, a neutral descriptive ``band``,
    a redacted ``preview`` and a ``truncated`` flag.

    The ``band`` describes the characters ("appears low / moderate / high
    diversity"); it is not a verdict and not a security claim. The supplied value
    is never echoed — only statistics and the redacted preview leave this tool.
    """
    text, truncated = _bound(_coerce(value))
    length = len(text)
    bits_per_char = round(_shannon_bits_per_char(text), 6)
    total_bits = round(bits_per_char * length, 6)
    return EntropyResult(
        length=length,
        distinct=len(set(text)),
        bits_per_char=bits_per_char,
        total_bits=total_bits,
        classes=_present_classes(text),
        charset=_charset(text),
        band=_band(bits_per_char, length),
        preview=clip(redact(text)),
        truncated=truncated,
        note=_NOTE,
    )
