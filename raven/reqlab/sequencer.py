"""Sequencer backend: offline statistics on a sample of already-collected tokens.

Purpose
    The researcher collects session ids, CSRF tokens, reset tokens issued to
    their own test accounts or order numbers, and asks how predictable they
    look.  ``analyze_tokens`` measures the sample: structure (length, charset
    per position, constant parts, separators, recognisable formats such as
    UUID, ULID, KSUID, Snowflake-style ids, JWT, hex and Base64), per-position
    Shannon entropy, bit-level randomness tests on the decoded bytes,
    sequential patterns, duplicates against the birthday expectation and the
    Hamming distance between successive tokens.  ``compare_samples`` contrasts
    two samples (for example two accounts) and ``estimate_bits_needed`` states
    how much data every check needs.

Limits
    * Pure data transformation: no network, no filesystem, no subprocess.  The
      module collects nothing and it neither predicts nor forges a token.  The
      output is measurements plus a cautious reading of them.
    * A sample can show a weakness; it can never prove unpredictability.
      ``no-weakness-observed`` means exactly that, at this sample size.  A
      keyed hash of a counter passes every test here.
    * Order matters: "successive" means the order the tokens were issued in.
      Pass them in issue order, or pass ``issued_at`` and the sample is sorted
      by it.  A sorted or de-duplicated capture always looks monotonic.
    * The entropy figure sums bias-corrected per-position entropies over the
      positions that vary.  It is a heuristic, not a bound in either
      direction: correlated positions make it too high, a small sample makes
      it too low.
    * Randomness tests follow NIST SP 800-22 rev. 1a (frequency, block
      frequency, runs, longest run of ones) with p-values from ``math.erfc``
      and a regularised incomplete gamma function written with ``math``.  The
      class probabilities of the longest-run test are computed exactly by
      recurrence instead of being copied from a table: for 8-bit and 128-bit
      blocks they agree with the published table within 0.0001, for 10000-bit
      blocks (750000 bits and more) the exact values differ from the printed
      table by up to 0.002 and the exact values are used.  The serial
      correlation and Hamming tests use a normal approximation.
    * All p-values of a report share one family-wise significance level
      (``FAMILY_ALPHA``, Bonferroni corrected).  A truly random source is
      therefore still flagged now and then: nominally one sample per
      thousand, in simulation closer to one or two, because the
      approximations are slightly optimistic in the far tail.
    * Bit-level tests need a byte decoding (hex, Base64, UUID, ULID, KSUID)
      and skip the bits that never change.  Decimal and free-text tokens get
      the character-level tests only.  Formats with a documented time field
      (UUID v7, ULID, KSUID) are tested on their random field only.  Base64
      is only assumed when ``-``, ``_``, ``+``, ``/`` or padding occurs at
      varying places in the sample; an alphanumeric-only sample is treated
      as text.
    * Timestamp, KSUID and Snowflake detection are heuristics: the decoded
      values must fall between 2000 and 2100, lie within five years of each
      other and move one way through the sample, so a shuffled capture hides
      them.  The Snowflake epoch is a guess between two well-known ones.
    * JWTs are only recognised; claims and signatures belong to
      ``raven.analyzers.jwt_inspect``.
    * Raw tokens never appear in a report.  Constant parts are shortened, and
      redacted entirely when almost nothing varies.  Inputs are bounded
      (``MAX_TOKENS``, ``MAX_TOKEN_CHARS``, ``MAX_POSITIONS``,
      ``MAX_STREAM_BITS``); anything beyond a bound is dropped and noted.
"""
from __future__ import annotations

import base64
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from itertools import islice, zip_longest
from operator import itemgetter, ne
from typing import Any, Iterable, Optional, Sequence

from raven.analyzers.base import MAX_INPUT_CHARS, Signal, bound, clip, redact, sort_signals

__all__ = [
    "ANALYZER",
    "CHI2_MIN_EXPECTED",
    "DuplicateInfo",
    "ENTROPY_TOLERANCE",
    "FAMILY_ALPHA",
    "FieldInfo",
    "HammingInfo",
    "MAX_POSITIONS",
    "MAX_STREAM_BITS",
    "MAX_TOKENS",
    "MAX_TOKEN_CHARS",
    "MIN_BITS_FOR_BIT_TESTS",
    "MIN_ENTROPY_BITS",
    "MIN_TOKENS_PATTERN",
    "MIN_TOKENS_RANDOMNESS",
    "MIN_TOKENS_STRUCTURE",
    "PositionStat",
    "RATINGS",
    "SMALL_STEP",
    "SampleComparison",
    "SampleRequirement",
    "SequenceInfo",
    "SequencerError",
    "SequencerReport",
    "StatResult",
    "StructureInfo",
    "TimestampInfo",
    "analyze_tokens",
    "bit_tests",
    "compare_samples",
    "estimate_bits_needed",
]

ANALYZER = "sequencer"
RATINGS = ("insufficient-data", "no-weakness-observed", "structured", "low-entropy", "sequential")

MAX_TOKENS = 100_000               # tokens analysed per sample
MAX_TOKEN_CHARS = 4096             # longer tokens are cut
MAX_TOTAL_CHARS = MAX_INPUT_CHARS  # characters analysed per sample
MAX_POSITIONS = 512                # character positions with per-position statistics
MAX_STREAM_BITS = 8_000_000        # bits fed to the bit-level tests

MIN_TOKENS_STRUCTURE = 2           # constant parts and duplicates need two tokens
MIN_TOKENS_PATTERN = 8             # below this every rating is "insufficient-data"
MIN_TOKENS_RANDOMNESS = 100        # randomness tests and "no-weakness-observed"
# NIST SP 800-22 asks for 100 bits per test; a larger floor keeps the
# asymptotic p-values trustworthy.
MIN_BITS_FOR_BIT_TESTS = 2048
CHI2_MIN_EXPECTED = 10             # expected count per character and position
FAMILY_ALPHA = 0.001               # family-wise significance of all p-values of a report
MIN_ENTROPY_BITS = 64.0            # common guidance for session identifiers
ENTROPY_TOLERANCE = 0.05           # sampling-noise margin on the estimate
SMALL_STEP = 1024                  # median increment that still reads as a counter

_MAX_FIELDS = 16
_MAX_NUMERIC_DIGITS = 400          # stays far below the interpreter's int/str digit limit
_MAX_INT_BITS = 8192
_DISPLAY_CONST_CHARS = 12
_MIN_VARIABLE_FOR_DISPLAY = 8
_LEAD_BITS = 53
_TS_MIN = 946_684_800.0            # 2000-01-01T00:00:00Z
_TS_MAX = 4_102_444_800.0          # 2100-01-01T00:00:00Z
_TS_MAX_SPREAD = 5 * 365.25 * 86400.0
_UUID_EPOCH_100NS = 0x01B21DD213814000
_KSUID_EPOCH = 1_400_000_000
_SNOWFLAKE_EPOCHS = (("twitter", 1_288_834_974_657), ("discord", 1_420_070_400_000))
_YEAR_MS = 31_557_600_000
_GAMMA_ITER = 100_000
_GAMMA_EPS = 1e-15
_SQRT2 = math.sqrt(2.0)
_LOG2_10 = math.log2(10.0)

_SEPARATORS = "-_.:|/~,;"
_SEP_RE = re.compile(r"[-_.:|/~,;]")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{1,4096}\.[A-Za-z0-9_-]{0,4096}")
_HEX_RE = re.compile(r"[0-9a-fA-F]{1,4096}")
_ULID_RE = re.compile(r"[0-7][0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{25}")
_B64URL_RE = re.compile(r"[A-Za-z0-9_-]{2,4096}={0,2}")
_B64_RE = re.compile(r"[A-Za-z0-9+/]{2,4096}={0,2}")
_B64URL_MARKS = re.compile(r"[^-_]")
_B64_MARKS = re.compile(r"[^+/]")
_CROCKFORD = str.maketrans("0123456789ABCDEFGHJKMNPQRSTVWXYZ", "0123456789abcdefghijklmnopqrstuv")
_BASE62 = {c: i for i, c in enumerate("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")}

_DIGITS = frozenset("0123456789")
_LOWER = frozenset("abcdefghijklmnopqrstuvwxyz")
_UPPER = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
_ALNUM = _DIGITS | _LOWER | _UPPER
# (name, members, nominal alphabet size), smallest first.  Padding is accepted
# in the Base64 classes but does not count as a symbol.
_CLASSES = (
    ("digits", _DIGITS, 10),
    ("hex-lower", _DIGITS | frozenset("abcdef"), 16),
    ("hex-upper", _DIGITS | frozenset("ABCDEF"), 16),
    ("hex-mixed", _DIGITS | frozenset("abcdefABCDEF"), 22),
    ("lower", _LOWER, 26),
    ("upper", _UPPER, 26),
    ("base32", _UPPER | frozenset("234567"), 32),
    ("lower-alnum", _DIGITS | _LOWER, 36),
    ("upper-alnum", _DIGITS | _UPPER, 36),
    ("letters", _LOWER | _UPPER, 52),
    ("alnum", _ALNUM, 62),
    ("base64url", _ALNUM | frozenset("-_="), 64),
    ("base64", _ALNUM | frozenset("+/="), 64),
    ("printable-ascii", frozenset(chr(c) for c in range(0x20, 0x7F)), 95),
)

_ENTROPY_CAVEAT = (
    "Heuristic, not a bound in either direction: per-position entropies are summed as if "
    "positions were independent (too high when they are correlated) and are estimated from "
    "a finite sample (too low when the sample is small). It measures spread in this sample, "
    "not how hard the next token is to guess."
)
_ORDER_CAVEAT = "valid only if the tokens are in issue order; a sorted capture always looks monotonic"

_REF_NIST = "https://csrc.nist.gov/pubs/sp/800/22/r1/upd1/final"
_REF_OWASP_SESSION = "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"
_REF_RFC9562 = "https://www.rfc-editor.org/rfc/rfc9562"


class SequencerError(ValueError):
    """Raised for unusable arguments (non-iterable tokens, mismatched ``issued_at``).

    The message never contains token data.
    """


# --------------------------------------------------------------------------
# Result types
# --------------------------------------------------------------------------

def _json_int(value: Optional[int]) -> Any:
    """Integers beyond 2**53 travel as strings so JSON consumers keep every digit."""
    if value is None:
        return None
    return value if abs(value) < (1 << 53) else str(value)


def _compact_int(value: int) -> str:
    """Readable form of a possibly huge integer."""
    if abs(value) < 10 ** 12:
        return str(value)
    return f"{'-' if value < 0 else ''}about 2^{abs(value).bit_length() - 1}"


def _round(value: Optional[float], digits: int = 4) -> Optional[float]:
    return None if value is None else round(float(value), digits)


def _p_round(value: Optional[float]) -> Optional[float]:
    return None if value is None else float(f"{value:.6g}")


@dataclass(frozen=True)
class StatResult:
    """One statistical test: ``status`` is ``pass``, ``fail`` or ``skipped``."""

    name: str
    status: str
    p_value: Optional[float] = None
    statistic: Optional[float] = None
    n: int = 0                    # bits or tokens the test consumed
    unit: str = "bits"
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "status": self.status,
            "p_value": _p_round(self.p_value),
            "statistic": _round(self.statistic, 6),
            "n": self.n,
            "unit": self.unit,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class PositionStat:
    """Character statistics of one position (left-aligned index)."""

    index: int
    present: int                  # tokens long enough to have this position
    distinct: int
    charset: str
    entropy_bits: float           # bias-corrected Shannon entropy, capped at the charset size
    constant: bool
    chi2_p: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "present": self.present,
            "distinct": self.distinct,
            "charset": self.charset,
            "entropy_bits": _round(self.entropy_bits),
            "constant": self.constant,
            "chi2_p": _p_round(self.chi2_p),
        }


@dataclass(frozen=True)
class TimestampInfo:
    """A timestamp decoded from the tokens (format field or plausible epoch value)."""

    source: str
    unit: str
    earliest: str
    latest: str
    span_seconds: float
    non_decreasing: bool          # in sample order
    issued_offset_median: Optional[float] = None   # decoded minus issue time, seconds
    issued_offset_spread: Optional[float] = None   # largest deviation from that median

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "unit": self.unit,
            "earliest": self.earliest,
            "latest": self.latest,
            "span_seconds": _round(self.span_seconds, 3),
            "non_decreasing": self.non_decreasing,
            "issued_offset_median": _round(self.issued_offset_median, 3),
            "issued_offset_spread": _round(self.issued_offset_spread, 3),
        }


@dataclass(frozen=True)
class FieldInfo:
    """One separator-delimited field when every token has the same separators."""

    index: int
    kind: str
    constant: bool
    min_length: int
    max_length: int
    distinct: int
    value: str = ""               # constant fields only, shortened or redacted
    pattern: str = ""             # sequence verdict of a numeric field

    def to_dict(self) -> dict:
        return {
            "index": self.index,
            "kind": self.kind,
            "constant": self.constant,
            "min_length": self.min_length,
            "max_length": self.max_length,
            "distinct": self.distinct,
            "value": self.value,
            "pattern": self.pattern,
        }


@dataclass(frozen=True)
class StructureInfo:
    """Shape of the tokens: lengths, alphabet, constant parts, format."""

    fixed_length: bool
    min_length: int
    max_length: int
    lengths: tuple                # ((length, count), ...) most common first
    charset: str                  # smallest standard class covering the variable positions
    alphabet_size: int
    constant_prefix: str
    constant_prefix_length: int
    constant_suffix: str
    constant_suffix_length: int
    constant_positions: tuple     # first indexes only, see constant_position_count
    constant_position_count: int
    variable_positions: int
    separators: tuple
    fields: tuple
    format: str
    format_detail: dict
    encoding: str
    decoded_bits: tuple           # (min, max) bits per token after decoding, or ()
    timestamps: tuple

    def to_dict(self) -> dict:
        return {
            "fixed_length": self.fixed_length,
            "min_length": self.min_length,
            "max_length": self.max_length,
            "lengths": [list(pair) for pair in self.lengths],
            "charset": self.charset,
            "alphabet_size": self.alphabet_size,
            "constant_prefix": self.constant_prefix,
            "constant_prefix_length": self.constant_prefix_length,
            "constant_suffix": self.constant_suffix,
            "constant_suffix_length": self.constant_suffix_length,
            "constant_positions": list(self.constant_positions),
            "constant_position_count": self.constant_position_count,
            "variable_positions": self.variable_positions,
            "separators": list(self.separators),
            "fields": [f.to_dict() for f in self.fields],
            "format": self.format,
            "format_detail": dict(self.format_detail),
            "encoding": self.encoding,
            "decoded_bits": list(self.decoded_bits),
            "timestamps": [t.to_dict() for t in self.timestamps],
        }


@dataclass(frozen=True)
class SequenceInfo:
    """Differences between successive numeric values (whole token, field or decoded value)."""

    source: str
    count: int
    verdict: str                  # none | monotonic | monotonic-narrow | small-increments | constant-increment
    direction: str                # increasing | decreasing | mixed
    monotonic_fraction: float     # share of steps in the dominant direction
    constant_increment: Optional[int]
    min_abs_diff: int
    median_abs_diff: int
    max_abs_diff: int
    range_fraction: Optional[float]   # (max - min) over the space of the varying digits or bits
    time_correlation: Optional[float] = None    # Spearman rho against issued_at
    time_correlation_p: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "count": self.count,
            "verdict": self.verdict,
            "direction": self.direction,
            "monotonic_fraction": _round(self.monotonic_fraction),
            "constant_increment": _json_int(self.constant_increment),
            "min_abs_diff": _json_int(self.min_abs_diff),
            "median_abs_diff": _json_int(self.median_abs_diff),
            "max_abs_diff": _json_int(self.max_abs_diff),
            "range_fraction": _p_round(self.range_fraction),
            "time_correlation": _round(self.time_correlation),
            "time_correlation_p": _p_round(self.time_correlation_p),
        }


@dataclass(frozen=True)
class DuplicateInfo:
    """Repeated values and what the birthday bound would predict."""

    total: int
    distinct: int
    duplicates: int               # tokens beyond the first of each value
    colliding_pairs: int
    most_common: int
    expected_pairs_capacity: float    # uniform over the measured capacity
    expected_pairs_64bit: float       # uniform over 64 bits
    implied_bits: Optional[float]     # collision estimate, only when pairs were seen
    even_chance_tokens_log2: float    # log2 of the sample size with a 50 % collision chance
    examples: tuple                   # ((redacted value, count), ...)

    def to_dict(self) -> dict:
        return {
            "total": self.total,
            "distinct": self.distinct,
            "duplicates": self.duplicates,
            "colliding_pairs": self.colliding_pairs,
            "most_common": self.most_common,
            "expected_pairs_capacity": _p_round(self.expected_pairs_capacity),
            "expected_pairs_64bit": _p_round(self.expected_pairs_64bit),
            "implied_bits": _round(self.implied_bits, 2),
            "even_chance_tokens_log2": _round(self.even_chance_tokens_log2, 2),
            "examples": [list(pair) for pair in self.examples],
        }


@dataclass(frozen=True)
class HammingInfo:
    """Distance between successive tokens, in bits (decoded) or characters."""

    unit: str
    width: int                    # varying bits or characters compared per pair
    pairs: int
    mean: float
    stdev: float
    minimum: int
    maximum: int
    expected: float               # for independent tokens
    histogram: tuple              # ten equal bins over distance / width
    p_value: Optional[float] = None

    def to_dict(self) -> dict:
        return {
            "unit": self.unit,
            "width": self.width,
            "pairs": self.pairs,
            "mean": _round(self.mean),
            "stdev": _round(self.stdev),
            "minimum": self.minimum,
            "maximum": self.maximum,
            "expected": _round(self.expected),
            "histogram": list(self.histogram),
            "p_value": _p_round(self.p_value),
        }


@dataclass(frozen=True)
class SampleRequirement:
    """How much data one check needs (see ``estimate_bits_needed``)."""

    test: str
    min_bits: int                 # 0 when the check counts tokens, not bits
    min_tokens: Optional[int]     # None when it depends on an unknown bits-per-token figure
    basis: str

    def to_dict(self) -> dict:
        return {"test": self.test, "min_bits": self.min_bits, "min_tokens": self.min_tokens, "basis": self.basis}


@dataclass(frozen=True)
class SequencerReport:
    """Measurements of one token sample plus a cautious reading (``rating``)."""

    label: str
    sample_size: int              # tokens analysed
    received: int                 # items handed in
    skipped: int                  # empty, unreadable or beyond a bound
    sample_statement: str         # what this sample size can and cannot support
    supports: dict                # check name -> bool
    structure: Optional[StructureInfo]
    positions: tuple
    entropy_bits: float           # bias-corrected, over the variable positions
    entropy_plugin_bits: float    # plain plug-in estimate, for comparison
    capacity_bits: float          # variable positions x log2(alphabet size)
    entropy_caveat: str
    bit_source: str               # what the bit-level tests ran on, or why they did not
    bits_per_token: float
    bits_analyzed: int
    tests: tuple
    significance: float           # per-test p-value threshold after Bonferroni correction
    sequences: tuple
    duplicates: Optional[DuplicateInfo]
    hamming: Optional[HammingInfo]
    rating: str
    reasons: tuple
    notes: tuple = ()
    _signal_plan: tuple = field(default=(), repr=False, compare=False)

    def to_signals(self) -> list[Signal]:
        """Review signals, never above ``medium``.  Evidence carries no token data."""
        evidence = f"{self.sample_size} tokens; rating {self.rating}"
        if self.label:
            evidence = f"{self.label}: {evidence}"
        signals = []
        for kind, title, severity, confidence, reason, refs in self._signal_plan:
            signals.append(Signal(
                analyzer=ANALYZER,
                kind=kind,
                title=title,
                severity=severity,
                confidence=confidence,
                evidence=f"{evidence}; {reason}" if reason else evidence,
                location=self.label,
                detail={
                    "rating": self.rating,
                    "sample_size": self.sample_size,
                    "entropy_bits": _round(self.entropy_bits, 1),
                    "format": self.structure.format if self.structure else "",
                    "reason": reason,
                },
                references=refs,
            ))
        return sort_signals(signals)

    def to_dict(self) -> dict:
        return {
            "label": self.label,
            "sample_size": self.sample_size,
            "received": self.received,
            "skipped": self.skipped,
            "sample_statement": self.sample_statement,
            "supports": dict(self.supports),
            "structure": self.structure.to_dict() if self.structure else None,
            "positions": [p.to_dict() for p in self.positions],
            "entropy_bits": _round(self.entropy_bits, 2),
            "entropy_plugin_bits": _round(self.entropy_plugin_bits, 2),
            "capacity_bits": _round(self.capacity_bits, 2),
            "entropy_caveat": self.entropy_caveat,
            "bit_source": self.bit_source,
            "bits_per_token": _round(self.bits_per_token, 2),
            "bits_analyzed": self.bits_analyzed,
            "tests": [t.to_dict() for t in self.tests],
            "significance": _p_round(self.significance),
            "sequences": [s.to_dict() for s in self.sequences],
            "duplicates": self.duplicates.to_dict() if self.duplicates else None,
            "hamming": self.hamming.to_dict() if self.hamming else None,
            "rating": self.rating,
            "reasons": list(self.reasons),
            "notes": list(self.notes),
            "signals": [s.to_dict() for s in self.to_signals()],
        }

    def render_text(self) -> str:
        """Plain-text summary for a terminal or a report appendix."""
        lines = [f"Token sequencer report{': ' + self.label if self.label else ''}", f"Rating: {self.rating}"]
        lines.extend(f"  - {reason}" for reason in self.reasons)
        lines.append(f"Sample: {self.sample_size} tokens analysed ({self.received} received, {self.skipped} skipped)")
        lines.append(f"  {self.sample_statement}")
        s = self.structure
        if s is not None:
            length = str(s.min_length) if s.fixed_length else f"{s.min_length}-{s.max_length} (variable)"
            lines.append(
                f"Structure: length {length}; charset {s.charset} ({s.alphabet_size}); format {s.format}"
                + (f"; decoded as {s.encoding}" if s.encoding else "")
            )
            if s.constant_prefix_length:
                lines.append(f"  constant prefix ({s.constant_prefix_length} chars): {s.constant_prefix}")
            if s.constant_suffix_length:
                lines.append(f"  constant suffix ({s.constant_suffix_length} chars): {s.constant_suffix}")
            lines.append(
                f"  positions: {s.variable_positions} variable, {s.constant_position_count} constant"
                + (f"; separators {' '.join(s.separators)}" if s.separators else "")
            )
            for key in sorted(s.format_detail):
                lines.append(f"  {key}: {clip(s.format_detail[key], 120)}")
            for f_ in s.fields:
                extra = f" = {f_.value}" if f_.value else (f" [{f_.pattern}]" if f_.pattern else "")
                lines.append(
                    f"  field {f_.index}: {f_.kind}, {'constant' if f_.constant else str(f_.distinct) + ' values'}{extra}"
                )
            for t in s.timestamps:
                order = "non-decreasing" if t.non_decreasing else "not ordered"
                lines.append(f"  timestamp from {t.source} ({t.unit}): {t.earliest} .. {t.latest}, {order}")
        lines.append(
            f"Entropy: about {self.entropy_bits:.1f} bits over the variable positions "
            f"(plug-in {self.entropy_plugin_bits:.1f}, capacity {self.capacity_bits:.1f})"
        )
        lines.append(f"  {self.entropy_caveat}")
        lines.append(f"Bit source: {self.bit_source}")
        if self.tests:
            lines.append(f"Tests (per-test significance {self.significance:.2e}, family {FAMILY_ALPHA}):")
            for t in self.tests:
                p = "" if t.p_value is None else f" p={t.p_value:.4g}"
                size = f" n={t.n} {t.unit}" if t.n else ""
                lines.append(f"  {t.name:<26}{t.status:<8}{p}{size}{' - ' + t.detail if t.detail else ''}")
        for q in self.sequences:
            step = f", constant step {_compact_int(q.constant_increment)}" if q.constant_increment is not None else ""
            rho = "" if q.time_correlation is None else f", issue-time rho {q.time_correlation:.3f}"
            lines.append(
                f"Sequence ({q.source}): {q.verdict}, {q.direction}, {q.monotonic_fraction:.0%} of steps "
                f"one way, median step {_compact_int(q.median_abs_diff)}{step}{rho}"
            )
        d = self.duplicates
        if d is not None:
            lines.append(
                f"Duplicates: {d.duplicates} repeated ({d.distinct} distinct of {d.total}); "
                f"{d.colliding_pairs} colliding pairs, {d.expected_pairs_capacity:.3g} expected at capacity, "
                f"{d.expected_pairs_64bit:.3g} at 64 bits"
            )
        h = self.hamming
        if h is not None:
            p = "" if h.p_value is None else f", p={h.p_value:.4g}"
            lines.append(
                f"Hamming distance between successive tokens: mean {h.mean:.2f} of {h.width} {h.unit} "
                f"(expected {h.expected:.2f}), range {h.minimum}-{h.maximum}{p}"
            )
        if self.notes:
            lines.append("Notes:")
            lines.extend(f"  - {note}" for note in self.notes)
        return "\n".join(lines)


@dataclass(frozen=True)
class SampleComparison:
    """Two samples side by side: what is shared, what is constant per sample."""

    label_a: str
    label_b: str
    size_a: int
    size_b: int
    same_length: bool
    same_format: bool
    same_charset: bool
    format_a: str
    format_b: str
    charset_a: str
    charset_b: str
    lengths_a: tuple              # (min, max)
    lengths_b: tuple
    shared_prefix: str
    shared_prefix_length: int
    shared_suffix: str
    shared_suffix_length: int
    position_map: str             # S shared constant, A constant per sample, V variable, a/b constant in one
    shared_constant_positions: int
    per_sample_constant_positions: int
    variable_positions: int
    mixed_positions: int
    segments: tuple               # ((start, end, redacted a, redacted b), ...) per-sample constant runs
    common_tokens: int            # values present in both samples
    notes: tuple = ()

    def to_dict(self) -> dict:
        return {
            "label_a": self.label_a,
            "label_b": self.label_b,
            "size_a": self.size_a,
            "size_b": self.size_b,
            "same_length": self.same_length,
            "same_format": self.same_format,
            "same_charset": self.same_charset,
            "format_a": self.format_a,
            "format_b": self.format_b,
            "charset_a": self.charset_a,
            "charset_b": self.charset_b,
            "lengths_a": list(self.lengths_a),
            "lengths_b": list(self.lengths_b),
            "shared_prefix": self.shared_prefix,
            "shared_prefix_length": self.shared_prefix_length,
            "shared_suffix": self.shared_suffix,
            "shared_suffix_length": self.shared_suffix_length,
            "position_map": self.position_map,
            "shared_constant_positions": self.shared_constant_positions,
            "per_sample_constant_positions": self.per_sample_constant_positions,
            "variable_positions": self.variable_positions,
            "mixed_positions": self.mixed_positions,
            "segments": [list(segment) for segment in self.segments],
            "common_tokens": self.common_tokens,
            "notes": list(self.notes),
        }

    def render_text(self) -> str:
        lines = [
            f"Token sample comparison: {self.label_a} ({self.size_a} tokens) vs {self.label_b} ({self.size_b} tokens)",
            f"  format: {self.format_a} / {self.format_b}; charset: {self.charset_a} / {self.charset_b}; "
            f"length: {self.lengths_a[0]}-{self.lengths_a[1]} / {self.lengths_b[0]}-{self.lengths_b[1]}",
            f"  shared constant prefix ({self.shared_prefix_length} chars): {self.shared_prefix or '-'}",
            f"  shared constant suffix ({self.shared_suffix_length} chars): {self.shared_suffix or '-'}",
        ]
        if self.position_map:
            lines.append(f"  position map: {self.position_map}")
            lines.append(
                f"  positions: {self.shared_constant_positions} shared constant (S), "
                f"{self.per_sample_constant_positions} constant per sample (A), "
                f"{self.variable_positions} variable (V), {self.mixed_positions} constant in one sample only (a/b)"
            )
        for start, end, text_a, text_b in self.segments:
            lines.append(f"  per-sample constant at {start}-{end - 1}: {text_a} / {text_b}")
        lines.append(f"  values present in both samples: {self.common_tokens}")
        lines.extend(f"  - {note}" for note in self.notes)
        return "\n".join(lines)


# --------------------------------------------------------------------------
# Numerics
# --------------------------------------------------------------------------

def _igamc(a: float, x: float) -> float:
    """Regularised upper incomplete gamma function Q(a, x).

    Series expansion below ``a + 1``, modified Lentz continued fraction above.
    """
    if a <= 0.0 or x <= 0.0:
        return 1.0
    lead = math.exp(-x + a * math.log(x) - math.lgamma(a))
    if x < a + 1.0:
        term = 1.0 / a
        total = term
        ap = a
        for _ in range(_GAMMA_ITER):
            ap += 1.0
            term *= x / ap
            total += term
            if abs(term) < abs(total) * _GAMMA_EPS:
                break
        return min(1.0, max(0.0, 1.0 - lead * total))
    tiny = 1e-300
    b = x + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / b
    h = d
    for i in range(1, _GAMMA_ITER + 1):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < _GAMMA_EPS:
            break
    return min(1.0, max(0.0, lead * h))


def _chi2_p(chi2: float, df: int) -> float:
    return _igamc(df / 2.0, chi2 / 2.0)


def _normal_p(z: float) -> float:
    """Two-sided p-value of a standard normal statistic."""
    return math.erfc(abs(z) / _SQRT2)


def _entropy(counts: Iterable[int], total: int) -> float:
    h = 0.0
    for c in counts:
        p = c / total
        h -= p * math.log2(p)
    return h


def _pow2(exponent: float) -> float:
    """2**exponent without overflow or underflow errors."""
    if exponent < -1070.0:
        return 0.0
    if exponent > 1020.0:
        return math.inf
    return 2.0 ** exponent


# --------------------------------------------------------------------------
# Bit-level tests (NIST SP 800-22 rev. 1a, sections 2.1 - 2.4)
# --------------------------------------------------------------------------

def _blocks(x: int, n: int, m: int) -> Iterable[int]:
    """The floor(n / m) leading m-bit blocks of the n-bit sequence ``x``."""
    count = n // m
    if m % 8 == 0:
        pad = -n % 8
        data = (x << pad).to_bytes((n + pad) // 8, "big")
        step = m // 8
        for i in range(count):
            yield int.from_bytes(data[i * step:(i + 1) * step], "big")
    else:
        mask = (1 << m) - 1
        for i in range(count):
            yield (x >> (n - (i + 1) * m)) & mask


def _monobit_p(ones: int, n: int) -> float:
    return math.erfc(abs(2 * ones - n) / math.sqrt(n) / _SQRT2)


def _block_frequency(x: int, n: int, m: int) -> tuple:
    """(chi-square, p-value, block count) of the frequency test within m-bit blocks."""
    count = n // m
    acc = 0.0
    for block in _blocks(x, n, m):
        acc += (block.bit_count() / m - 0.5) ** 2
    chi2 = 4.0 * m * acc
    return chi2, _igamc(count / 2.0, chi2 / 2.0), count


def _runs(x: int, n: int, ones: int) -> tuple:
    """(runs observed, p-value).  The p-value is 0.0 when the frequency prerequisite fails."""
    pi = ones / n
    transitions = ((x ^ (x >> 1)) & ((1 << (n - 1)) - 1)).bit_count()
    v_obs = transitions + 1
    if abs(pi - 0.5) >= 2.0 / math.sqrt(n):
        return v_obs, 0.0
    spread = 2.0 * math.sqrt(2.0 * n) * pi * (1.0 - pi)
    return v_obs, math.erfc(abs(v_obs - 2.0 * n * pi * (1.0 - pi)) / spread)


def _longest_run_of_ones(x: int) -> int:
    length = 0
    while x:
        x &= x << 1
        length += 1
    return length


@lru_cache(maxsize=8)
def _longest_run_probs(m: int, lo: int, hi: int) -> tuple:
    """Exact class probabilities of the longest run of ones in an m-bit block.

    Classes are ``<= lo``, ``lo + 1``, ..., ``hi - 1``, ``>= hi``.  Uses
    P_k(n) = P_k(n-1) - P_k(n-k-2) / 2**(k+2), the probability that n fair
    bits contain no run longer than k.
    """
    def at_most(k: int) -> float:
        if m <= k:
            return 1.0
        p = [1.0] * (k + 1)
        p.append(1.0 - 2.0 ** -(k + 1))
        scale = 2.0 ** -(k + 2)
        for n in range(k + 2, m + 1):
            p.append(p[n - 1] - p[n - k - 2] * scale)
        return p[m]

    cumulative = [at_most(k) for k in range(lo, hi)]
    probs = [cumulative[0]]
    probs.extend(cumulative[i] - cumulative[i - 1] for i in range(1, len(cumulative)))
    probs.append(1.0 - cumulative[-1])
    return tuple(probs)


def _longest_run_params(n: int) -> Optional[tuple]:
    """(block bits, lowest class, highest class) by sequence length, per SP 800-22 section 2.4.2."""
    if n >= 750_000:
        return 10_000, 10, 16
    if n >= 6272:
        return 128, 4, 9
    if n >= 128:
        return 8, 1, 4
    return None


def _longest_run(x: int, n: int) -> Optional[tuple]:
    """(chi-square, p-value, block bits, block count) or None below 128 bits."""
    params = _longest_run_params(n)
    if params is None:
        return None
    m, lo, hi = params
    probs = _longest_run_probs(m, lo, hi)
    freq = [0] * len(probs)
    count = 0
    for block in _blocks(x, n, m):
        longest = _longest_run_of_ones(block)
        freq[min(max(longest, lo), hi) - lo] += 1
        count += 1
    chi2 = sum((freq[i] - count * probs[i]) ** 2 / (count * probs[i]) for i in range(len(probs)))
    return chi2, _igamc((len(probs) - 1) / 2.0, chi2 / 2.0), m, count


def bit_tests(data: bytes) -> tuple:
    """Run the four bit-level tests on raw bytes.

    Returns ``StatResult`` objects with ``status`` ``"computed"`` (the caller
    applies a significance level) or ``"skipped"`` when ``data`` holds fewer
    than ``MIN_BITS_FOR_BIT_TESTS`` bits.  Input beyond ``MAX_STREAM_BITS`` is
    ignored.  Raises ``SequencerError`` when ``data`` is not bytes.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise SequencerError("bit_tests expects bytes")
    data = bytes(data[: MAX_STREAM_BITS // 8])
    n = len(data) * 8
    names = ("monobit", "block-frequency", "runs", "longest-run")
    if n < MIN_BITS_FOR_BIT_TESTS:
        why = f"needs at least {MIN_BITS_FOR_BIT_TESTS} bits, got {n}"
        return tuple(StatResult(name, "skipped", n=n, detail=why) for name in names)
    x = int.from_bytes(data, "big")
    ones = x.bit_count()
    results = [StatResult(
        "monobit", "computed", _monobit_p(ones, n), abs(2 * ones - n) / math.sqrt(n), n,
        detail=f"ones fraction {ones / n:.4f}",
    )]
    # Block size per the SP 800-22 advice: M >= 20, M > n/100, fewer than 100 blocks.
    m = 8 * max(4, -(-len(data) // 99))
    chi2, p, count = _block_frequency(x, n, m)
    results.append(StatResult("block-frequency", "computed", p, chi2, n, detail=f"{count} blocks of {m} bits"))
    v_obs, p = _runs(x, n, ones)
    detail = f"{v_obs} runs"
    if p == 0.0:
        detail += "; frequency prerequisite failed, so the test is not applicable (p-value 0 by definition)"
    results.append(StatResult("runs", "computed", p, float(v_obs), n, detail=detail))
    chi2, p, m, count = _longest_run(x, n)
    results.append(StatResult("longest-run", "computed", p, chi2, n, detail=f"{count} blocks of {m} bits"))
    return tuple(results)


def _serial_correlation(values: Sequence[int]) -> Optional[tuple]:
    """Cyclic lag-1 serial correlation coefficient and its normal z-score.

    Knuth, TAOCP vol. 2, section 3.3.2 K: mean -1/(n-1) and variance
    n^2 / ((n-1)^2 (n-2)) under independence.  Returns None when the values
    do not vary.
    """
    n = len(values)
    if n < 3:
        return None
    s1 = sum(values)
    s2 = sum(v * v for v in values)
    sp = sum(a * b for a, b in zip(values, values[1:])) + values[-1] * values[0]
    denominator = n * s2 - s1 * s1
    if denominator == 0:
        return None
    r = (n * sp - s1 * s1) / denominator
    mean = -1.0 / (n - 1)
    sigma = n / ((n - 1) * math.sqrt(n - 2))
    return r, (r - mean) / sigma


def _ranks(values: Sequence[float]) -> list:
    order = sorted(range(len(values)), key=values.__getitem__)
    ranks = [0.0] * len(values)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and values[order[j + 1]] == values[order[i]]:
            j += 1
        average = (i + j) / 2.0 + 1.0
        for k in range(i, j + 1):
            ranks[order[k]] = average
        i = j + 1
    return ranks


def _spearman(a: Sequence[float], b: Sequence[float]) -> Optional[float]:
    n = len(a)
    if n < 3 or n != len(b):
        return None
    ra, rb = _ranks(a), _ranks(b)
    mean = (n + 1) / 2.0
    saa = sum((x - mean) ** 2 for x in ra)
    sbb = sum((y - mean) ** 2 for y in rb)
    if saa == 0.0 or sbb == 0.0:
        return None
    return sum((x - mean) * (y - mean) for x, y in zip(ra, rb)) / math.sqrt(saa * sbb)


# --------------------------------------------------------------------------
# Input handling and layout
# --------------------------------------------------------------------------

@dataclass
class _Sample:
    items: list
    times: Optional[list]
    received: int
    skipped: int
    notes: list


def _coerce(tokens: Any, issued_at: Any = None) -> _Sample:
    notes: list = []
    if isinstance(tokens, (str, bytes, bytearray)):
        if len(tokens) > MAX_TOTAL_CHARS:
            notes.append(f"input cut to {MAX_TOTAL_CHARS} characters")
        raw = bound(tokens, MAX_TOTAL_CHARS).split()
        if len(raw) > MAX_TOKENS + 1:
            raw = raw[: MAX_TOKENS + 1]
    else:
        try:
            iterator = iter(tokens)
        except TypeError:
            raise SequencerError(
                "tokens must be an iterable of strings or one whitespace-separated string"
            ) from None
        raw = list(islice(iterator, MAX_TOKENS + 1))
    times: Optional[list] = None
    if issued_at is not None:
        try:
            times = list(islice(iter(issued_at), MAX_TOKENS + 2))
        except TypeError:
            raise SequencerError("issued_at must be a sequence of numbers") from None
        if len(times) != len(raw):
            raise SequencerError("issued_at must hold exactly one timestamp per token")
        for t in times:
            if isinstance(t, bool) or not isinstance(t, (int, float)) or not math.isfinite(t):
                raise SequencerError("issued_at must hold finite numbers (epoch seconds)")
    if len(raw) > MAX_TOKENS:
        notes.append(f"only the first {MAX_TOKENS} tokens were analysed")
        raw = raw[:MAX_TOKENS]
        times = times[:MAX_TOKENS] if times is not None else None
    received = len(raw)
    items: list = []
    kept_times: list = []
    cut = unreadable = 0
    budget = MAX_TOTAL_CHARS
    for index, item in enumerate(raw):
        if isinstance(item, str):
            text = item[: MAX_TOKEN_CHARS + 64].strip()
        elif isinstance(item, (bytes, bytearray)):
            text = bound(item, MAX_TOKEN_CHARS + 64).strip()
        elif isinstance(item, int) and not isinstance(item, bool) and item.bit_length() <= 1024:
            text = str(item)
        else:
            unreadable += 1
            continue
        if not text:
            continue
        if len(text) > MAX_TOKEN_CHARS:
            text = text[:MAX_TOKEN_CHARS]
            cut += 1
        if len(text) > budget:
            notes.append(f"character budget of {MAX_TOTAL_CHARS} reached; later tokens were dropped")
            break
        budget -= len(text)
        items.append(text)
        if times is not None:
            kept_times.append(float(times[index]))
    if cut:
        notes.append(f"tokens longer than {MAX_TOKEN_CHARS} characters were cut: {cut}")
    if unreadable:
        notes.append(f"items that were not str, bytes or int were skipped: {unreadable}")
    if times is not None:
        order = sorted(range(len(items)), key=kept_times.__getitem__)
        if order != list(range(len(items))):
            notes.append("tokens were re-ordered by issued_at before the order-dependent checks")
        items = [items[i] for i in order]
        kept_times = [kept_times[i] for i in order]
    return _Sample(items, kept_times if times is not None else None, received, received - len(items), notes)


def _charset(chars: Iterable[str]) -> tuple:
    """(name, nominal size) of the smallest standard class covering ``chars``."""
    chars = set(chars)
    chars.discard("")
    if not chars:
        return "none", 1
    for name, members, size in _CLASSES:
        if chars <= members:
            return name, size
    return "other", max(len(chars), 256)


def _common_prefix_len(items: Sequence[str]) -> int:
    low, high = min(items), max(items)
    limit = min(len(low), len(high))
    i = 0
    while i < limit and low[i] == high[i]:
        i += 1
    return i


@dataclass
class _Layout:
    n: int
    min_len: int
    max_len: int
    lengths: Counter
    prefix_len: int
    suffix_len: int
    counters: list                # one Counter per analysed position ("" marks an absent character)
    variable: list                # indexes of positions with more than one symbol
    charset: str
    alphabet_size: int
    alphabet: list                # sorted characters seen at variable positions

    @property
    def fixed(self) -> bool:
        return self.min_len == self.max_len

    @property
    def all_identical(self) -> bool:
        return self.fixed and not self.variable and self.max_len <= MAX_POSITIONS


def _layout(items: Sequence[str]) -> _Layout:
    lengths = Counter(map(len, items))
    min_len, max_len = min(lengths), max(lengths)
    prefix_len = _common_prefix_len(items)
    suffix_len = min(_common_prefix_len([t[::-1] for t in items]), min_len - prefix_len)
    clipped = items if max_len <= MAX_POSITIONS else [t[:MAX_POSITIONS] for t in items]
    if min_len == max_len:
        columns: Iterable = zip(*clipped)
    else:
        columns = zip_longest(*clipped, fillvalue="")
    counters = [Counter(column) for column in columns]
    variable = [i for i, c in enumerate(counters) if len(c) > 1]
    seen: set = set()
    for i in (variable or range(len(counters))):
        seen.update(counters[i])
    seen.discard("")
    name, size = _charset(seen)
    return _Layout(len(items), min_len, max_len, lengths, prefix_len, suffix_len, counters, variable,
                   name, size, sorted(seen))


def _show_constant(text: str, *, variable_positions: int, min_len: int) -> str:
    """Display form of a constant part: short labels are readable, the rest is masked.

    When fewer than eight positions vary, a constant part is most of the token,
    so it is redacted like a secret.
    """
    if not text:
        return ""
    if variable_positions < _MIN_VARIABLE_FOR_DISPLAY:
        return redact(text)
    keep = min(_DISPLAY_CONST_CHARS, min_len // 2)
    if len(text) <= keep:
        return clip(text, 64)
    return f"{clip(text[:keep], 64)}…[+{len(text) - keep} chars]"


# --------------------------------------------------------------------------
# Format detection and decoding
# --------------------------------------------------------------------------

@dataclass
class _Decoded:
    fmt: str = "text"
    encoding: str = ""
    cut: tuple = (0, 0)
    values: Optional[list] = None      # fixed-width integers (big-endian)
    width: int = 0
    blobs: Optional[list] = None       # variable-length decoded bytes
    field_mask: Optional[int] = None   # bits documented as random; None means every bit
    numbers: Optional[list] = None     # decimal values
    stamps: list = field(default_factory=list)       # (source, unit, [seconds])
    detail: dict = field(default_factory=dict)
    notes: list = field(default_factory=list)
    structured: list = field(default_factory=list)   # reasons for a "structured" rating


def _iso(seconds: float) -> str:
    if not 0.0 <= seconds < 253_402_300_800.0:
        return "out-of-range"
    return datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plausible(seconds: Sequence[float], upper: float, lower: float = _TS_MIN) -> bool:
    low, high = min(seconds), max(seconds)
    return lower <= low and high < upper and high - low <= _TS_MAX_SPREAD


def _clock_like(seconds: Sequence[float], upper: float, lower: float = _TS_MIN) -> bool:
    """Plausible epoch values that also move one way through the sample.

    The window alone is weak evidence (a constant label in front of random
    data often lands inside it), so the values must change and never step
    back, which random data does not do across eight tokens.
    """
    if len(seconds) < MIN_TOKENS_PATTERN or not _plausible(seconds, upper, lower):
        return False
    if min(seconds) == max(seconds):
        return False
    pairs = list(zip(seconds, seconds[1:]))
    return all(b >= a for a, b in pairs) or all(b <= a for a, b in pairs)


def _decode_numeric(bodies: Sequence[str], upper: float) -> _Decoded:
    dec = _Decoded("numeric", numbers=[int(b) for b in bodies])
    numbers = dec.numbers
    n = len(numbers)
    lengths = {len(b) for b in bodies}
    if lengths == {10}:
        seconds = [float(v) for v in numbers]
        if _clock_like(seconds, upper):
            dec.stamps.append(("token value", "epoch seconds", seconds))
    elif lengths == {13}:
        seconds = [v / 1000.0 for v in numbers]
        if _clock_like(seconds, upper):
            dec.stamps.append(("token value", "epoch milliseconds", seconds))
    elif n >= MIN_TOKENS_PATTERN and lengths <= {17, 18, 19} and max(numbers) < (1 << 63):
        ticks = [v >> 22 for v in numbers]
        if max(ticks) - min(ticks) <= _TS_MAX_SPREAD * 1000.0:
            for name, epoch in _SNOWFLAKE_EPOCHS:
                seconds = [(t + epoch) / 1000.0 for t in ticks]
                if _clock_like(seconds, upper, (epoch + _YEAR_MS) / 1000.0):
                    dec.stamps.append((f"snowflake layout, {name} epoch", "milliseconds", seconds))
            if dec.stamps:
                dec.fmt = "snowflake"
                dec.detail["layout"] = "41-bit millisecond timestamp, worker id, 12-bit sequence (epoch is a guess)"
                dec.structured.append(
                    "Snowflake-style id: a millisecond timestamp, a worker id and a per-millisecond sequence, no random field"
                )
    if dec.stamps and dec.fmt == "numeric":
        dec.structured.append(f"the numeric value is a plausible Unix timestamp ({dec.stamps[0][1]})")
    return dec


def _decode_uuid(bodies: Sequence[str]) -> _Decoded:
    values = [int(b.replace("-", ""), 16) for b in bodies]
    dec = _Decoded("uuid", encoding="hex", values=values, width=128)
    versions = Counter((v >> 76) & 0xF for v in values)
    rfc = sum(1 for v in values if (v >> 62) & 0x3 == 0x2)
    dec.detail["versions"] = ", ".join(f"v{k} x{versions[k]}" for k in sorted(versions))
    dec.detail["variant"] = "RFC 9562" if rfc == len(values) else f"RFC 9562 in {rfc} of {len(values)}"
    if len(versions) != 1 or rfc != len(values):
        dec.notes.append("UUID versions or variants are mixed; the tokens are tested as plain 128-bit values")
        return dec
    version = next(iter(versions))
    if version == 4:
        dec.notes.append("UUID version 4: 122 random bits by specification; the fixed version and variant bits are excluded from the tests")
    elif version == 7:
        dec.stamps.append(("uuid v7", "milliseconds", [(v >> 80) / 1000.0 for v in values]))
        dec.field_mask = (0xFFF << 64) | ((1 << 62) - 1)
        dec.structured.append("UUID version 7 is time-ordered: the first 48 bits are a millisecond timestamp; only the remaining 74 bits can be random")
    elif version in (1, 6):
        if version == 1:
            ticks = [(((v >> 64) & 0x0FFF) << 48) | (((v >> 80) & 0xFFFF) << 32) | (v >> 96) for v in values]
        else:
            ticks = [((v >> 96) << 28) | (((v >> 80) & 0xFFFF) << 12) | ((v >> 64) & 0x0FFF) for v in values]
        dec.stamps.append((f"uuid v{version}", "100 ns ticks", [(t - _UUID_EPOCH_100NS) / 1e7 for t in ticks]))
        dec.field_mask = 0
        dec.structured.append(
            f"UUID version {version} is time-based: a 60-bit timestamp, a clock sequence and a node id, no random field by specification"
        )
    elif version in (3, 5):
        dec.structured.append(f"UUID version {version} is name-based: a hash of a namespace and a name, the same name always gives the same value")
    elif version == 8:
        dec.notes.append("UUID version 8 has a vendor-defined layout; the tokens are tested as plain 128-bit values")
    else:
        dec.notes.append(f"UUID version {version} is not a standard layout; the tokens are tested as plain 128-bit values")
    return dec


def _decode_ulid(bodies: Sequence[str], upper: float) -> Optional[_Decoded]:
    values = [int(b.upper().translate(_CROCKFORD), 32) for b in bodies]
    seconds = [(v >> 80) / 1000.0 for v in values]
    if not _plausible(seconds, upper):
        return None
    dec = _Decoded("ulid", encoding="crockford-base32", values=values, width=128)
    dec.field_mask = (1 << 80) - 1
    dec.stamps.append(("ulid", "milliseconds", seconds))
    dec.structured.append("ULID is time-ordered: the first 48 bits are a millisecond timestamp; only the remaining 80 bits can be random")
    return dec


def _decode_ksuid(bodies: Sequence[str], upper: float) -> Optional[_Decoded]:
    values = []
    for body in bodies:
        value = 0
        for ch in body:
            value = value * 62 + _BASE62[ch]
        if value >> 160:
            return None
        values.append(value)
    seconds = [float((v >> 128) + _KSUID_EPOCH) for v in values]
    if not _clock_like(seconds, upper, float(_KSUID_EPOCH)):
        return None
    dec = _Decoded("ksuid", encoding="base62", values=values, width=160)
    dec.field_mask = (1 << 128) - 1
    dec.stamps.append(("ksuid", "seconds", seconds))
    dec.structured.append("KSUID is time-ordered: the first 32 bits are a timestamp in seconds; only the remaining 128 bits can be random")
    return dec


def _decode_hex(bodies: Sequence[str]) -> _Decoded:
    dec = _Decoded("hex", encoding="hex")
    lengths = {len(b) for b in bodies}
    if len(lengths) == 1:
        dec.values = [int(b, 16) for b in bodies]
        dec.width = 4 * next(iter(lengths))
    else:
        dec.blobs = [bytes.fromhex(b if len(b) % 2 == 0 else "0" + b) for b in bodies]
    return dec


def _decode_base64(bodies: Sequence[str], url: bool) -> Optional[_Decoded]:
    blobs = []
    altchars = b"-_" if url else None
    for body in bodies:
        core = body.rstrip("=")
        pad = len(body) - len(core)
        if len(core) % 4 == 1 or (pad and (len(core) + pad) % 4):
            return None
        try:
            blobs.append(base64.b64decode(core + "=" * (-len(core) % 4), altchars=altchars, validate=True))
        except ValueError:
            return None
    dec = _Decoded("base64url" if url else "base64", encoding="base64url" if url else "base64")
    lengths = {len(b) for b in blobs}
    if len(lengths) == 1 and next(iter(lengths)) > 0:
        dec.width = 8 * next(iter(lengths))
        dec.values = [int.from_bytes(b, "big") for b in blobs]
    else:
        dec.blobs = blobs
    return dec


def _body_cuts(items: Sequence[str], layout: _Layout) -> list:
    """Candidate (prefix, suffix) cuts that isolate the token body from constant labels."""
    cuts = [(0, 0)]
    if layout.n < 2 or not layout.variable:
        return cuts
    first = items[0]
    prefix = first[: layout.prefix_len]
    suffix = first[len(first) - layout.suffix_len:] if layout.suffix_len else ""
    a = max((prefix.rfind(sep) for sep in _SEPARATORS), default=-1) + 1
    hits = [i for i in (suffix.find(sep) for sep in _SEPARATORS) if i >= 0]
    b = len(suffix) - min(hits) if hits else 0
    if (a, b) != (0, 0):
        cuts.append((a, b))
    a2 = max((i + 1 for i, ch in enumerate(prefix) if ch not in _DIGITS), default=0)
    b2 = len(suffix) - min((i for i, ch in enumerate(suffix) if ch not in _DIGITS), default=len(suffix))
    if (a2, b2) not in cuts:
        cuts.append((a2, b2))
    return cuts


def _classify(bodies: Sequence[str], upper: float) -> Optional[_Decoded]:
    """Recognise an unambiguous format in ``bodies`` (everything except Base64)."""
    lengths = {len(b) for b in bodies}
    if min(lengths) == 0:
        return None
    if max(lengths) <= _MAX_NUMERIC_DIGITS and all(b.isascii() and b.isdigit() for b in bodies):
        return _decode_numeric(bodies, upper)
    if lengths == {36} and all(_UUID_RE.fullmatch(b) for b in bodies):
        return _decode_uuid(bodies)
    if all(_JWT_RE.fullmatch(b) for b in bodies):
        dec = _Decoded("jwt")
        dec.structured.append(
            "JSON Web Token: a signed, structured value; inspect claims and signature with raven.analyzers.jwt_inspect (randomness tests do not apply)"
        )
        return dec
    if all(_HEX_RE.fullmatch(b) for b in bodies):
        return _decode_hex(bodies)
    if lengths == {26} and all(_ULID_RE.fullmatch(b) for b in bodies):
        return _decode_ulid(bodies, upper)
    if lengths == {27} and all(b.isascii() and b.isalnum() for b in bodies):
        return _decode_ksuid(bodies, upper)
    return None


def _detect(items: Sequence[str], layout: _Layout, upper: float) -> _Decoded:
    cuts = _body_cuts(items, layout)
    cache: dict = {}

    def bodies(cut: tuple) -> list:
        if cut not in cache:
            a, b = cut
            cache[cut] = items if cut == (0, 0) else [t[a:len(t) - b] for t in items]
        return cache[cut]

    for cut in cuts:
        dec = _classify(bodies(cut), upper)
        if dec is not None:
            dec.cut = cut
            return dec
    # Base64 needs evidence in the varying span: a label such as "sess_" or an
    # alphanumeric-only body must not be read as Base64.
    # The special characters must also sit at different places from token to
    # token; in the same places everywhere they are separators, not data.
    span = [t[layout.prefix_len:len(t) - layout.suffix_len] for t in items] if layout.variable else list(items)
    padded = any(t.endswith("=") for t in items)
    url_evidence = len({_B64URL_MARKS.sub("", s) for s in span}) > 1
    std_evidence = len({_B64_MARKS.sub("", s) for s in span}) > 1
    for cut in (cuts[1:2] + cuts[:1]):
        candidate = bodies(cut)
        if url_evidence and all(_B64URL_RE.fullmatch(b) for b in candidate):
            dec = _decode_base64(candidate, True)
        elif (std_evidence or padded) and all(_B64_RE.fullmatch(b) for b in candidate):
            dec = _decode_base64(candidate, False)
        elif padded and all(_B64URL_RE.fullmatch(b) for b in candidate):
            dec = _decode_base64(candidate, True)
        else:
            dec = None
        if dec is not None:
            dec.cut = cut
            return dec
    return _Decoded("text")


def _leading_epoch(dec: _Decoded, upper: float) -> None:
    """Flag a plausible epoch value in the leading bits of decoded hex/Base64 tokens."""
    if dec.fmt not in ("hex", "base64", "base64url"):
        return
    if dec.values is not None:
        pairs = [(v, dec.width) for v in dec.values]
    elif dec.blobs:
        pairs = [(int.from_bytes(b[:8], "big"), 8 * min(len(b), 8)) for b in dec.blobs]
    else:
        return
    shortest = min(width for _, width in pairs)
    for bits, unit, scale in ((32, "epoch seconds", 1.0), (48, "epoch milliseconds", 1000.0),
                              (64, "epoch milliseconds", 1000.0), (64, "epoch seconds", 1.0)):
        if shortest < bits:
            continue
        seconds = [(v >> (width - bits)) / scale for v, width in pairs]
        if _clock_like(seconds, upper):
            dec.stamps.append((f"leading {bits} bits", unit, seconds))
            dec.structured.append(f"the leading {bits} bits decode to a plausible Unix timestamp ({unit})")
            if bits == 32 and dec.values is not None and dec.width == 96:
                dec.notes.append(
                    "12 bytes with a leading timestamp match the MongoDB ObjectId layout (timestamp, 5 random bytes, 3-byte counter)"
                )
            return


# --------------------------------------------------------------------------
# Sequential patterns, fields, duplicates, Hamming distance
# --------------------------------------------------------------------------

def _sequence(values: Sequence[int], source: str, space_bits: float,
              times: Optional[Sequence[float]]) -> Optional[SequenceInfo]:
    n = len(values)
    if n < 3:
        return None
    diffs = [b - a for a, b in zip(values, values[1:])]
    steps = len(diffs)
    up = sum(1 for d in diffs if d > 0)
    down = sum(1 for d in diffs if d < 0)
    dominant = max(up, down)
    direction = "mixed"
    strict = dominant == steps
    mostly = steps >= 19 and dominant / steps >= 0.95
    if strict or mostly:
        direction = "increasing" if up >= down else "decreasing"
    magnitudes = sorted(abs(d) for d in diffs)
    median = magnitudes[steps // 2]
    constant = diffs[0] if diffs[0] != 0 and all(d == diffs[0] for d in diffs) else None
    spread = max(values) - min(values)
    if spread <= 0:
        fraction: Optional[float] = 0.0
    elif space_bits > 0:
        fraction = min(1.0, _pow2(math.log2(spread) - space_bits))
    else:
        fraction = None
    if constant is not None:
        verdict = "constant-increment"
    elif (strict or mostly) and median <= SMALL_STEP:
        verdict = "small-increments"
    elif (strict or mostly) and fraction is not None and fraction < 1.0 / 16.0:
        verdict = "monotonic-narrow"
    elif strict or mostly:
        verdict = "monotonic"
    else:
        verdict = "none"
    rho = p = None
    if times is not None and len(times) == n:
        rho = _spearman(times, values)
        if rho is not None:
            p = _normal_p(rho * math.sqrt(n - 1))
    return SequenceInfo(source, n, verdict, direction, dominant / steps, constant,
                        magnitudes[0], median, magnitudes[-1], fraction, rho, p)


def _describe_sequence(q: SequenceInfo) -> str:
    if q.verdict == "constant-increment":
        return f"{q.source} changes by a constant {_compact_int(q.constant_increment)} between successive tokens"
    if q.verdict == "small-increments":
        return f"{q.source} is {q.direction} in small steps (median step {q.median_abs_diff})"
    if q.verdict == "monotonic-narrow":
        return f"{q.source} is {q.direction} within a narrow part of its value space"
    return f"{q.source} is {q.direction} across the sample"


def _fields(items: Sequence[str], layout: _Layout, upper: float,
            times: Optional[Sequence[float]]) -> tuple:
    """(separators, FieldInfo tuple, SequenceInfo list, stamps) when all tokens share a skeleton."""
    skeleton = _SEP_RE.findall(items[0])
    if not skeleton or len(skeleton) >= _MAX_FIELDS:
        return (), (), [], []
    for token in items:
        if _SEP_RE.findall(token) != skeleton:
            return (), (), [], []
    infos = []
    sequences: list = []
    stamps: list = []
    for index, column in enumerate(zip(*(_SEP_RE.split(t) for t in items))):
        distinct = set(column)
        chars: set = set()
        for value in distinct:
            chars.update(value)
        kind = _charset(chars)[0] if chars else "empty"
        sizes = {len(v) for v in distinct}
        constant = len(distinct) == 1
        value = pattern = ""
        if constant:
            value = _show_constant(column[0], variable_positions=len(layout.variable), min_len=layout.min_len)
        elif kind == "digits" and max(sizes) <= _MAX_NUMERIC_DIGITS and min(sizes) > 0:
            numbers = [int(v) for v in column]
            source = f"field {index}"
            digits = max(sizes) if len(sizes) > 1 else sum(1 for ch in zip(*distinct) if len(set(ch)) > 1)
            seq = _sequence(numbers, source, digits * _LOG2_10, times)
            if seq is not None:
                sequences.append(seq)
                pattern = seq.verdict
            if sizes in ({10}, {13}):
                scale = 1.0 if sizes == {10} else 1000.0
                seconds = [v / scale for v in numbers]
                if _clock_like(seconds, upper):
                    stamps.append((source, "epoch seconds" if scale == 1.0 else "epoch milliseconds", seconds))
        infos.append(FieldInfo(index, kind, constant, min(sizes), max(sizes), len(distinct), value, pattern))
    return tuple(dict.fromkeys(skeleton)), tuple(infos), sequences, stamps


def _duplicates(items: Sequence[str], capacity_bits: float) -> DuplicateInfo:
    n = len(items)
    counts = Counter(items)
    pairs = sum(c * (c - 1) // 2 for c in counts.values() if c > 1)
    all_pairs = n * (n - 1) // 2
    log_pairs = math.log2(all_pairs) if all_pairs else -math.inf
    repeated = sorted(((c, t) for t, c in counts.items() if c > 1), key=lambda pair: (-pair[0], pair[1]))[:3]
    return DuplicateInfo(
        total=n,
        distinct=len(counts),
        duplicates=n - len(counts),
        colliding_pairs=pairs,
        most_common=max(counts.values()),
        expected_pairs_capacity=_pow2(log_pairs - capacity_bits) if all_pairs else 0.0,
        expected_pairs_64bit=_pow2(log_pairs - 64.0) if all_pairs else 0.0,
        implied_bits=(log_pairs - math.log2(pairs)) if pairs else None,
        even_chance_tokens_log2=math.log2(1.1774) + capacity_bits / 2.0,
        examples=tuple((redact(t), c) for c, t in repeated),
    )


def _histogram(distances: Sequence[int], width: int) -> tuple:
    bins = [0] * 10
    for d in distances:
        bins[min(9, d * 10 // width)] += 1
    return tuple(bins)


def _hamming_stats(distances: Sequence[int], unit: str, width: int, expected: float,
                   p_value: Optional[float]) -> HammingInfo:
    pairs = len(distances)
    mean = sum(distances) / pairs
    variance = sum((d - mean) ** 2 for d in distances) / pairs
    return HammingInfo(unit, width, pairs, mean, math.sqrt(variance), min(distances), max(distances),
                       expected, _histogram(distances, width), p_value)


def _hamming_bits(values: Sequence[int], mask: int, test: bool) -> Optional[HammingInfo]:
    width = mask.bit_count()
    if width == 0 or len(values) < 2:
        return None
    distances = [((a ^ b) & mask).bit_count() for a, b in zip(values, values[1:])]
    p = None
    trials = len(distances) * width
    if test and trials >= 100:
        # Successive XORs of independent uniform values are independent and
        # uniform, so the total distance is Binomial(trials, 1/2).
        p = _normal_p((sum(distances) - trials / 2.0) / math.sqrt(trials / 4.0))
    return _hamming_stats(distances, "bits", width, width / 2.0, p)


def _hamming_chars(items: Sequence[str], layout: _Layout, test: bool) -> Optional[HammingInfo]:
    width = len(layout.variable)
    n = layout.n
    if not layout.fixed or width == 0 or n < 2 or layout.max_len > MAX_POSITIONS:
        return None
    distances = [sum(map(ne, a, b)) for a, b in zip(items, items[1:])]
    expected = variance = covariance = 0.0
    for i in layout.variable:
        counts = layout.counters[i].values()
        match = sum(c * (c - 1) for c in counts) / (n * (n - 1))   # unbiased P(two tokens agree here)
        triple = sum((c / n) ** 3 for c in counts)
        expected += 1.0 - match
        variance += match * (1.0 - match)
        covariance += max(0.0, triple - match * match)
    p = None
    pairs = len(distances)
    total_variance = pairs * variance + 2.0 * (pairs - 1) * covariance
    if test and total_variance > 0.0:
        p = _normal_p((sum(distances) - pairs * expected) / math.sqrt(total_variance))
    return _hamming_stats(distances, "characters", width, expected, p)


# --------------------------------------------------------------------------
# Bit stream assembly
# --------------------------------------------------------------------------

def _variable_mask(values: Sequence[int], width: int) -> int:
    all_ones = (1 << width) - 1
    both = all_ones
    either = 0
    for v in values:
        both &= v
        either |= v
    return either & ~both & all_ones


def _fixed_stream(values: Sequence[int], width: int, mask: int) -> tuple:
    """(stream bytes, leading value per token) from the masked bits of fixed-width values."""
    kept = mask.bit_count()
    budget = max(1, MAX_STREAM_BITS // kept)
    full = mask == (1 << width) - 1
    if full and width % 8 == 0:
        size = width // 8
        stream = b"".join(v.to_bytes(size, "big") for v in islice(values, budget))
        shift = max(0, width - _LEAD_BITS)
        return stream, [v >> shift for v in values]
    template = f"0{width}b"
    if full:
        selected = [format(v, template) for v in values]
    else:
        picker = itemgetter(*[i for i in range(width) if (mask >> (width - 1 - i)) & 1])
        selected = ["".join(picker(format(v, template))) for v in values]
    leads = [int(s[:_LEAD_BITS], 2) for s in selected]
    bits = "".join(islice(selected, budget))
    usable = len(bits) // 8 * 8
    stream = int(bits[:usable], 2).to_bytes(usable // 8, "big") if usable else b""
    return stream, leads


def _text_leads(items: Sequence[str], layout: _Layout) -> Optional[list]:
    """A number per token from its first varying characters, for the serial correlation test."""
    positions = [i for i in layout.variable if i < layout.min_len][:8]
    if not positions or len(layout.alphabet) < 2:
        return None
    rank = {ch: i for i, ch in enumerate(layout.alphabet)}
    base = len(rank)
    leads = []
    for token in items:
        value = 0
        for i in positions:
            value = value * base + rank[token[i]]
        leads.append(value)
    return leads


# --------------------------------------------------------------------------
# Public entry points
# --------------------------------------------------------------------------

def _statement(n: int, bits: int) -> str:
    if n < MIN_TOKENS_PATTERN:
        can = "length and charset only"
    elif n < MIN_TOKENS_RANDOMNESS:
        can = "structure, duplicates and obvious sequences, but no randomness test"
    elif bits >= MIN_BITS_FOR_BIT_TESTS:
        can = (f"structure, sequences and randomness tests on {bits} bits "
               f"(a bit bias below roughly {2.0 / math.sqrt(bits):.4f} would go unnoticed)")
    else:
        can = "structure, sequences and the character-level randomness tests (no bit-level tests)"
    return (
        f"{n} tokens support: {can}. Ratings need {MIN_TOKENS_PATTERN}+ tokens, randomness tests "
        f"{MIN_TOKENS_RANDOMNESS}+ tokens, bit-level tests {MIN_BITS_FOR_BIT_TESTS}+ decoded bits. "
        "No sample size can prove that tokens are unpredictable."
    )


def _finish_tests(pending: list) -> tuple:
    """Apply one Bonferroni-corrected threshold to every computed p-value."""
    computed = sum(1 for t in pending if t.status == "computed")
    threshold = FAMILY_ALPHA / max(computed, 1)
    done = []
    for t in pending:
        if t.status == "computed":
            status = "pass" if t.p_value is not None and t.p_value >= threshold else "fail"
            t = StatResult(t.name, status, t.p_value, t.statistic, t.n, t.unit, t.detail)
        done.append(t)
    return tuple(done), threshold


def _upper_bound(now: Any) -> float:
    if now is None:
        return _TS_MAX
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        raise SequencerError("now must be a finite number (epoch seconds)")
    return min(_TS_MAX, float(now) + 86400.0)


def _empty_report(label: str, sample: _Sample) -> SequencerReport:
    return SequencerReport(
        label=label, sample_size=0, received=sample.received, skipped=sample.skipped,
        sample_statement=_statement(0, 0),
        supports={name: False for name in ("structure", "pattern-rating", "entropy-estimate",
                                           "bit-tests", "character-tests", "serial-correlation", "hamming-test")},
        structure=None, positions=(), entropy_bits=0.0, entropy_plugin_bits=0.0, capacity_bits=0.0,
        entropy_caveat=_ENTROPY_CAVEAT, bit_source="no tokens", bits_per_token=0.0, bits_analyzed=0,
        tests=(), significance=FAMILY_ALPHA, sequences=(), duplicates=None, hamming=None,
        rating="insufficient-data", reasons=("no usable tokens in the sample",), notes=tuple(sample.notes),
    )


def analyze_tokens(tokens: Any, *, label: str = "", issued_at: Any = None, now: Any = None) -> SequencerReport:
    """Measure a sample of already-collected tokens and rate how predictable it looks.

    ``tokens`` is an iterable of ``str``/``bytes``/``int`` items in issue order,
    or one whitespace-separated string.  ``issued_at`` optionally gives one
    epoch-seconds timestamp per token; the sample is then sorted by it and the
    numeric patterns are correlated with it.  ``now`` (epoch seconds) only
    tightens the plausibility window of decoded timestamps.

    The rating is one of ``RATINGS``.  Samples below ``MIN_TOKENS_PATTERN``
    tokens always rate ``insufficient-data``; ``no-weakness-observed`` needs at
    least ``MIN_TOKENS_RANDOMNESS`` tokens.  Raises ``SequencerError`` for a
    non-iterable ``tokens`` or an ``issued_at`` that does not match.
    """
    sample = _coerce(tokens, issued_at)
    upper = _upper_bound(now)
    label = clip(bound(label, 400), 120)
    items, times = sample.items, sample.times
    n = len(items)
    if n == 0:
        return _empty_report(label, sample)
    notes = list(sample.notes)
    layout = _layout(items)
    if layout.max_len > MAX_POSITIONS:
        notes.append(f"per-position statistics cover the first {MAX_POSITIONS} characters only")
    if not layout.fixed:
        notes.append("token length varies: positions are left-aligned and positional figures are less reliable")

    # --- per-position statistics and entropy -----------------------------
    variable_count = len(layout.variable)
    chi_tested = 0
    chi_min: Optional[float] = None
    chi_worst = -1
    chi_failing = 0
    positions = []
    entropy = plugin = 0.0
    chi_possible = n >= MIN_TOKENS_RANDOMNESS
    for index, counter in enumerate(layout.counters):
        absent = counter.get("", 0)
        distinct = len(counter) - (1 if absent else 0)
        name, size = _charset(counter)
        raw = _entropy(counter.values(), n) if len(counter) > 1 else 0.0
        corrected = 0.0
        if len(counter) > 1:
            corrected = min(raw + (len(counter) - 1) / (2.0 * n * math.log(2.0)), math.log2(size + (1 if absent else 0)))
            plugin += raw
            entropy += corrected
        chi_p = None
        if chi_possible and len(counter) > 1 and not absent and n >= CHI2_MIN_EXPECTED * len(counter):
            expected = n / len(counter)
            chi2 = sum((c - expected) ** 2 for c in counter.values()) / expected
            chi_p = _chi2_p(chi2, len(counter) - 1)
            chi_tested += 1
            if chi_min is None or chi_p < chi_min:
                chi_min, chi_worst = chi_p, index
        positions.append(PositionStat(index, n - absent, distinct, name, corrected, len(counter) == 1, chi_p))
    capacity = variable_count * math.log2(layout.alphabet_size) if variable_count else 0.0

    # --- format, fields, timestamps --------------------------------------
    dec = _detect(items, layout, upper)
    _leading_epoch(dec, upper)
    notes.extend(dec.notes)
    structured = list(dec.structured)
    stamps = list(dec.stamps)
    separators: tuple = ()
    fields: tuple = ()
    sequences: list = []
    whole_token_format = dec.cut == (0, 0) and dec.fmt != "text"
    if n >= MIN_TOKENS_STRUCTURE and not whole_token_format and layout.variable:
        separators, fields, field_sequences, field_stamps = _fields(items, layout, upper, times)
        if dec.numbers is None:
            # A numeric body behind a label is already analysed as the token value.
            sequences.extend(field_sequences)
            for source, unit, seconds in field_stamps:
                stamps.append((source, unit, seconds))
                structured.append(f"{source} is a plausible Unix timestamp ({unit})")
    elif whole_token_format and layout.variable:
        skeleton = _SEP_RE.findall(items[0])
        if skeleton and dec.fmt in ("uuid", "jwt"):
            separators = tuple(dict.fromkeys(skeleton))
    timestamp_infos = []
    for source, unit, seconds in stamps:
        offset_median = offset_spread = None
        if times is not None and len(times) == len(seconds):
            offsets = sorted(s - t for s, t in zip(seconds, times))
            offset_median = offsets[len(offsets) // 2]
            offset_spread = max(abs(offsets[0] - offset_median), abs(offsets[-1] - offset_median))
        timestamp_infos.append(TimestampInfo(
            source, unit, _iso(min(seconds)), _iso(max(seconds)), max(seconds) - min(seconds),
            all(b >= a for a, b in zip(seconds, seconds[1:])), offset_median, offset_spread,
        ))

    # --- numeric view of the whole token ---------------------------------
    whole: Optional[SequenceInfo] = None
    var_mask = 0
    if dec.numbers is not None:
        a, b = dec.cut
        if layout.fixed:
            digits = sum(1 for i in layout.variable if a <= i < layout.max_len - b)
        else:
            digits = layout.max_len - a - b
        whole = _sequence(dec.numbers, "the numeric value", digits * _LOG2_10, times)
    elif dec.values is not None:
        var_mask = _variable_mask(dec.values, dec.width)
        if dec.fmt in ("hex", "base64", "base64url"):
            whole = _sequence(dec.values, "the decoded value", float(var_mask.bit_count()), times)
    if whole is not None:
        sequences.insert(0, whole)

    # --- bit stream -------------------------------------------------------
    stream = b""
    leads: Optional[list] = None
    bits_per_token = 0.0
    test_mask = 0
    decodable = False
    if dec.values is not None:
        test_mask = var_mask if dec.field_mask is None else var_mask & dec.field_mask
        bits_per_token = float(test_mask.bit_count())
        if test_mask:
            decodable = True
            stream, leads = _fixed_stream(dec.values, dec.width, test_mask)
            bit_source = f"{dec.encoding}-decoded tokens, {test_mask.bit_count()} of {dec.width} bits per token"
            bit_source += " (the format's random field)" if dec.field_mask is not None else " (bits that never change are excluded)"
        elif dec.field_mask == 0:
            bit_source = f"none: the {dec.fmt} layout has no random field"
        else:
            bit_source = "none: no decoded bit varies across the sample"
    elif dec.blobs is not None:
        decodable = True
        stream = b"".join(dec.blobs)[: MAX_STREAM_BITS // 8]
        leads = [int.from_bytes(b[:8].ljust(8, b"\0"), "big") >> 11 for b in dec.blobs]
        bits_per_token = 8.0 * sum(map(len, dec.blobs)) / n
        bit_source = f"{dec.encoding}-decoded tokens of varying length, all bits"
    elif dec.fmt == "jwt":
        bit_source = "none: JWTs are structured, not random"
    else:
        bit_source = f"none: {dec.fmt} tokens have no byte decoding (character-level tests only)"
        if dec.numbers is not None:
            leads = list(dec.numbers)
        elif dec.fmt == "text":
            leads = _text_leads(items, layout)
    bits = len(stream) * 8
    if bits == MAX_STREAM_BITS:
        notes.append(f"bit-level tests used the first {MAX_STREAM_BITS} bits")

    # --- tests ------------------------------------------------------------
    enough_tokens = n >= MIN_TOKENS_RANDOMNESS
    randomness_applies = dec.fmt != "jwt"
    # Formats with a documented time field are judged on their random field
    # only; their timestamp characters would fail every character test.
    chars_apply = randomness_applies and dec.field_mask is None
    pending: list = []
    bit_names = ("monobit", "block-frequency", "runs", "longest-run")
    if not randomness_applies:
        why = "not applicable to a JWT"
        pending.extend(StatResult(name, "skipped", detail=why) for name in bit_names)
    elif not decodable:
        pending.extend(StatResult(name, "skipped", detail=bit_source) for name in bit_names)
    elif not enough_tokens:
        why = f"needs at least {MIN_TOKENS_RANDOMNESS} tokens, got {n}"
        pending.extend(StatResult(name, "skipped", n=bits, detail=why) for name in bit_names)
    else:
        pending.extend(bit_tests(stream))
    bit_tests_ran = any(t.status == "computed" for t in pending)

    serial_ran = False
    if randomness_applies and enough_tokens and leads is not None:
        outcome = _serial_correlation(leads)
        if outcome is not None:
            r, z = outcome
            pending.append(StatResult("serial-correlation", "computed", _normal_p(z), r, n, "tokens",
                                      "lag-1 correlation of successive token values (normal approximation)"))
            serial_ran = True
    if not serial_ran:
        if not randomness_applies:
            why = "not applicable to a JWT"
        elif not enough_tokens:
            why = f"needs at least {MIN_TOKENS_RANDOMNESS} tokens, got {n}"
        else:
            why = "no varying value to correlate"
        pending.append(StatResult("serial-correlation", "skipped", unit="tokens", detail=why))

    hamming: Optional[HammingInfo] = None
    if n >= 2 and randomness_applies:
        if dec.values is not None and test_mask:
            hamming = _hamming_bits(dec.values, test_mask, enough_tokens)
        elif dec.values is None and dec.blobs is None:
            hamming = _hamming_chars(items, layout, enough_tokens)
    if hamming is not None and hamming.p_value is not None:
        pending.append(StatResult(
            "hamming-distance", "computed", hamming.p_value, hamming.mean, hamming.pairs, "pairs",
            f"mean {hamming.mean:.2f} of {hamming.width} {hamming.unit}, {hamming.expected:.2f} expected (normal approximation)",
        ))
    else:
        if not randomness_applies:
            why = "not applicable to a JWT"
        elif not enough_tokens:
            why = f"needs at least {MIN_TOKENS_RANDOMNESS} tokens, got {n}"
        else:
            why = "needs fixed-length tokens or a fixed-width decoding"
        pending.append(StatResult("hamming-distance", "skipped", unit="pairs", detail=why))

    if chars_apply and chi_tested:
        adjusted = min(1.0, chi_min * chi_tested)
        pending.append(StatResult(
            "chi-square-per-position", "computed", adjusted, None, n, "tokens",
            f"{chi_tested} positions tested against a uniform spread of the characters seen there; "
            f"smallest p-value {chi_min:.3g} at position {chi_worst} (reported p-value is Bonferroni-adjusted)",
        ))
    else:
        if not randomness_applies:
            why = "not applicable to a JWT"
        elif not chars_apply:
            why = f"the {dec.fmt} layout mixes a time field into the characters; its random field is tested at bit level"
        else:
            why = (f"needs {CHI2_MIN_EXPECTED} tokens per distinct character at a position "
                   f"and at least {MIN_TOKENS_RANDOMNESS} tokens")
        pending.append(StatResult("chi-square-per-position", "skipped", unit="tokens", detail=why))

    tests, threshold = _finish_tests(pending)
    if chi_tested and chars_apply:
        chi_failing = sum(1 for p in positions if p.chi2_p is not None and p.chi2_p * chi_tested < threshold)
    failed = [t.name for t in tests if t.status == "fail"]

    duplicates = _duplicates(items, capacity) if n >= MIN_TOKENS_STRUCTURE else None

    # --- reading ----------------------------------------------------------
    sequential: list = []
    low_entropy: list = []
    if whole is not None and (
        whole.verdict in ("constant-increment", "small-increments", "monotonic-narrow")
        or (whole.verdict == "monotonic" and dec.numbers is not None)
    ):
        sequential.append(f"{_describe_sequence(whole)} ({_ORDER_CAVEAT})")
    elif whole is not None and whole.verdict == "monotonic":
        structured.append(
            f"{_describe_sequence(whole)} with large steps: a time-ordered prefix, a counter with gaps or a sorted capture"
        )
    for seq in sequences:
        if seq is not whole and seq.verdict != "none":
            structured.append(f"{_describe_sequence(seq)}: the token carries a counter or clock field")
    for seq in sequences:
        if seq.time_correlation is not None and abs(seq.time_correlation) >= 0.9 and seq.count >= MIN_TOKENS_PATTERN:
            target = sequential if seq is whole and sequential else structured
            target.append(f"{seq.source} follows the issue time (Spearman rho {seq.time_correlation:.3f})")
    for info in timestamp_infos:
        if info.issued_offset_spread is not None and info.issued_offset_spread <= 5.0:
            structured.append(
                f"the timestamp decoded from {info.source} tracks the supplied issue time within {info.issued_offset_spread:.1f} s"
            )

    estimate_reliable = enough_tokens and all(
        n >= 5 * len(layout.counters[i]) for i in layout.variable
    )
    floor = MIN_ENTROPY_BITS * (1.0 - ENTROPY_TOLERANCE)
    if layout.all_identical and n >= MIN_TOKENS_STRUCTURE:
        low_entropy.append(f"all {n} tokens are identical: nothing varies across the sample")
    elif dec.fmt != "jwt" and variable_count:
        if capacity < MIN_ENTROPY_BITS:
            low_entropy.append(
                f"only {variable_count} positions vary over a {layout.charset} alphabet: at most about "
                f"{capacity:.1f} bits even if every one of them were uniformly random (below {MIN_ENTROPY_BITS:.0f})"
            )
        elif estimate_reliable and entropy < floor:
            low_entropy.append(
                f"estimated effective entropy is about {entropy:.1f} bits, below {MIN_ENTROPY_BITS:.0f} "
                f"(capacity of the varying positions: {capacity:.1f} bits)"
            )
    if duplicates is not None and duplicates.colliding_pairs and not layout.all_identical:
        low_entropy.append(
            f"{duplicates.duplicates} repeated values ({duplicates.colliding_pairs} colliding pairs); a uniform "
            f"64-bit token would give {duplicates.expected_pairs_64bit:.2g} pairs at this sample size "
            "(check that every capture was a freshly issued token)"
        )
    if failed:
        text = "the variable part is not uniformly random: " + ", ".join(failed) + " rejected at the report's significance level"
        if chi_failing:
            text += f" (positions with an uneven character spread: {chi_failing})"
        structured.append(text)

    observations = sequential + low_entropy + structured
    if n < MIN_TOKENS_PATTERN:
        rating = "insufficient-data"
        reasons = [f"sample of {n} is too small to rate (at least {MIN_TOKENS_PATTERN} tokens needed)"]
        reasons.extend(f"observed, not rated: {text}" for text in observations)
    elif sequential:
        rating, reasons = "sequential", observations
    elif low_entropy:
        rating, reasons = "low-entropy", observations
    elif structured:
        rating, reasons = "structured", observations
    elif enough_tokens and any(t.status == "pass" for t in tests):
        rating = "no-weakness-observed"
        reasons = [
            f"no sequence, duplicate, structure or statistical deviation observed in {n} tokens; "
            "this does not show that the tokens are unpredictable"
        ]
    else:
        rating = "insufficient-data"
        reasons = [
            f"no pattern observed, but {n} tokens are too few for the randomness tests "
            f"(at least {MIN_TOKENS_RANDOMNESS} needed)"
        ]

    plan: list = []
    if rating == "sequential":
        plan.append((
            "sequencer.sequential", "token appears sequential: review candidate", "medium",
            0.8 if n >= MIN_TOKENS_RANDOMNESS else 0.6, sequential[0], (_REF_OWASP_SESSION,),
        ))
    if n >= MIN_TOKENS_PATTERN and low_entropy:
        plan.append((
            "sequencer.low-entropy", "token sample shows little variation: review candidate", "low",
            0.6 if enough_tokens else 0.4, low_entropy[0], (_REF_OWASP_SESSION,),
        ))
    if n >= MIN_TOKENS_PATTERN and structured:
        plan.append((
            "sequencer.structured", "token carries recognisable structure", "info",
            0.6 if enough_tokens else 0.4, structured[0], (_REF_RFC9562, _REF_NIST),
        ))

    prefix = items[0][: layout.prefix_len]
    suffix = items[0][len(items[0]) - layout.suffix_len:] if layout.suffix_len else ""
    constant_positions = [i for i, c in enumerate(layout.counters) if len(c) == 1]
    decoded_bits: tuple = ()
    if dec.values is not None:
        decoded_bits = (dec.width, dec.width)
    elif dec.blobs:
        sizes = [8 * len(b) for b in dec.blobs]
        decoded_bits = (min(sizes), max(sizes))
    structure = StructureInfo(
        fixed_length=layout.fixed,
        min_length=layout.min_len,
        max_length=layout.max_len,
        lengths=tuple(sorted(layout.lengths.items(), key=lambda pair: (-pair[1], pair[0]))[:8]),
        charset=layout.charset,
        alphabet_size=layout.alphabet_size,
        constant_prefix=_show_constant(prefix, variable_positions=variable_count, min_len=layout.min_len),
        constant_prefix_length=layout.prefix_len,
        constant_suffix=_show_constant(suffix, variable_positions=variable_count, min_len=layout.min_len),
        constant_suffix_length=layout.suffix_len,
        constant_positions=tuple(constant_positions[:64]),
        constant_position_count=len(constant_positions),
        variable_positions=variable_count,
        separators=separators,
        fields=fields,
        format=dec.fmt,
        format_detail=dict(dec.detail),
        encoding=dec.encoding,
        decoded_bits=decoded_bits,
        timestamps=tuple(timestamp_infos),
    )
    supports = {
        "structure": n >= MIN_TOKENS_STRUCTURE,
        "pattern-rating": n >= MIN_TOKENS_PATTERN,
        "entropy-estimate": estimate_reliable,
        "bit-tests": bit_tests_ran,
        "character-tests": bool(chi_tested) and chars_apply,
        "serial-correlation": serial_ran,
        "hamming-test": hamming is not None and hamming.p_value is not None,
    }
    return SequencerReport(
        label=label,
        sample_size=n,
        received=sample.received,
        skipped=sample.skipped,
        sample_statement=_statement(n, bits if bit_tests_ran else 0),
        supports=supports,
        structure=structure,
        positions=tuple(positions),
        entropy_bits=entropy,
        entropy_plugin_bits=plugin,
        capacity_bits=capacity,
        entropy_caveat=_ENTROPY_CAVEAT,
        bit_source=bit_source,
        bits_per_token=bits_per_token,
        bits_analyzed=bits if bit_tests_ran else 0,
        tests=tests,
        significance=threshold,
        sequences=tuple(sequences),
        duplicates=duplicates,
        hamming=hamming,
        rating=rating,
        reasons=tuple(reasons),
        notes=tuple(dict.fromkeys(notes)),
        _signal_plan=tuple(plan),
    )


def compare_samples(a: Any, b: Any, *, label_a: str = "a", label_b: str = "b") -> SampleComparison:
    """Contrast two token samples, for example the same token type from two accounts.

    Reports the constant parts both samples share, the parts that are constant
    inside each sample but differ between them (usually an owner or tenant
    field) and the positions that vary in both.  Per-sample parts are redacted.
    Raises ``SequencerError`` when a sample is not iterable.
    """
    sample_a, sample_b = _coerce(a), _coerce(b)
    label_a = clip(bound(label_a, 400), 60) or "a"
    label_b = clip(bound(label_b, 400), 60) or "b"
    notes: list = []
    items_a, items_b = sample_a.items, sample_b.items
    if not items_a or not items_b:
        return SampleComparison(
            label_a, label_b, len(items_a), len(items_b), False, False, False, "", "", "", "",
            (0, 0), (0, 0), "", 0, "", 0, "", 0, 0, 0, 0, (), 0,
            ("at least one sample holds no usable token: nothing to compare",),
        )
    lay_a, lay_b = _layout(items_a), _layout(items_b)
    fmt_a = _detect(items_a, lay_a, _TS_MAX).fmt
    fmt_b = _detect(items_b, lay_b, _TS_MAX).fmt
    if min(lay_a.n, lay_b.n) < MIN_TOKENS_PATTERN:
        notes.append(
            f"a sample has fewer than {MIN_TOKENS_PATTERN} tokens: positions can look constant by chance"
        )
    variable = min(len(lay_a.variable), len(lay_b.variable))
    shortest = min(lay_a.min_len, lay_b.min_len)
    prefix_a, prefix_b = items_a[0][: lay_a.prefix_len], items_b[0][: lay_b.prefix_len]
    suffix_a = items_a[0][len(items_a[0]) - lay_a.suffix_len:] if lay_a.suffix_len else ""
    suffix_b = items_b[0][len(items_b[0]) - lay_b.suffix_len:] if lay_b.suffix_len else ""
    shared_prefix_len = _common_prefix_len([prefix_a, prefix_b])
    shared_suffix_len = _common_prefix_len([suffix_a[::-1], suffix_b[::-1]])
    shared_suffix = suffix_a[len(suffix_a) - shared_suffix_len:] if shared_suffix_len else ""

    position_map = ""
    segments: list = []
    comparable = lay_a.fixed and lay_b.fixed and lay_a.max_len == lay_b.max_len
    if comparable:
        marks = []
        for counter_a, counter_b in zip(lay_a.counters, lay_b.counters):
            const_a, const_b = len(counter_a) == 1, len(counter_b) == 1
            if const_a and const_b:
                marks.append("S" if next(iter(counter_a)) == next(iter(counter_b)) else "A")
            elif const_a:
                marks.append("a")
            elif const_b:
                marks.append("b")
            else:
                marks.append("V")
        position_map = "".join(marks)
        start = None
        for i, mark in enumerate(marks + [""]):
            if mark == "A" and start is None:
                start = i
            elif mark != "A" and start is not None:
                if len(segments) < _MAX_FIELDS:
                    segments.append((start, i, redact(items_a[0][start:i]), redact(items_b[0][start:i])))
                start = None
        if position_map.count("A"):
            notes.append(
                "positions that are constant inside each sample but differ between the samples usually "
                "encode the account, tenant or session owner: review candidate"
            )
        if lay_a.max_len > MAX_POSITIONS:
            notes.append(f"the position map covers the first {MAX_POSITIONS} characters only")
    else:
        notes.append("token lengths differ or vary: only the constant prefix and suffix were compared")
        if lay_a.prefix_len > shared_prefix_len or lay_b.prefix_len > shared_prefix_len:
            notes.append(
                f"after the shared prefix, {label_a} keeps {lay_a.prefix_len - shared_prefix_len} and "
                f"{label_b} keeps {lay_b.prefix_len - shared_prefix_len} more constant characters of their own"
            )
    common = len(set(items_a) & set(items_b))
    if common:
        notes.append(f"{common} values occur in both samples: check whether the token is bound to its owner")
    return SampleComparison(
        label_a=label_a,
        label_b=label_b,
        size_a=lay_a.n,
        size_b=lay_b.n,
        same_length=comparable,
        same_format=fmt_a == fmt_b,
        same_charset=lay_a.charset == lay_b.charset,
        format_a=fmt_a,
        format_b=fmt_b,
        charset_a=lay_a.charset,
        charset_b=lay_b.charset,
        lengths_a=(lay_a.min_len, lay_a.max_len),
        lengths_b=(lay_b.min_len, lay_b.max_len),
        shared_prefix=_show_constant(prefix_a[:shared_prefix_len], variable_positions=variable, min_len=shortest),
        shared_prefix_length=shared_prefix_len,
        shared_suffix=_show_constant(shared_suffix, variable_positions=variable, min_len=shortest),
        shared_suffix_length=shared_suffix_len,
        position_map=position_map,
        shared_constant_positions=position_map.count("S"),
        per_sample_constant_positions=position_map.count("A"),
        variable_positions=position_map.count("V"),
        mixed_positions=position_map.count("a") + position_map.count("b"),
        segments=tuple(segments),
        common_tokens=common,
        notes=tuple(notes),
    )


def estimate_bits_needed(bits_per_token: float = 0.0, *, alphabet_size: int = 0) -> tuple:
    """How much data every check needs, as ``SampleRequirement`` objects.

    ``bits_per_token`` is the number of varying decoded bits one token
    contributes (``SequencerReport.bits_per_token``); with 0 the token counts
    of the bit-level tests are left open.  ``alphabet_size`` is the number of
    distinct characters at a position (16 for hex) and sizes the
    character-level checks.  Raises ``SequencerError`` for negative or
    non-numeric arguments.
    """
    for value in (bits_per_token, alphabet_size):
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
            raise SequencerError("bits_per_token and alphabet_size must be non-negative numbers")
    bpt = min(float(bits_per_token), float(_MAX_INT_BITS))
    alphabet = min(int(alphabet_size), 1_000_000)

    def tokens_for(bits: int) -> Optional[int]:
        if bpt <= 0.0:
            return None
        return max(MIN_TOKENS_RANDOMNESS, math.ceil(bits / bpt))

    per_test = "SP 800-22 asks for 100 bits; this module requires more so the asymptotic p-value holds"
    chi_tokens = max(MIN_TOKENS_RANDOMNESS, CHI2_MIN_EXPECTED * alphabet) if alphabet else None
    entropy_tokens = max(MIN_TOKENS_RANDOMNESS, 5 * alphabet) if alphabet else None
    if bpt > 0.0:
        even = 1.1774 * _pow2(bpt / 2.0)
        birthday = (f"with {bpt:g} uniform bits a repeat becomes likely (50 %) near "
                    f"{even:.3g} tokens; any repeat far below that is a finding in itself")
    else:
        birthday = "a repeat becomes likely (50 %) near 1.18 * 2**(bits / 2) tokens"
    return (
        SampleRequirement("structure", 0, MIN_TOKENS_STRUCTURE,
                          "constant parts, length and charset need two tokens to compare"),
        SampleRequirement("duplicates", 0, MIN_TOKENS_STRUCTURE, birthday),
        SampleRequirement("pattern-rating", 0, MIN_TOKENS_PATTERN,
                          "eight values in strict order happen by chance about once in 20000 samples"),
        SampleRequirement("entropy-estimate", 0, entropy_tokens,
                          "at least five tokens per distinct character at a position, and never fewer than "
                          f"{MIN_TOKENS_RANDOMNESS} tokens"),
        SampleRequirement("monobit", MIN_BITS_FOR_BIT_TESTS, tokens_for(MIN_BITS_FOR_BIT_TESTS), per_test),
        SampleRequirement("block-frequency", MIN_BITS_FOR_BIT_TESTS, tokens_for(MIN_BITS_FOR_BIT_TESTS),
                          per_test + "; block size is chosen so that fewer than 100 blocks are used"),
        SampleRequirement("runs", MIN_BITS_FOR_BIT_TESTS, tokens_for(MIN_BITS_FOR_BIT_TESTS), per_test),
        SampleRequirement("longest-run", MIN_BITS_FOR_BIT_TESTS, tokens_for(MIN_BITS_FOR_BIT_TESTS),
                          "8-bit blocks from 128 bits, 128-bit blocks from 6272 bits, 10000-bit blocks from 750000 bits"),
        SampleRequirement("serial-correlation", 0, MIN_TOKENS_RANDOMNESS,
                          "the normal approximation of the lag-1 coefficient needs about 100 tokens"),
        SampleRequirement("hamming-distance", 0, MIN_TOKENS_RANDOMNESS,
                          "successive pairs; needs fixed-length tokens or a fixed-width decoding"),
        SampleRequirement("chi-square-per-position", 0, chi_tokens,
                          f"an expected count of {CHI2_MIN_EXPECTED} per distinct character at a position "
                          f"({CHI2_MIN_EXPECTED} x alphabet size tokens)"),
    )
