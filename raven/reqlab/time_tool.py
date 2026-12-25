"""Offline timestamp conversion and formatting bench for analysts.

Signals are review priorities, never verdicts: this bench emits no signals and
makes no security claim — it is a plain formatter. Like :mod:`raven.reqlab.encoders`
and :mod:`raven.reqlab.jwt_decode` it only transforms values the researcher
ALREADY captured against an authorized, in-scope target: a JWT ``exp``/``iat``
value, a cookie expiry, a log stamp. Nothing is sent, resolved, read from disk
or written.

The golden rule for this bench

* **Convert only, from supplied values.** It turns an epoch value (Unix seconds
  or milliseconds) or an ISO 8601 string into a canonical UTC rendering, and
  reports the signed gap between two supplied values. It NEVER reads the system
  clock, so it can never decide whether a token is expired or still in date —
  that judgement stays with the researcher. There is no code path that reads the
  current wall time: the only ``datetime`` entry points used are
  :func:`datetime.datetime.fromtimestamp` (with an explicit UTC ``tz``) and
  :func:`datetime.datetime.fromisoformat`, both of which operate purely on the
  value handed in.

What it does

* :func:`parse` accepts an epoch value as ``int``/``float``/``str`` or an ISO
  8601 string, detects whether a numeric value is seconds or milliseconds by its
  magnitude (a value at or above :data:`MILLIS_THRESHOLD`, roughly thirteen or
  more digits, is read as milliseconds), and returns a :class:`TimeValue`
  carrying the normalized epoch seconds, epoch milliseconds and a canonical UTC
  ISO 8601 string. Epoch → ISO → epoch is stable.
* :func:`delta` parses two supplied values and returns a :class:`TimeDelta` with
  the signed difference ``a - b`` in seconds and milliseconds plus a neutral
  human phrase such as ``"a is 3600s / 1h after b"``. The gap is arithmetic on
  the two inputs; the current time is never consulted.

Limits, by design

* Pure standard library (``datetime``, ``re``, ``dataclasses``, ``typing``). No
  sockets, no filesystem, no subprocess, no ``eval``/``exec``, no ``pickle``, no
  network, and no reading of the system clock.
* Input is bounded: a string value longer than :data:`MAX_INPUT` characters is
  rejected rather than processed.
* Bad input is rejected cleanly with :class:`TimeParseError` (a ``ValueError``
  subclass); an empty, unparseable, oversized or out-of-range value raises that
  error instead of crashing, and the message never echoes the supplied value.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Union

__all__ = [
    "MAX_INPUT",
    "MILLIS_THRESHOLD",
    "TimeParseError",
    "TimeValue",
    "TimeDelta",
    "parse",
    "delta",
]

Value = Union[int, float, str]
Number = Union[int, float]

MAX_INPUT = 128                          # characters accepted for one supplied string value
MILLIS_THRESHOLD = 1_000_000_000_000     # magnitude at/above this (~13+ digits) reads as milliseconds

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
_UTC = timezone.utc
_MICRO = timedelta(microseconds=1)

# A bare signed integer or fixed-point run; anything with date separators is ISO.
_NUMERIC_RE = re.compile(r"[+-]?[0-9]+(?:\.[0-9]+)?")

_RANGE_HINT = "timestamp is outside the supported range (UTC years 0001-9999)"
_ISO_HINT = (
    "expected epoch seconds, epoch milliseconds, or an ISO 8601 string "
    "such as 2024-01-31T12:00:00Z"
)


class TimeParseError(ValueError):
    """Raised for empty, unparseable, oversized or out-of-range supplied values.

    It is a plain :class:`ValueError` subclass, so callers may catch either. The
    message states the expected shape and never echoes the supplied value.
    """


# --------------------------------------------------------------------------- parsing

def _from_number(num: Number) -> datetime:
    """Convert a supplied epoch number to an aware UTC datetime.

    A magnitude at or above :data:`MILLIS_THRESHOLD` is treated as milliseconds;
    anything smaller as seconds. The supplied value alone decides this.
    """
    try:
        magnitude = abs(num)
    except TypeError:
        raise TimeParseError(_ISO_HINT) from None
    seconds: Number = num / 1000 if magnitude >= MILLIS_THRESHOLD else num
    try:
        return datetime.fromtimestamp(seconds, tz=_UTC)
    except (OverflowError, OSError, ValueError):
        raise TimeParseError(_RANGE_HINT) from None


def _from_iso(text: str) -> datetime:
    """Parse an ISO 8601 string to an aware UTC datetime (conversion only)."""
    try:
        moment = datetime.fromisoformat(text)
    except ValueError:
        raise TimeParseError(_ISO_HINT) from None
    if moment.tzinfo is None:
        # A zone-less stamp is read as UTC; no local zone and no clock are used.
        return moment.replace(tzinfo=_UTC)
    # astimezone with an explicit target zone is pure arithmetic on the value.
    return moment.astimezone(_UTC)


def _as_utc(value: Value) -> datetime:
    """Coerce a supplied epoch or ISO value to an aware UTC datetime, or raise."""
    if isinstance(value, bool):
        raise TimeParseError("a boolean is not a timestamp value")
    if isinstance(value, (int, float)):
        return _from_number(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise TimeParseError("empty value: " + _ISO_HINT)
        if len(text) > MAX_INPUT:
            raise TimeParseError(f"value is longer than {MAX_INPUT} characters")
        if _NUMERIC_RE.fullmatch(text):
            return _from_number(float(text))
        return _from_iso(text)
    raise TimeParseError("value must be an int, float or string timestamp")


def _micros(moment: datetime) -> int:
    """Whole microseconds since the Unix epoch for an aware datetime (pure arithmetic)."""
    return round((moment - _EPOCH) / _MICRO)


def _seconds_number(micros: int) -> Number:
    """Microseconds as a seconds count: an ``int`` when whole, else a ``float``."""
    if micros % 1_000_000 == 0:
        return micros // 1_000_000
    return micros / 1_000_000


def _millis_number(micros: int) -> Number:
    """Microseconds as a millisecond count: an ``int`` when whole, else a ``float``."""
    if micros % 1000 == 0:
        return micros // 1000
    return micros / 1000


def _iso(moment: datetime) -> str:
    """Canonical UTC ISO 8601 rendering (``+00:00`` shown as ``Z``)."""
    return moment.isoformat().replace("+00:00", "Z")


def _format_number(num: Number) -> str:
    """Compact decimal text: a whole value loses its trailing ``.0``."""
    if isinstance(num, int):
        return str(num)
    if num == int(num):
        return str(int(num))
    return f"{num:g}"


def _humanize(micros: int) -> str:
    """A non-negative micro count as a compact ``1d 2h 3m 4s`` phrase."""
    if micros <= 0:
        return "0s"
    whole, frac = divmod(micros, 1_000_000)
    days, rest = divmod(whole, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    parts = []
    if days:
        parts.append(f"{days}d")
    if hours:
        parts.append(f"{hours}h")
    if minutes:
        parts.append(f"{minutes}m")
    if secs or frac or not parts:
        if frac:
            parts.append(f"{secs + frac / 1_000_000:g}s")
        else:
            parts.append(f"{secs}s")
    return " ".join(parts)


# --------------------------------------------------------------------------- data shapes

@dataclass(frozen=True)
class TimeValue:
    """One supplied timestamp, normalized to epoch seconds, epoch millis and UTC ISO."""

    epoch_seconds: Number
    epoch_millis: Number
    iso: str

    def to_dict(self) -> dict:
        """JSON-ready view: ``epoch_seconds``, ``epoch_millis`` and ``iso``."""
        return {
            "epoch_seconds": self.epoch_seconds,
            "epoch_millis": self.epoch_millis,
            "iso": self.iso,
        }


@dataclass(frozen=True)
class TimeDelta:
    """The signed gap ``a - b`` between two supplied timestamps (no clock involved)."""

    seconds: Number                   # signed: positive when a is later than b
    milliseconds: Number              # signed, same convention
    human: str                        # neutral phrase, e.g. "a is 3600s / 1h after b"
    a: str                            # canonical UTC ISO of the first value
    b: str                            # canonical UTC ISO of the second value

    def to_dict(self) -> dict:
        """JSON-ready view: ``seconds``, ``milliseconds``, ``human``, ``a`` and ``b``."""
        return {
            "seconds": self.seconds,
            "milliseconds": self.milliseconds,
            "human": self.human,
            "a": self.a,
            "b": self.b,
        }


# --------------------------------------------------------------------------- public API

def _value_and_micros(value: Value) -> tuple[TimeValue, int]:
    moment = _as_utc(value)
    micros = _micros(moment)
    return TimeValue(_seconds_number(micros), _millis_number(micros), _iso(moment)), micros


def parse(value: Value) -> TimeValue:
    """Normalize a supplied epoch or ISO 8601 value to a :class:`TimeValue`.

    ``value`` may be Unix seconds or milliseconds as an ``int``, ``float`` or
    digit string, or an ISO 8601 string. A numeric value is read as milliseconds
    when its magnitude is at or above :data:`MILLIS_THRESHOLD`, else as seconds; a
    zone-less ISO string is taken as UTC. Raises :class:`TimeParseError` on empty,
    unparseable, oversized or out-of-range input; never reads the system clock.
    """
    return _value_and_micros(value)[0]


def delta(a: Value, b: Value) -> TimeDelta:
    """Signed gap ``a - b`` between two supplied timestamps as a :class:`TimeDelta`.

    Both values are parsed with :func:`parse`; the difference is arithmetic on the
    two inputs only and the current time is never consulted. The ``human`` phrase
    reads ``"a is <n>s / <d h m s> after b"`` (or ``before``, or that the two are
    the same instant). Raises :class:`TimeParseError` if either value is invalid.
    """
    va, micros_a = _value_and_micros(a)
    vb, micros_b = _value_and_micros(b)
    diff = micros_a - micros_b
    seconds = _seconds_number(diff) if diff >= 0 else -_seconds_number(-diff)
    millis = _millis_number(diff) if diff >= 0 else -_millis_number(-diff)
    span = _humanize(abs(diff))
    magnitude = _format_number(_seconds_number(abs(diff)))
    if diff > 0:
        human = f"a is {magnitude}s / {span} after b"
    elif diff < 0:
        human = f"a is {magnitude}s / {span} before b"
    else:
        human = "a and b are the same instant"
    return TimeDelta(seconds=seconds, milliseconds=millis, human=human, a=va.iso, b=vb.iso)
