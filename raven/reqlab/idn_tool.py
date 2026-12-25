"""Offline IDN / homograph inspector to help an analyst review a suspect host name.

Signals are review priorities, never verdicts: this bench emits no verdict and
makes no security claim — it is a plain decoder/classifier. Like
:mod:`raven.reqlab.encoders` and :mod:`raven.reqlab.ip_tool` it only reads a
value the researcher ALREADY captured against an authorized, in-scope target: a
host name that appeared in a URL, a header, a link, or a parameter during a
phishing / typosquat / homograph review. Nothing is sent, resolved, read from
disk, written, or crafted.

The golden rule for this bench

* **Inspect only, from a supplied value.** :func:`inspect` splits one supplied
  host name into its dot-separated labels and reports neutral, structural facts
  per label: the Punycode (``xn--``) ACE form decoded to its Unicode form, the
  Unicode form encoded back to its ASCII/Punycode form, whether the label holds
  any non-ASCII character, and which Unicode scripts its letters belong to. It
  decides nothing.
* **Resolve nothing.** The bench never performs a DNS lookup or name
  resolution, never opens a socket, and reads no system state. Decoding uses the
  standard-library ``idna``/``punycode`` codec on the literal characters of the
  supplied value alone.
* **Mixed-script / confusable review note, never a verdict.** Where a single
  label mixes more than one Unicode script (the classic Latin + Cyrillic
  homograph trick), the bench attaches a short note that the label "mixes
  scripts; possible homograph — review". It is phrased as something for a human
  to check, never as a claim that the host is spoofed, blocked, or dangerous.

Limits, by design

* Pure standard library (``unicodedata``, ``re``, ``codecs``, ``dataclasses``,
  ``typing``) plus :func:`raven.analyzers.base.clip`. No sockets, no filesystem,
  no subprocess, no ``eval``/``exec``, no ``pickle``, no XML, no network, and no
  DNS or name resolution of any kind.
* Input is bounded: a value longer than :data:`MAX_INPUT` characters is not
  parsed, and a host with more than :data:`MAX_LABELS` labels is truncated with
  a note. A label the codec cannot decode is reported with a note, never raised.
* Bad input never crashes. An empty, oversized, malformed, binary or non-string
  value yields ``is_valid=False`` and a neutral note — no exception is raised.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from typing import Optional, Tuple

from raven.analyzers.base import clip

__all__ = [
    "MAX_INPUT",
    "MAX_LABELS",
    "IdnLabel",
    "IdnInfo",
    "inspect",
]

MAX_INPUT = 255                 # characters accepted for one supplied host name
MAX_LABELS = 127                # dot-separated labels inspected before truncation

# A neutral review note, not a verdict: attached where a label mixes scripts, the
# classic homograph trick a human should weigh when reviewing phishing/typosquat.
_MIXED_NOTE = "label mixes scripts; possible homograph — review"
_DECODE_NOTE = "could not decode xn-- label to Unicode; review the label"

_WS_RE = re.compile(r"\s+")

# A small code-point table for the scripts most used in homograph lookalikes.
# It is only a classification aid for the review note; where a letter falls
# outside the table the leading word of its Unicode name is used instead.
_SCRIPT_RANGES: Tuple[Tuple[int, int, str], ...] = (
    (0x0041, 0x005A, "Latin"),
    (0x0061, 0x007A, "Latin"),
    (0x00C0, 0x02AF, "Latin"),          # Latin-1 supplement + Extended-A/B + IPA
    (0x1E00, 0x1EFF, "Latin"),          # Latin Extended Additional
    (0x0370, 0x03FF, "Greek"),
    (0x1F00, 0x1FFF, "Greek"),          # Greek Extended
    (0x0400, 0x04FF, "Cyrillic"),
    (0x0500, 0x052F, "Cyrillic"),       # Cyrillic Supplement
    (0x2DE0, 0x2DFF, "Cyrillic"),
    (0xA640, 0xA69F, "Cyrillic"),
    (0x0530, 0x058F, "Armenian"),
    (0x0590, 0x05FF, "Hebrew"),
    (0x0600, 0x06FF, "Arabic"),
    (0x0750, 0x077F, "Arabic"),
    (0x3040, 0x309F, "Hiragana"),
    (0x30A0, 0x30FF, "Katakana"),
    (0x1100, 0x11FF, "Hangul"),
    (0xAC00, 0xD7AF, "Hangul"),
    (0x3400, 0x4DBF, "Han"),
    (0x4E00, 0x9FFF, "Han"),
)


@dataclass(frozen=True)
class IdnLabel:
    """Neutral, structural facts about one dot-separated label of a host name.

    Every field is a decoded fact. ``note`` is a review note, not a verdict, and
    is ``None`` where the label needs no reviewer attention.
    """

    original: str                      # the label exactly as supplied
    unicode_form: str                  # ACE decoded to Unicode, else the label itself
    ascii_form: str                    # Unicode encoded to xn-- ACE, else the label itself
    is_ace: bool                       # starts with an ASCII "xn--" prefix
    non_ascii: bool                    # the Unicode form holds a non-ASCII character
    scripts: Tuple[str, ...]           # sorted Unicode scripts of the label's letters
    mixed_script: bool                 # the label's letters span more than one script
    note: Optional[str]                # one neutral review line, or None

    def to_dict(self) -> dict:
        """JSON-ready view of this label's facts."""
        return {
            "original": self.original,
            "unicode_form": self.unicode_form,
            "ascii_form": self.ascii_form,
            "is_ace": self.is_ace,
            "non_ascii": self.non_ascii,
            "scripts": list(self.scripts),
            "mixed_script": self.mixed_script,
            "note": self.note,
        }


@dataclass(frozen=True)
class IdnInfo:
    """Neutral, structural facts about one supplied host name.

    ``is_valid`` is the only claim made; every other field is a decoded fact.
    ``ascii_only`` is True when the host has no Punycode and no non-ASCII label.
    ``notes`` collects the per-label review notes; nothing here is a verdict.
    """

    is_valid: bool
    host: str                          # the normalized host that was parsed, "" when invalid
    ascii_only: bool                   # whole host has no ACE label and no non-ASCII character
    has_non_ascii: bool                # at least one label is non-ASCII once decoded
    has_mixed_script: bool             # at least one label mixes Unicode scripts
    unicode_form: str                  # every label as its Unicode form, dot-joined
    ascii_form: str                    # every label as its ASCII/Punycode form, dot-joined
    labels: Tuple[IdnLabel, ...]       # per-label facts, in order
    note: str                          # one neutral human line
    notes: Tuple[str, ...]             # neutral per-label review notes, de-duplicated in order

    def to_dict(self) -> dict:
        """JSON-ready view of every reported fact."""
        return {
            "is_valid": self.is_valid,
            "host": self.host,
            "ascii_only": self.ascii_only,
            "has_non_ascii": self.has_non_ascii,
            "has_mixed_script": self.has_mixed_script,
            "unicode_form": self.unicode_form,
            "ascii_form": self.ascii_form,
            "labels": [label.to_dict() for label in self.labels],
            "note": self.note,
            "notes": list(self.notes),
        }


def _invalid(note: str) -> IdnInfo:
    """A clean, crash-free result for anything that is not a usable host name."""
    return IdnInfo(
        is_valid=False,
        host="",
        ascii_only=False,
        has_non_ascii=False,
        has_mixed_script=False,
        unicode_form="",
        ascii_form="",
        labels=(),
        note=note,
        notes=(),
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


def _has_non_ascii(text: str) -> bool:
    """True when ``text`` holds any character above U+007F."""
    return not text.isascii()


def _script_of(char: str) -> Optional[str]:
    """Name the Unicode script of one letter, or ``None`` for a non-letter.

    Digits, hyphens, combining marks and punctuation are not letters and do not
    define a script for the mixed-script check, so they are ignored.
    """
    if not char.isalpha():
        return None
    codepoint = ord(char)
    if codepoint < 0x80:
        return "Latin"
    for start, end, name in _SCRIPT_RANGES:
        if start <= codepoint <= end:
            return name
    try:
        return unicodedata.name(char).split(" ", 1)[0].title()
    except ValueError:
        return "Unknown"


def _scripts_in(text: str) -> Tuple[str, ...]:
    """The sorted set of Unicode scripts the letters of ``text`` belong to."""
    found = set()
    for char in text:
        script = _script_of(char)
        if script is not None:
            found.add(script)
    return tuple(sorted(found))


def _ace_to_unicode(label: str) -> Optional[str]:
    """Decode one ``xn--`` ACE label to its Unicode form, or ``None`` on failure."""
    try:
        return bytes(label, "ascii").decode("idna")
    except Exception:
        # A malformed ACE label (empty, bad extended code point, over-long) is
        # reported with a note rather than raised.
        return None


def _to_ace(unicode_label: str) -> Optional[str]:
    """Encode one Unicode label to its ASCII/Punycode form, or ``None`` on failure."""
    try:
        return unicode_label.encode("idna").decode("ascii")
    except Exception:
        return None


def _inspect_label(label: str) -> IdnLabel:
    """Decode and classify one dot-separated label; never raises."""
    is_ace = len(label) >= 4 and label[:4].lower() == "xn--" and label.isascii()

    decode_failed = False
    if is_ace:
        decoded = _ace_to_unicode(label)
        if decoded is None:
            unicode_form = label
            decode_failed = True
        else:
            unicode_form = decoded
    else:
        unicode_form = label

    if _has_non_ascii(unicode_form):
        ace = _to_ace(unicode_form)
        ascii_form = ace if ace is not None else label
    else:
        ascii_form = label

    non_ascii = _has_non_ascii(unicode_form)
    scripts = _scripts_in(unicode_form)
    mixed = len(scripts) > 1

    if mixed:
        note: Optional[str] = _MIXED_NOTE
    elif decode_failed:
        note = _DECODE_NOTE
    else:
        note = None

    return IdnLabel(
        original=label,
        unicode_form=unicode_form,
        ascii_form=ascii_form,
        is_ace=is_ace,
        non_ascii=non_ascii,
        scripts=scripts,
        mixed_script=mixed,
        note=note,
    )


def _dedupe(items) -> Tuple[str, ...]:
    """Keep the items in order, dropping later duplicates."""
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return tuple(out)


def inspect(value: object) -> IdnInfo:
    """Inspect a supplied host name and return an :class:`IdnInfo`.

    The value is split into dot-separated labels. Each ``xn--`` label is decoded
    to its Unicode form, each Unicode label is encoded back to its ASCII/Punycode
    form, and the Unicode scripts of each label's letters are read. A label that
    mixes scripts (the classic Latin + Cyrillic homograph trick) carries a
    neutral review note. The bench resolves nothing and reads no system state.
    Any empty, oversized, malformed or binary input yields ``is_valid=False``
    with a clean note rather than raising.
    """
    text = _as_text(value)
    if text is None:
        return _invalid("value is not a string host name")
    if len(text) > MAX_INPUT:
        return _invalid(f"value is longer than {MAX_INPUT} characters: {clip(text, 48)}")

    # Trim surrounding whitespace and a single trailing FQDN dot before splitting.
    host = _WS_RE.sub("", text).strip(".")
    if not host:
        return _invalid("empty value: expected a host name")

    raw_labels = host.split(".")
    truncated = False
    if len(raw_labels) > MAX_LABELS:
        raw_labels = raw_labels[:MAX_LABELS]
        truncated = True

    if not any(part for part in raw_labels):
        return _invalid("host name has no non-empty labels")

    labels = tuple(_inspect_label(part) for part in raw_labels)

    has_non_ascii = any(label.non_ascii for label in labels)
    has_ace = any(label.is_ace for label in labels)
    has_mixed = any(label.mixed_script for label in labels)
    ascii_only = not has_non_ascii and not has_ace

    unicode_form = ".".join(label.unicode_form for label in labels)
    ascii_form = ".".join(label.ascii_form for label in labels)

    collected = [label.note for label in labels if label.note]
    if truncated:
        collected.append(
            f"host has more than {MAX_LABELS} labels; only the first {MAX_LABELS} were inspected"
        )
    notes = _dedupe(collected)

    count = len(labels)
    if ascii_only:
        shape = "all-ASCII"
    elif has_mixed:
        shape = "contains a mixed-script label; review for homograph / typosquat"
    elif has_non_ascii or has_ace:
        shape = "contains non-ASCII / internationalized labels; review"
    else:
        shape = "all-ASCII"
    note = f"{count} label(s); {shape}"

    return IdnInfo(
        is_valid=True,
        host=host,
        ascii_only=ascii_only,
        has_non_ascii=has_non_ascii,
        has_mixed_script=has_mixed,
        unicode_form=unicode_form,
        ascii_form=ascii_form,
        labels=labels,
        note=note,
        notes=notes,
    )
