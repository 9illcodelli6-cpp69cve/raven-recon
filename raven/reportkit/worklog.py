"""Engagement work log: every step of a hunt written down as plain, chained data.

Purpose
    Keep a researcher's own running notes for one engagement: what was looked
    at, what was observed, what was decided and what is next. A
    :class:`WorkLog` holds :class:`Entry` records; :func:`add_entry` appends
    one, :func:`render_day` / :func:`render_markdown` / :func:`split_by_day`
    turn the log into Markdown, :func:`summarize` and :func:`handoff` answer
    "where did the time go" and "where did I stop", and :func:`merge` joins two
    copies written on two machines.

    The module stores nothing. Callers pass a log in (objects, dicts or the
    JSON text of :func:`to_json`) and get a new log, a result object or text
    back. Saving a file stays with the caller; nothing here opens a socket,
    writes a file, reads the clock or submits anything. ``report-submitted`` is
    only a fact the researcher records.

Append-only
    Existing entries are never edited. A correction is a new ``note`` entry
    whose ``refs`` name the corrected entry (``#12``), written by
    :func:`amend`.

Integrity chain
    Every entry carries ``prev_digest`` and ``digest``: SHA-256 over a
    canonical JSON of the entry fields and the digest of the entry before it.
    :func:`verify` recomputes the chain and reports the first broken link,
    duplicate or non-increasing sequence numbers and, as notes, times that go
    backwards.

Limits (read before relying on a result)
    * The chain shows that a log is internally consistent. It is not a
      signature: whoever can rewrite the whole file can recompute every digest,
      and removing entries from the end leaves a shorter valid chain. Keep
      :func:`head_digest` somewhere else (a commit, a message to yourself) when
      the log has to stand as evidence. The log header (program, platform,
      engagement id, timezone label) is not covered by the chain.
    * Times come from the caller: ``when`` (ISO 8601 with an offset or ``Z``)
      or an injected ``now``. A time without an offset is rejected. Fractions
      of a second are dropped, ``Z`` is stored as ``+00:00``, offsets outside
      ``-12:00`` .. ``+14:00`` and years outside 1970-2999 are rejected. The
      calendar date of an entry is the local date written in its own ISO text;
      no time zone database is used and the timezone label is plain text.
    * Durations are only what the researcher stated. ``infer_gaps=True`` adds
      an estimate (gap to the next entry, at most 30 minutes) that is always
      reported separately and labelled estimated.
    * Open items follow references only: a ``done`` closes a ``todo`` or a
      ``blocked`` entry, a result closes a ``hypothesis`` and a drafted or
      submitted report closes a ``result-candidate`` when its ``refs`` name
      that entry. An unreferenced follow-up does not close anything.
    * Text is cleaned on the way in (control and bidi-override characters
      removed, length capped and clipped with an ellipsis) and
      credential-shaped content is masked with
      :func:`raven.analyzers.base.redact`. The detector is a short pattern
      list (private key blocks, Cookie lines, URL userinfo, JWT-shaped
      strings, a few well-known key prefixes, values after names such as
      token/secret/key/password/cookie). It errs on the side of hiding and can
      mask an ordinary word; it does not recognise a secret with no
      recognisable shape or name next to it. Do not paste secrets into notes.
    * Loading (:func:`from_json`) cleans and masks again, so a hand-edited file
      holding a raw credential is masked on load and that entry then fails
      :func:`verify`. :func:`add_entry` trusts the last entry of the log it is
      given; run :func:`verify` on a log from an unknown source first.
    * :func:`merge` refuses a log whose chain does not verify. It re-sequences
      by time, rewrites ``#N`` references to the new numbers and rebuilds the
      chain, so digests after a merge differ from both inputs.
    * Rendering stops at :data:`MAX_RENDER_CHARS`; the result is then flagged
      ``truncated`` and the text says how many entries are shown. Lists inside
      result objects are capped at 200 rows with the same flag.
    * Markdown escaping stops untrusted text from opening links, HTML, tables
      or code. ``://`` and ``www.`` are escaped as well, which stops
      auto-linking in common renderers but is not guaranteed for every one.
    * Signals from :func:`to_signals` are counts of what the log records. They
      say nothing about a target.
"""
from __future__ import annotations

import calendar
import datetime as _dt
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from raven.analyzers.base import Signal, bound, clip, redact, sort_signals

__all__ = [
    "KINDS",
    "FORMAT_NAME",
    "FORMAT_VERSION",
    "GENESIS_DIGEST",
    "MAX_ENTRIES",
    "MAX_TITLE_CHARS",
    "MAX_BODY_CHARS",
    "MAX_TAGS",
    "MAX_REFS",
    "MAX_JSON_CHARS",
    "MAX_RENDER_CHARS",
    "MAX_GAP_MINUTES",
    "Entry",
    "WorkLog",
    "VerifyResult",
    "RenderedLog",
    "Summary",
    "MergeResult",
    "SearchResult",
    "mask_text",
    "add_entry",
    "amend",
    "verify",
    "head_digest",
    "render_day",
    "render_markdown",
    "split_by_day",
    "summarize",
    "handoff",
    "to_json",
    "from_json",
    "merge",
    "search",
    "to_signals",
]

KINDS = (
    "note",
    "recon",
    "observation",
    "hypothesis",
    "test",
    "result-negative",
    "result-candidate",
    "decision",
    "blocked",
    "todo",
    "done",
    "report-drafted",
    "report-submitted",
    "scope-question",
    "break",
)

FORMAT_NAME = "raven-worklog"
FORMAT_VERSION = 1
GENESIS_DIGEST = "0" * 64

MAX_ENTRIES = 50_000
MAX_TITLE_CHARS = 200
MAX_BODY_CHARS = 8_000
MAX_LABEL_CHARS = 200
MAX_TAGS = 20
MAX_TAG_CHARS = 40
MAX_REFS = 20
MAX_REF_CHARS = 300
MAX_SEQ = 1_000_000_000
MAX_DURATION_MINUTES = 1_440
MAX_JSON_CHARS = 20_000_000
MAX_RENDER_CHARS = 20_000_000
MAX_GAP_MINUTES = 30
MAX_ROWS = 200
MAX_QUERY_CHARS = 200

_RESULT_KINDS = ("result-negative", "result-candidate")
_REPORT_KINDS = ("report-drafted", "report-submitted")
_WEEKDAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_SEQ_REF_RE = re.compile(r"\A#([0-9]{1,10})\Z")
_TAG_RE = re.compile(r"\A[a-z0-9][a-z0-9._:/-]{0,%d}\Z" % (MAX_TAG_CHARS - 1))
_DATE_RE = re.compile(r"\A([0-9]{4})-([0-9]{2})-([0-9]{2})\Z")
_WHEN_RE = re.compile(
    r"\A([0-9]{4})-([0-9]{2})-([0-9]{2})[Tt ]([0-9]{2}):([0-9]{2})"
    r"(?::([0-9]{2})(?:[.,][0-9]{1,9})?)?"
    r"(Z|z|[+-][0-9]{2}(?::?[0-9]{2})?)\Z"
)

_CHAIN_LIMITS = (
    "The chain shows internal consistency only; a file rewritten as a whole can carry a new valid chain.",
    "Entries removed from the end of a log are not detectable without a head digest kept elsewhere.",
    "The log header (program, platform, engagement id, timezone label) is not covered by the chain.",
)
_RENDER_NOTES = (
    "Dates and times are the local values written in each entry; no time zone database is used.",
    "Durations are the values the researcher stated, not measured time.",
)
_SUMMARY_NOTES = (
    "Stated minutes are the durations written in the entries; nothing is measured.",
    "An item counts as closed only when a later entry of the closing kind names it in refs.",
    "Counts describe the log, not the target.",
)


# --------------------------------------------------------------------------- text cleaning

# C0/C1 controls (newline is kept), soft hyphen, zero-width space, word joiner,
# bidi embedding/override/isolate controls, BOM, interlinear marks, surrogates.
_STRIP_RE = re.compile(
    r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u00ad\u200b\u2060\u202a-\u202e\u2066-\u2069\ufeff\ufff9-\ufffb\ud800-\udfff]"
)
_ELLIPSIS = "\u2026"


def _bounded(value: str, limit: int) -> str:
    """Cut oversized input before any regex runs, without leaving half a token at the cut."""
    cap = limit * 4
    if len(value) <= cap:
        return value
    text = bound(value, cap)
    cut = max(text.rfind(" "), text.rfind("\n"))
    if cut > 0 and cut >= cap - 4_200:
        text = text[:cut]
    return text


def _clean_line(value: Any, limit: int, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text")
    text = _bounded(value, limit)
    if text.isascii() and text.isprintable():
        return " ".join(text.split())
    for char in ("\r", "\n", "\t", "\u2028", "\u2029"):
        text = text.replace(char, " ")
    return " ".join(_STRIP_RE.sub("", text).split())


def _clean_block(value: Any, limit: int, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{name} must be text")
    text = _bounded(value, limit)
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ")
    text = text.replace("\u2028", "\n").replace("\u2029", "\n")
    text = _STRIP_RE.sub("", text)
    return "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")


def _clip_text(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + _ELLIPSIS


# --------------------------------------------------------------------------- credential masking

_VALUE = r"[A-Za-z0-9+/_.~%=-]"
_TRIGGER_RE = re.compile(
    r"(?i)token|secret|passw|pwd|key|cookie|session|sid|auth|credential|signature|bearer|basic"
    r"|://|eyJ|-----BEGIN|gh[pousr]_|xox|AKIA|sk_|AIza"
)
_PEM_BEGIN_RE = re.compile("-----BEGIN " + r"[A-Z0-9 ]{0,40}" + "PRIVATE " + "KEY-----")
_COOKIE_LINE_RE = re.compile(r"(?i)\b((?:set-)?cookie\s{0,3}:[ \t]{0,3})([^\r\n=]{0,256}=[^\r\n]*)")
_USERINFO_RE = re.compile(r"(://)([^\s/@?#]{1,2048})@")
# The lookbehinds keep every run of token characters to one match attempt.
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*){0,3}"
)
_PREFIXED_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:"
    + "gh" + r"[pousr]_[A-Za-z0-9]{20,}"
    + "|" + "xo" + r"x[abprs]-[A-Za-z0-9-]{10,}"
    + "|" + "AK" + r"IA[0-9A-Z]{16}"
    + "|" + "sk" + r"_(?:live|test)_[A-Za-z0-9]{16,}"
    + "|" + "AI" + r"za[0-9A-Za-z_-]{30,}"
    + ")"
)
_PASSWORD_RE = re.compile(
    r"(?i)((?:passw(?:or)?d|pwd)[A-Za-z0-9_.-]{0,12}[\"']?\s{0,3}[:=]\s{0,3}[\"']?)((?![\"'\u2026])\S{4,})"
)
# The value run is a single character class at the end of the pattern and the
# input is bounded before this runs, so the open-ended quantifier stays linear.
_NAMED_RE = re.compile(
    r"(?i)("
    r"(?:token|secret|passw(?:or)?d|cookie|credential|signature|api[_-]?key|access[_-]?key|session[_-]?id)"
    r"[A-Za-z0-9_.-]{0,12}"
    r"|(?<![A-Za-z])(?:key|sid|pwd|auth|authorization|session|bearer|basic)(?![A-Za-z])[0-9_.-]{0,4}"
    r")"
    r"([\"']?\s{0,3}[:=]\s{0,3}[\"']?|\s{1,3})"
    r"((?:(?:bearer|basic|digest|negotiate|token)\s{1,3})?)"
    r"(" + _VALUE + r"{8,})"
)


def _wordlike(value: str) -> bool:
    core = value.rstrip(".,;:)!?\"'")
    return bool(core) and len(core) < 16 and core.isalpha() and not any(c.isupper() for c in core[1:])


def _secretish(value: str, strong: bool) -> bool:
    has_digit = any(c.isdigit() for c in value)
    has_alpha = any(c.isalpha() for c in value)
    if not strong:
        return len(value) >= 20 and has_digit and has_alpha and "/" not in value
    inner_upper = any(c.isupper() for c in value[1:]) and any(c.islower() for c in value)
    return len(value) >= 16 or (has_digit and has_alpha) or inner_upper


def _mask_pem(text: str) -> str:
    out: list[str] = []
    pos = 0
    while True:
        match = _PEM_BEGIN_RE.search(text, pos)
        if match is None:
            break
        stop = len(text)
        end = text.find("-----END", match.end())
        if end >= 0:
            close = text.find("-----", end + 8)
            if close >= 0:
                stop = close + 5
        out.append(text[pos:match.start()])
        out.append("[private key block " + redact(text[match.start():stop], keep=0) + "]")
        pos = stop
    out.append(text[pos:])
    return "".join(out)


def _named_sub(match: "re.Match[str]") -> str:
    name, sep, scheme, value = match.group(1), match.group(2), match.group(3), match.group(4)
    strong = ":" in sep or "=" in sep or bool(scheme) or name.lower().startswith(("bearer", "basic"))
    if not _secretish(value, strong):
        return match.group(0)
    return name + sep + scheme + redact(value)


def _password_sub(match: "re.Match[str]") -> str:
    if _wordlike(match.group(2)):
        return match.group(0)
    return match.group(1) + redact(match.group(2), keep=0)


def _mask(text: str) -> str:
    """Mask credential-shaped parts of already bounded text."""
    if not text or _TRIGGER_RE.search(text) is None:
        return text
    if "-----BEGIN" in text:
        text = _mask_pem(text)
    text = _COOKIE_LINE_RE.sub(lambda m: m.group(1) + redact(m.group(2), keep=0), text)
    text = _USERINFO_RE.sub(lambda m: m.group(1) + redact(m.group(2), keep=0) + "@", text)
    text = _JWT_RE.sub(lambda m: redact(m.group(0)), text)
    text = _PREFIXED_RE.sub(lambda m: redact(m.group(0)), text)
    text = _PASSWORD_RE.sub(_password_sub, text)
    return _NAMED_RE.sub(_named_sub, text)


def mask_text(text: Any) -> tuple[str, bool]:
    """Return ``(text with credential-shaped parts masked, whether anything was masked)``.

    The input is cut to four times the body cap before any pattern runs.
    """
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    source = _bounded(text, MAX_BODY_CHARS)
    masked = _mask(source)
    return masked, masked != source


def _screen(text: str, limit: int) -> tuple[str, bool]:
    masked = _mask(text)
    return _clip_text(masked, limit), masked != text


# --------------------------------------------------------------------------- time

def _parse_when(value: Any, name: str = "when") -> tuple[str, int]:
    """Return the canonical ISO text and the UTC epoch second of a caller-supplied time."""
    if isinstance(value, _dt.datetime):
        if value.utcoffset() is None:
            raise ValueError(f"{name} needs a UTC offset")
        value = value.isoformat(timespec="seconds")
    if not isinstance(value, str):
        raise ValueError(f"{name} must be ISO 8601 text with an offset")
    text = value.strip() if len(value) <= 64 else ""
    match = _WHEN_RE.match(text) if text.isascii() else None
    if match is None:
        raise ValueError(f"{name} must be ISO 8601 with an offset or Z, e.g. 2026-01-31T14:05:00+02:00")
    year, month, day, hour, minute = (int(match.group(i)) for i in range(1, 6))
    second = int(match.group(6) or 0)
    zone = match.group(7)
    if not 1970 <= year <= 2999:
        raise ValueError(f"{name} year must be between 1970 and 2999")
    try:
        _dt.date(year, month, day)
    except ValueError:
        raise ValueError(f"{name} is not a real calendar date") from None
    if hour > 23 or minute > 59 or second > 59:
        raise ValueError(f"{name} has an hour, minute or second out of range")
    if zone in ("Z", "z"):
        offset = 0
    else:
        digits = zone[1:].replace(":", "")
        off_hour, off_minute = int(digits[:2]), int(digits[2:] or 0)
        if off_minute > 59:
            raise ValueError(f"{name} has an offset out of range")
        offset = off_hour * 60 + off_minute
        if zone[0] == "-":
            offset = -offset
        if not -720 <= offset <= 840:
            raise ValueError(f"{name} has an offset out of range")
    sign = "-" if offset < 0 else "+"
    canonical = "%04d-%02d-%02dT%02d:%02d:%02d%s%02d:%02d" % (
        year, month, day, hour, minute, second, sign, abs(offset) // 60, abs(offset) % 60,
    )
    instant = calendar.timegm((year, month, day, hour, minute, second)) - offset * 60
    return canonical, instant


def _parse_date(value: Any) -> str:
    if isinstance(value, _dt.datetime):
        raise ValueError("date must be a calendar date (YYYY-MM-DD), not a time")
    if isinstance(value, _dt.date):
        value = value.isoformat()
    if not isinstance(value, str) or len(value) > 16:
        raise ValueError("date must be YYYY-MM-DD")
    match = _DATE_RE.match(value.strip())
    if match is None:
        raise ValueError("date must be YYYY-MM-DD")
    try:
        _dt.date(int(match.group(1)), int(match.group(2)), int(match.group(3)))
    except ValueError:
        raise ValueError("date is not a real calendar date") from None
    return match.group(0)


def _weekday(date: str) -> str:
    return _WEEKDAYS[_dt.date(int(date[:4]), int(date[5:7]), int(date[8:10])).weekday()]


def _fmt_minutes(minutes: int) -> str:
    if minutes < 60:
        return f"{minutes} min"
    return "%d h %02d min" % (minutes // 60, minutes % 60)


# --------------------------------------------------------------------------- data model

def _int_in(value: Any, low: int, high: int, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be a whole number")
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return value


def _clean_tags(value: Any) -> tuple[str, ...]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValueError("tags must be a list of short labels")
    if len(value) > MAX_TAGS:
        raise ValueError(f"at most {MAX_TAGS} tags per entry")
    tags: list[str] = []
    for item in value:
        if not isinstance(item, str) or len(item) > MAX_TAG_CHARS * 4:
            raise ValueError("a tag must be short text")
        tag = item.strip().lower()
        if _TAG_RE.match(tag) is None:
            raise ValueError(
                f"a tag is 1-{MAX_TAG_CHARS} characters of a-z, 0-9 and . _ : / - and starts with a letter or digit"
            )
        if _mask(tag) != tag:
            raise ValueError("a tag looks like a credential; tags are labels only")
        if tag not in tags:
            tags.append(tag)
    return tuple(tags)


def _clean_refs(value: Any) -> tuple[tuple[str, ...], bool]:
    if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
        raise ValueError("refs must be a list")
    if len(value) > MAX_REFS:
        raise ValueError(f"at most {MAX_REFS} refs per entry")
    refs: list[str] = []
    changed = False
    for item in value:
        if isinstance(item, int) and not isinstance(item, bool):
            ref = "#%d" % _int_in(item, 1, MAX_SEQ, "a sequence reference")
        elif isinstance(item, str):
            ref = _clean_line(item, MAX_REF_CHARS, "a ref")
            match = _SEQ_REF_RE.match(ref)
            if match is not None:
                ref = "#%d" % _int_in(int(match.group(1)), 1, MAX_SEQ, "a sequence reference")
            else:
                ref, was_masked = _screen(ref, MAX_REF_CHARS)
                changed = changed or was_masked
        else:
            raise ValueError("a ref is a sequence number or short text")
        if not ref:
            raise ValueError("a ref must not be empty")
        if ref not in refs:
            refs.append(ref)
    return tuple(refs), changed


def _seq_of(ref: str) -> int | None:
    match = _SEQ_REF_RE.match(ref)
    return int(match.group(1)) if match is not None else None


def _strict_keys(data: Mapping, allowed: tuple[str, ...], required: tuple[str, ...], what: str) -> None:
    for key in data:
        if not isinstance(key, str) or key not in allowed:
            raise ValueError(f"unknown field in {what}: {clip(key, 40)}")
    for key in required:
        if key not in data:
            raise ValueError(f"{what} is missing the field {key}")


_ENTRY_KEYS = (
    "seq", "when", "kind", "title", "body", "target", "tags", "refs",
    "duration_minutes", "masked", "prev_digest", "digest",
)
_LOG_KEYS = ("format", "version", "program", "platform", "engagement_id", "timezone", "entries")


@dataclass(frozen=True)
class Entry:
    """One step of the hunt. Fields are cleaned, capped and masked on construction."""

    seq: int
    when: str                              # canonical ISO 8601, e.g. 2026-01-31T14:05:00+02:00
    kind: str
    title: str
    body: str = ""
    target: str = ""                       # free label: a host, an asset name, a feature
    tags: tuple = ()
    refs: tuple = ()                       # "#12" names entry 12; anything else is free text
    duration_minutes: int | None = None    # stated by the researcher, never measured
    masked: bool = False                   # credential-shaped text was masked
    prev_digest: str = ""
    digest: str = ""
    instant: int = field(default=0, init=False, compare=False, repr=False)  # UTC epoch second

    def __post_init__(self):
        seq = _int_in(self.seq, 1, MAX_SEQ, "seq")
        when, instant = _parse_when(self.when, "when")
        if not isinstance(self.kind, str) or self.kind not in KINDS:
            raise ValueError("kind must be one of: " + ", ".join(KINDS))
        title, m_title = _screen(_clean_line(self.title, MAX_TITLE_CHARS, "title"), MAX_TITLE_CHARS)
        if not title:
            raise ValueError("title is required")
        body, m_body = _screen(_clean_block(self.body, MAX_BODY_CHARS, "body"), MAX_BODY_CHARS)
        target, m_target = _screen(_clean_line(self.target, MAX_LABEL_CHARS, "target"), MAX_LABEL_CHARS)
        tags = _clean_tags(self.tags)
        refs, m_refs = _clean_refs(self.refs)
        duration = self.duration_minutes
        if duration is not None:
            duration = _int_in(duration, 0, MAX_DURATION_MINUTES, "duration_minutes")
        if not isinstance(self.masked, bool):
            raise ValueError("masked must be true or false")
        for name in ("prev_digest", "digest"):
            value = getattr(self, name)
            if not isinstance(value, str) or (value and _HEX64_RE.match(value) is None):
                raise ValueError(f"{name} must be 64 lowercase hex characters")
        setter = object.__setattr__
        setter(self, "seq", seq)
        setter(self, "when", when)
        setter(self, "instant", instant)
        setter(self, "title", title)
        setter(self, "body", body)
        setter(self, "target", target)
        setter(self, "tags", tags)
        setter(self, "refs", refs)
        setter(self, "duration_minutes", duration)
        setter(self, "masked", self.masked or m_title or m_body or m_target or m_refs)

    @property
    def date(self) -> str:
        """Local calendar date written in the entry's own ISO text."""
        return self.when[:10]

    @property
    def clock(self) -> str:
        return self.when[11:16]

    @property
    def offset(self) -> str:
        return self.when[19:]

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "when": self.when,
            "kind": self.kind,
            "title": self.title,
            "body": self.body,
            "target": self.target,
            "tags": list(self.tags),
            "refs": list(self.refs),
            "duration_minutes": self.duration_minutes,
            "masked": self.masked,
            "prev_digest": self.prev_digest,
            "digest": self.digest,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Entry":
        if not isinstance(data, Mapping):
            raise ValueError("an entry must be an object")
        _strict_keys(data, _ENTRY_KEYS, ("seq", "when", "kind", "title", "prev_digest", "digest"), "an entry")
        for name in ("prev_digest", "digest"):
            if not isinstance(data[name], str) or _HEX64_RE.match(data[name]) is None:
                raise ValueError(f"{name} must be 64 lowercase hex characters")
        return cls(
            seq=data["seq"],
            when=data["when"],
            kind=data["kind"],
            title=data["title"],
            body=data.get("body", ""),
            target=data.get("target", ""),
            tags=data.get("tags", ()),
            refs=data.get("refs", ()),
            duration_minutes=data.get("duration_minutes"),
            masked=data.get("masked", False),
            prev_digest=data["prev_digest"],
            digest=data["digest"],
        )


def _entry_digest(entry: Entry) -> str:
    payload = json.dumps(
        {
            "v": FORMAT_VERSION,
            "prev": entry.prev_digest,
            "seq": entry.seq,
            "when": entry.when,
            "kind": entry.kind,
            "title": entry.title,
            "body": entry.body,
            "target": entry.target,
            "tags": list(entry.tags),
            "refs": list(entry.refs),
            "duration_minutes": entry.duration_minutes,
            "masked": entry.masked,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode("ascii")).hexdigest()


def _sealed(prev_digest: str, **fields: Any) -> Entry:
    entry = Entry(prev_digest=prev_digest, digest="", **fields)
    object.__setattr__(entry, "digest", _entry_digest(entry))
    return entry


@dataclass(frozen=True)
class WorkLog:
    """A work log for one engagement: a header of plain labels and a tuple of entries."""

    program: str
    platform: str = ""
    engagement_id: str = ""
    timezone: str = ""                     # plain label such as "Asia/Jerusalem"; never interpreted
    entries: tuple = ()

    def __post_init__(self):
        setter = object.__setattr__
        for name in ("program", "platform", "engagement_id", "timezone"):
            value, _ = _screen(_clean_line(getattr(self, name), MAX_LABEL_CHARS, name), MAX_LABEL_CHARS)
            setter(self, name, value)
        if not self.program:
            raise ValueError("program is required")
        entries = self.entries
        if isinstance(entries, (str, bytes)) or not isinstance(entries, (list, tuple)):
            raise ValueError("entries must be a list")
        if len(entries) > MAX_ENTRIES:
            raise ValueError(f"a log holds at most {MAX_ENTRIES} entries")
        setter(self, "entries", tuple(e if isinstance(e, Entry) else Entry.from_dict(e) for e in entries))

    def to_dict(self) -> dict:
        return {
            "format": FORMAT_NAME,
            "version": FORMAT_VERSION,
            "program": self.program,
            "platform": self.platform,
            "engagement_id": self.engagement_id,
            "timezone": self.timezone,
            "entries": [entry.to_dict() for entry in self.entries],
        }

    @classmethod
    def from_dict(cls, data: Any) -> "WorkLog":
        if not isinstance(data, Mapping):
            raise ValueError("a work log must be an object")
        _strict_keys(data, _LOG_KEYS, ("program",), "a work log")
        if data.get("format", FORMAT_NAME) != FORMAT_NAME:
            raise ValueError(f"format must be {FORMAT_NAME}")
        version = data.get("version", FORMAT_VERSION)
        if isinstance(version, bool) or version != FORMAT_VERSION:
            raise ValueError(f"version must be {FORMAT_VERSION}")
        return cls(
            program=data["program"],
            platform=data.get("platform", ""),
            engagement_id=data.get("engagement_id", ""),
            timezone=data.get("timezone", ""),
            entries=data.get("entries", ()),
        )


def _with_entries(log: WorkLog, entries: tuple) -> WorkLog:
    # Skips the per-entry checks of the constructor: every entry here is already an Entry.
    new = object.__new__(WorkLog)
    for name in ("program", "platform", "engagement_id", "timezone"):
        object.__setattr__(new, name, getattr(log, name))
    object.__setattr__(new, "entries", entries)
    return new


def _as_log(log: Any) -> WorkLog:
    if isinstance(log, WorkLog):
        return log
    if isinstance(log, Mapping):
        return WorkLog.from_dict(log)
    if isinstance(log, (str, bytes, bytearray)):
        return from_json(log)
    raise ValueError("log must be a WorkLog, a dict or JSON text")


# --------------------------------------------------------------------------- appending

def add_entry(
    log: Any,
    kind: str,
    title: str,
    body: str = "",
    *,
    when: Any = None,
    now: Any = None,
    target: str = "",
    tags: Any = (),
    refs: Any = (),
    duration_minutes: int | None = None,
) -> WorkLog:
    """Return a new log with one entry appended; the log passed in is not changed.

    The time is ``when`` or, when that is ``None``, the injected ``now``; both
    are ISO 8601 text with an offset (or an aware ``datetime``). A ``#N`` ref
    must name an entry already in the log.
    """
    log = _as_log(log)
    if len(log.entries) >= MAX_ENTRIES:
        raise ValueError(f"a log holds at most {MAX_ENTRIES} entries; start a new log")
    stamp = when if when is not None else now
    if stamp is None:
        raise ValueError("an entry needs a time: pass when or now (the module never reads the clock)")
    last = log.entries[-1] if log.entries else None
    if last is not None and not last.digest:
        raise ValueError("the last entry has no digest; the log cannot be extended")
    entry = _sealed(
        last.digest if last is not None else GENESIS_DIGEST,
        seq=last.seq + 1 if last is not None else 1,
        when=stamp,
        kind=kind,
        title=title,
        body=body,
        target=target,
        tags=tags,
        refs=refs,
        duration_minutes=duration_minutes,
    )
    for ref in entry.refs:
        number = _seq_of(ref)
        if number is not None and number >= entry.seq:
            raise ValueError(f"ref {ref} does not name an earlier entry")
    return _with_entries(log, log.entries + (entry,))


def amend(log: Any, seq: int, text: str, when: Any = None, *, now: Any = None) -> WorkLog:
    """Record a correction to entry ``seq`` as a new ``note`` entry that references it."""
    log = _as_log(log)
    number = _int_in(seq, 1, MAX_SEQ, "seq")
    original = next((entry for entry in log.entries if entry.seq == number), None)
    if original is None:
        raise ValueError(f"no entry with sequence number {number}")
    if not isinstance(text, str) or not text.strip():
        raise ValueError("the correction text is required")
    return add_entry(
        log,
        "note",
        f"Correction to #{number}",
        text,
        when=when,
        now=now,
        target=original.target,
        tags=("correction",),
        refs=(number,),
    )


# --------------------------------------------------------------------------- integrity

@dataclass(frozen=True)
class VerifyResult:
    """What :func:`verify` measured: the stored chain against a recomputation."""

    ok: bool
    entries: int
    head_digest: str
    first_broken: dict | None
    errors: tuple = ()
    notes: tuple = ()
    error_count: int = 0
    note_count: int = 0
    truncated: bool = False
    measured: str = "sha256 chain over the entry fields, sequence numbers and time order of the log as given"
    limits: tuple = _CHAIN_LIMITS

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "entries": self.entries,
            "head_digest": self.head_digest,
            "first_broken": dict(self.first_broken) if self.first_broken else None,
            "errors": [dict(item) for item in self.errors],
            "notes": [dict(item) for item in self.notes],
            "error_count": self.error_count,
            "note_count": self.note_count,
            "truncated": self.truncated,
            "measured": self.measured,
            "limits": list(self.limits),
        }


def head_digest(log: Any) -> str:
    """Digest of the last entry (the value to keep elsewhere), or the genesis value for an empty log."""
    log = _as_log(log)
    return log.entries[-1].digest if log.entries else GENESIS_DIGEST


def verify(log: Any) -> VerifyResult:
    """Recompute the chain and report what does not match.

    Errors: ``broken-link``, ``digest-mismatch``, ``duplicate-seq``,
    ``non-increasing-seq``. Notes (not errors): ``time-backwards``,
    ``seq-gap``, ``dangling-ref``.
    """
    log = _as_log(log)
    errors: list[dict] = []
    notes: list[dict] = []
    error_count = note_count = 0
    first_broken: dict | None = None
    seen: set[int] = set()
    prev_digest = GENESIS_DIGEST
    prev_seq = 0
    prev_instant: int | None = None

    def item(index: int, entry: Entry, code: str, message: str) -> dict:
        return {"index": index, "seq": entry.seq, "code": code, "message": message}

    for index, entry in enumerate(log.entries):
        found: list[dict] = []
        remarks: list[dict] = []
        if entry.seq in seen:
            found.append(item(index, entry, "duplicate-seq", f"sequence number {entry.seq} appears more than once"))
        elif entry.seq <= prev_seq:
            found.append(item(index, entry, "non-increasing-seq",
                              f"sequence number {entry.seq} follows {prev_seq}"))
        elif entry.seq != prev_seq + 1:
            remarks.append(item(index, entry, "seq-gap", f"sequence jumps from {prev_seq} to {entry.seq}"))
        if entry.prev_digest != prev_digest:
            found.append(item(index, entry, "broken-link",
                              "prev_digest does not match the digest of the entry before it"))
        if entry.digest != _entry_digest(entry):
            found.append(item(index, entry, "digest-mismatch",
                              "stored digest does not match the entry fields"))
        if prev_instant is not None and entry.instant < prev_instant:
            remarks.append(item(index, entry, "time-backwards",
                                "time is earlier than the entry before it"))
        for ref in entry.refs:
            number = _seq_of(ref)
            if number is not None and (number == entry.seq or number not in seen):
                remarks.append(item(index, entry, "dangling-ref", f"ref {ref} does not name an earlier entry"))
        for problem in found:
            if first_broken is None and problem["code"] in ("broken-link", "digest-mismatch"):
                first_broken = problem
            error_count += 1
            if len(errors) < MAX_ROWS:
                errors.append(problem)
        for remark in remarks:
            note_count += 1
            if len(notes) < MAX_ROWS:
                notes.append(remark)
        seen.add(entry.seq)
        prev_seq = max(prev_seq, entry.seq)
        prev_digest = entry.digest
        prev_instant = entry.instant
    return VerifyResult(
        ok=error_count == 0,
        entries=len(log.entries),
        head_digest=log.entries[-1].digest if log.entries else GENESIS_DIGEST,
        first_broken=first_broken,
        errors=tuple(errors),
        notes=tuple(notes),
        error_count=error_count,
        note_count=note_count,
        truncated=error_count > len(errors) or note_count > len(notes),
    )


# --------------------------------------------------------------------------- rendering

_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]<>|~])")
_MD_WWW_RE = re.compile(r"(?i)(www)\.")
_MD_LEAD_RE = re.compile(r"\A(?:([#=+-])|([0-9]{1,9})([.)]))")


def _md(text: str) -> str:
    """Escape untrusted text so it stays text in Markdown and does not auto-link."""
    text = _MD_SPECIAL_RE.sub(r"\\\1", text)
    return _MD_WWW_RE.sub(r"\1\\.", text.replace("://", ":\\/\\/"))


def _md_line(text: str) -> str:
    """Escape a continuation line, including a leading heading, list or rule marker."""
    match = _MD_LEAD_RE.match(text)
    if match is None:
        return _md(text)
    if match.group(1):
        return "\\" + match.group(1) + _md(text[1:])
    return match.group(2) + "\\" + match.group(3) + _md(text[match.end():])


@dataclass(frozen=True)
class RenderedLog:
    """Markdown text plus what was left out. ``str(result)`` is the text."""

    text: str
    truncated: bool = False
    entries_total: int = 0
    entries_shown: int = 0
    days: tuple = ()
    measured: str = "entries of the log as given, grouped by the local date written in each entry"
    notes: tuple = _RENDER_NOTES

    def __str__(self) -> str:
        return self.text

    def to_dict(self) -> dict:
        return {
            "text": self.text,
            "truncated": self.truncated,
            "entries_total": self.entries_total,
            "entries_shown": self.entries_shown,
            "days": list(self.days),
            "measured": self.measured,
            "notes": list(self.notes),
        }


def _entry_lines(entry: Entry, show_offset: bool) -> list[str]:
    clock = entry.clock + (f" ({entry.offset})" if show_offset else "")
    head = f"- {clock} [{entry.kind}] {_md(entry.title)}"
    body = [line.strip() for line in entry.body.split("\n")]
    body = [line for line in body if line]
    if body:
        head += ": " + _md(body[0])
    lines = [head]
    lines.extend("  " + _md_line(line) for line in body[1:])
    meta = [f"#{entry.seq}"]
    if entry.target:
        meta.append("target: " + _md(entry.target))
    if entry.duration_minutes is not None:
        meta.append(_fmt_minutes(entry.duration_minutes))
    if entry.tags:
        meta.append("tags: " + ", ".join(_md(tag) for tag in entry.tags))
    if entry.refs:
        meta.append("refs: " + ", ".join(_md(ref) for ref in entry.refs))
    if entry.masked:
        meta.append("credential-shaped text masked")
    lines.append("  (" + " \u00b7 ".join(meta) + ")")
    return lines


# Room kept for a day's truncation line and footer, so the render cap holds.
_DAY_RESERVE = 700


def _day_block(entries: list[Entry], budget: int) -> tuple[list[str], int, int]:
    """Lines for one day (list and footer), entries shown, characters used."""
    ordered = sorted(entries, key=lambda e: (e.instant, e.seq))
    show_offset = len({e.offset for e in ordered}) > 1
    lines: list[str] = []
    used = shown = 0
    available = budget - _DAY_RESERVE
    for entry in ordered:
        chunk = _entry_lines(entry, show_offset)
        size = sum(len(line) + 1 for line in chunk)
        if used + size > available:
            break
        lines.extend(chunk)
        used += size
        shown += 1
    if shown < len(ordered):
        lines.append(f"- [truncated: {shown} of {len(ordered)} entries shown]")
        used += len(lines[-1]) + 1
    counts = {kind: 0 for kind in KINDS}
    stated = with_duration = 0
    for entry in ordered:
        counts[entry.kind] += 1
        if entry.duration_minutes is not None:
            stated += entry.duration_minutes
            with_duration += 1
    per_kind = ", ".join(f"{kind} {counts[kind]}" for kind in KINDS if counts[kind])
    noun = "entry" if len(ordered) == 1 else "entries"
    footer = f"**Day total**: {len(ordered)} {noun} ({per_kind}) \u00b7 stated duration {_fmt_minutes(stated)}"
    footer += f" ({with_duration} of {len(ordered)} with a duration)"
    lines.extend(["", footer])
    used += len(footer) + 2
    return lines, shown, used


def _group_days(log: WorkLog) -> dict[str, list[Entry]]:
    days: dict[str, list[Entry]] = {}
    for entry in log.entries:
        days.setdefault(entry.date, []).append(entry)
    return {date: days[date] for date in sorted(days)}


def _header_labels(log: WorkLog) -> str:
    parts = []
    if log.platform:
        parts.append("Platform: " + _md(log.platform))
    if log.engagement_id:
        parts.append("Engagement: " + _md(log.engagement_id))
    if log.timezone:
        parts.append("Timezone label: " + _md(log.timezone))
    return " \u00b7 ".join(parts)


def _render_one_day(log: WorkLog, date: str, entries: list[Entry]) -> RenderedLog:
    lines = [f"# Work log {date} ({_weekday(date)}): {_md(log.program)}", ""]
    labels = _header_labels(log)
    if labels:
        lines.extend([labels, ""])
    shown = 0
    if entries:
        block, shown, _ = _day_block(entries, MAX_RENDER_CHARS - sum(len(line) + 1 for line in lines))
        lines.extend(block)
    else:
        lines.append("No entries on this date.")
    return RenderedLog(
        text="\n".join(lines) + "\n",
        truncated=shown < len(entries),
        entries_total=len(entries),
        entries_shown=shown,
        days=(date,),
    )


def render_day(log: Any, date: Any) -> RenderedLog:
    """Markdown for one calendar date (``YYYY-MM-DD``), a standalone page for a dated file."""
    log = _as_log(log)
    day = _parse_date(date)
    return _render_one_day(log, day, [entry for entry in log.entries if entry.date == day])


def split_by_day(log: Any) -> dict[str, str]:
    """``{date: markdown}`` in date order, one standalone page per day.

    A day cut at the render cap ends its list with a visible ``[truncated: ...]`` line.
    """
    log = _as_log(log)
    return {date: _render_one_day(log, date, entries).text for date, entries in _group_days(log).items()}


def render_markdown(log: Any) -> RenderedLog:
    """Markdown for the whole log: a header, then one section per calendar date."""
    log = _as_log(log)
    days = _group_days(log)
    check = verify(log)
    lines = [f"# Work log: {_md(log.program)}", ""]
    labels = _header_labels(log)
    if labels:
        lines.append(labels)
    total = len(log.entries)
    if total:
        span = min(log.entries, key=lambda e: (e.instant, e.seq)), max(log.entries, key=lambda e: (e.instant, e.seq))
        day_word = "day" if len(days) == 1 else "days"
        lines.append(f"Entries: {total} over {len(days)} {day_word} \u00b7 first {span[0].when} \u00b7 last {span[1].when}")
    else:
        lines.append("Entries: 0")
    if check.ok:
        lines.append(f"Integrity chain: verifies, head `{check.head_digest}`")
    else:
        where = check.errors[0]["seq"] if check.errors else "?"
        lines.append(f"Integrity chain: does not verify, first problem at #{where}")
    used = sum(len(line) + 1 for line in lines)
    shown = 0
    skipped_days = 0
    for date, entries in days.items():
        heading = ["", f"## {date} ({_weekday(date)})", ""]
        used_after = used + sum(len(line) + 1 for line in heading)
        if MAX_RENDER_CHARS - used_after < _DAY_RESERVE + 100:
            skipped_days += 1
            continue
        block, day_shown, size = _day_block(entries, MAX_RENDER_CHARS - used_after - 100)
        lines.extend(heading)
        lines.extend(block)
        used = used_after + size
        shown += day_shown
    if skipped_days:
        lines.extend(["", f"[truncated: {skipped_days} more days not shown]"])
    return RenderedLog(
        text="\n".join(lines) + "\n",
        truncated=shown < total,
        entries_total=total,
        entries_shown=shown,
        days=tuple(days),
    )


# --------------------------------------------------------------------------- summary

@dataclass(frozen=True)
class Summary:
    """Counts and open items taken from the log; nothing here is measured or inferred
    except the separately labelled gap estimate."""

    entries_total: int
    entries_in_window: int
    since: str | None
    until: str | None
    first_when: str | None
    last_when: str | None
    counts_by_kind: dict
    time_by_target: tuple = ()
    time_by_kind: tuple = ()
    stated_minutes_total: int = 0
    estimated_minutes_total: int = 0
    gaps_estimated: bool = False
    open_todos: tuple = ()
    open_hypotheses: tuple = ()
    blocked: tuple = ()
    candidates_without_draft: tuple = ()
    last_decisions: tuple = ()
    counts: dict = field(default_factory=dict)
    masked_entries: int = 0
    truncated: bool = False
    measured: str = "kinds, stated durations and references of the entries in the window"
    notes: tuple = _SUMMARY_NOTES

    def to_dict(self) -> dict:
        return {
            "entries_total": self.entries_total,
            "entries_in_window": self.entries_in_window,
            "since": self.since,
            "until": self.until,
            "first_when": self.first_when,
            "last_when": self.last_when,
            "counts_by_kind": dict(self.counts_by_kind),
            "time_by_target": [dict(row) for row in self.time_by_target],
            "time_by_kind": [dict(row) for row in self.time_by_kind],
            "stated_minutes_total": self.stated_minutes_total,
            "estimated_minutes_total": self.estimated_minutes_total,
            "gaps_estimated": self.gaps_estimated,
            "open_todos": [dict(row) for row in self.open_todos],
            "open_hypotheses": [dict(row) for row in self.open_hypotheses],
            "blocked": [dict(row) for row in self.blocked],
            "candidates_without_draft": [dict(row) for row in self.candidates_without_draft],
            "last_decisions": [dict(row) for row in self.last_decisions],
            "counts": dict(self.counts),
            "masked_entries": self.masked_entries,
            "truncated": self.truncated,
            "measured": self.measured,
            "notes": list(self.notes),
        }


def _brief(entry: Entry) -> dict:
    return {"seq": entry.seq, "when": entry.when, "kind": entry.kind, "title": entry.title, "target": entry.target}


def _time_rows(table: dict[str, list[int]]) -> tuple[tuple, bool]:
    rows = [
        {"name": name, "stated_minutes": row[0], "estimated_minutes": row[1], "entries": row[2]}
        for name, row in table.items()
    ]
    rows.sort(key=lambda row: (-(row["stated_minutes"] + row["estimated_minutes"]), -row["entries"], row["name"]))
    return tuple(rows[:MAX_ROWS]), len(rows) > MAX_ROWS


def summarize(log: Any, since: Any = None, until: Any = None, infer_gaps: bool = False) -> Summary:
    """Time per target and per kind, open items and the last decision per target.

    ``since`` (inclusive) and ``until`` (exclusive) are ISO 8601 times with an
    offset. Items are listed when they were written inside the window; whether
    they are still open is judged against every entry before ``until``.
    Durations are the stated ones. ``infer_gaps=True`` adds, for entries with
    no stated duration, the gap to the next entry in the window capped at
    :data:`MAX_GAP_MINUTES`, reported as ``estimated_minutes``.
    """
    log = _as_log(log)
    if not isinstance(infer_gaps, bool):
        raise ValueError("infer_gaps must be true or false")
    since_text = since_at = until_text = until_at = None
    if since is not None:
        since_text, since_at = _parse_when(since, "since")
    if until is not None:
        until_text, until_at = _parse_when(until, "until")
    if since_at is not None and until_at is not None and until_at < since_at:
        raise ValueError("until is earlier than since")

    scope = [e for e in log.entries if until_at is None or e.instant < until_at]
    window = [e for e in scope if since_at is None or e.instant >= since_at]

    # Kinds of the later entries that name each sequence number.
    closers: dict[int, set[str]] = {}
    position = {}
    for index, entry in enumerate(scope):
        position.setdefault(entry.seq, index)
    for index, entry in enumerate(scope):
        for ref in entry.refs:
            number = _seq_of(ref)
            if number is not None and position.get(number, index) < index:
                closers.setdefault(number, set()).add(entry.kind)

    def is_open(entry: Entry, closing: tuple[str, ...]) -> bool:
        return not any(kind in closing for kind in closers.get(entry.seq, ()))

    counts_by_kind = {kind: 0 for kind in KINDS}
    by_target: dict[str, list[int]] = {}
    by_kind: dict[str, list[int]] = {}
    todos: list[Entry] = []
    hypotheses: list[Entry] = []
    blocked: list[Entry] = []
    candidates: list[Entry] = []
    decisions: dict[str, Entry] = {}
    stated_total = masked_entries = 0
    for entry in window:
        counts_by_kind[entry.kind] += 1
        masked_entries += 1 if entry.masked else 0
        label = entry.target or "(no target)"
        row_t = by_target.setdefault(label, [0, 0, 0])
        row_k = by_kind.setdefault(entry.kind, [0, 0, 0])
        row_t[2] += 1
        row_k[2] += 1
        if entry.duration_minutes is not None:
            row_t[0] += entry.duration_minutes
            row_k[0] += entry.duration_minutes
            stated_total += entry.duration_minutes
        if entry.kind == "todo" and is_open(entry, ("done",)):
            todos.append(entry)
        elif entry.kind == "hypothesis" and is_open(entry, _RESULT_KINDS):
            hypotheses.append(entry)
        elif entry.kind == "blocked" and is_open(entry, ("done",)):
            blocked.append(entry)
        elif entry.kind == "result-candidate" and is_open(entry, _REPORT_KINDS):
            candidates.append(entry)
        elif entry.kind == "decision":
            decisions[label] = entry

    estimated_total = 0
    if infer_gaps:
        ordered = sorted(window, key=lambda e: (e.instant, e.seq))
        for entry, following in zip(ordered, ordered[1:]):
            if entry.duration_minutes is not None:
                continue
            gap = min(max((following.instant - entry.instant) // 60, 0), MAX_GAP_MINUTES)
            by_target[entry.target or "(no target)"][1] += gap
            by_kind[entry.kind][1] += gap
            estimated_total += gap

    time_by_target, cut_t = _time_rows(by_target)
    time_by_kind, cut_k = _time_rows(by_kind)
    decision_rows = [
        {"target": label, "seq": e.seq, "when": e.when, "title": e.title}
        for label, e in sorted(decisions.items())
    ]
    lists = (todos, hypotheses, blocked, candidates)
    truncated = cut_t or cut_k or len(decision_rows) > MAX_ROWS or any(len(items) > MAX_ROWS for items in lists)
    in_time = sorted(window, key=lambda e: (e.instant, e.seq))
    notes = _SUMMARY_NOTES
    if infer_gaps:
        notes = notes + (
            f"Estimated minutes are gaps to the next entry, capped at {MAX_GAP_MINUTES} minutes each; "
            "they are estimates, not recorded time.",
        )
    return Summary(
        entries_total=len(log.entries),
        entries_in_window=len(window),
        since=since_text,
        until=until_text,
        first_when=in_time[0].when if in_time else None,
        last_when=in_time[-1].when if in_time else None,
        counts_by_kind=counts_by_kind,
        time_by_target=time_by_target,
        time_by_kind=time_by_kind,
        stated_minutes_total=stated_total,
        estimated_minutes_total=estimated_total,
        gaps_estimated=infer_gaps,
        open_todos=tuple(_brief(e) for e in todos[:MAX_ROWS]),
        open_hypotheses=tuple(_brief(e) for e in hypotheses[:MAX_ROWS]),
        blocked=tuple(_brief(e) for e in blocked[:MAX_ROWS]),
        candidates_without_draft=tuple(_brief(e) for e in candidates[:MAX_ROWS]),
        last_decisions=tuple(decision_rows[:MAX_ROWS]),
        counts={
            "open_todos": len(todos),
            "open_hypotheses": len(hypotheses),
            "blocked": len(blocked),
            "candidates_without_draft": len(candidates),
            "decided_targets": len(decision_rows),
        },
        masked_entries=masked_entries,
        truncated=truncated,
        notes=notes,
    )


def handoff(log: Any, limit: int = 20) -> RenderedLog:
    """A short "where I stopped / what is next" Markdown block for resuming later.

    ``limit`` (1-200) caps the rows of every section; the last entries shown are
    at most five. "As of" is the time of the latest entry, not the clock.
    """
    log = _as_log(log)
    limit = _int_in(limit, 1, MAX_ROWS, "limit")
    summary = summarize(log)
    truncated = summary.truncated
    lines = [f"## Handoff: {_md(log.program)}", ""]
    if not log.entries:
        lines.append("No entries yet.")
        return RenderedLog(text="\n".join(lines) + "\n", notes=_SUMMARY_NOTES)
    ordered = sorted(log.entries, key=lambda e: (e.instant, e.seq))
    last = ordered[-1]
    noun = "entry" if len(ordered) == 1 else "entries"
    lines.append(f"As of {last.when} (#{last.seq}), {len(ordered)} {noun}.")

    def row(item: dict, suffix: str = "") -> str:
        where = f", target: {_md(item['target'])}" if item["target"] else ""
        return f"- [{item['kind']}] {_md(item['title'])} (#{item['seq']}, {item['when'][:10]}{where}){suffix}"

    def section(title: str, rows: list[str], total: int) -> None:
        nonlocal truncated
        lines.extend(["", f"### {title}", ""])
        if not rows:
            lines.append("- none recorded")
            return
        lines.extend(rows[:limit])
        if total > min(len(rows), limit):
            truncated = True
            lines.append(f"- ... and {total - min(len(rows), limit)} more")

    recent = [f"- {e.when[:10]} {e.clock} [{e.kind}] {_md(e.title)} (#{e.seq})"
              for e in reversed(ordered[-min(limit, 5):])]
    section("Where I stopped", recent, len(recent))
    upcoming = [row(item) for item in summary.open_todos]
    upcoming += [row(item, " - no report drafted") for item in summary.candidates_without_draft]
    upcoming += [row(item, " - no recorded result") for item in summary.open_hypotheses]
    total_next = (summary.counts["open_todos"] + summary.counts["candidates_without_draft"]
                  + summary.counts["open_hypotheses"])
    section("What is next", upcoming, total_next)
    section("Blocked", [row(item) for item in summary.blocked], summary.counts["blocked"])
    decisions = [
        f"- {_md(item['target'])}: {_md(item['title'])} (#{item['seq']}, {item['when'][:10]})"
        for item in summary.last_decisions
    ]
    section("Last decision per target", decisions, summary.counts["decided_targets"])
    return RenderedLog(
        text="\n".join(lines) + "\n",
        truncated=truncated,
        entries_total=len(ordered),
        entries_shown=len(recent),
        days=(last.date,),
        measured="latest entries and open items of the log as given",
        notes=_SUMMARY_NOTES,
    )


# --------------------------------------------------------------------------- JSON

def to_json(log: Any, indent: int | None = None) -> str:
    """Deterministic JSON text of the log (sorted keys). ``indent`` is ``None`` or 0-8."""
    log = _as_log(log)
    if indent is not None:
        indent = _int_in(indent, 0, 8, "indent")
    text = json.dumps(
        log.to_dict(),
        sort_keys=True,
        ensure_ascii=False,
        indent=indent,
        separators=(",", ":") if indent is None else (",", ": "),
    )
    if len(text) > MAX_JSON_CHARS:
        raise ValueError(f"the log is larger than {MAX_JSON_CHARS} characters of JSON; split it")
    return text


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def _unique_pairs(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key in JSON object: {clip(key, 40)}")
        out[key] = value
    return out


def from_json(text: Any) -> WorkLog:
    """Parse the JSON text of :func:`to_json` with strict validation and caps.

    Raises ``ValueError`` for oversized, malformed, deeply nested or unexpected
    input. The chain is not checked here; call :func:`verify`.
    """
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_JSON_CHARS:
            raise ValueError(f"JSON text is larger than {MAX_JSON_CHARS} characters")
        try:
            text = bytes(text).decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("JSON text is not valid UTF-8") from None
    if not isinstance(text, str):
        raise ValueError("JSON text must be a string")
    if len(text) > MAX_JSON_CHARS:
        raise ValueError(f"JSON text is larger than {MAX_JSON_CHARS} characters")
    try:
        data = json.loads(text, parse_constant=_reject_constant, object_pairs_hook=_unique_pairs)
    except RecursionError:
        raise ValueError("JSON text is nested too deeply") from None
    except ValueError as exc:
        raise ValueError(f"not a valid work log: {clip(exc, 120)}") from None
    return WorkLog.from_dict(data)


# --------------------------------------------------------------------------- merge

@dataclass(frozen=True)
class MergeResult:
    """The merged log and what differed between the two inputs."""

    log: WorkLog
    conflicts: tuple = ()
    shared: int = 0
    only_a: int = 0
    only_b: int = 0
    truncated: bool = False
    measured: str = "entries compared by a digest of their content; shared entries are kept once"
    notes: tuple = (
        "Entries are re-sequenced by time and the chain is rebuilt; digests differ from both inputs.",
        "Both sides of a conflict are kept; nothing is dropped or chosen for the researcher.",
        "Header fields that differ are listed and the first log's value is kept.",
    )

    def to_dict(self) -> dict:
        return {
            "log": self.log.to_dict(),
            "conflicts": [dict(item) for item in self.conflicts],
            "shared": self.shared,
            "only_a": self.only_a,
            "only_b": self.only_b,
            "truncated": self.truncated,
            "measured": self.measured,
            "notes": list(self.notes),
        }


def _content_index(log: WorkLog) -> list[tuple[str, Entry, list[tuple[str, str]]]]:
    """``(content id, entry, resolved refs)`` per entry; ids do not depend on sequence numbers."""
    out = []
    by_seq: dict[int, str] = {}
    seen: dict[str, int] = {}
    for entry in log.entries:
        resolved: list[tuple[str, str]] = []
        for ref in entry.refs:
            number = _seq_of(ref)
            if number is None:
                resolved.append(("text", ref))
            elif number in by_seq:
                resolved.append(("entry", by_seq[number]))
            else:
                resolved.append(("text", f"unresolved #{number}"))
        payload = json.dumps(
            [entry.when, entry.kind, entry.title, entry.body, entry.target, list(entry.tags),
             resolved, entry.duration_minutes, entry.masked],
            separators=(",", ":"), ensure_ascii=True,
        )
        base = hashlib.sha256(payload.encode("ascii")).hexdigest()
        # A log may hold the same step twice at the same second; keep both apart.
        repeat = seen.get(base, 0)
        seen[base] = repeat + 1
        content_id = base if repeat == 0 else hashlib.sha256(f"{base}:{repeat}".encode("ascii")).hexdigest()
        out.append((content_id, entry, resolved))
        by_seq.setdefault(entry.seq, content_id)
    return out


def merge(log_a: Any, log_b: Any) -> MergeResult:
    """Union of two copies of a log: shared entries once, the rest ordered by time.

    Both inputs must pass :func:`verify`. ``#N`` references are rewritten to
    the new sequence numbers. Raises ``ValueError`` when the result would hold
    more than :data:`MAX_ENTRIES` entries.
    """
    a, b = _as_log(log_a), _as_log(log_b)
    for name, log in (("log_a", a), ("log_b", b)):
        if not verify(log).ok:
            raise ValueError(f"{name} does not verify; merge refuses a log with a broken chain")
    conflicts: list[dict] = []
    header = {}
    for name in ("program", "platform", "engagement_id", "timezone"):
        left, right = getattr(a, name), getattr(b, name)
        header[name] = left or right
        if left and right and left != right:
            conflicts.append({"kind": "header", "field": name, "a": left, "b": right, "kept": "a"})

    index_a, index_b = _content_index(a), _content_index(b)
    items: dict[str, dict] = {}
    for side, index in (("a", index_a), ("b", index_b)):
        for content_id, entry, resolved in index:
            item = items.get(content_id)
            if item is None:
                items[content_id] = {"entry": entry, "resolved": resolved, "sides": {side}, "seq": entry.seq,
                                     "seqs": {side: entry.seq}}
            else:
                item["sides"].add(side)
                item["seq"] = min(item["seq"], entry.seq)
                item["seqs"][side] = entry.seq
    if len(items) > MAX_ENTRIES:
        raise ValueError(f"the merged log would hold more than {MAX_ENTRIES} entries")

    order = sorted(items, key=lambda cid: (items[cid]["entry"].instant, items[cid]["seq"], cid))
    new_seq = {content_id: number for number, content_id in enumerate(order, 1)}

    digests_a = {entry.seq: entry.digest for entry in a.entries}
    for entry in b.entries:
        if entry.seq in digests_a and digests_a[entry.seq] != entry.digest:
            conflicts.append({
                "kind": "sequence",
                "seq": entry.seq,
                "detail": f"the logs hold different entries from #{entry.seq} on; all were kept and re-sequenced by time",
            })
            break

    # Same time, kind, title and target written differently on each side.
    slots: dict[tuple, dict[str, list[str]]] = {}
    amended: dict[str, dict[str, list[str]]] = {}
    for content_id in order:
        item = items[content_id]
        for kind, value in item["resolved"]:
            if kind == "text" and value.startswith("unresolved #"):
                conflicts.append({"kind": "unresolved-ref", "seq": new_seq[content_id], "ref": value,
                                  "detail": "a reference named no earlier entry and was kept as text"})
        if len(item["sides"]) != 1:
            continue
        side = next(iter(item["sides"]))
        entry = item["entry"]
        slots.setdefault((entry.when, entry.kind, entry.title, entry.target), {}).setdefault(side, []).append(content_id)
        if entry.kind == "note":
            for kind, value in item["resolved"]:
                if kind == "entry":
                    amended.setdefault(value, {}).setdefault(side, []).append(content_id)
    for key in sorted(slots):
        sides = slots[key]
        if len(sides) == 2:
            conflicts.append({
                "kind": "content",
                "when": key[0],
                "entry_kind": key[1],
                "title": key[2],
                "seqs": sorted(new_seq[cid] for cid in sides["a"] + sides["b"]),
                "detail": "the same step was written differently in each log; both were kept",
            })
    for target_id in sorted(amended, key=lambda cid: new_seq.get(cid, 0)):
        sides = amended[target_id]
        if len(sides) == 2 and target_id in new_seq:
            conflicts.append({
                "kind": "amendment",
                "seq": new_seq[target_id],
                "seqs": sorted(new_seq[cid] for cid in sides["a"] + sides["b"]),
                "detail": "each log holds a different note about this entry; both were kept",
            })

    entries: list[Entry] = []
    prev = GENESIS_DIGEST
    for content_id in order:
        item = items[content_id]
        entry = item["entry"]
        refs = tuple(
            "#%d" % new_seq[value] if kind == "entry" and value in new_seq else value
            for kind, value in item["resolved"]
        )
        sealed = _sealed(
            prev,
            seq=new_seq[content_id],
            when=entry.when,
            kind=entry.kind,
            title=entry.title,
            body=entry.body,
            target=entry.target,
            tags=entry.tags,
            refs=refs,
            duration_minutes=entry.duration_minutes,
            masked=entry.masked,
        )
        entries.append(sealed)
        prev = sealed.digest
    merged = _with_entries(WorkLog(**header), tuple(entries))
    shared = sum(1 for item in items.values() if len(item["sides"]) == 2)
    return MergeResult(
        log=merged,
        conflicts=tuple(conflicts[:MAX_ROWS]),
        shared=shared,
        only_a=sum(1 for item in items.values() if item["sides"] == {"a"}),
        only_b=sum(1 for item in items.values() if item["sides"] == {"b"}),
        truncated=len(conflicts) > MAX_ROWS,
    )


# --------------------------------------------------------------------------- search and signals

@dataclass(frozen=True)
class SearchResult:
    """Entries that match every given criterion, in log order."""

    matches: tuple = ()
    total_matched: int = 0
    scanned: int = 0
    truncated: bool = False
    measured: str = "case-insensitive substring match on title, body, target and refs; exact kind and tag"
    notes: tuple = (
        "Masked text cannot be found by the value that was masked.",
        "No stemming, no fuzzy match and no regular expressions.",
    )

    def to_dict(self) -> dict:
        return {
            "matches": [entry.to_dict() for entry in self.matches],
            "total_matched": self.total_matched,
            "scanned": self.scanned,
            "truncated": self.truncated,
            "measured": self.measured,
            "notes": list(self.notes),
        }


def search(
    log: Any,
    text: str | None = None,
    kind: str | None = None,
    tag: str | None = None,
    target: str | None = None,
    limit: int = MAX_ROWS,
) -> SearchResult:
    """Linear search; every criterion given must match. ``limit`` (1-1000) caps the rows returned."""
    log = _as_log(log)
    limit = _int_in(limit, 1, 1_000, "limit")
    needle = None
    if text is not None:
        needle = _clean_line(text, MAX_QUERY_CHARS, "text")[:MAX_QUERY_CHARS].casefold()
        if not needle:
            raise ValueError("text must not be empty")
    if kind is not None and (not isinstance(kind, str) or kind not in KINDS):
        raise ValueError("kind must be one of: " + ", ".join(KINDS))
    wanted_tag = None
    if tag is not None:
        if not isinstance(tag, str) or _TAG_RE.match(tag.strip().lower()) is None:
            raise ValueError("tag is not a valid tag")
        wanted_tag = tag.strip().lower()
    wanted_target = None
    if target is not None:
        wanted_target = _clean_line(target, MAX_LABEL_CHARS, "target")[:MAX_LABEL_CHARS].casefold()
        if not wanted_target:
            raise ValueError("target must not be empty")
    matches: list[Entry] = []
    total = 0
    for entry in log.entries:
        if kind is not None and entry.kind != kind:
            continue
        if wanted_tag is not None and wanted_tag not in entry.tags:
            continue
        if wanted_target is not None and wanted_target not in entry.target.casefold():
            continue
        if needle is not None and not any(
            needle in part.casefold() for part in (entry.title, entry.body, entry.target, *entry.refs)
        ):
            continue
        total += 1
        if len(matches) < limit:
            matches.append(entry)
    return SearchResult(matches=tuple(matches), total_matched=total, scanned=len(log.entries),
                        truncated=total > len(matches))


def _count_phrase(count: int, singular: str, plural: str) -> str:
    return f"{count} {singular if count == 1 else plural}"


def to_signals(log: Any) -> list[Signal]:
    """Review reminders about the log itself (open items, chain state), sorted and bounded.

    Open items and bookkeeping are ``info``; a chain that does not verify is
    ``low``. None of them is a statement about a target.
    """
    log = _as_log(log)
    summary = summarize(log)
    check = verify(log)
    signals: list[Signal] = []

    def add(kind: str, title: str, count: int, seqs: list[int], severity: str = "info") -> None:
        signals.append(Signal(
            analyzer="worklog",
            kind=f"worklog.{kind}",
            title=title,
            severity=severity,
            confidence=0.9,
            evidence=", ".join(f"#{seq}" for seq in seqs[:20]),
            location="entries",
            detail={"count": count, "seqs": seqs[:20], "truncated": count > len(seqs[:20])},
        ))

    def seqs_of(rows: tuple) -> list[int]:
        return [row["seq"] for row in rows]

    count = summary.counts["open_hypotheses"]
    if count:
        add("open-hypotheses",
            _count_phrase(count, "hypothesis has", "hypotheses have") + " no recorded result",
            count, seqs_of(summary.open_hypotheses))
    count = summary.counts["open_todos"]
    if count:
        add("open-todos", _count_phrase(count, "todo is", "todos are") + " open", count, seqs_of(summary.open_todos))
    count = summary.counts["candidates_without_draft"]
    if count:
        add("candidates-without-draft",
            _count_phrase(count, "review candidate has", "review candidates have") + " no drafted report",
            count, seqs_of(summary.candidates_without_draft))
    count = summary.counts["blocked"]
    if count:
        add("blocked-open", _count_phrase(count, "blocked item is", "blocked items are") + " not marked done",
            count, seqs_of(summary.blocked))
    if summary.masked_entries:
        masked = [entry.seq for entry in log.entries if entry.masked]
        add("masked-entries",
            _count_phrase(len(masked), "entry had", "entries had") + " credential-shaped text masked",
            len(masked), masked)
    backwards = [after.seq for before, after in zip(log.entries, log.entries[1:]) if after.instant < before.instant]
    if backwards:
        add("time-backwards",
            _count_phrase(len(backwards), "entry has", "entries have") + " a time earlier than the entry before",
            len(backwards), backwards)
    if not check.ok:
        add("chain-mismatch",
            "Integrity chain does not match the entries (" + _count_phrase(check.error_count, "problem", "problems") + ")",
            check.error_count, [error["seq"] for error in check.errors], severity="low")
    return sort_signals(signals)
