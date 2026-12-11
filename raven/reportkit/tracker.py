"""Tracker for a researcher's own submitted reports: lifecycle, timeline, metrics, drafts.

Purpose
    Keep the history of reports the researcher has already written and submitted
    by hand, as plain data: one :class:`TrackedReport` per report with a list of
    dated :class:`Event` records. From that history the module derives a
    timeline, response-time metrics, a list of reports that need attention,
    courteous follow-up drafts, statistics and neutral observations.

    The module stores nothing. Callers pass reports in (objects, dicts or the
    JSON text of :func:`to_json`) and get objects, dicts or strings back. Saving
    a file, sending a message and talking to a platform stay with the caller;
    nothing here opens a socket, reads the clock or submits anything.

State machine
    ``draft -> submitted -> (needs-more-info <-> submitted) -> triaged ->
    accepted -> resolved -> (retest-requested -> retest-done) -> disclosed ->
    closed``, with the closing decisions ``duplicate``, ``informative``,
    ``not-applicable`` and ``out-of-scope`` reachable from the review states and
    reversible to ``triaged`` or ``accepted`` (a successful appeal).
    :data:`ALLOWED_TRANSITIONS` is the full table. ``closed`` is terminal.

    An event moves the report to the status its kind implies (``triaged`` ->
    ``triaged``; ``retest`` -> ``retest-requested`` when the program or platform
    is the actor, ``retest-done`` when the researcher is) or to the explicit
    ``status`` carried by kinds that imply none (``status-changed``,
    ``comment-received`` ...). Comments, bounties and severity changes keep the
    status. :func:`apply_event` raises :class:`TransitionError` for a move the
    table does not allow or an event older than the latest one; ``force=True``
    accepts both so that a messy history can be imported.

Wording of the drafts
    :func:`followup_draft` and :func:`severity_reassessment_draft` produce text
    for the researcher to edit and send themselves. The fixed wording states
    dates and asks; it sets no time limit and mentions no publication. Points
    supplied by the caller are screened with a small phrase list and the ones
    that read as pressure are left out and reported in a bracketed note.

Limits (read before relying on a result)
    * ``accepted`` means the program accepted the report as valid; ``triaged``
      is counted as still pending in the acceptance rates. A report that is
      ``closed`` or ``disclosed`` is classified by the last decision in its
      events, and stays "unknown" when the events hold none.
    * Timestamps come from the caller. A value without a time zone is read as
      UTC, everything is normalised to whole seconds in UTC, and years outside
      1970-2999 are rejected.
    * The first event by the program or the platform after submission counts as
      the first response, whatever its kind; an automatic acknowledgement the
      caller records is therefore counted too.
    * "Who the report is waiting on" follows the status and the order of events.
      It cannot know about messages that were never recorded.
    * Amounts are :class:`decimal.Decimal`. Currencies are never converted or
      summed together; a bounty without a currency is listed as "unspecified".
    * Text fields are cleaned on the way in: control and bidi characters are
      removed, length is capped, and credential-shaped content is masked with
      :func:`raven.reportkit.export.redact_text`. That redaction is pattern
      based and errs on the side of hiding; it does not recognise a secret with
      no recognisable shape. Do not paste secrets into notes.
    * Markdown escaping stops untrusted text from opening links, tables, HTML or
      code. ``://`` and ``www.`` are escaped as well, which stops auto-linking in
      common renderers but is not guaranteed for every one of them.
    * The pressure screen for ``points`` is a short English phrase list. It is a
      safety net, not a judgement; read every draft before sending it.
    * :func:`import_platform_csv` understands one header row and common column
      names. Dates must be ISO 8601 (``2026-01-31``, ``2026-01-31 10:00:00 UTC``);
      other date styles are ambiguous and are skipped with a warning, as are
      amounts with a decimal comma and rows whose state word is unknown.
    * :func:`lessons` reports counts. Small samples are indications only.
"""
from __future__ import annotations

import bisect
import calendar
import csv
import io
import itertools
import json
import re
import statistics
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from decimal import ROUND_HALF_EVEN, Context, Decimal, InvalidOperation
from functools import lru_cache
from typing import Any, Optional

from raven.analyzers.base import MAX_INPUT_CHARS, bound, clip
from raven.reportkit.export import csv_safe_cell, redact_text

__all__ = [
    "ACTORS",
    "ALLOWED_TRANSITIONS",
    "DEFAULT_THRESHOLDS",
    "EVENT_KINDS",
    "FORMAT_VERSION",
    "MAX_CSV_CHARS",
    "MAX_EVENTS_PER_REPORT",
    "MAX_JSON_CHARS",
    "MAX_REPORTS",
    "SEVERITY_ORDER",
    "STATUSES",
    "TONES",
    "CsvImportResult",
    "Event",
    "SlaMetrics",
    "TrackedReport",
    "TrackerError",
    "TransitionError",
    "apply_event",
    "followup_draft",
    "from_json",
    "import_platform_csv",
    "lessons",
    "needs_attention",
    "render_timeline_markdown",
    "severity_reassessment_draft",
    "sla_metrics",
    "stats",
    "timeline",
    "to_json",
]

# --------------------------------------------------------------------------- constants

FORMAT_VERSION = 1
_FORMAT_KIND = "raven.reportkit.tracker"

STATUSES = (
    "draft", "submitted", "needs-more-info", "triaged", "duplicate", "informative",
    "not-applicable", "out-of-scope", "accepted", "resolved", "retest-requested",
    "retest-done", "disclosed", "closed",
)

ALLOWED_TRANSITIONS: dict[str, tuple[str, ...]] = {
    "draft": ("submitted", "closed"),
    "submitted": (
        "needs-more-info", "triaged", "duplicate", "informative", "not-applicable",
        "out-of-scope", "accepted", "closed",
    ),
    "needs-more-info": (
        "submitted", "triaged", "duplicate", "informative", "not-applicable",
        "out-of-scope", "accepted", "closed",
    ),
    "triaged": (
        "needs-more-info", "duplicate", "informative", "not-applicable", "out-of-scope",
        "accepted", "resolved", "closed",
    ),
    "duplicate": ("triaged", "accepted", "disclosed", "closed"),
    "informative": ("triaged", "accepted", "disclosed", "closed"),
    "not-applicable": ("triaged", "accepted", "disclosed", "closed"),
    "out-of-scope": ("triaged", "accepted", "closed"),
    "accepted": ("needs-more-info", "duplicate", "resolved", "retest-requested", "closed"),
    "resolved": ("accepted", "retest-requested", "disclosed", "closed"),
    "retest-requested": ("retest-done", "resolved", "closed"),
    "retest-done": ("accepted", "resolved", "disclosed", "closed"),
    "disclosed": ("closed",),
    "closed": (),
}

ACTORS = ("researcher", "program", "platform")

EVENT_KINDS = (
    "created", "submitted", "first-response", "needs-more-info", "info-provided", "triaged",
    "accepted", "duplicate", "informative", "not-applicable", "out-of-scope",
    "severity-changed", "bounty-awarded", "resolved", "retest", "retest-requested",
    "retest-done", "comment-received", "comment-sent", "disclosure-requested", "disclosed",
    "closed", "status-changed", "note",
)

# Kinds that always mean one status. Other kinds keep the status unless the
# event carries an explicit one ("retest" is resolved by its actor).
_KIND_STATUS = {
    "created": "draft", "submitted": "submitted", "needs-more-info": "needs-more-info",
    "triaged": "triaged", "accepted": "accepted", "duplicate": "duplicate",
    "informative": "informative", "not-applicable": "not-applicable",
    "out-of-scope": "out-of-scope", "resolved": "resolved",
    "retest-requested": "retest-requested", "retest-done": "retest-done",
    "disclosed": "disclosed", "closed": "closed",
}
_RESEARCHER_KINDS = frozenset({
    "created", "submitted", "info-provided", "retest-done", "comment-sent",
    "disclosure-requested", "note",
})
_KIND_LABELS = {
    "created": "Draft created", "submitted": "Report submitted",
    "first-response": "First response", "needs-more-info": "More information requested",
    "info-provided": "Information provided", "triaged": "Report triaged",
    "accepted": "Report accepted", "duplicate": "Closed as duplicate",
    "informative": "Closed as informative", "not-applicable": "Closed as not applicable",
    "out-of-scope": "Closed as out of scope", "severity-changed": "Severity changed",
    "bounty-awarded": "Bounty awarded", "resolved": "Fix reported as resolved",
    "retest": "Retest", "retest-requested": "Retest requested",
    "retest-done": "Retest completed", "comment-received": "Comment received",
    "comment-sent": "Comment sent", "disclosure-requested": "Disclosure requested",
    "disclosed": "Report disclosed", "closed": "Report closed",
    "status-changed": "Status changed", "note": "Note",
}

SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")
_SEVERITY_RANK = {name: rank for rank, name in enumerate(SEVERITY_ORDER)}
_SEVERITY_ALIASES = {
    "none": "info", "informational": "info", "information": "info", "p5": "info",
    "p4": "low", "minor": "low", "moderate": "medium", "med": "medium", "p3": "medium",
    "major": "high", "p2": "high", "crit": "critical", "p1": "critical",
    "exceptional": "critical",
}

TONES = ("neutral", "friendly", "formal")

# Statuses after which neither side owes the other a reply.
_SETTLED = frozenset({
    "resolved", "duplicate", "informative", "not-applicable", "out-of-scope", "disclosed", "closed",
})
_TRIAGE_DECISIONS = frozenset({
    "triaged", "accepted", "duplicate", "informative", "not-applicable", "out-of-scope", "resolved",
})
_ACCEPTED_STATES = frozenset({"accepted", "resolved", "retest-requested", "retest-done"})
_REJECTED_STATES = ("duplicate", "informative", "not-applicable", "out-of-scope")
_OUTCOMES = ("accepted",) + _REJECTED_STATES

MAX_REPORTS = 10_000
MAX_EVENTS_PER_REPORT = 1_000
MAX_JSON_CHARS = 8 * MAX_INPUT_CHARS
MAX_CSV_CHARS = 2 * MAX_INPUT_CHARS
_MAX_TAGS = 32
_MAX_POINTS = 20
_MAX_POINT_CHARS = 600
_MAX_WARNINGS = 200
_MAX_CSV_COLUMNS = 200
_MAX_LESSONS = 50
_MAX_AMOUNT = Decimal(10) ** 12
_UNSPECIFIED = "unspecified"

# Per-field character caps; strict loading rejects longer values, constructors cut them.
_REPORT_TEXT = {
    "id": 128, "platform": 64, "program": 200, "title": 300, "weakness": 120, "asset": 500,
    "severity_claimed": 16, "severity_final": 16, "cvss_vector": 256, "status": 32,
    "bounty_currency": 10, "notes": 20_000, "disclosure_date": 40,
}
_REPORT_KEYS = frozenset(_REPORT_TEXT) | {"events", "bounty_amount", "tags"}
_EVENT_TEXT = {
    "timestamp": 40, "kind": 32, "actor": 16, "note": 4_000, "status": 32, "severity": 16,
    "currency": 10, "due": 40,
}
_EVENT_KEYS = frozenset(_EVENT_TEXT) | {"amount"}
_TAG_CHARS = 64

DEFAULT_THRESHOLDS: dict[str, int] = {
    "researcher_days": 0,          # flag a report waiting on the researcher after this many days
    "no_response_days": 14,        # the program owes a reply and has been silent this long
    "unresolved_days": 90,         # triaged or accepted this long ago without a resolution
    "disclosure_window_days": 14,  # a planned disclosure date is this close (or has passed)
}

_DECIMAL = Context(prec=60, rounding=ROUND_HALF_EVEN)

_TS_RE = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})"
    r"(?:[Tt ](\d{2}):(\d{2})(?::(\d{2})(?:[.,]\d{1,9})?)?"
    r"[ ]?(Z|z|UTC|utc|GMT|gmt|[+-]\d{2}(?::?\d{2})?)?)?",
    re.ASCII,
)
_CVSS_RE = re.compile(
    r"(?:CVSS:[234]\.[0-9]/)?[A-Za-z]{1,3}:[A-Za-z]{1,2}(?:/[A-Za-z]{1,3}:[A-Za-z]{1,2}){0,45}",
    re.ASCII,
)
_AMOUNT_RE = re.compile(r"\d{1,13}(?:\.\d{1,8})?", re.ASCII)
_CURRENCY_RE = re.compile(r"[A-Z][A-Z0-9]{1,9}", re.ASCII)


class TrackerError(ValueError):
    """Unusable input: wrong type, unknown status or kind, bad date or amount, a cap exceeded."""


class TransitionError(TrackerError):
    """An event the state machine or the chronological order does not allow."""


# --------------------------------------------------------------------------- field hygiene

def _show(value: Any) -> str:
    """Short, redacted rendering of a rejected value for an error or warning text."""
    if not isinstance(value, str):
        return f"<{type(value).__name__}>"
    return repr(clip(redact_text(value[:200])[0], 60))


def _text(value: Any, limit: int, name: str, *, multiline: bool = False) -> str:
    """Clean, redacted, length-capped text for a stored field."""
    if value is None:
        return ""
    if isinstance(value, int) and not isinstance(value, bool) and abs(value) < 10 ** 30:
        value = str(value)
    if not isinstance(value, (str, bytes, bytearray)):
        raise TrackerError(f"{name} must be text, not {type(value).__name__}")
    # Redact on twice the cap so a secret straddling the cut is still recognised.
    text = bound(value, limit * 2)
    if not multiline:
        text = " ".join(text.split())
    # Repeat until stable: a cut can leave a fragment that a second pass masks again,
    # and a stored value must not change when it is loaded and cleaned once more.
    for _attempt in range(4):
        cleaned, masked = redact_text(text)
        cleaned = cleaned.strip() if multiline else " ".join(cleaned.split())
        cut = len(cleaned) > limit
        if cut:
            cleaned = cleaned[: limit - 1].rstrip() + "\u2026"
        stable = cleaned == text or not (masked or cut)
        text = cleaned
        if stable:
            break
    return text


def _choice(value: Any, options: tuple, name: str) -> str:
    if isinstance(value, str):
        folded = value.strip().lower()
        if folded in options:
            return folded
    raise TrackerError(f"unknown {name} {_show(value)}; expected one of: {', '.join(options)}")


def _severity(value: Any, name: str) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, str):
        folded = value.strip().lower()
        folded = _SEVERITY_ALIASES.get(folded, folded)
        if folded in _SEVERITY_RANK:
            return folded
        if not folded:
            return ""
    raise TrackerError(
        f"unknown {name} {_show(value)}; expected one of: {', '.join(SEVERITY_ORDER)}"
    )


def _timestamp(value: Any, name: str) -> str:
    """Canonical ``YYYY-MM-DDTHH:MM:SSZ`` (UTC) for an ISO 8601 string or a datetime."""
    if isinstance(value, datetime):
        moment = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
    elif isinstance(value, str):
        match = _TS_RE.fullmatch(value.strip()) if len(value) <= 64 else None
        if match is None:
            raise TrackerError(f"{name} {_show(value)} is not an ISO 8601 date or date-time")
        year, month, day, hour, minute, second, zone = match.groups()
        offset = timedelta(0)
        if zone and zone[0] in "+-":
            digits = zone[1:].replace(":", "")
            zone_hours, zone_minutes = int(digits[:2]), int(digits[2:] or 0)
            if zone_hours > 23 or zone_minutes > 59:
                raise TrackerError(f"{name} {_show(value)} has an impossible UTC offset")
            offset = timedelta(hours=zone_hours, minutes=zone_minutes)
            if zone[0] == "-":
                offset = -offset
        try:
            moment = datetime(
                int(year), int(month), int(day), int(hour or 0), int(minute or 0),
                int(second or 0), tzinfo=timezone(offset),
            )
        except ValueError:
            raise TrackerError(f"{name} {_show(value)} is not a real calendar date or time") from None
    else:
        raise TrackerError(f"{name} must be an ISO 8601 string or a datetime, not {type(value).__name__}")
    try:
        moment = moment.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        raise TrackerError(f"{name} is outside the supported range") from None
    if not 1970 <= moment.year <= 2999:
        raise TrackerError(f"{name} year {moment.year} is outside the supported range 1970-2999")
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


@lru_cache(maxsize=8192)
def _epoch(stamp: str) -> int:
    """Seconds since 1970 for a canonical timestamp."""
    return calendar.timegm((
        int(stamp[0:4]), int(stamp[5:7]), int(stamp[8:10]),
        int(stamp[11:13]), int(stamp[14:16]), int(stamp[17:19]), 0, 0, 0,
    ))


def _amount(value: Any, name: str) -> Optional[Decimal]:
    """A non-negative Decimal with at most 8 decimal places, or ``None`` for no amount."""
    if value is None or (isinstance(value, str) and not value.strip()):
        return None
    if isinstance(value, bool) or isinstance(value, float):
        raise TrackerError(f"{name} must be a Decimal, an int or a decimal string, not {type(value).__name__}")
    try:
        if isinstance(value, Decimal):
            number = value
        elif isinstance(value, int):
            if abs(value) > _MAX_AMOUNT:
                raise TrackerError(f"{name} is outside the supported range")
            number = Decimal(value)
        elif isinstance(value, str):
            text = value.strip()
            if len(text) > 32 or not _AMOUNT_RE.fullmatch(text):
                raise TrackerError(f"{name} {_show(value)} is not a plain decimal number such as 1500.00")
            number = Decimal(text)
        else:
            raise TrackerError(f"{name} must be a Decimal, an int or a decimal string, not {type(value).__name__}")
    except InvalidOperation:
        raise TrackerError(f"{name} is not a valid decimal number") from None
    if not number.is_finite() or number < 0 or number > _MAX_AMOUNT:
        raise TrackerError(f"{name} must be a finite amount between 0 and {_MAX_AMOUNT}")
    exponent = number.as_tuple().exponent
    if isinstance(exponent, int) and exponent < -8:
        raise TrackerError(f"{name} has more than 8 decimal places")
    if isinstance(exponent, int) and exponent > 0:
        number = number.quantize(Decimal(1), context=_DECIMAL)
    return number


def _currency(value: Any, name: str) -> str:
    if value is None or value == "":
        return ""
    if isinstance(value, str):
        code = value.strip().upper()
        if not code:
            return ""
        if len(code) <= 10 and _CURRENCY_RE.fullmatch(code):
            return code
    raise TrackerError(f"{name} {_show(value)} is not a currency code such as USD or EUR")


def _money(number: Optional[Decimal]) -> Optional[str]:
    return None if number is None else format(number, "f")


def _check_keys(data: Mapping, allowed: frozenset, what: str) -> None:
    for key in data:
        if not isinstance(key, str) or key not in allowed:
            raise TrackerError(f"{what} has an unknown field {_show(key)}")


def _strict_text(data: Mapping, limits: Mapping, what: str) -> None:
    """Strict loading: text fields must be ``str`` and within their caps."""
    for key, limit in limits.items():
        value = data.get(key, "")
        if not isinstance(value, str):
            raise TrackerError(f"{what}: field '{key}' must be a string, not {type(value).__name__}")
        if len(value) > limit:
            raise TrackerError(f"{what}: field '{key}' is longer than {limit} characters")


# --------------------------------------------------------------------------- data model

@dataclass(frozen=True)
class Event:
    """One dated entry in the history of a report.

    ``timestamp`` is supplied by the caller (ISO 8601, read as UTC when it has no
    zone). ``actor`` defaults to the side that normally produces the kind.
    ``status`` is an explicit target status for kinds that imply none;
    ``severity`` is the new rating of a ``severity-changed`` event; ``amount``
    and ``currency`` belong to ``bounty-awarded``; ``due`` is the proposed
    publication date of a ``disclosure-requested`` event.
    """

    timestamp: str
    kind: str
    actor: str = ""
    note: str = ""
    status: str = ""
    severity: str = ""
    amount: Optional[Decimal] = None
    currency: str = ""
    due: str = ""

    def __post_init__(self) -> None:
        put = object.__setattr__
        put(self, "timestamp", _timestamp(self.timestamp, "event timestamp"))
        kind = _choice(self.kind, EVENT_KINDS, "event kind")
        put(self, "kind", kind)
        if self.actor is None or self.actor == "":
            put(self, "actor", "researcher" if kind in _RESEARCHER_KINDS else "program")
        else:
            put(self, "actor", _choice(self.actor, ACTORS, "actor"))
        put(self, "note", _text(self.note, _EVENT_TEXT["note"], "event note", multiline=True))
        status = "" if self.status in (None, "") else _choice(self.status, STATUSES, "event status")
        fixed = _KIND_STATUS.get(kind, "")
        if status and fixed and status != fixed:
            raise TrackerError(f"a '{kind}' event always means status '{fixed}', not '{status}'")
        if kind == "status-changed" and not status:
            raise TrackerError("a 'status-changed' event needs an explicit status")
        put(self, "status", status)
        put(self, "severity", _severity(self.severity, "event severity"))
        if kind == "severity-changed" and not self.severity:
            raise TrackerError("a 'severity-changed' event needs the new severity")
        put(self, "amount", _amount(self.amount, "event amount"))
        put(self, "currency", _currency(self.currency, "event currency"))
        if kind == "bounty-awarded":
            if self.amount is None:
                raise TrackerError("a 'bounty-awarded' event needs an amount")
        elif self.amount is not None or self.currency:
            raise TrackerError(f"only a 'bounty-awarded' event carries an amount or currency, not '{kind}'")
        if self.due in (None, ""):
            put(self, "due", "")
        elif kind != "disclosure-requested":
            raise TrackerError(f"only a 'disclosure-requested' event carries a due date, not '{kind}'")
        else:
            put(self, "due", _timestamp(self.due, "event due date"))

    @property
    def target_status(self) -> str:
        """Status this event moves the report to, or ``""`` when it keeps the status."""
        if self.status:
            return self.status
        if self.kind == "retest":
            return "retest-done" if self.actor == "researcher" else "retest-requested"
        return _KIND_STATUS.get(self.kind, "")

    def to_dict(self) -> dict:
        return {
            "timestamp": self.timestamp,
            "kind": self.kind,
            "actor": self.actor,
            "note": self.note,
            "status": self.status,
            "severity": self.severity,
            "amount": _money(self.amount),
            "currency": self.currency,
            "due": self.due,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "Event":
        if not isinstance(data, Mapping):
            raise TrackerError(f"an event must be an object, not {type(data).__name__}")
        _check_keys(data, _EVENT_KEYS, "event")
        if "timestamp" not in data or "kind" not in data:
            raise TrackerError("an event needs 'timestamp' and 'kind'")
        return cls(**{key: data[key] for key in data})


def _tags(value: Any) -> tuple:
    if value is None:
        return ()
    if isinstance(value, str):
        value = value.split(",")
    if not isinstance(value, (list, tuple)):
        raise TrackerError(f"tags must be a list of strings, not {type(value).__name__}")
    out: list[str] = []
    for raw in value[: _MAX_TAGS * 4]:
        if not isinstance(raw, str):
            raise TrackerError(f"a tag must be a string, not {type(raw).__name__}")
        tag = _text(raw, _TAG_CHARS, "tag")
        if tag and tag not in out:
            out.append(tag)
    if len(out) > _MAX_TAGS or len(value) > _MAX_TAGS * 4:
        raise TrackerError(f"a report carries at most {_MAX_TAGS} tags")
    return tuple(out)


@dataclass(frozen=True)
class TrackedReport:
    """One report the researcher submitted, with its history.

    Instances are immutable; :func:`apply_event` returns a new one. Text fields
    are cleaned and credential-shaped content is masked when the object is
    built. ``events`` are kept in chronological order. ``severity_claimed`` is
    what the researcher submitted, ``severity_final`` the rating the program or
    platform settled on. ``disclosure_date`` is an optional planned publication
    date used by :func:`needs_attention`.
    """

    id: str
    platform: str = ""
    program: str = ""
    title: str = ""
    weakness: str = ""
    asset: str = ""
    severity_claimed: str = ""
    severity_final: str = ""
    cvss_vector: str = ""
    status: str = "draft"
    events: tuple = ()
    bounty_amount: Optional[Decimal] = None
    bounty_currency: str = ""
    notes: str = ""
    tags: tuple = ()
    disclosure_date: str = ""

    def __post_init__(self) -> None:
        put = object.__setattr__
        limits = _REPORT_TEXT
        put(self, "id", _text(self.id, limits["id"], "report id"))
        if not self.id:
            raise TrackerError("a report needs a non-empty id")
        put(self, "platform", _text(self.platform, limits["platform"], "platform").lower())
        for name in ("program", "title", "weakness", "asset"):
            put(self, name, _text(getattr(self, name), limits[name], name))
        put(self, "severity_claimed", _severity(self.severity_claimed, "claimed severity"))
        put(self, "severity_final", _severity(self.severity_final, "final severity"))
        vector = _text(self.cvss_vector, limits["cvss_vector"], "CVSS vector")
        if vector and not _CVSS_RE.fullmatch(vector):
            raise TrackerError(f"CVSS vector {_show(vector)} does not look like a CVSS vector string")
        put(self, "cvss_vector", vector)
        put(self, "status", _choice(self.status, STATUSES, "status"))
        events = self.events
        if events is None:
            events = ()
        if isinstance(events, (str, bytes, Mapping)) or not isinstance(events, (list, tuple)):
            raise TrackerError(f"events must be a list of events, not {type(events).__name__}")
        if len(events) > MAX_EVENTS_PER_REPORT:
            raise TrackerError(f"a report holds at most {MAX_EVENTS_PER_REPORT} events")
        built = [item if isinstance(item, Event) else Event.from_dict(item) for item in events]
        built.sort(key=lambda item: item.timestamp)  # stable: equal times keep their order
        put(self, "events", tuple(built))
        put(self, "bounty_amount", _amount(self.bounty_amount, "bounty amount"))
        put(self, "bounty_currency", _currency(self.bounty_currency, "bounty currency"))
        put(self, "notes", _text(self.notes, limits["notes"], "notes", multiline=True))
        put(self, "tags", _tags(self.tags))
        if self.disclosure_date in (None, ""):
            put(self, "disclosure_date", "")
        else:
            put(self, "disclosure_date", _timestamp(self.disclosure_date, "disclosure date"))

    @property
    def key(self) -> tuple:
        """Identity of a report inside one tracker file: ``(platform, id)``."""
        return (self.platform, self.id)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "platform": self.platform,
            "program": self.program,
            "title": self.title,
            "weakness": self.weakness,
            "asset": self.asset,
            "severity_claimed": self.severity_claimed,
            "severity_final": self.severity_final,
            "cvss_vector": self.cvss_vector,
            "status": self.status,
            "events": [event.to_dict() for event in self.events],
            "bounty_amount": _money(self.bounty_amount),
            "bounty_currency": self.bounty_currency,
            "notes": self.notes,
            "tags": list(self.tags),
            "disclosure_date": self.disclosure_date,
        }

    @classmethod
    def from_dict(cls, data: Any) -> "TrackedReport":
        if not isinstance(data, Mapping):
            raise TrackerError(f"a report must be an object, not {type(data).__name__}")
        _check_keys(data, _REPORT_KEYS, "report")
        if "id" not in data:
            raise TrackerError("a report needs an 'id'")
        return cls(**{key: data[key] for key in data})


def _report(value: Any) -> TrackedReport:
    if isinstance(value, TrackedReport):
        return value
    if isinstance(value, Mapping):
        return TrackedReport.from_dict(value)
    raise TrackerError(f"expected a TrackedReport or a dict, not {type(value).__name__}")


def _reports(values: Any) -> list[TrackedReport]:
    if isinstance(values, (TrackedReport, Mapping, str, bytes)) or not isinstance(values, Iterable):
        raise TrackerError("expected a list of reports")
    taken = list(itertools.islice(values, MAX_REPORTS + 1))
    if len(taken) > MAX_REPORTS:
        raise TrackerError(f"at most {MAX_REPORTS} reports are handled at once")
    return [_report(value) for value in taken]


# --------------------------------------------------------------------------- state machine

def apply_event(report: Any, event: Any, *, force: bool = False) -> TrackedReport:
    """Return a new report with ``event`` added and the status updated.

    Raises :class:`TransitionError` when the event is older than the latest
    recorded one or asks for a status :data:`ALLOWED_TRANSITIONS` does not allow
    from the current status. ``force=True`` accepts both, for importing a messy
    history: the event is then inserted at its chronological position, and it
    changes the status, the final severity and the disclosure date only when it
    is not older than every event already recorded. A bounty always adds to
    ``bounty_amount``; an award in a different currency than the recorded one is
    a :class:`TrackerError` even with ``force`` because the two cannot be summed.
    """
    report = _report(report)
    if isinstance(event, Mapping):
        event = Event.from_dict(event)
    if not isinstance(event, Event):
        raise TrackerError(f"expected an Event or a dict, not {type(event).__name__}")
    events = list(report.events)
    if len(events) >= MAX_EVENTS_PER_REPORT:
        raise TrackerError(f"a report holds at most {MAX_EVENTS_PER_REPORT} events")
    latest = not events or event.timestamp >= events[-1].timestamp
    if not latest and not force:
        raise TransitionError(
            f"report {report.id}: the '{event.kind}' event at {event.timestamp} is earlier than "
            f"the latest recorded event at {events[-1].timestamp}; pass force=True to insert "
            "an older event while importing history"
        )
    changes: dict[str, Any] = {}
    target = event.target_status
    if target and target != report.status:
        allowed = ALLOWED_TRANSITIONS[report.status]
        if target not in allowed and not force:
            options = ", ".join(allowed) if allowed else "none (terminal status)"
            raise TransitionError(
                f"report {report.id}: a '{event.kind}' event cannot move the report from "
                f"'{report.status}' to '{target}'; allowed next statuses: {options}; "
                "pass force=True to record it anyway"
            )
        if latest:
            changes["status"] = target
    if latest and event.severity:
        changes["severity_final"] = event.severity
    if latest and event.due:
        changes["disclosure_date"] = event.due
    if event.amount is not None:
        if report.bounty_currency and event.currency and report.bounty_currency != event.currency:
            raise TrackerError(
                f"report {report.id}: the award is in {event.currency} but the recorded bounty is in "
                f"{report.bounty_currency}; amounts in different currencies are not added together"
            )
        total = _DECIMAL.add(report.bounty_amount or Decimal(0), event.amount)
        if total > _MAX_AMOUNT:
            raise TrackerError(f"report {report.id}: the bounty total is outside the supported range")
        changes["bounty_amount"] = total
        changes["bounty_currency"] = report.bounty_currency or event.currency
    position = bisect.bisect_right([item.timestamp for item in events], event.timestamp)
    events.insert(position, event)
    return replace(report, events=tuple(events), **changes)


# --------------------------------------------------------------------------- durations

def _human(seconds: int) -> str:
    """Compact duration: ``12d 3h``, ``5h 20m``, ``40m``."""
    minutes = max(int(seconds), 0) // 60
    days, rest = divmod(minutes, 1440)
    hours, mins = divmod(rest, 60)
    if days:
        return f"{days}d {hours}h" if hours and days < 14 else f"{days}d"
    if hours:
        return f"{hours}h {mins}m" if mins else f"{hours}h"
    return f"{mins}m" if mins else "under 1m"


def _days_phrase(seconds: int) -> str:
    days = max(int(seconds), 0) // 86400
    if days == 0:
        return "less than a day"
    return "1 day" if days == 1 else f"{days} days"


def _day(stamp: str) -> str:
    return stamp[:10]


def _event_label(event: Event, *, amounts: bool = True) -> str:
    label = _KIND_LABELS[event.kind]
    if event.kind == "severity-changed":
        return f"{label} to {event.severity}"
    if event.kind == "bounty-awarded" and amounts:
        return f"{label} ({_money(event.amount)} {event.currency})".replace(" )", ")")
    if event.kind == "status-changed":
        return f"{label} to {event.status}"
    if event.kind == "disclosure-requested" and event.due:
        return f"{label} for {_day(event.due)}"
    return label


# --------------------------------------------------------------------------- timeline

def timeline(report: Any) -> list[dict]:
    """Events in chronological order with the time since the previous and the first one."""
    report = _report(report)
    rows: list[dict] = []
    first = previous = None
    for index, event in enumerate(report.events):
        moment = _epoch(event.timestamp)
        if first is None:
            first = moment
        gap = None if previous is None else moment - previous
        rows.append({
            "index": index,
            "timestamp": event.timestamp,
            "kind": event.kind,
            "label": _event_label(event),
            "actor": event.actor,
            "status": event.target_status,
            "severity": event.severity,
            "amount": _money(event.amount),
            "currency": event.currency,
            "note": event.note,
            "since_previous_seconds": gap,
            "since_previous": "" if gap is None else _human(gap),
            "since_first_seconds": moment - first,
            "since_first": _human(moment - first),
        })
        previous = moment
    return rows


_MD_ESCAPE_RE = re.compile(r"([\\`*_{}\[\]()#|~!@$^])")
_MD_LINK_RE = re.compile(r"(?i)(://|(?<=www)\.)")
_MD_ORDERED_RE = re.compile(r"(\d{1,9})([.)])")


def _md(text: str, limit: int = 400) -> str:
    """One line of untrusted text that renders literally in Markdown, also inside a table."""
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "\u2026"
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = _MD_ESCAPE_RE.sub(r"\\\1", text)
    text = _MD_LINK_RE.sub(r"\\\1", text)
    if text[:1] in ("+", "-", "="):
        return "\\" + text
    match = _MD_ORDERED_RE.match(text)
    if match:
        return f"{match.group(1)}\\{text[match.end(1):]}"
    return text


def render_timeline_markdown(report: Any, *, include_notes: bool = True, include_amounts: bool = False) -> str:
    """Disclosure-timeline table for a write-up, as Markdown.

    Every value taken from the report is escaped so that it renders as literal
    text. Bounty amounts are left out unless ``include_amounts`` is set, because
    many programs ask that they stay private; ``include_notes=False`` drops the
    note column. The result is a draft for the researcher to edit.
    """
    report = _report(report)
    where = ", ".join(_md(part, 120) for part in (report.platform, report.program) if part)
    head = f"Report {_md(report.id, 80)}"
    if report.title:
        head += f": {_md(report.title, 300)}"
    if where:
        head += f" ({where})"
    lines = ["## Disclosure timeline", "", head, ""]
    if not report.events:
        lines.append("No events are recorded for this report.")
        return "\n".join(lines) + "\n"
    columns = ["Date (UTC)", "Event", "By", "Since previous"] + (["Note"] if include_notes else [])
    lines.append("| " + " | ".join(columns) + " |")
    lines.append("| " + " | ".join("---" for _ in columns) + " |")
    previous = None
    for event in report.events:
        moment = _epoch(event.timestamp)
        cells = [
            f"{event.timestamp[:10]} {event.timestamp[11:16]}",
            _md(_event_label(event, amounts=include_amounts)),
            event.actor.capitalize(),
            "" if previous is None else _human(moment - previous),
        ]
        if include_notes:
            cells.append(_md(event.note))
        lines.append("| " + " | ".join(cells) + " |")
        previous = moment
    lines += ["", "Times are UTC, as recorded by the researcher."]
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- metrics

@dataclass(frozen=True)
class SlaMetrics:
    """Response times of one report, in seconds from its submission.

    A value is ``None`` when the events do not hold it. ``waiting_on`` is
    ``"researcher"``, ``"program"`` or ``"nobody"``; ``waiting_seconds`` needs
    ``now`` and is ``None`` without it.
    """

    report_id: str
    status: str
    submitted_at: Optional[str] = None
    first_response_at: Optional[str] = None
    triaged_at: Optional[str] = None
    bounty_at: Optional[str] = None
    resolved_at: Optional[str] = None
    time_to_first_response_seconds: Optional[int] = None
    time_to_triage_seconds: Optional[int] = None
    time_to_bounty_seconds: Optional[int] = None
    time_to_resolution_seconds: Optional[int] = None
    waiting_on: str = "nobody"
    waiting_since: Optional[str] = None
    waiting_seconds: Optional[int] = None
    now: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "status": self.status,
            "submitted_at": self.submitted_at,
            "first_response_at": self.first_response_at,
            "triaged_at": self.triaged_at,
            "bounty_at": self.bounty_at,
            "resolved_at": self.resolved_at,
            "time_to_first_response_seconds": self.time_to_first_response_seconds,
            "time_to_triage_seconds": self.time_to_triage_seconds,
            "time_to_bounty_seconds": self.time_to_bounty_seconds,
            "time_to_resolution_seconds": self.time_to_resolution_seconds,
            "waiting_on": self.waiting_on,
            "waiting_since": self.waiting_since,
            "waiting_seconds": self.waiting_seconds,
            "waiting_for": None if self.waiting_seconds is None else _human(self.waiting_seconds),
            "now": self.now,
        }


def _submitted_index(events: list) -> Optional[int]:
    for index, event in enumerate(events):
        if event.target_status == "submitted":
            return index
    return None


def _last_index(events: list, test: Any) -> Optional[int]:
    for index in range(len(events) - 1, -1, -1):
        if test(events[index]):
            return index
    return None


def _waiting(report: TrackedReport, events: list) -> tuple[str, Optional[str]]:
    """Who owes the next step and since when. ``events`` excludes private notes."""
    status = report.status
    last = events[-1].timestamp if events else None
    if status in _SETTLED:
        return "nobody", None
    if status == "draft":
        return "researcher", last
    if status in ("needs-more-info", "retest-requested"):
        asked = _last_index(events, lambda event: event.target_status == status)
        if asked is None:
            return "researcher", last
        if status == "needs-more-info":
            for event in events[asked + 1:]:
                if event.actor == "researcher":
                    return "program", event.timestamp
        return "researcher", events[asked].timestamp
    # The program's move: since the researcher's first message they have not answered,
    # or since their own last action when the researcher has sent nothing after it.
    replied = _last_index(events, lambda event: event.actor != "researcher")
    start = 0 if replied is None else replied + 1
    submitted = _submitted_index(events)
    if submitted is not None:
        start = max(start, submitted)
    for event in events[start:]:
        if event.actor == "researcher":
            return "program", event.timestamp
    return "program", last if replied is None else events[replied].timestamp


def sla_metrics(report: Any, *, now: Any = None) -> SlaMetrics:
    """Time to first response, triage, bounty and resolution, and the current wait.

    Everything is read from the events. The clock is never consulted: pass
    ``now`` (ISO 8601 string or datetime) to get ``waiting_seconds``.
    """
    report = _report(report)
    now_stamp = None if now is None else _timestamp(now, "now")
    events = [event for event in report.events if event.kind != "note"]
    found: dict[str, Optional[str]] = {
        "submitted": None, "response": None, "triage": None, "bounty": None, "resolved": None,
    }
    submitted = _submitted_index(events)
    if submitted is not None:
        found["submitted"] = events[submitted].timestamp
        for event in events[submitted + 1:]:
            target = event.target_status
            if found["response"] is None and event.actor != "researcher":
                found["response"] = event.timestamp
            if found["triage"] is None and target in _TRIAGE_DECISIONS:
                found["triage"] = event.timestamp
            if found["bounty"] is None and event.kind == "bounty-awarded":
                found["bounty"] = event.timestamp
            if found["resolved"] is None and target == "resolved":
                found["resolved"] = event.timestamp

    def since_submission(stamp: Optional[str]) -> Optional[int]:
        if stamp is None or found["submitted"] is None:
            return None
        return _epoch(stamp) - _epoch(found["submitted"])

    who, since = _waiting(report, events)
    waiting = None
    if now_stamp is not None and since is not None:
        waiting = max(_epoch(now_stamp) - _epoch(since), 0)
    return SlaMetrics(
        report_id=report.id,
        status=report.status,
        submitted_at=found["submitted"],
        first_response_at=found["response"],
        triaged_at=found["triage"],
        bounty_at=found["bounty"],
        resolved_at=found["resolved"],
        time_to_first_response_seconds=since_submission(found["response"]),
        time_to_triage_seconds=since_submission(found["triage"]),
        time_to_bounty_seconds=since_submission(found["bounty"]),
        time_to_resolution_seconds=since_submission(found["resolved"]),
        waiting_on=who,
        waiting_since=since,
        waiting_seconds=waiting,
        now=now_stamp,
    )


# --------------------------------------------------------------------------- attention list

def _thresholds(value: Any) -> dict[str, float]:
    merged: dict[str, float] = dict(DEFAULT_THRESHOLDS)
    if value is None:
        return merged
    if not isinstance(value, Mapping):
        raise TrackerError(f"thresholds must be a mapping, not {type(value).__name__}")
    for key, days in value.items():
        if key not in DEFAULT_THRESHOLDS:
            raise TrackerError(
                f"unknown threshold {_show(key)}; expected one of: {', '.join(DEFAULT_THRESHOLDS)}"
            )
        if isinstance(days, bool) or not isinstance(days, (int, float)) or not 0 <= days <= 3650:
            raise TrackerError(f"threshold '{key}' must be a number of days between 0 and 3650")
        merged[key] = days
    return merged


def needs_attention(reports: Any, *, now: Any, thresholds: Optional[Mapping] = None) -> list[dict]:
    """Reports worth a look today, most pressing first, with a reason and a next step.

    Order: reports waiting on the researcher (more information or a retest was
    asked for), reports where the program owes a reply and has been silent
    beyond ``no_response_days``, triaged or accepted reports without a
    resolution beyond ``unresolved_days``, and planned disclosure dates within
    ``disclosure_window_days``. The suggested next step is always to provide
    something or to send one polite follow-up.
    """
    now_stamp = _timestamp(now, "now")
    limits = _thresholds(thresholds)
    now_seconds = _epoch(now_stamp)
    items: list[dict] = []

    def add(report: TrackedReport, metrics: SlaMetrics, priority: int, category: str,
            waited: Optional[int], reason: str, step: str) -> None:
        items.append({
            "report_id": report.id,
            "platform": report.platform,
            "program": report.program,
            "title": report.title,
            "status": report.status,
            "category": category,
            "priority": priority,
            "waiting_on": metrics.waiting_on,
            "waiting_days": None if waited is None else waited // 86400,
            "reason": reason,
            "next_step": step,
        })

    for report in _reports(reports):
        metrics = sla_metrics(report, now=now_stamp)
        waited = metrics.waiting_seconds
        waited_days = None if waited is None else waited / 86400
        ago = "at an unrecorded time" if waited is None else f"{_days_phrase(waited)} ago"
        status = report.status

        if metrics.waiting_on == "researcher" and status in ("needs-more-info", "retest-requested"):
            if waited_days is None or waited_days >= limits["researcher_days"]:
                if status == "needs-more-info":
                    add(report, metrics, 1, "waiting-on-researcher", waited,
                        f"The program asked for more information {ago} and no reply from you is recorded.",
                        "Provide the requested information, or tell the program when you will be able to.")
                else:
                    add(report, metrics, 1, "waiting-on-researcher", waited,
                        f"A retest was requested {ago} and no retest result is recorded.",
                        "Retest within the program's rules and share the result, or say when you can.")

        unanswered = metrics.waiting_since is not None and _is_researcher_stamp(report, metrics.waiting_since)
        program_owes_reply = metrics.waiting_on == "program" and (
            status in ("submitted", "needs-more-info", "retest-done") or unanswered
        )
        if program_owes_reply and waited_days is not None and waited_days >= limits["no_response_days"]:
            if metrics.first_response_at is None and status == "submitted":
                reason = f"No response from the program is recorded {_days_phrase(waited)} after submission."
            elif unanswered:
                reason = f"Your last message has had no recorded reply for {_days_phrase(waited)}."
            else:
                reason = (
                    f"The last recorded update from the program was {_days_phrase(waited)} ago "
                    f"and the status is still {status}."
                )
            add(report, metrics, 2, "no-response", waited, reason,
                "Send one short, polite follow-up asking for a status update; "
                "followup_draft() prepares a draft for you to edit.")

        entered = _last_index(list(report.events), lambda event: event.target_status == status)
        if status in ("triaged", "accepted") and entered is not None:
            open_for = max(now_seconds - _epoch(report.events[entered].timestamp), 0)
            if open_for / 86400 >= limits["unresolved_days"]:
                add(report, metrics, 3, "unresolved", open_for,
                    f"The report was {status} {_days_phrase(open_for)} ago and no resolution is recorded.",
                    "Ask politely whether there is any news on the fix. Fixes can take time, "
                    "so a brief check-in is enough.")

        if report.disclosure_date and status not in ("disclosed", "closed"):
            until = _epoch(report.disclosure_date) - now_seconds
            if until / 86400 <= limits["disclosure_window_days"]:
                day = _day(report.disclosure_date)
                if until >= 0:
                    reason = f"The planned disclosure date ({day}) is in {_days_phrase(until)}; the status is {status}."
                else:
                    reason = f"The planned disclosure date ({day}) passed {_days_phrase(-until)} ago; the status is {status}."
                add(report, metrics, 4, "disclosure-approaching", None, reason,
                    "Check with the program that the date still suits them and follow the program's "
                    "disclosure policy. Agree a new date together if the fix is not ready.")

    items.sort(key=lambda item: (
        item["priority"], -(item["waiting_days"] or 0), item["platform"], item["report_id"], item["category"],
    ))
    return items


def _is_researcher_stamp(report: TrackedReport, stamp: str) -> bool:
    """True when the wait started with a message from the researcher (not a program action)."""
    return any(
        event.timestamp == stamp and event.actor == "researcher" and event.kind != "note"
        for event in report.events
    )


# --------------------------------------------------------------------------- drafts

# Phrases that turn a technical point into pressure: a threat to publish, a time
# limit with a consequence, legal or media escalation, a demand for payment.
_PRESSURE_PATTERNS = tuple(re.compile(pattern, re.IGNORECASE | re.ASCII) for pattern in (
    r"\b(?:i|we)(?:'ll| will| shall| am going to| are going to| intend to| plan to| might| may| would)\b"
    r".{0,80}\b(?:publish|publici[sz]e|disclos\w{0,6}|go(?:ing)? public|tweet|post (?:it|this)|blog"
    r"|the press|the media|journalists?|lawyers?|legal|sue|sell)\b",
    r"\bgo(?:ing|es)? public\b",
    r"\bfull disclosure\b",
    r"\b(?:or else|ultimatum|final (?:notice|warning)|last (?:chance|warning))\b",
    r"\b(?:my|our|a|the|hard|firm|final) deadline (?:is|of|for|to|expires|passes)\b",
    r"\b(?:you have|you've got|you are given|i give you|we give you)\b.{0,40}"
    r"\b(?:until|\d{1,4} (?:hours?|days?|weeks?))\b",
    r"\b(?:respond|reply|answer|fix|patch|pay|resolve|act)\w{0,3}\b.{0,60}"
    r"\b(?:within|in) \d{1,4} (?:hours?|days?|weeks?)\b.{0,80}\bor\b",
    r"\bunless (?:you|this|it|the)\b.{0,80}\b(?:i|we)\b",
    r"\b(?:lawyers?|attorneys?|legal action|lawsuit|sue you)\b",
    r"\b(?:i|we) (?:demand|insist|expect payment|require payment)\b",
    r"\byou must\b",
    r"\b(?:pay|bounty|reward)\b.{0,60}\bor (?:i|we)\b",
))


def _reads_as_pressure(text: str) -> bool:
    return any(pattern.search(text) for pattern in _PRESSURE_PATTERNS)


def _points(value: Any) -> tuple[list[str], int]:
    """Cleaned technical points and the number left out by the pressure screen."""
    if value is None:
        return [], 0
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        raise TrackerError(f"points must be a list of strings, not {type(value).__name__}")
    if len(value) > _MAX_POINTS:
        raise TrackerError(f"at most {_MAX_POINTS} points fit in one draft")
    kept: list[str] = []
    dropped = 0
    for raw in value:
        if not isinstance(raw, str):
            raise TrackerError(f"a point must be a string, not {type(raw).__name__}")
        point = _text(raw, _MAX_POINT_CHARS, "point")
        if not point:
            continue
        if _reads_as_pressure(point):
            dropped += 1
        elif point not in kept:
            kept.append(point)
    return kept, dropped


_GREETINGS = {"neutral": "Hello", "friendly": "Hi", "formal": "Dear"}
_THANKS = {
    "neutral": "Thank you for your time.",
    "friendly": "Thanks a lot for your work on this.",
    "formal": "Thank you for your attention to this report.",
}
_SIGN_OFF = {"neutral": "Kind regards,", "friendly": "Best wishes,", "formal": "Yours sincerely,"}


def _greeting(report: TrackedReport, tone: str) -> str:
    team = "security team" if tone == "formal" else "team"
    if report.program:
        return f"{_GREETINGS[tone]} {_md(report.program, 120)} {team},"
    return f"{_GREETINGS[tone]} {team},"


def _ident(report: TrackedReport) -> str:
    text = f"report {_md(report.id, 80)}"
    if report.title:
        text += f', "{_md(report.title, 300)}"'
    return text


def _closing(tone: str, dropped: int) -> list[str]:
    lines = ["", _THANKS[tone], "", _SIGN_OFF[tone], "[your name]"]
    if dropped:
        noun = "point was" if dropped == 1 else "points were"
        lines += ["", (
            f"[Note for you, remove before sending: {dropped} {noun} left out because the wording "
            "read as pressure. Keep to technical facts and dates.]"
        )]
    return lines


def _last_program_event(report: TrackedReport) -> Optional[Event]:
    for event in reversed(report.events):
        if event.actor != "researcher" and event.kind != "note":
            return event
    return None


def _facts(report: TrackedReport, metrics: SlaMetrics) -> list[str]:
    lines = ["For reference, my records show:"]
    if metrics.submitted_at:
        lines.append(f"- Submitted: {_day(metrics.submitted_at)} (UTC)")
    answer = _last_program_event(report)
    if answer is not None:
        lines.append(
            f"- Last update from your side: {_day(answer.timestamp)} "
            f"({_md(_event_label(answer, amounts=False)).lower()})"
        )
    else:
        lines.append("- No response from your side is recorded yet")
    lines.append(f"- Status in my records: {report.status}")
    if report.severity_final or report.severity_claimed:
        rated = report.severity_final or "not recorded"
        claimed = report.severity_claimed or "not recorded"
        lines.append(f"- Severity: submitted as {claimed}, current rating {rated}")
    if metrics.waiting_on == "program" and metrics.waiting_since and metrics.waiting_seconds is not None:
        lines.append(
            f"- Open on your side since: {_day(metrics.waiting_since)} ({_days_phrase(metrics.waiting_seconds)})"
        )
    return lines


def followup_draft(report: Any, *, now: Any, tone: str = "neutral", points: Any = None,
                   request: str = "status") -> str:
    """A short, courteous follow-up for the researcher to edit and send themselves.

    The draft states recorded facts and dates, then asks for a status update
    (``request="status"``) or a severity reassessment (``request="severity"``,
    which needs the researcher's technical reasons in ``points``). When the
    report is waiting on the researcher, the draft is a reply that provides the
    requested information instead. The text is Markdown-flavoured: values taken
    from the report are escaped so that they render literally. Nothing is sent.
    """
    report = _report(report)
    now_stamp = _timestamp(now, "now")
    tone = _choice(tone, TONES, "tone")
    request = _choice(request, ("status", "severity"), "request")
    kept, dropped = _points(points)
    if report.status == "draft":
        raise TrackerError(f"report {report.id} is still a draft; there is nothing to follow up on yet")
    if request == "severity" and not kept:
        raise TrackerError("a severity reassessment request needs at least one technical point")
    metrics = sla_metrics(report, now=now_stamp)
    ident = _ident(report)
    bullets = [f"- {_md(point, _MAX_POINT_CHARS)}" for point in kept]
    lines = [_greeting(report, tone), ""]
    asked = _last_index(list(report.events), lambda event: event.target_status == report.status)
    asked_on = f" on {_day(report.events[asked].timestamp)}" if asked is not None else ""

    if request == "severity":
        lines += [f"I am writing about {ident}.", ""] + _facts(report, metrics) + [
            "",
            "I would like to ask whether the severity could be looked at again, for these technical reasons:",
        ] + bullets + [
            "",
            "Could you take another look at the rating in light of these points? If the current "
            "rating stands, a short note on which factor I have misjudged would help me calibrate "
            "future reports.",
        ]
    elif metrics.waiting_on == "researcher" and report.status == "needs-more-info":
        lines += [
            f"Thank you for your message{asked_on} about {ident}. Here is the information you asked for:",
        ] + (bullets or ["- [add the requested details here]"]) + [
            "", "Please let me know if anything else would help.",
        ]
    elif metrics.waiting_on == "researcher" and report.status == "retest-requested":
        lines += [
            f"Thank you for the retest request{asked_on} for {ident}.", "",
            "[Add the retest result here: what was tested, when, and what was observed.]",
        ] + bullets + ["", "Please let me know if you would like me to check anything else."]
    elif report.status in _REJECTED_STATES:
        lines += [
            f"I am writing about {ident}, which was closed as {report.status}{asked_on}.", "",
            "If you are able to share a little more about the reasoning, it would help me understand "
            "the decision and improve future reports. I understand if that is not possible.",
        ] + (["", "For context:"] + bullets if bullets else [])
    elif report.status in _SETTLED:
        lines += [
            f"I am writing about {ident}. My records show it as {report.status}{asked_on}.", "",
            "If anything further is needed from my side, I am glad to help.",
        ] + (["", "For context:"] + bullets if bullets else [])
    else:
        lines += [f"I am following up on {ident}.", ""] + _facts(report, metrics) + [
            "",
            "Could you share a short status update when you have a moment? If anything further "
            "would help from my side (more detail, reproduction steps or a retest), I am glad to "
            "provide it.",
        ] + (["", "A few points that may be useful context:"] + bullets if bullets else [])
    return "\n".join(lines + _closing(tone, dropped)) + "\n"


def severity_reassessment_draft(report: Any, *, points: Any, assumptions: Any = None,
                                tone: str = "neutral") -> str:
    """A structured request to look at the severity again, for the researcher to edit and send.

    Four parts: what was reported, what the current rating assumes, which facts
    point to a different rating, and what is requested. ``points`` are the
    researcher's technical facts (at least one). ``assumptions`` are the reasons
    the program gave for the current rating; when they are not supplied the note
    of the latest ``severity-changed`` event is quoted, and without that a
    placeholder is left for the researcher to fill in.
    """
    report = _report(report)
    tone = _choice(tone, TONES, "tone")
    kept, dropped = _points(points)
    assumed, dropped_assumed = _points(assumptions)
    if not kept:
        raise TrackerError("a severity reassessment request needs at least one technical point")
    metrics = sla_metrics(report)
    change = None
    for event in reversed(report.events):
        if event.kind == "severity-changed":
            change = event
            break

    reported = ["**What was reported**", ""]
    summary = _md(report.title, 300) if report.title else f"Report {_md(report.id, 80)}"
    details = []
    if report.weakness:
        details.append(f"weakness class: {_md(report.weakness, 120)}")
    if report.asset:
        details.append(f"affected asset: {_md(report.asset, 300)}")
    if metrics.submitted_at:
        details.append(f"submitted on {_day(metrics.submitted_at)} (UTC)")
    if report.severity_claimed:
        details.append(f"submitted severity: {report.severity_claimed}")
    if report.cvss_vector:
        details.append(f"submitted vector: {_md(report.cvss_vector, 256)}")
    reported.append(summary + (" (" + "; ".join(details) + ")." if details else "."))

    current = ["", "**What the current rating assumes**", ""]
    if report.severity_final:
        when = f", changed on {_day(change.timestamp)}" if change is not None else ""
        current.append(f"The report is currently rated {report.severity_final}{when}.")
    else:
        current.append("No final rating is recorded in my notes yet.")
    if assumed:
        current.append("As I understand it, the rating assumes:")
        current += [f"- {_md(item, _MAX_POINT_CHARS)}" for item in assumed]
    elif change is not None and change.note:
        current.append(f"The note recorded with that change reads: \"{_md(change.note, 600)}\"")
    else:
        current.append("[Summarise the reasoning you were given for the rating, in the program's own words where possible.]")

    facts = ["", "**Facts that point to a different rating**", ""]
    facts += [f"- {_md(point, _MAX_POINT_CHARS)}" for point in kept]

    asked = [
        "", "**What is requested**", "",
        "Could you review the rating against the facts above? If it stands, a short note on which "
        "factor I have misjudged would help me calibrate future reports. I am glad to provide "
        "further detail, or a demonstration within the program's rules, if that is useful.",
    ]
    lines = [
        _greeting(report, tone), "",
        f"I would like to ask for a second look at the severity of {_ident(report)}.", "",
    ] + reported + current + facts + asked
    return "\n".join(lines + _closing(tone, dropped + dropped_assumed)) + "\n"


# --------------------------------------------------------------------------- statistics

def _outcome(report: TrackedReport) -> str:
    """``accepted``, a closing decision, ``pending`` or ``unknown`` for one report."""
    status = report.status
    if status in _ACCEPTED_STATES:
        return "accepted"
    if status in _REJECTED_STATES:
        return status
    if status in ("disclosed", "closed"):
        for event in reversed(report.events):
            target = event.target_status
            if target in _ACCEPTED_STATES:
                return "accepted"
            if target in _REJECTED_STATES:
                return target
        if report.bounty_amount:
            return "accepted"
        return "unknown"
    return "pending"


def _grouped(values: Iterable[str]) -> list[tuple[str, int]]:
    """Counts per value, case-insensitively, labelled with the most common spelling."""
    spellings: dict[str, dict[str, int]] = {}
    for value in values:
        label = value or _UNSPECIFIED
        bucket = spellings.setdefault(label.casefold(), {})
        bucket[label] = bucket.get(label, 0) + 1
    rows = []
    for bucket in spellings.values():
        label = min(bucket, key=lambda name: (-bucket[name], name))
        rows.append((label, sum(bucket.values())))
    rows.sort(key=lambda row: (-row[1], row[0].casefold(), row[0]))
    return rows


def _label_of(value: str, labels: Mapping[str, str]) -> str:
    return labels[(value or _UNSPECIFIED).casefold()]


def _rate(part: int, whole: int) -> Optional[float]:
    return round(part / whole, 4) if whole else None


def _median_decimal(values: list) -> Decimal:
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return _DECIMAL.divide(_DECIMAL.add(ordered[middle - 1], ordered[middle]), Decimal(2))


def _median_block(values: list) -> dict:
    if not values:
        return {"count": 0, "median_seconds": None, "median_days": None}
    median = statistics.median(values)
    return {
        "count": len(values),
        "median_seconds": int(median),
        "median_days": round(median / 86400, 2),
    }


def stats(reports: Any, *, now: Any = None) -> dict:
    """Counts, rates, severity agreement, bounties, response times and monthly activity.

    The result is a plain JSON-serialisable dict. Rates are fractions of the
    *decided* reports (accepted, duplicate, informative, not-applicable,
    out-of-scope); pending and unknown reports are left out of the denominator.
    Bounty totals and medians are given per currency as decimal strings and
    never converted. ``now`` only affects ``open.median_waiting_seconds``.
    """
    reports = _reports(reports)
    now_stamp = None if now is None else _timestamp(now, "now")
    outcomes = [_outcome(report) for report in reports]
    metrics = [sla_metrics(report, now=now_stamp) for report in reports]

    by_status = {name: 0 for name in STATUSES}
    for report in reports:
        by_status[report.status] += 1
    outcome_counts = {name: outcomes.count(name) for name in _OUTCOMES + ("pending", "unknown")}
    decided = sum(outcome_counts[name] for name in _OUTCOMES)

    def severity_counts(attribute: str) -> dict:
        counts = {name: 0 for name in SEVERITY_ORDER}
        counts[_UNSPECIFIED] = 0
        for report in reports:
            counts[getattr(report, attribute) or _UNSPECIFIED] += 1
        return {name: count for name, count in counts.items() if count}

    compared = [
        _SEVERITY_RANK[report.severity_final] - _SEVERITY_RANK[report.severity_claimed]
        for report in reports if report.severity_claimed and report.severity_final
    ]
    average = round(sum(compared) / len(compared), 3) if compared else None
    severity = {
        "compared": len(compared),
        "agreed": sum(1 for delta in compared if delta == 0),
        "raised": sum(1 for delta in compared if delta > 0),
        "lowered": sum(1 for delta in compared if delta < 0),
        "agreement_rate": _rate(sum(1 for delta in compared if delta == 0), len(compared)),
        "average_change": average,
        "direction": None if average is None else (
            "lowered" if average < 0 else "raised" if average > 0 else "unchanged"
        ),
    }

    paid: dict[str, list] = {}
    for report in reports:
        if report.bounty_amount:
            paid.setdefault(report.bounty_currency or _UNSPECIFIED, []).append(report.bounty_amount)
    bounties = {}
    for currency in sorted(paid):
        amounts = paid[currency]
        total = Decimal(0)
        for amount in amounts:
            total = _DECIMAL.add(total, amount)
        bounties[currency] = {
            "count": len(amounts),
            "total": _money(total),
            "median": _money(_median_decimal(amounts)),
            "max": _money(max(amounts)),
        }

    weakness_rows = _grouped(report.weakness for report in reports)
    weakness_labels = {label.casefold(): label for label, _count in weakness_rows}
    per_weakness: dict[str, dict] = {
        label: dict({"total": count}, **{name: 0 for name in _OUTCOMES + ("pending", "unknown")})
        for label, count in weakness_rows
    }
    for report, outcome in zip(reports, outcomes):
        per_weakness[_label_of(report.weakness, weakness_labels)][outcome] += 1
    for row in per_weakness.values():
        row_decided = sum(row[name] for name in _OUTCOMES)
        row["decided"] = row_decided
        row["acceptance_rate"] = _rate(row["accepted"], row_decided)

    monthly: dict[str, dict] = {}

    def bump(stamp: Optional[str], name: str) -> None:
        if stamp:
            month = monthly.setdefault(
                stamp[:7], {"submitted": 0, "triaged": 0, "resolved": 0, "bounty_awards": 0}
            )
            month[name] += 1

    for report, metric in zip(reports, metrics):
        bump(metric.submitted_at, "submitted")
        bump(metric.triaged_at, "triaged")
        bump(metric.resolved_at, "resolved")
        for event in report.events:
            if event.kind == "bounty-awarded":
                bump(event.timestamp, "bounty_awards")

    waits = [metric.waiting_seconds for metric in metrics
             if metric.waiting_on != "nobody" and metric.waiting_seconds is not None]
    return {
        "total": len(reports),
        "now": now_stamp,
        "by_status": {name: count for name, count in by_status.items() if count},
        "by_platform": dict(_grouped(report.platform for report in reports)),
        "by_program": dict(_grouped(report.program for report in reports)),
        "by_weakness": dict(weakness_rows),
        "by_severity_claimed": severity_counts("severity_claimed"),
        "by_severity_final": severity_counts("severity_final"),
        "outcomes": outcome_counts,
        "decided": decided,
        "rates": {
            "acceptance": _rate(outcome_counts["accepted"], decided),
            "duplicate": _rate(outcome_counts["duplicate"], decided),
            "informative": _rate(outcome_counts["informative"], decided),
            "not_applicable": _rate(outcome_counts["not-applicable"], decided),
            "out_of_scope": _rate(outcome_counts["out-of-scope"], decided),
        },
        "severity": severity,
        "bounties": bounties,
        "response_times": {
            "first_response": _median_block(
                [m.time_to_first_response_seconds for m in metrics if m.time_to_first_response_seconds is not None]),
            "triage": _median_block(
                [m.time_to_triage_seconds for m in metrics if m.time_to_triage_seconds is not None]),
            "bounty": _median_block(
                [m.time_to_bounty_seconds for m in metrics if m.time_to_bounty_seconds is not None]),
            "resolution": _median_block(
                [m.time_to_resolution_seconds for m in metrics if m.time_to_resolution_seconds is not None]),
        },
        "by_weakness_outcome": per_weakness,
        "monthly": {month: monthly[month] for month in sorted(monthly)},
        "open": {
            "waiting_on_researcher": sum(1 for metric in metrics if metric.waiting_on == "researcher"),
            "waiting_on_program": sum(1 for metric in metrics if metric.waiting_on == "program"),
            "median_waiting_seconds": int(statistics.median(waits)) if waits else None,
        },
    }


_OUTCOME_PHRASES = {
    "duplicate": "closed as duplicate",
    "informative": "closed as informative",
    "not-applicable": "closed as not applicable",
    "out-of-scope": "closed as out of scope",
}


def lessons(reports: Any) -> list[str]:
    """Neutral observations drawn from :func:`stats`, as plain sentences.

    Only counts are stated ("reports in class X were closed as informative 3 of
    4 times"); nothing is inferred about why. A class or program needs at least
    two decided reports to be mentioned.
    """
    data = stats(reports)
    decided = data["decided"]
    out: list[str] = []
    if not data["total"]:
        return out
    if not decided:
        return [f"No decision is recorded yet for the tracked reports ({data['total']})."]
    out.append(f"{data['outcomes']['accepted']} of {decided} decided reports were accepted.")
    for name in _REJECTED_STATES:
        count = data["outcomes"][name]
        if count:
            out.append(f"{count} of {decided} decided reports were {_OUTCOME_PHRASES[name]}.")
    for label, row in data["by_weakness_outcome"].items():
        if label == _UNSPECIFIED or row["decided"] < 2:
            continue
        shown = clip(label, 80)
        out.append(f"Reports in class {shown} were accepted {row['accepted']} of {row['decided']} times.")
        for name in _REJECTED_STATES:
            if row[name] >= 2:
                out.append(
                    f"Reports in class {shown} were {_OUTCOME_PHRASES[name]} {row[name]} of {row['decided']} times."
                )
    severity = data["severity"]
    if severity["compared"]:
        out.append(
            f"The final severity matched the claimed severity in {severity['agreed']} of "
            f"{severity['compared']} rated reports; it was lowered in {severity['lowered']} and "
            f"raised in {severity['raised']}."
        )
    for key, phrase in (("first_response", "first response"), ("triage", "triage"), ("resolution", "resolution")):
        block = data["response_times"][key]
        if block["count"]:
            out.append(
                f"Median time to {phrase} was {block['median_days']} days across {block['count']} reports."
            )
    for currency, block in data["bounties"].items():
        out.append(
            f"{block['count']} reports carry a bounty in {currency}: total {block['total']}, median {block['median']}."
        )
    if decided < 10:
        out.append(f"These observations rest on {decided} decided reports; a sample this small is an indication only.")
    return out[:_MAX_LESSONS]


# --------------------------------------------------------------------------- JSON

def to_json(reports: Any) -> str:
    """Serialise reports to the versioned tracker JSON document (stable key order)."""
    listed = _reports(reports)
    seen: set = set()
    for report in listed:
        if report.key in seen:
            raise TrackerError(f"report id {_show(report.id)} appears more than once for platform {_show(report.platform)}")
        seen.add(report.key)
    document = {
        "kind": _FORMAT_KIND,
        "version": FORMAT_VERSION,
        "reports": [report.to_dict() for report in listed],
    }
    return json.dumps(document, ensure_ascii=False, sort_keys=True, indent=2)


def _reject_constant(name: str) -> Any:
    raise TrackerError(f"the JSON holds the non-finite number {name}")


def _reject_float(text: str) -> Any:
    raise TrackerError("the JSON holds a floating-point number; amounts are decimal strings such as \"1500.00\"")


def _unique_keys(pairs: list) -> dict:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise TrackerError("the JSON holds an object with a repeated key")
    return data


def _strict_event(data: Any, where: str) -> Event:
    if not isinstance(data, dict):
        raise TrackerError(f"{where} must be an object")
    _check_keys(data, _EVENT_KEYS, where)
    _strict_text(data, _EVENT_TEXT, where)
    for key in ("timestamp", "kind"):
        if not data.get(key):
            raise TrackerError(f"{where}: field '{key}' is required")
    amount = data.get("amount")
    if amount is not None and not isinstance(amount, str):
        raise TrackerError(f"{where}: field 'amount' must be a decimal string or null")
    try:
        return Event(**data)
    except TrackerError as error:
        raise TrackerError(f"{where}: {error}") from None


def _strict_report(data: Any, where: str) -> TrackedReport:
    if not isinstance(data, dict):
        raise TrackerError(f"{where} must be an object")
    _check_keys(data, _REPORT_KEYS, where)
    _strict_text(data, _REPORT_TEXT, where)
    if not data.get("id", "").strip():
        raise TrackerError(f"{where}: field 'id' is required")
    amount = data.get("bounty_amount")
    if amount is not None and not isinstance(amount, str):
        raise TrackerError(f"{where}: field 'bounty_amount' must be a decimal string or null")
    tags = data.get("tags", [])
    if not isinstance(tags, list) or len(tags) > _MAX_TAGS:
        raise TrackerError(f"{where}: field 'tags' must be a list of at most {_MAX_TAGS} strings")
    for tag in tags:
        if not isinstance(tag, str) or len(tag) > _TAG_CHARS:
            raise TrackerError(f"{where}: a tag must be a string of at most {_TAG_CHARS} characters")
    raw_events = data.get("events", [])
    if not isinstance(raw_events, list):
        raise TrackerError(f"{where}: field 'events' must be a list")
    if len(raw_events) > MAX_EVENTS_PER_REPORT:
        raise TrackerError(f"{where}: more than {MAX_EVENTS_PER_REPORT} events")
    events = [_strict_event(item, f"{where} event {index}") for index, item in enumerate(raw_events)]
    for index in range(1, len(events)):
        if events[index].timestamp < events[index - 1].timestamp:
            raise TrackerError(f"{where}: event {index} is earlier than the event before it")
    fields = {key: value for key, value in data.items() if key != "events"}
    try:
        return TrackedReport(events=tuple(events), **fields)
    except TrackerError as error:
        raise TrackerError(f"{where}: {error}") from None


def from_json(text: Any) -> list[TrackedReport]:
    """Load the document written by :func:`to_json`, validating strictly.

    Raises :class:`TrackerError` for anything unexpected: text over
    :data:`MAX_JSON_CHARS`, invalid JSON, a missing or unsupported ``version``,
    unknown fields, wrong types, values over their caps, unknown statuses or
    kinds, bad dates or amounts, events out of order, a repeated report id, or
    more than :data:`MAX_REPORTS` reports.
    """
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_JSON_CHARS:
            raise TrackerError(f"the JSON text is larger than {MAX_JSON_CHARS} bytes")
        try:
            text = bytes(text).decode("utf-8-sig")
        except UnicodeDecodeError:
            raise TrackerError("the JSON text is not valid UTF-8") from None
    if not isinstance(text, str):
        raise TrackerError(f"expected JSON text, not {type(text).__name__}")
    if len(text) > MAX_JSON_CHARS:
        raise TrackerError(f"the JSON text is larger than {MAX_JSON_CHARS} characters")
    try:
        document = json.loads(
            text, parse_constant=_reject_constant, parse_float=_reject_float, object_pairs_hook=_unique_keys,
        )
    except TrackerError:
        raise
    except (ValueError, RecursionError):
        raise TrackerError("the text is not valid JSON") from None
    if not isinstance(document, dict):
        raise TrackerError("the JSON document must be an object with 'version' and 'reports'")
    _check_keys(document, frozenset({"kind", "version", "reports"}), "document")
    version = document.get("version")
    if isinstance(version, bool) or not isinstance(version, int):
        raise TrackerError("the document needs an integer 'version' field")
    if version != FORMAT_VERSION:
        raise TrackerError(f"unsupported tracker format version {version}; this module reads version {FORMAT_VERSION}")
    if document.get("kind", _FORMAT_KIND) != _FORMAT_KIND:
        raise TrackerError("the document is not a tracker file ('kind' does not match)")
    raw = document.get("reports")
    if not isinstance(raw, list):
        raise TrackerError("the document needs a 'reports' list")
    if len(raw) > MAX_REPORTS:
        raise TrackerError(f"the document holds more than {MAX_REPORTS} reports")
    loaded: list[TrackedReport] = []
    seen: set = set()
    for index, item in enumerate(raw):
        report = _strict_report(item, f"report {index}")
        if report.key in seen:
            raise TrackerError(f"report {index}: id {_show(report.id)} appears more than once")
        seen.add(report.key)
        loaded.append(report)
    return loaded


# --------------------------------------------------------------------------- CSV import

@dataclass(frozen=True)
class CsvImportResult:
    """Reports recovered from a CSV list and what was skipped or could not be read."""

    platform: str
    reports: tuple = ()
    warnings: tuple = ()
    rows: int = 0
    skipped: int = 0
    columns: dict = field(default_factory=dict)   # tracker field -> header text it was read from

    def to_dict(self) -> dict:
        return {
            "platform": self.platform,
            "reports": [report.to_dict() for report in self.reports],
            "warnings": list(self.warnings),
            "rows": self.rows,
            "skipped": self.skipped,
            "columns": dict(self.columns),
        }


_KEY_RE = re.compile(r"[^a-z0-9]{1,64}")


def _key(text: str) -> str:
    """Header or state word reduced to lower-case words: ``Needs_More-Info`` -> ``needs more info``."""
    return _KEY_RE.sub(" ", text[:200].casefold()).strip()


_CSV_HEADERS = {
    "id": ("id", "report id", "reference", "ref", "number", "submission id", "report number", "code"),
    "title": ("title", "report title", "name", "summary", "subject"),
    "status": ("state", "status", "substate", "sub state", "report state", "report status"),
    "severity_final": ("severity", "severity rating", "final severity", "priority", "criticality", "rating"),
    "severity_claimed": ("claimed severity", "submitted severity", "researcher severity", "initial severity"),
    "bounty": ("bounty", "bounty amount", "total bounty", "reward", "amount", "payout", "awarded", "total awarded amount"),
    "currency": ("currency", "bounty currency", "reward currency"),
    "created": ("created", "created at", "submitted", "submitted at", "reported", "reported at", "submission date", "date"),
    "closed": ("closed", "closed at", "resolved at", "closed date", "resolution date", "disclosed at"),
    "program": ("program", "programme", "program name", "team", "company", "engagement", "handle"),
    "weakness": ("weakness", "cwe", "vulnerability type", "category", "vrt", "type", "bug type"),
    "asset": ("asset", "target", "scope", "domain", "url", "endpoint"),
}
_HEADER_FIELD = {alias: name for name, aliases in _CSV_HEADERS.items() for alias in aliases}

_CSV_STATES = {
    "draft": "draft",
    "new": "submitted", "open": "submitted", "pending": "submitted", "submitted": "submitted",
    "pending review": "submitted", "pending program review": "submitted", "unreviewed": "submitted",
    "needs more info": "needs-more-info", "need more info": "needs-more-info",
    "more info needed": "needs-more-info", "awaiting researcher": "needs-more-info",
    "triaged": "triaged", "in review": "triaged", "under review": "triaged",
    "duplicate": "duplicate", "dupe": "duplicate",
    "informative": "informative", "informational": "informative", "wont fix": "informative",
    "won t fix": "informative", "accepted risk": "informative",
    "not applicable": "not-applicable", "n a": "not-applicable", "na": "not-applicable",
    "invalid": "not-applicable", "rejected": "not-applicable", "spam": "not-applicable",
    "not reproducible": "not-applicable",
    "out of scope": "out-of-scope", "oos": "out-of-scope",
    "accepted": "accepted", "valid": "accepted", "confirmed": "accepted", "unresolved": "accepted",
    "resolved": "resolved", "fixed": "resolved",
    "retest requested": "retest-requested", "retesting": "retest-requested",
    "retest done": "retest-done", "retested": "retest-done",
    "disclosed": "disclosed", "public": "disclosed",
    "closed": "closed", "archived": "closed",
}
_CSV_CLOSING = frozenset({
    "duplicate", "informative", "not-applicable", "out-of-scope", "resolved", "disclosed", "closed",
})

_CSV_SYMBOLS_RE = re.compile("[$\u20ac\u00a3\u00a5\u20b9]")
_CSV_AMOUNT_RE = re.compile(
    r"(?:([A-Za-z]{3,4})[ ]{0,3})?"
    r"(\d{1,3}(?:,\d{3}){1,4}(?:\.\d{1,8})?|\d{1,13}(?:\.\d{1,8})?)"
    r"(?:[ ]{0,3}([A-Za-z]{3,4}))?",
    re.ASCII,
)


def _csv_amount(cell: str) -> tuple[Optional[Decimal], str, bool]:
    """``(amount, currency, understood)`` for a bounty cell; zero means no bounty."""
    text = _CSV_SYMBOLS_RE.sub("", cell.strip()[:64]).strip()
    if not text:
        return None, "", True
    match = _CSV_AMOUNT_RE.fullmatch(text)
    if match is None:
        return None, "", False
    number = Decimal(match.group(2).replace(",", ""))
    code = (match.group(1) or match.group(3) or "").upper()
    return (number or None), (code if number else ""), True


def _state_map(extra: Any) -> dict[str, str]:
    states = dict(_CSV_STATES)
    for status in STATUSES:
        states[_key(status)] = status
    if extra is None:
        return states
    if not isinstance(extra, Mapping) or len(extra) > 500:
        raise TrackerError("state_map must be a mapping of at most 500 state words to statuses")
    for word, status in extra.items():
        if not isinstance(word, str) or not _key(word):
            raise TrackerError("state_map keys must be non-empty strings")
        states[_key(word)] = _choice(status, STATUSES, "state_map status")
    return states


def import_platform_csv(text: Any, *, platform: str, state_map: Optional[Mapping] = None) -> CsvImportResult:
    """Read a CSV export of the researcher's own report list into tracked reports.

    The first row names the columns; common header names are recognised for id,
    title, state/status, severity, bounty, currency, created/submitted, closed,
    program, weakness and asset. ``platform`` labels every report.
    ``state_map`` adds or overrides state words (``{"Pending triage":
    "submitted"}``). A cell that starts with a spreadsheet formula character is
    prefixed with a single quote so it stays literal if the data is exported
    again. Rows without an id, with a repeated id or with an unknown state are
    skipped and named in ``warnings``; unreadable dates, severities and amounts
    are left empty with a warning. The severity column is taken as the current
    (final) rating. Raises :class:`TrackerError` when the text is too large, is
    not CSV or has no id column.
    """
    label = _text(platform, _REPORT_TEXT["platform"], "platform").lower()
    if not label:
        raise TrackerError("platform is required")
    states = _state_map(state_map)
    if isinstance(text, (bytes, bytearray)):
        if len(text) > MAX_CSV_CHARS:
            raise TrackerError(f"the CSV text is larger than {MAX_CSV_CHARS} bytes")
        text = bytes(text).decode("utf-8-sig", "replace")
    if not isinstance(text, str):
        raise TrackerError(f"expected CSV text, not {type(text).__name__}")
    if len(text) > MAX_CSV_CHARS:
        raise TrackerError(f"the CSV text is larger than {MAX_CSV_CHARS} characters")
    text = text.lstrip("\ufeff").replace("\x00", "")
    first_line = text.lstrip("\r\n").split("\n", 1)[0][:10_000]
    delimiter = max((",", ";", "\t"), key=lambda mark: (first_line.count(mark), mark == ","))

    warnings: list[str] = []

    def warn(message: str) -> None:
        if len(warnings) < _MAX_WARNINGS:
            warnings.append(message)
        elif len(warnings) == _MAX_WARNINGS:
            warnings.append("further warnings were suppressed")

    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    reports: list[TrackedReport] = []
    columns: dict[str, int] = {}
    used: dict[str, str] = {}
    seen: set = set()
    rows = skipped = 0
    header_done = False
    try:
        for row in reader:
            if not any(cell.strip() for cell in row):
                continue
            if not header_done:
                header_done = True
                for index, cell in enumerate(row[:_MAX_CSV_COLUMNS]):
                    name = _HEADER_FIELD.get(_key(cell))
                    if name and name not in columns:
                        columns[name] = index
                        used[name] = _text(cell, 80, "header")
                if "id" not in columns:
                    raise TrackerError(
                        "the CSV has no id column; expected a header such as: " + ", ".join(_CSV_HEADERS["id"])
                    )
                if "status" not in columns:
                    warn("no state/status column was found; every report is imported as submitted")
                continue
            rows += 1
            if rows > MAX_REPORTS:
                rows -= 1
                warn(f"only the first {MAX_REPORTS} rows were read")
                break
            line = reader.line_num

            def cell_of(name: str) -> str:
                index = columns.get(name)
                return row[index].strip()[:20_000] if index is not None and index < len(row) else ""

            report_id = csv_safe_cell(cell_of("id"))
            if not report_id:
                skipped += 1
                warn(f"line {line}: skipped, the id is empty")
                continue
            status = "submitted"
            if "status" in columns:
                word = cell_of("status")
                status = states.get(_key(word), "")
                if not status:
                    skipped += 1
                    warn(f"line {line}: skipped, the state {_show(word)} is not known; map it with state_map")
                    continue
            severities = {}
            for name in ("severity_final", "severity_claimed"):
                try:
                    severities[name] = _severity(cell_of(name), name)
                except TrackerError:
                    severities[name] = ""
                    warn(f"line {line}: the severity {_show(cell_of(name))} was not understood and is left empty")
            amount, currency, understood = _csv_amount(cell_of("bounty"))
            if not understood:
                warn(f"line {line}: the bounty {_show(cell_of('bounty'))} was not understood and is left empty")
            if amount is not None and amount > _MAX_AMOUNT:
                amount, currency = None, ""
                warn(f"line {line}: the bounty is outside the supported range and is left empty")
            if amount is not None and cell_of("currency"):
                try:
                    currency = _currency(cell_of("currency"), "currency")
                except TrackerError:
                    warn(f"line {line}: the currency {_show(cell_of('currency'))} was not understood")
            stamps = {}
            for name in ("created", "closed"):
                stamps[name] = ""
                if cell_of(name):
                    try:
                        stamps[name] = _timestamp(cell_of(name), name)
                    except TrackerError:
                        warn(f"line {line}: the {name} date {_show(cell_of(name))} is not ISO 8601 and is left out")
            events = []
            if stamps["created"] and status != "draft":
                events.append(Event(stamps["created"], "submitted", "researcher", "Imported from CSV"))
            if stamps["closed"] and status in _CSV_CLOSING:
                if stamps["created"] and stamps["closed"] < stamps["created"]:
                    warn(f"line {line}: the closed date is earlier than the created date and is left out")
                else:
                    events.append(Event(stamps["closed"], status, "program", "Imported from CSV"))
            try:
                report = TrackedReport(
                    id=report_id,
                    platform=label,
                    program=csv_safe_cell(cell_of("program")),
                    title=csv_safe_cell(cell_of("title")),
                    weakness=csv_safe_cell(cell_of("weakness")),
                    asset=csv_safe_cell(cell_of("asset")),
                    severity_claimed=severities["severity_claimed"],
                    severity_final=severities["severity_final"],
                    status=status,
                    events=tuple(events),
                    bounty_amount=amount,
                    bounty_currency=currency,
                )
            except TrackerError as error:
                skipped += 1
                warn(f"line {line}: skipped, {error}")
                continue
            if report.id in seen:
                skipped += 1
                warn(f"line {line}: skipped, the id {_show(report.id)} was already read")
                continue
            seen.add(report.id)
            reports.append(report)
    except csv.Error:
        raise TrackerError(f"the text could not be read as CSV near line {reader.line_num}") from None
    if not header_done:
        raise TrackerError("the CSV is empty")
    return CsvImportResult(
        platform=label,
        reports=tuple(reports),
        warnings=tuple(warnings),
        rows=rows,
        skipped=skipped,
        columns=used,
    )
