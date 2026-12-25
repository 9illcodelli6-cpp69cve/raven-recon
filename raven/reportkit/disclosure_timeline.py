"""Coordinated-disclosure timeline for one report, built from events the researcher supplies.

Purpose
    The researcher keeps their own dated record of what happened to a report:
    when it was reported, triaged, accepted, fixed, retested, disclosed, and so
    on. This module turns that list of events into a structured, neutral
    timeline:

    * **events** -- the supplied events sorted by their date, each with the days
      elapsed since the previous event and since the first report;
    * **summary** -- days-to-triage, days-to-fix and days-to-disclosure (and a
      few sibling milestones) when those labels are present, measured from the
      earliest dated event;
    * **markdown** -- a rendered timeline table for a write-up.

    ``disclosure_timeline`` builds the timeline. It is a pure text/data
    transform: nothing is sent, fetched, run, compiled or stored.

Golden rule
    This is a plain record of what the researcher supplied; it is a review aid,
    never a verdict. Nothing here says a finding is real or that a fix works, and
    no date is invented.

Limits (read before relying on a result)
    * The clock is never read. Every date comes from the researcher's own input.
      A date that is missing or cannot be parsed is marked "date to be provided"
      and that event is left out of the elapsed-day counts rather than guessed.
    * Dates are read as the calendar date written in the ISO text (``YYYY-MM-DD``,
      or the date part of an ISO date-time); the time and any offset are not used
      for the day counts, so no time zone shifts the date. Years outside
      1970-2999 are treated as unparseable.
    * Elapsed days are whole-day differences counted from the earliest dated
      event (the first recorded report). They describe the dates supplied,
      nothing more.
    * Input is treated as hostile and bounded: the number of events and the
      characters per field are capped; events past the cap are dropped and the
      result is flagged ``truncated``.
    * Credential-shaped text in a label or note is redacted with the pattern-based
      helper of ``raven.reportkit.templates``; redaction is best effort, so read
      the text before sharing it.
    * Missing inputs never raise. An empty or junk event list yields an empty
      timeline with "to be provided" slots.
"""
from __future__ import annotations

import datetime as _dt
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Optional

from raven.analyzers.base import bound, clip
from raven.reportkit.templates import redact_evidence

__all__ = [
    "SOURCE",
    "MILESTONES",
    "MAX_EVENTS",
    "MAX_LABEL_CHARS",
    "MAX_NOTE_CHARS",
    "MAX_DATE_CHARS",
    "MAX_REPORT_CHARS",
    "MAX_OUTPUT_CHARS",
    "TO_BE_PROVIDED",
    "DisclosureEvent",
    "DisclosureTimeline",
    "disclosure_timeline",
]

SOURCE = "disclosure_timeline"

# Milestones recognised for the summary. The researcher's own label text is kept
# in the output; this only decides which days-to-X values the summary reports.
MILESTONES = ("reported", "triaged", "accepted", "fixed", "retested", "disclosed", "bounty-paid")

# --------------------------------------------------------------------------- caps
MAX_EVENTS = 200
MAX_LABEL_CHARS = 120
MAX_NOTE_CHARS = 2_000
MAX_DATE_CHARS = 40
MAX_REPORT_CHARS = 200
MAX_OUTPUT_CHARS = 400_000

TO_BE_PROVIDED = "date to be provided"

# --------------------------------------------------------------------------- patterns
_DATE_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")
_NON_WORD_RE = re.compile(r"[^a-z0-9]+")
_MD_SPECIAL_RE = re.compile(r"([\\`*_\[\]<>|~&#])")

# (milestone key, keyword fragments). First match on the normalised label wins.
# These only classify a label; none is a payload or an attack instruction.
_MILESTONE_KEYWORDS = (
    ("disclosed", ("disclos", "publish", "public", "cve", "advisory")),
    ("bounty-paid", ("bounty", "reward", "payout", "paid", "payment", "bonus")),
    ("retested", ("retest", "re test", "verif", "revalidat")),
    ("fixed", ("fix", "patch", "resolv", "remediat", "mitigat", "deploy")),
    ("accepted", ("accept", "confirm", "acknowledg", "validated")),
    ("triaged", ("triage",)),
    ("reported", ("report", "submit", "submission", "opened", "created", "filed", "disclosure to vendor")),
)

_STATIC_NOTES = (
    "A record for the researcher to review; this tool sends, runs and stores nothing.",
    "Every date is the researcher's own input; the clock is never read and no date is invented.",
    "Elapsed days are whole-day differences counted from the earliest dated event.",
    "An event with no usable date is marked 'date to be provided' and left out of the day counts.",
    "Redaction of labels and notes is pattern based and best effort; read the text before sharing.",
)


# --------------------------------------------------------------------------- text helpers

def _clean(value: Any, limit: int) -> str:
    """Bounded, redacted, single-line text for a stored field (never markdown-escaped)."""
    raw = bound(value, max(limit * 4, 1_024))
    redacted = redact_evidence(raw)[0]
    return clip(redacted, limit)


def _md(text: str) -> str:
    """Escape untrusted text so it renders literally in Markdown, inside a table too."""
    return _MD_SPECIAL_RE.sub(r"\\\1", text)


def _norm(text: str) -> str:
    return _NON_WORD_RE.sub(" ", text.lower()).strip()


def _milestone(label: str) -> str:
    norm = " " + _norm(label) + " "
    plain = _norm(label)
    for key, fragments in _MILESTONE_KEYWORDS:
        if any(fragment in plain for fragment in fragments):
            return key
    return ""


# --------------------------------------------------------------------------- input

@dataclass(frozen=True)
class DisclosureEvent:
    """One dated event, as the researcher supplies it.

    Every field is optional and tolerant: ``date`` is an ISO date or date-time
    string (or a ``date``/``datetime``); ``label`` is the event name (free text,
    e.g. ``reported``, ``triaged``, ``fixed``, ``disclosed``); ``note`` is an
    optional remark. A missing or unparseable date becomes a "to be provided"
    slot.
    """

    date: Any = ""
    label: Any = ""
    note: Any = ""

    def to_dict(self) -> dict:
        return {"date": self.date, "label": self.label, "note": self.note}


def _first(mapping: Mapping, *keys: str) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return ""


def _read_one(item: Any) -> tuple:
    """Raw ``(date, label, note)`` for one supplied event, tolerating junk."""
    if isinstance(item, DisclosureEvent):
        return item.date, item.label, item.note
    if isinstance(item, Mapping):
        return (
            _first(item, "date", "when", "timestamp", "on", "day"),
            _first(item, "label", "event", "kind", "name", "milestone", "stage", "status"),
            _first(item, "note", "notes", "comment", "detail", "remark"),
        )
    if isinstance(item, (str, bytes, bytearray)):
        return "", item, ""
    if isinstance(item, (list, tuple)):
        parts = list(item[:3]) + ["", "", ""]
        return parts[0], parts[1], parts[2]
    return "", item, ""


def _read_events(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (DisclosureEvent, Mapping, str, bytes, bytearray)):
        return [value]
    if isinstance(value, (list, tuple)):
        return list(value)
    try:
        return list(value)
    except TypeError:
        return [value]


def _parse_date(value: Any) -> tuple:
    """``(canonical 'YYYY-MM-DD', ordinal)`` for a supplied date, or ``("", None)``.

    The calendar date written in the text is used; time and offset are ignored.
    Never raises; unparseable input yields ``("", None)``.
    """
    if value is None:
        return "", None
    if isinstance(value, _dt.datetime):
        value = value.date().isoformat()
    elif isinstance(value, _dt.date):
        value = value.isoformat()
    if not isinstance(value, str):
        return "", None
    text = value.strip()
    if not text or len(text) > MAX_DATE_CHARS:
        return "", None
    match = _DATE_RE.match(text)
    if match is None:
        return "", None
    year, month, day = int(match.group(1)), int(match.group(2)), int(match.group(3))
    if not 1970 <= year <= 2999:
        return "", None
    try:
        date = _dt.date(year, month, day)
    except ValueError:
        return "", None
    return date.isoformat(), date.toordinal()


# --------------------------------------------------------------------------- result

@dataclass(frozen=True)
class DisclosureTimeline:
    """A coordinated-disclosure timeline, as structured data and as Markdown.

    ``str(timeline)`` is the Markdown. ``events`` are plain dicts, the dated ones
    first in date order then any undated ones in the order supplied. ``summary``
    carries the milestone day counts (``None`` when a label is absent or undated).
    """

    report: str = ""
    events: tuple = ()
    summary: dict = field(default_factory=dict)
    counts: dict = field(default_factory=dict)
    notes: tuple = ()
    truncated: bool = False
    measured: dict = field(default_factory=dict)
    markdown: str = ""

    def __str__(self) -> str:
        return self.markdown

    def to_dict(self) -> dict:
        return {
            "report": self.report,
            "events": [dict(event) for event in self.events],
            "summary": dict(self.summary),
            "counts": dict(self.counts),
            "notes": list(self.notes),
            "truncated": self.truncated,
            "measured": dict(self.measured),
            "markdown": self.markdown,
        }


def _public_event(record: dict) -> dict:
    return {
        "label": record["label"],
        "milestone": record["milestone"],
        "date": record["canonical"],
        "date_provided": record["ordinal"] is not None,
        "note": record["note"],
        "since_previous_days": record["since_previous_days"],
        "since_first_days": record["since_first_days"],
    }


def _days(value: Optional[int]) -> str:
    if value is None:
        return "—"
    return "1 day" if value == 1 else f"{value} days"


def _markdown(report: str, dated: list, undated: list, summary: dict, present: list) -> str:
    lines = [
        "# Coordinated disclosure timeline",
        "> record only -- nothing was submitted, sent or run",
        "",
    ]
    if report:
        lines.append(f"Report: {_md(report)}")
    total = len(dated) + len(undated)
    lines.append(f"Events: {total} ({len(dated)} dated, {len(undated)} with no date)")
    lines += ["", "## Summary", ""]
    if dated:
        lines.append(f"- First report: {summary['first_report_date']}")
        lines.append(f"- Last recorded event: {summary['last_event_date']}")
        lines.append(f"- Span, first to last: {_days(summary['span_days'])}")
        labelled = {
            "triaged": "Days to triage", "accepted": "Days to acceptance",
            "fixed": "Days to fix", "retested": "Days to retest",
            "disclosed": "Days to disclosure", "bounty-paid": "Days to bounty",
        }
        key_of = {
            "triaged": "days_to_triage", "accepted": "days_to_acceptance",
            "fixed": "days_to_fix", "retested": "days_to_retest",
            "disclosed": "days_to_disclosure", "bounty-paid": "days_to_bounty",
        }
        for milestone in MILESTONES:
            if milestone in present and milestone in labelled:
                lines.append(f"- {labelled[milestone]}: {_days(summary[key_of[milestone]])}")
    else:
        lines.append(f"- First report: {TO_BE_PROVIDED}")
        lines.append("- No dated events were supplied; add dates to build the timeline.")

    lines += ["", "## Timeline", ""]
    columns = ["Date", "Event", "Since previous", "Since first", "Note"]
    lines.append("| " + " | ".join(columns) + " |")
    lines.append("| " + " | ".join("---" for _ in columns) + " |")
    rows = dated + undated
    if not rows:
        lines.append("| " + TO_BE_PROVIDED + " | (no events supplied) |  |  |  |")
    for record in rows:
        if record["ordinal"] is None:
            date_cell = TO_BE_PROVIDED
        else:
            date_cell = record["canonical"]
        label = _md(record["label"]) if record["label"] else "(unlabelled)"
        cells = [
            date_cell,
            label,
            _days(record["since_previous_days"]) if record["ordinal"] is not None else "—",
            _days(record["since_first_days"]) if record["ordinal"] is not None else "—",
            _md(record["note"]),
        ]
        lines.append("| " + " | ".join(cells) + " |")
    lines += ["", "Dates are the calendar dates the researcher supplied; the clock is not read."]
    return "\n".join(lines) + "\n"


def disclosure_timeline(events: Any, *, report: Any = "") -> DisclosureTimeline:
    """Build a coordinated-disclosure timeline from the events the researcher supplies.

    ``events`` is a list of events; each event is a :class:`DisclosureEvent`, a
    mapping with ``date``/``label``/``note`` (or common aliases), a bare string
    (taken as the label), or a ``[date, label, note]`` sequence. ``report`` is an
    optional identifier or title for the header.

    This never raises. A date that is missing or cannot be parsed becomes a
    "to be provided" slot and that event is left out of the elapsed-day counts;
    no date is invented and the clock is never read.
    """
    report_label = _clean(report, MAX_REPORT_CHARS)

    raw = _read_events(events)
    dropped = max(0, len(raw) - MAX_EVENTS)
    raw = raw[:MAX_EVENTS]

    records: list[dict] = []
    for item in raw:
        date_raw, label_raw, note_raw = _read_one(item)
        canonical, ordinal = _parse_date(date_raw)
        label = _clean(label_raw, MAX_LABEL_CHARS)
        note = _clean(note_raw, MAX_NOTE_CHARS)
        records.append({
            "canonical": canonical,
            "ordinal": ordinal,
            "label": label,
            "milestone": _milestone(label),
            "note": note,
            "since_previous_days": None,
            "since_first_days": None,
        })

    indexed = list(enumerate(records))
    dated = [record for index, record in sorted(
        (pair for pair in indexed if pair[1]["ordinal"] is not None),
        key=lambda pair: (pair[1]["ordinal"], pair[0]),
    )]
    undated = [record for index, record in indexed if record["ordinal"] is None]

    anchor = dated[0]["ordinal"] if dated else None
    previous = None
    for record in dated:
        record["since_first_days"] = record["ordinal"] - anchor
        record["since_previous_days"] = None if previous is None else record["ordinal"] - previous
        previous = record["ordinal"]

    # First dated occurrence of each milestone, measured from the anchor.
    first_ordinal: dict[str, int] = {}
    for record in dated:
        key = record["milestone"]
        if key and key not in first_ordinal:
            first_ordinal[key] = record["ordinal"]

    def to_anchor(key: str) -> Optional[int]:
        got = first_ordinal.get(key)
        return None if got is None or anchor is None else got - anchor

    summary = {
        "first_report_date": dated[0]["canonical"] if dated else None,
        "last_event_date": dated[-1]["canonical"] if dated else None,
        "span_days": (dated[-1]["ordinal"] - dated[0]["ordinal"]) if dated else None,
        "days_to_triage": to_anchor("triaged"),
        "days_to_acceptance": to_anchor("accepted"),
        "days_to_fix": to_anchor("fixed"),
        "days_to_retest": to_anchor("retested"),
        "days_to_disclosure": to_anchor("disclosed"),
        "days_to_bounty": to_anchor("bounty-paid"),
    }
    present = [milestone for milestone in MILESTONES if milestone in first_ordinal]

    events_out = tuple(_public_event(record) for record in dated + undated)
    counts = {
        "events": len(dated) + len(undated),
        "dated": len(dated),
        "undated": len(undated),
        "milestones_found": len(first_ordinal),
    }

    notes: list[str] = []
    if dropped:
        notes.append(f"More than {MAX_EVENTS} events were given; the last {dropped} were dropped.")
    if undated:
        noun = "event has" if len(undated) == 1 else "events have"
        notes.append(f"{len(undated)} {noun} no usable date and are marked '{TO_BE_PROVIDED}'.")
    if not records:
        notes.append("No events were supplied; the timeline is empty.")
    notes.extend(_STATIC_NOTES)
    # De-duplicate while keeping order.
    notes = list(dict.fromkeys(notes))

    markdown = _markdown(report_label, dated, undated, summary, present)
    truncated = bool(dropped)
    if len(markdown) > MAX_OUTPUT_CHARS:
        truncated = True
        markdown = markdown[:MAX_OUTPUT_CHARS].rstrip() + "\n\n_output cut: size cap reached_\n"

    measured = {
        "events": len(dated) + len(undated),
        "dated": len(dated),
        "undated": len(undated),
        "milestones_found": present,
        "first_report_date": summary["first_report_date"],
        "span_days": summary["span_days"],
        "characters": len(markdown),
    }

    return DisclosureTimeline(
        report=report_label,
        events=events_out,
        summary=summary,
        counts=counts,
        notes=tuple(notes),
        truncated=truncated,
        measured=measured,
        markdown=markdown,
    )
