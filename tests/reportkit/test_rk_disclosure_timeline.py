"""Tests for raven.reportkit.disclosure_timeline."""
from __future__ import annotations

import datetime as _dt

import pytest

from raven.reportkit import disclosure_timeline as m

# Credential-shaped values assembled from pieces so push protection never trips.
_FAKE_JWT = "ey" + "J" + "a" * 30 + "." + "b" * 40 + "." + "c" * 20
_FAKE_STRIPE = "sk_" + "live_" + "d" * 28
_FAKE_COOKIE_LINE = "Cookie: session=" + "e" * 50

# Wording a neutral timeline must never use.
_BANNED = ("vulnerable", "exploitable")


def _good_events() -> list:
    return [
        {"date": "2026-01-05", "label": "reported", "note": "Submitted via the program"},
        {"date": "2026-01-07", "label": "triaged", "note": "Triaged by the team"},
        {"date": "2026-01-10", "label": "accepted"},
        {"date": "2026-02-04", "label": "fixed", "note": "Patch deployed"},
        {"date": "2026-02-06", "label": "retested"},
        {"date": "2026-03-01", "label": "disclosed"},
        {"date": "2026-03-03", "label": "bounty_paid", "note": "Reward issued"},
    ]


def _all_text(timeline) -> str:
    """Every researcher-visible string of a timeline, for wording assertions."""
    data = timeline.to_dict()
    parts = [data["report"], data["markdown"]]
    for event in data["events"]:
        parts += [event["label"], event["note"], event["date"], event["milestone"]]
    parts += list(data["notes"])
    return "\n".join(str(part) for part in parts).lower()


# --------------------------------------------------------------- module surface

def test_exports_and_constants():
    for name in ("SOURCE", "MILESTONES", "TO_BE_PROVIDED",
                 "DisclosureEvent", "DisclosureTimeline", "disclosure_timeline"):
        assert name in m.__all__
        assert hasattr(m, name)
    assert m.SOURCE == "disclosure_timeline"
    assert m.TO_BE_PROVIDED == "date to be provided"


def test_milestones_tuple_is_unique_and_expected():
    assert m.MILESTONES == tuple(dict.fromkeys(m.MILESTONES))
    assert set(m.MILESTONES) == {
        "reported", "triaged", "accepted", "fixed", "retested", "disclosed", "bounty-paid",
    }


def test_public_surface_is_small():
    names = [n for n in dir(m) if not n.startswith("_")]
    assert "disclosure_timeline" in names
    assert "DisclosureTimeline" in names


# --------------------------------------------------------------- happy path

def test_happy_path_has_every_section():
    timeline = m.disclosure_timeline(_good_events(), report="Report #123")
    assert isinstance(timeline, m.DisclosureTimeline)
    assert timeline.report == "Report #123"
    assert str(timeline) == timeline.markdown
    for heading in ("# Coordinated disclosure timeline", "## Summary", "## Timeline"):
        assert heading in timeline.markdown
    assert timeline.counts["events"] == 7
    assert timeline.counts["dated"] == 7
    assert timeline.counts["undated"] == 0
    assert timeline.truncated is False


def test_events_sorted_by_date_with_elapsed_days():
    timeline = m.disclosure_timeline(_good_events())
    dates = [event["date"] for event in timeline.events]
    assert dates == sorted(dates)
    first = timeline.events[0]
    assert first["since_previous_days"] is None       # nothing before the first
    assert first["since_first_days"] == 0
    # 2026-01-05 -> 2026-01-07 is two days.
    assert timeline.events[1]["since_previous_days"] == 2
    assert timeline.events[1]["since_first_days"] == 2
    assert all(event["date_provided"] for event in timeline.events)


def test_summary_day_counts():
    timeline = m.disclosure_timeline(_good_events())
    summary = timeline.summary
    assert summary["first_report_date"] == "2026-01-05"
    assert summary["last_event_date"] == "2026-03-03"
    assert summary["days_to_triage"] == 2           # 01-05 -> 01-07
    assert summary["days_to_acceptance"] == 5       # 01-05 -> 01-10
    assert summary["days_to_fix"] == 30             # 01-05 -> 02-04
    assert summary["days_to_disclosure"] == 55      # 01-05 -> 03-01
    assert summary["days_to_bounty"] == 57          # 01-05 -> 03-03
    # span 01-05 -> 03-03
    assert summary["span_days"] == (_dt.date(2026, 3, 3) - _dt.date(2026, 1, 5)).days


def test_summary_omits_absent_milestones():
    events = [
        {"date": "2026-01-05", "label": "reported"},
        {"date": "2026-01-07", "label": "triaged"},
    ]
    timeline = m.disclosure_timeline(events)
    assert timeline.summary["days_to_triage"] == 2
    assert timeline.summary["days_to_fix"] is None
    assert timeline.summary["days_to_disclosure"] is None
    assert "Days to triage" in timeline.markdown
    assert "Days to fix" not in timeline.markdown


@pytest.mark.parametrize("label,milestone", [
    ("reported", "reported"),
    ("Report submitted", "reported"),
    ("Triaged by H1", "triaged"),
    ("Accepted / confirmed", "accepted"),
    ("Fix deployed", "fixed"),
    ("Patched in 1.2.3", "fixed"),
    ("Resolved", "fixed"),
    ("Retested", "retested"),
    ("Publicly disclosed", "disclosed"),
    ("CVE assigned", "disclosed"),
    ("Bounty paid", "bounty-paid"),
    ("Reward issued", "bounty-paid"),
    ("random milestone", ""),
])
def test_milestone_classification(label, milestone):
    timeline = m.disclosure_timeline([{"date": "2026-01-01", "label": label}])
    assert timeline.events[0]["milestone"] == milestone


# --------------------------------------------------------------- clean / empty

@pytest.mark.parametrize("value", [None, [], (), ""])
def test_empty_input_yields_empty_timeline(value):
    timeline = m.disclosure_timeline(value)
    assert isinstance(timeline, m.DisclosureTimeline)
    assert timeline.counts["events"] == len([] if value in (None, [], ()) else [value])
    assert "## Timeline" in timeline.markdown
    assert str(timeline) == timeline.markdown


def test_no_dated_events_message():
    timeline = m.disclosure_timeline([{"label": "reported"}, {"label": "triaged"}])
    assert timeline.counts["dated"] == 0
    assert timeline.counts["undated"] == 2
    assert timeline.summary["first_report_date"] is None
    assert timeline.summary["days_to_triage"] is None
    assert m.TO_BE_PROVIDED in timeline.markdown
    for event in timeline.events:
        assert event["date_provided"] is False
        assert event["since_previous_days"] is None
        assert event["since_first_days"] is None


# --------------------------------------------------------------- missing / bad dates

@pytest.mark.parametrize("bad", ["", "   ", "not-a-date", "2026/01/05", "01-05-2026",
                                 "1200-01-01", "3100-01-01", "2026-13-01", "2026-02-30", None])
def test_unparseable_date_becomes_to_be_provided(bad):
    timeline = m.disclosure_timeline([{"date": bad, "label": "reported"}])
    event = timeline.events[0]
    assert event["date"] == ""
    assert event["date_provided"] is False
    assert event["since_first_days"] is None
    assert m.TO_BE_PROVIDED in timeline.markdown


def test_mix_of_dated_and_undated():
    events = [
        {"date": "2026-01-05", "label": "reported"},
        {"date": "nope", "label": "triaged"},
        {"date": "2026-01-10", "label": "fixed"},
    ]
    timeline = m.disclosure_timeline(events)
    assert timeline.counts["dated"] == 2
    assert timeline.counts["undated"] == 1
    # dated ones first in date order, undated appended.
    assert [e["date_provided"] for e in timeline.events] == [True, True, False]
    assert timeline.summary["days_to_fix"] == 5


@pytest.mark.parametrize("stamp,expected", [
    ("2026-01-05", "2026-01-05"),
    ("2026-01-05T14:30:00Z", "2026-01-05"),
    ("2026-01-05T23:59:59+05:00", "2026-01-05"),   # offset must not shift the calendar date
    ("2026-01-05 09:00:00", "2026-01-05"),
])
def test_iso_datetime_reads_calendar_date(stamp, expected):
    timeline = m.disclosure_timeline([{"date": stamp, "label": "reported"}])
    assert timeline.events[0]["date"] == expected


def test_accepts_date_and_datetime_objects():
    events = [
        {"date": _dt.date(2026, 1, 5), "label": "reported"},
        {"date": _dt.datetime(2026, 1, 9, 12, 0, 0), "label": "fixed"},
    ]
    timeline = m.disclosure_timeline(events)
    assert timeline.events[0]["date"] == "2026-01-05"
    assert timeline.summary["days_to_fix"] == 4


# --------------------------------------------------------------- input shapes

def test_accepts_disclosure_event_objects():
    events = [
        m.DisclosureEvent(date="2026-01-05", label="reported", note="n"),
        m.DisclosureEvent(date="2026-01-08", label="triaged"),
    ]
    timeline = m.disclosure_timeline(events)
    assert timeline.counts["dated"] == 2
    assert timeline.summary["days_to_triage"] == 3
    assert m.DisclosureEvent(date="x", label="y", note="z").to_dict() == {
        "date": "x", "label": "y", "note": "z"}


def test_accepts_strings_and_sequences_and_aliases():
    events = [
        "reported",                                   # bare string -> label, no date
        ["2026-01-06", "triaged", "a note"],          # positional sequence
        {"when": "2026-01-10", "event": "fixed"},     # aliased keys
    ]
    timeline = m.disclosure_timeline(events)
    labels = {e["label"] for e in timeline.events}
    assert "reported" in labels and "triaged" in labels and "fixed" in labels
    assert timeline.counts["dated"] == 2


def test_single_mapping_not_treated_as_event_list():
    timeline = m.disclosure_timeline({"date": "2026-01-05", "label": "reported"})
    assert timeline.counts["events"] == 1
    assert timeline.events[0]["date"] == "2026-01-05"


# --------------------------------------------------------------- defensive / junk

@pytest.mark.parametrize("junk", [
    123, 4.5, object(), {"date": 999, "label": 42}, [None, None, None],
    [{"date": "2026-01-01", "label": "reported"}, 7, "freeform", None],
    {"nested": {"deep": 1}},
])
def test_junk_input_never_raises(junk):
    timeline = m.disclosure_timeline(junk)
    assert isinstance(timeline, m.DisclosureTimeline)
    assert isinstance(timeline.markdown, str) and timeline.markdown
    assert str(timeline) == timeline.markdown


def test_junk_report_argument_is_tolerated():
    timeline = m.disclosure_timeline([{"date": "2026-01-01", "label": "reported"}], report=12345)
    assert isinstance(timeline.report, str)


# --------------------------------------------------------------- caps

def test_event_count_cap():
    events = [{"date": "2026-01-01", "label": f"event {i}"} for i in range(m.MAX_EVENTS + 25)]
    timeline = m.disclosure_timeline(events)
    assert timeline.counts["events"] == m.MAX_EVENTS
    assert timeline.truncated is True
    assert any("were dropped" in note for note in timeline.notes)


def test_field_byte_cap():
    long_label = "L" * (m.MAX_LABEL_CHARS * 6)
    long_note = "N" * (m.MAX_NOTE_CHARS * 6)
    timeline = m.disclosure_timeline([{"date": "2026-01-01", "label": long_label, "note": long_note}])
    event = timeline.events[0]
    assert len(event["label"]) <= m.MAX_LABEL_CHARS
    assert len(event["note"]) <= m.MAX_NOTE_CHARS


def test_output_size_cap(monkeypatch):
    monkeypatch.setattr(m, "MAX_OUTPUT_CHARS", 500)
    events = [{"date": "2026-01-01", "label": f"milestone number {i}"} for i in range(60)]
    timeline = m.disclosure_timeline(events)
    assert len(timeline.markdown) <= 600
    assert timeline.truncated is True
    assert "output cut" in timeline.markdown


# --------------------------------------------------------------- determinism / order

def test_determinism():
    events = _good_events()
    a = m.disclosure_timeline(events, report="R")
    b = m.disclosure_timeline(events, report="R")
    assert a.to_dict() == b.to_dict()


def test_order_independence():
    events = _good_events()
    shuffled = [events[i] for i in (3, 0, 6, 1, 5, 2, 4)]
    straight = m.disclosure_timeline(events)
    mixed = m.disclosure_timeline(shuffled)
    assert [e["date"] for e in straight.events] == [e["date"] for e in mixed.events]
    assert straight.summary == mixed.summary


def test_same_day_events_keep_input_order():
    events = [
        {"date": "2026-01-05", "label": "first same day"},
        {"date": "2026-01-05", "label": "second same day"},
        {"date": "2026-01-04", "label": "earlier"},
    ]
    timeline = m.disclosure_timeline(events)
    labels = [e["label"] for e in timeline.events]
    assert labels == ["earlier", "first same day", "second same day"]
    assert timeline.events[1]["since_previous_days"] == 1
    assert timeline.events[2]["since_previous_days"] == 0


# --------------------------------------------------------------- neutral wording

def test_neutral_wording_no_verdicts():
    text = _all_text(m.disclosure_timeline(_good_events(), report="Report #1"))
    for banned in _BANNED:
        assert banned not in text


def test_notes_state_no_clock_and_no_invented_dates():
    joined = " ".join(m.disclosure_timeline(_good_events()).notes).lower()
    assert "clock is never read" in joined
    assert "no date is invented" in joined


# --------------------------------------------------------------- redaction

def test_credential_in_note_is_redacted():
    events = [
        {"date": "2026-01-05", "label": "reported", "note": f"auth header {_FAKE_JWT}"},
        {"date": "2026-01-06", "label": "fixed", "note": f"used {_FAKE_STRIPE}"},
        {"date": "2026-01-07", "label": "disclosed", "note": _FAKE_COOKIE_LINE},
    ]
    timeline = m.disclosure_timeline(events)
    text = _all_text(timeline)
    assert _FAKE_JWT.lower() not in text
    assert _FAKE_STRIPE.lower() not in text
    assert ("e" * 50) not in text


def test_credential_in_label_is_redacted():
    timeline = m.disclosure_timeline([{"date": "2026-01-05", "label": f"token {_FAKE_STRIPE}"}])
    assert _FAKE_STRIPE.lower() not in _all_text(timeline)


# --------------------------------------------------------------- markdown safety

def test_markdown_escapes_table_breaking_characters():
    events = [{"date": "2026-01-05", "label": "a | b", "note": "pipe | and <tag> & amp"}]
    timeline = m.disclosure_timeline(events)
    # Raw unescaped pipe from the label must not appear as a bare cell separator.
    assert "a | b" not in timeline.markdown
    assert r"a \| b" in timeline.markdown


def test_to_dict_is_json_shaped():
    data = m.disclosure_timeline(_good_events(), report="R").to_dict()
    assert set(data) == {"report", "events", "summary", "counts", "notes",
                         "truncated", "measured", "markdown"}
    assert isinstance(data["events"], list)
    assert isinstance(data["summary"], dict)
    assert isinstance(data["notes"], list)


def test_empty_note_renders_without_error():
    timeline = m.disclosure_timeline([{"date": "2026-01-05", "label": "reported"}])
    assert timeline.events[0]["note"] == ""
    assert "## Timeline" in timeline.markdown
