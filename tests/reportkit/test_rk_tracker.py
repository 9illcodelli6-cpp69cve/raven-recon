"""Report tracker: state machine, timeline, metrics, attention list, drafts, stats, JSON and CSV."""
import dataclasses
import json
import re
import time
from datetime import datetime, timedelta, timezone
from decimal import Decimal

import pytest

from raven.reportkit import tracker as mod
from raven.reportkit.tracker import (
    ACTORS,
    ALLOWED_TRANSITIONS,
    DEFAULT_THRESHOLDS,
    EVENT_KINDS,
    FORMAT_VERSION,
    SEVERITY_ORDER,
    STATUSES,
    CsvImportResult,
    Event,
    SlaMetrics,
    TrackedReport,
    TrackerError,
    TransitionError,
    apply_event,
    followup_draft,
    from_json,
    import_platform_csv,
    lessons,
    needs_attention,
    render_timeline_markdown,
    severity_reassessment_draft,
    sla_metrics,
    stats,
    timeline,
    to_json,
)

# Every secret is assembled from pieces so the file never holds a credential-shaped literal.
BEARER = "tok" + "9aB7" * 6
PASSWORD = "hunter2" + "Passw0rd"
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
PREFIXED = "sk_" "live_" + "a1B2c3D4" * 3
URL_PASSWORD = "p4ss" + "W0rd99"
SECRETS = (BEARER, PASSWORD, AWS_ID, PREFIXED, URL_PASSWORD)

DAY = 86400
# Wording a follow-up must never contain. Checked against drafts built from neutral data.
PRESSURE_RE = re.compile(
    r"deadline|ultimatum|\bunless\b|\bor else\b|go(?:ing)? public|\bpublish|full disclosure|lawyer"
    r"|\blegal\b|\bdemand|\bmust\b|immediately|\bwithin \d|\b\d+ (?:hours?|days?) to\b|escalat"
    r"|\bthe press\b|\bmedia\b|final (?:warning|notice)|last (?:chance|warning)|expect payment"
    r"|\bor i (?:will|shall)\b|\botherwise\b",
    re.IGNORECASE,
)


def pressure_hits(text):
    return PRESSURE_RE.findall(text)


def make_report(**overrides):
    data = dict(
        id="3001",
        platform="HackerOne",
        program="Acme",
        title="Invoices of other accounts are readable through the export endpoint",
        weakness="IDOR",
        asset="api.acme.example",
        severity_claimed="high",
    )
    data.update(overrides)
    return TrackedReport(**data)


def play(report, *steps, force=False):
    """Apply ``(timestamp, kind, extra-fields)`` steps in order."""
    for step in steps:
        stamp, kind = step[0], step[1]
        extra = step[2] if len(step) > 2 else {}
        report = apply_event(report, Event(stamp, kind, **extra), force=force)
    return report


def lifecycle(**overrides):
    """A report that went from submission to a paid resolution."""
    return play(
        make_report(**overrides),
        ("2026-01-02T10:00:00Z", "submitted"),
        ("2026-01-03T10:00:00Z", "first-response", {"note": "Thanks, we are looking into it."}),
        ("2026-01-06T10:00:00Z", "triaged"),
        ("2026-01-08T10:00:00Z", "accepted"),
        ("2026-01-10T10:00:00Z", "severity-changed", {"severity": "medium", "note": "Requires a valid session."}),
        ("2026-01-20T10:00:00Z", "bounty-awarded", {"amount": "750.00", "currency": "USD"}),
        ("2026-02-01T10:00:00Z", "resolved"),
    )


def decided(report_id, weakness, outcome, **overrides):
    """A submitted report closed with ``outcome`` five days later."""
    return play(
        make_report(id=report_id, weakness=weakness, **overrides),
        ("2026-03-01", "submitted"),
        ("2026-03-06", outcome),
    )


# --------------------------------------------------------------------------- data model

def test_public_api_is_exported():
    for name in mod.__all__:
        assert hasattr(mod, name), name
    assert FORMAT_VERSION == 1
    assert ACTORS == ("researcher", "program", "platform")
    assert set(DEFAULT_THRESHOLDS) == {
        "researcher_days", "no_response_days", "unresolved_days", "disclosure_window_days",
    }


def test_module_source_has_no_network_process_or_clock_use():
    source = open(mod.__file__, encoding="utf-8").read()
    for banned in ("import socket", "import subprocess", "import os", "urllib.request", "datetime.now",
                   "time.time", "utcnow", "open(", "eval(", "exec(", "pickle"):
        assert banned not in source, banned


def test_report_defaults_and_dict_shape():
    report = TrackedReport(id="77")
    assert report.status == "draft"
    assert report.events == ()
    assert report.bounty_amount is None
    assert set(report.to_dict()) == {
        "id", "platform", "program", "title", "weakness", "asset", "severity_claimed",
        "severity_final", "cvss_vector", "status", "events", "bounty_amount", "bounty_currency",
        "notes", "tags", "disclosure_date",
    }
    json.dumps(report.to_dict())


def test_report_id_is_required_and_may_be_an_integer():
    assert TrackedReport(id=3712069).id == "3712069"
    for bad in ("", "   ", None):
        with pytest.raises(TrackerError):
            TrackedReport(id=bad)
    with pytest.raises(TrackerError):
        TrackedReport(id=["1"])


def test_platform_is_lower_cased_and_text_is_single_line():
    report = make_report(platform="  HackerOne ", title="Line one\nline two\t end")
    assert report.platform == "hackerone"
    assert report.title == "Line one line two end"


@pytest.mark.parametrize("given,expected", [
    ("High", "high"), ("P1", "critical"), ("moderate", "medium"), ("informational", "info"),
    ("none", "info"), ("", ""), (None, ""),
])
def test_severity_is_normalised(given, expected):
    assert make_report(severity_claimed=given).severity_claimed == expected


@pytest.mark.parametrize("bad", ["severe", "9.8", 7, ["high"]])
def test_unknown_severity_is_rejected(bad):
    with pytest.raises(TrackerError):
        make_report(severity_final=bad)


@pytest.mark.parametrize("bad", ["open", "Triaged!", "", None, 3])
def test_unknown_status_is_rejected(bad):
    with pytest.raises(TrackerError):
        make_report(status=bad)


def test_cvss_vector_shape_is_checked():
    vector = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
    assert make_report(cvss_vector=vector).cvss_vector == vector
    assert make_report(cvss_vector="AV:N/AC:L/Au:N/C:P/I:N/A:N").cvss_vector
    for bad in ("9.8", "CVSS:3.1/<script>", "CVSS:3.1/AV:N/" + "A:N/" * 60):
        with pytest.raises(TrackerError):
            make_report(cvss_vector=bad)


def test_tags_are_cleaned_deduplicated_and_capped():
    assert make_report(tags=["web", " api ", "web", ""]).tags == ("web", "api")
    assert make_report(tags="web, api").tags == ("web", "api")
    with pytest.raises(TrackerError):
        make_report(tags=[f"t{i}" for i in range(40)])
    with pytest.raises(TrackerError):
        make_report(tags=[1, 2])


def test_control_and_bidi_characters_are_removed_and_long_text_is_cut():
    report = make_report(title="Admin\u202e panel\x00\x07 access", notes="n" * 50_000)
    assert report.title == "Admin panel access"
    assert len(report.notes) == 20_000 and report.notes.endswith("\u2026")


def test_reports_are_immutable():
    report = make_report()
    with pytest.raises(dataclasses.FrozenInstanceError):
        report.status = "closed"


# --------------------------------------------------------------------------- events

@pytest.mark.parametrize("given,expected", [
    ("2026-01-02", "2026-01-02T00:00:00Z"),
    ("2026-01-02T10:00", "2026-01-02T10:00:00Z"),
    ("2026-01-02T10:00:05.123456Z", "2026-01-02T10:00:05Z"),
    ("2026-01-02 10:00:00 UTC", "2026-01-02T10:00:00Z"),
    ("2026-01-02T12:00:00+02:00", "2026-01-02T10:00:00Z"),
    ("2026-01-02T05:30:00-0430", "2026-01-02T10:00:00Z"),
    (datetime(2026, 1, 2, 10, 0), "2026-01-02T10:00:00Z"),
    (datetime(2026, 1, 2, 11, 0, tzinfo=timezone(timedelta(hours=1))), "2026-01-02T10:00:00Z"),
])
def test_timestamps_are_normalised_to_utc(given, expected):
    assert Event(given, "submitted").timestamp == expected


@pytest.mark.parametrize("bad", [
    "", "yesterday", "01/02/2026", "2026-13-01", "2026-02-30", "2026-01-02T25:00", "2026-01-02T10:00+99:00",
    "1500-01-01", "9999-12-31T23:59:59-23:59", "2026-01-02Z", "\u0662\u0660\u0662\u0666-01-02", None, 1767348000,
    "2026-01-02T10:00:00Z" + " " * 100, "2026-01-02T10:00:00Z; DROP TABLE reports",
])
def test_bad_timestamps_raise_a_tracker_error(bad):
    with pytest.raises(TrackerError):
        Event(bad, "submitted")


def test_actor_defaults_follow_the_kind():
    assert Event("2026-01-02", "submitted").actor == "researcher"
    assert Event("2026-01-02", "comment-sent").actor == "researcher"
    assert Event("2026-01-02", "triaged").actor == "program"
    assert Event("2026-01-02", "comment-received").actor == "program"
    assert Event("2026-01-02", "triaged", "Platform").actor == "platform"


def test_unknown_kind_or_actor_is_rejected():
    with pytest.raises(TrackerError):
        Event("2026-01-02", "exploded")
    with pytest.raises(TrackerError):
        Event("2026-01-02", "triaged", "attacker")
    assert "submitted" in EVENT_KINDS and "disclosure-requested" in EVENT_KINDS


def test_event_field_rules():
    with pytest.raises(TrackerError):
        Event("2026-01-02", "severity-changed")
    with pytest.raises(TrackerError):
        Event("2026-01-02", "status-changed")
    with pytest.raises(TrackerError):
        Event("2026-01-02", "bounty-awarded")
    with pytest.raises(TrackerError):
        Event("2026-01-02", "triaged", amount="5")
    with pytest.raises(TrackerError):
        Event("2026-01-02", "triaged", due="2026-03-01")
    with pytest.raises(TrackerError):
        Event("2026-01-02", "triaged", status="resolved")
    assert Event("2026-01-02", "disclosure-requested", due="2026-03-01").due == "2026-03-01T00:00:00Z"
    assert Event("2026-01-02", "status-changed", status="Triaged").target_status == "triaged"


@pytest.mark.parametrize("bad", [1.5, True, "-5", "1e5", "NaN", "Infinity", "1,000", "0.123456789",
                                 Decimal("NaN"), Decimal("-1"), Decimal("1E+20"), 10 ** 40, [5]])
def test_bad_amounts_are_rejected(bad):
    with pytest.raises(TrackerError):
        Event("2026-01-02", "bounty-awarded", amount=bad)


def test_amounts_are_decimals_and_currency_is_upper_cased():
    event = Event("2026-01-02", "bounty-awarded", amount="1500.50", currency="usd")
    assert event.amount == Decimal("1500.50") and isinstance(event.amount, Decimal)
    assert event.currency == "USD"
    assert event.to_dict()["amount"] == "1500.50"
    assert Event("2026-01-02", "bounty-awarded", amount=Decimal("1E+3")).to_dict()["amount"] == "1000"
    with pytest.raises(TrackerError):
        Event("2026-01-02", "bounty-awarded", amount=5, currency="US dollars")


def test_event_from_dict_rejects_unknown_fields_and_wrong_types():
    assert Event.from_dict({"timestamp": "2026-01-02", "kind": "triaged"}).kind == "triaged"
    with pytest.raises(TrackerError):
        Event.from_dict({"timestamp": "2026-01-02", "kind": "triaged", "bogus": 1})
    with pytest.raises(TrackerError):
        Event.from_dict({"kind": "triaged"})
    with pytest.raises(TrackerError):
        Event.from_dict(["2026-01-02", "triaged"])


# --------------------------------------------------------------------------- state machine

def test_transition_table_is_complete_and_consistent():
    assert set(ALLOWED_TRANSITIONS) == set(STATUSES)
    assert len(STATUSES) == 14
    for source, targets in ALLOWED_TRANSITIONS.items():
        assert source not in targets
        assert set(targets) <= set(STATUSES)
        assert len(set(targets)) == len(targets)
    assert ALLOWED_TRANSITIONS["closed"] == ()
    assert ALLOWED_TRANSITIONS["retest-requested"][0] == "retest-done"


def test_full_lifecycle_updates_status_severity_and_bounty():
    report = lifecycle()
    assert report.status == "resolved"
    assert report.severity_claimed == "high" and report.severity_final == "medium"
    assert report.bounty_amount == Decimal("750.00") and report.bounty_currency == "USD"
    assert [event.kind for event in report.events] == [
        "submitted", "first-response", "triaged", "accepted", "severity-changed", "bounty-awarded", "resolved",
    ]
    report = play(report, ("2026-02-02", "retest"), ("2026-02-03", "retest", {"actor": "researcher"}),
                  ("2026-02-04", "resolved"), ("2026-03-01", "disclosed"), ("2026-03-02", "closed"))
    assert report.status == "closed"
    assert [event.target_status for event in report.events[-5:]] == [
        "retest-requested", "retest-done", "resolved", "disclosed", "closed",
    ]


def test_invalid_transition_raises_a_clear_error_and_leaves_the_report_unchanged():
    report = play(make_report(), ("2026-01-02", "submitted"))
    with pytest.raises(TransitionError) as caught:
        apply_event(report, Event("2026-01-03", "disclosed"))
    message = str(caught.value)
    assert "'submitted'" in message and "'disclosed'" in message
    assert "allowed next statuses" in message and "triaged" in message and "force=True" in message
    assert report.status == "submitted" and len(report.events) == 1
    assert isinstance(caught.value, TrackerError) and isinstance(caught.value, ValueError)


def test_closed_is_terminal_without_force():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-03", "closed"))
    with pytest.raises(TransitionError) as caught:
        apply_event(report, Event("2026-01-04", "triaged"))
    assert "terminal" in str(caught.value)
    assert apply_event(report, Event("2026-01-04", "triaged"), force=True).status == "triaged"


def test_force_records_an_otherwise_invalid_transition():
    report = play(make_report(), ("2026-01-02", "resolved"), force=True)
    assert report.status == "resolved"


def test_out_of_order_event_is_rejected_then_inserted_with_force():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-10", "triaged"))
    older = Event("2026-01-05", "first-response")
    with pytest.raises(TransitionError) as caught:
        apply_event(report, older)
    assert "earlier than the latest recorded event" in str(caught.value)
    forced = apply_event(report, older, force=True)
    assert [event.kind for event in forced.events] == ["submitted", "first-response", "triaged"]
    assert forced.status == "triaged"


def test_forced_older_event_does_not_rewind_status_or_severity():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-10", "triaged"),
                  ("2026-01-11", "severity-changed", {"severity": "low"}))
    forced = apply_event(report, Event("2026-01-05", "needs-more-info"), force=True)
    forced = apply_event(forced, Event("2026-01-06", "severity-changed", severity="critical"), force=True)
    assert forced.status == "triaged" and forced.severity_final == "low"
    assert [event.timestamp[:10] for event in forced.events] == sorted(event.timestamp[:10] for event in forced.events)


def test_equal_timestamps_keep_insertion_order():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-02", "comment-sent"),
                  ("2026-01-02", "first-response"))
    assert [event.kind for event in report.events] == ["submitted", "comment-sent", "first-response"]


def test_same_status_event_and_comments_keep_the_status():
    report = play(make_report(status="submitted"), ("2026-01-02", "submitted"),
                  ("2026-01-03", "comment-received"), ("2026-01-04", "comment-sent"), ("2026-01-05", "note"))
    assert report.status == "submitted" and len(report.events) == 4


def test_retest_kind_is_resolved_by_its_actor():
    report = play(lifecycle(), ("2026-02-05", "retest", {"actor": "platform"}))
    assert report.status == "retest-requested"
    assert apply_event(report, Event("2026-02-06", "retest", "researcher")).status == "retest-done"
    assert apply_event(report, Event("2026-02-06", "retest", "program")).status == "retest-requested"
    with pytest.raises(TransitionError):
        apply_event(report, Event("2026-02-06", "disclosed"))


def test_bounties_add_up_and_currencies_are_never_mixed():
    report = play(lifecycle(), ("2026-02-10", "bounty-awarded", {"amount": "250.25", "currency": "USD"}))
    assert report.bounty_amount == Decimal("1000.25")
    with pytest.raises(TrackerError) as caught:
        apply_event(report, Event("2026-02-11", "bounty-awarded", amount=10, currency="EUR"), force=True)
    assert "EUR" in str(caught.value) and "USD" in str(caught.value)
    bare = play(make_report(), ("2026-01-02", "submitted"),
                ("2026-01-03", "bounty-awarded", {"amount": 100}),
                ("2026-01-04", "bounty-awarded", {"amount": 50, "currency": "eur"}))
    assert bare.bounty_amount == Decimal(150) and bare.bounty_currency == "EUR"


def test_disclosure_request_sets_the_planned_date():
    report = play(lifecycle(), ("2026-02-05", "disclosure-requested", {"due": "2026-04-01"}))
    assert report.disclosure_date == "2026-04-01T00:00:00Z"
    assert report.status == "resolved"


def test_apply_event_accepts_dicts_and_rejects_other_types():
    report = apply_event(make_report().to_dict(), {"timestamp": "2026-01-02", "kind": "submitted"})
    assert isinstance(report, TrackedReport) and report.status == "submitted"
    with pytest.raises(TrackerError):
        apply_event(report, "submitted")
    with pytest.raises(TrackerError):
        apply_event("report", Event("2026-01-02", "submitted"))


def test_event_cap_per_report(monkeypatch):
    monkeypatch.setattr(mod, "MAX_EVENTS_PER_REPORT", 3)
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-03", "note"), ("2026-01-04", "note"))
    with pytest.raises(TrackerError):
        apply_event(report, Event("2026-01-05", "note"))
    with pytest.raises(TrackerError):
        make_report(events=[Event("2026-01-05", "note")] * 4)


def test_constructor_sorts_events_chronologically():
    report = make_report(status="triaged", events=[
        {"timestamp": "2026-01-05", "kind": "triaged"}, {"timestamp": "2026-01-02", "kind": "submitted"},
    ])
    assert [event.kind for event in report.events] == ["submitted", "triaged"]


# --------------------------------------------------------------------------- timeline

def test_timeline_rows_carry_durations():
    rows = timeline(lifecycle())
    assert [row["index"] for row in rows] == list(range(7))
    assert rows[0]["since_previous_seconds"] is None and rows[0]["since_previous"] == ""
    assert rows[1]["since_previous_seconds"] == DAY and rows[1]["since_previous"] == "1d"
    assert rows[2]["since_previous"] == "3d" and rows[2]["since_first_seconds"] == 4 * DAY
    assert rows[-1]["since_first"] == "30d"
    assert rows[4]["label"] == "Severity changed to medium" and rows[4]["severity"] == "medium"
    assert rows[5]["label"] == "Bounty awarded (750.00 USD)" and rows[5]["amount"] == "750.00"
    assert rows[2]["status"] == "triaged" and rows[1]["status"] == ""
    json.dumps(rows)
    assert timeline(make_report()) == []


def test_timeline_formats_short_gaps():
    report = play(make_report(), ("2026-01-02T10:00:00Z", "submitted"), ("2026-01-02T10:00:20Z", "note"),
                  ("2026-01-02T10:45:20Z", "note"), ("2026-01-02T15:50:20Z", "note"),
                  ("2026-01-04T18:50:20Z", "note"))
    assert [row["since_previous"] for row in timeline(report)] == ["", "under 1m", "45m", "5h 5m", "2d 3h"]


def test_markdown_timeline_is_a_well_formed_table():
    text = render_timeline_markdown(lifecycle())
    lines = text.splitlines()
    assert lines[0] == "## Disclosure timeline"
    table = [line for line in lines if line.startswith("|")]
    assert table[0] == "| Date (UTC) | Event | By | Since previous | Note |"
    assert table[1] == "| --- | --- | --- | --- | --- |"
    assert len(table) == 2 + 7
    assert table[2].startswith("| 2026-01-02 10:00 | Report submitted | Researcher |")
    assert all(len(re.findall(r"(?<!\\)\|", line)) == 6 for line in table)
    assert "750" not in text
    assert "750.00 USD" in render_timeline_markdown(lifecycle(), include_amounts=True)
    short = render_timeline_markdown(lifecycle(), include_notes=False)
    assert "Note" not in short and "looking into it" not in short


def test_markdown_in_untrusted_fields_is_escaped():
    hostile = "x | y [click](javascript:alert(1)) <img src=x onerror=alert(1)> `code` **bold** http://evil.example www.evil.example\n| injected | row |"
    report = play(make_report(title=hostile, program="# heading"), ("2026-01-02", "submitted"),
                  ("2026-01-03", "comment-received", {"note": hostile}))
    text = render_timeline_markdown(report)
    table = [line for line in text.splitlines() if line.startswith("|")]
    assert len(table) == 2 + 2
    assert all(len(re.findall(r"(?<!\\)\|", line)) == 6 for line in table)
    assert "<img" not in text and "&lt;img" in text
    assert "[click](" not in text and "\\[click\\]\\(" in text
    assert "http://" not in text and "www.evil" not in text
    assert "`code`" not in text and "**bold**" not in text
    assert "\\# heading" in text
    assert not any(line.startswith("#") for line in text.splitlines()[1:])


def test_markdown_timeline_without_events():
    text = render_timeline_markdown(make_report())
    assert "No events are recorded" in text and "|" not in text


# --------------------------------------------------------------------------- metrics

def test_sla_metrics_from_events():
    metrics = sla_metrics(lifecycle())
    assert isinstance(metrics, SlaMetrics)
    assert metrics.submitted_at == "2026-01-02T10:00:00Z"
    assert metrics.time_to_first_response_seconds == 1 * DAY
    assert metrics.time_to_triage_seconds == 4 * DAY
    assert metrics.time_to_bounty_seconds == 18 * DAY
    assert metrics.time_to_resolution_seconds == 30 * DAY
    assert metrics.waiting_on == "nobody" and metrics.waiting_seconds is None and metrics.now is None
    json.dumps(metrics.to_dict())


def test_sla_metrics_without_submission_are_empty():
    metrics = sla_metrics(make_report())
    assert metrics.submitted_at is None and metrics.time_to_first_response_seconds is None
    assert metrics.waiting_on == "researcher" and metrics.waiting_since is None


def test_waiting_time_needs_an_injected_now():
    report = play(make_report(), ("2026-01-02", "submitted"))
    assert sla_metrics(report).waiting_seconds is None
    metrics = sla_metrics(report, now="2026-01-12")
    assert (metrics.waiting_on, metrics.waiting_since, metrics.waiting_seconds) == (
        "program", "2026-01-02T00:00:00Z", 10 * DAY)
    assert metrics.to_dict()["waiting_for"] == "10d"
    assert sla_metrics(report, now=datetime(2026, 1, 12, tzinfo=timezone.utc)).waiting_seconds == 10 * DAY
    assert sla_metrics(report, now="2025-12-01").waiting_seconds == 0
    with pytest.raises(TrackerError):
        sla_metrics(report, now="soon")


def test_needs_more_info_waits_on_the_researcher_until_they_reply():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-05", "needs-more-info"))
    metrics = sla_metrics(report, now="2026-01-08")
    assert (metrics.waiting_on, metrics.waiting_seconds) == ("researcher", 3 * DAY)
    replied = play(report, ("2026-01-06", "info-provided"), ("2026-01-07", "comment-sent"))
    metrics = sla_metrics(replied, now="2026-01-08")
    assert (metrics.waiting_on, metrics.waiting_since) == ("program", "2026-01-06T00:00:00Z")


def test_wait_starts_at_the_first_unanswered_message_not_the_last():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-05", "triaged"),
                  ("2026-01-10", "comment-sent"), ("2026-01-20", "comment-sent"), ("2026-01-25", "note"))
    metrics = sla_metrics(report, now="2026-01-30")
    assert (metrics.waiting_on, metrics.waiting_since) == ("program", "2026-01-10T00:00:00Z")
    answered = play(report, ("2026-01-26", "comment-received"))
    assert sla_metrics(answered).waiting_since == "2026-01-26T00:00:00Z"


def test_retest_request_waits_on_the_researcher():
    report = play(lifecycle(), ("2026-02-05", "retest-requested"))
    metrics = sla_metrics(report, now="2026-02-07")
    assert (metrics.waiting_on, metrics.waiting_seconds) == ("researcher", 2 * DAY)
    assert sla_metrics(play(report, ("2026-02-06", "retest-done")), now="2026-02-07").waiting_on == "program"


# --------------------------------------------------------------------------- attention list

def attention_set():
    silent = play(make_report(id="silent"), ("2026-01-01", "submitted"))
    info = play(make_report(id="info"), ("2026-02-01", "submitted"), ("2026-02-20", "needs-more-info"))
    retest = play(lifecycle(id="retest"), ("2026-02-10", "retest-requested"))
    stale = play(make_report(id="stale"), ("2025-09-01", "submitted"), ("2025-09-05", "triaged"),
                 ("2025-09-10", "accepted"))
    fresh = play(make_report(id="fresh"), ("2026-02-27", "submitted"))
    dated = dataclasses.replace(lifecycle(id="dated"), disclosure_date="2026-03-08")
    done = lifecycle(id="done")
    return [done, dated, fresh, stale, retest, info, silent]


def test_needs_attention_orders_researcher_items_first():
    items = needs_attention(attention_set(), now="2026-03-01")
    assert [(item["report_id"], item["category"]) for item in items] == [
        ("retest", "waiting-on-researcher"),
        ("info", "waiting-on-researcher"),
        ("silent", "no-response"),
        ("stale", "unresolved"),
        ("dated", "disclosure-approaching"),
    ]
    assert [item["priority"] for item in items] == [1, 1, 2, 3, 4]
    assert items[0]["waiting_on"] == "researcher" and items[0]["waiting_days"] == 19
    assert "59 days after submission" in items[2]["reason"]
    assert "accepted 172 days ago" in items[3]["reason"]
    assert "2026-03-08" in items[4]["reason"] and "in 7 days" in items[4]["reason"]
    json.dumps(items)


def test_needs_attention_next_steps_are_polite_and_never_pressure():
    items = needs_attention(attention_set(), now="2026-03-01")
    for item in items:
        step = item["next_step"].lower()
        assert pressure_hits(step) == [], step
        assert any(word in step for word in ("provide", "polite", "share", "check with")), step
        assert item["reason"].endswith(".")


def test_needs_attention_respects_thresholds():
    reports = attention_set()
    strict = needs_attention(reports, now="2026-03-01", thresholds={"no_response_days": 2, "unresolved_days": 400})
    assert ("fresh", "no-response") in [(item["report_id"], item["category"]) for item in strict]
    assert "unresolved" not in [item["category"] for item in strict]
    relaxed = needs_attention(reports, now="2026-03-01", thresholds={
        "no_response_days": 365, "unresolved_days": 365, "disclosure_window_days": 1, "researcher_days": 30,
    })
    assert relaxed == []
    for bad in ({"bogus": 1}, {"no_response_days": -1}, {"no_response_days": "7"}, {"unresolved_days": True}, [7]):
        with pytest.raises(TrackerError):
            needs_attention(reports, now="2026-03-01", thresholds=bad)


def test_needs_attention_reports_a_passed_disclosure_date_and_skips_disclosed_reports():
    dated = dataclasses.replace(lifecycle(id="dated"), disclosure_date="2026-02-20")
    items = needs_attention([dated], now="2026-03-01")
    assert len(items) == 1 and "passed 9 days ago" in items[0]["reason"]
    published = play(dated, ("2026-02-25", "disclosed"))
    assert needs_attention([published], now="2026-03-01") == []


def test_needs_attention_flags_an_unanswered_message_on_a_triaged_report():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-05", "triaged"),
                  ("2026-01-10", "comment-sent"))
    items = needs_attention([report], now="2026-02-10")
    assert [item["category"] for item in items] == ["no-response"]
    assert "no recorded reply for 31 days" in items[0]["reason"]


def test_needs_attention_accepts_dicts_and_validates_arguments():
    reports = [report.to_dict() for report in attention_set()]
    assert len(needs_attention(reports, now="2026-03-01")) == 5
    with pytest.raises(TypeError):
        needs_attention(reports)
    with pytest.raises(TrackerError):
        needs_attention(reports, now=None)
    with pytest.raises(TrackerError):
        needs_attention(reports[0], now="2026-03-01")
    with pytest.raises(TrackerError):
        needs_attention("reports", now="2026-03-01")


# --------------------------------------------------------------------------- drafts

def test_followup_draft_states_facts_and_asks_for_a_status_update():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-06", "triaged"))
    text = followup_draft(report, now="2026-03-01")
    assert text.startswith("Hello Acme team,\n")
    assert "report 3001" in text and report.title in text
    assert "- Submitted: 2026-01-02 (UTC)" in text
    assert "- Last update from your side: 2026-01-06 (report triaged)" in text
    assert "- Status in my records: triaged" in text
    assert "- Open on your side since: 2026-01-06 (54 days)" in text
    assert "status update when you have a moment" in text
    assert text.rstrip().endswith("[your name]")
    assert text.isascii()


@pytest.mark.parametrize("tone", ["neutral", "friendly", "formal"])
@pytest.mark.parametrize("status_steps", [
    (("2026-01-02", "submitted"),),
    (("2026-01-02", "submitted"), ("2026-01-06", "triaged"), ("2026-01-09", "accepted")),
    (("2026-01-02", "submitted"), ("2026-01-06", "needs-more-info")),
    (("2026-01-02", "submitted"), ("2026-01-06", "duplicate")),
    (("2026-01-02", "submitted"), ("2026-01-06", "triaged"), ("2026-01-09", "resolved")),
])
def test_followup_draft_never_contains_pressure(tone, status_steps):
    report = play(make_report(), *status_steps)
    text = followup_draft(report, now="2026-06-01", tone=tone, points=["The export endpoint returns invoice 1002 to account B"])
    lowered = text.lower()
    assert pressure_hits(text) == []
    assert "thank" in lowered
    assert "invoice 1002" in text


def test_followup_draft_tones_and_bad_arguments():
    report = play(make_report(), ("2026-01-02", "submitted"))
    assert followup_draft(report, now="2026-02-01", tone="friendly").startswith("Hi Acme team,")
    assert followup_draft(report, now="2026-02-01", tone="formal").startswith("Dear Acme security team,")
    assert followup_draft(make_report(program="", status="submitted"), now="2026-02-01").startswith("Hello team,")
    assert "No response from your side is recorded yet" in followup_draft(report, now="2026-02-01")
    with pytest.raises(TrackerError):
        followup_draft(report, now="2026-02-01", tone="angry")
    with pytest.raises(TrackerError):
        followup_draft(report, now="2026-02-01", request="payment")
    with pytest.raises(TrackerError):
        followup_draft(make_report(), now="2026-02-01")
    with pytest.raises(TypeError):
        followup_draft(report)


def test_followup_draft_replies_when_the_researcher_owes_information():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-06", "needs-more-info"))
    empty = followup_draft(report, now="2026-01-10")
    assert "Thank you for your message on 2026-01-06" in empty
    assert "[add the requested details here]" in empty and "status update" not in empty
    filled = followup_draft(report, now="2026-01-10", points=["Request and response for account B are attached"])
    assert "- Request and response for account B are attached" in filled
    retest = followup_draft(play(lifecycle(), ("2026-02-05", "retest-requested")), now="2026-02-06")
    assert "retest request on 2026-02-05" in retest and "[Add the retest result here" in retest


def test_followup_draft_for_a_closed_decision_asks_for_reasoning_politely():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-06", "informative"))
    text = followup_draft(report, now="2026-01-10")
    assert "closed as informative on 2026-01-06" in text
    assert "I understand if that is not possible." in text


@pytest.mark.parametrize("point", [
    "Fix this in 7 days or I will go public",
    "I will publish the details on my blog next week",
    "You have until Friday to answer",
    "Respond within 48 hours or I report this elsewhere",
    "Unless you pay the bounty we will talk to journalists",
    "This is my final warning",
    "My lawyer will be in touch",
    "We demand a critical rating",
    "You must pay for this",
    "Pay the bounty or we release it",
    "The deadline is Monday",
    "I'll disclose everything on Twitter",
])
def test_pressure_points_are_left_out_and_flagged(point):
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-06", "triaged"))
    text = followup_draft(report, now="2026-03-01", points=[point, "The session cookie is not needed for the request"])
    assert point not in text and point.lower()[:20] not in text.lower()
    assert "- The session cookie is not needed for the request" in text
    assert "1 point was left out because the wording read as pressure" in text


@pytest.mark.parametrize("point", [
    "The endpoint discloses the email address of every user",
    "The reset token expires within 30 days instead of 15 minutes",
    "The deadline parameter is copied into the SQL query",
    "An attacker could publish arbitrary posts as the victim",
    "The public bucket lists all uploaded invoices",
    "We can read invoices of account B from account A",
    "The legal-documents API returns contracts of other tenants",
])
def test_technical_points_are_kept(point):
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-06", "triaged"))
    text = followup_draft(report, now="2026-03-01", points=[point])
    assert "left out" not in text
    assert point.split()[1] in text


def test_followup_severity_request_needs_technical_points():
    report = lifecycle()
    text = followup_draft(report, now="2026-03-01", request="severity",
                          points=["No authentication is needed", "No authentication is needed"])
    assert text.count("- No authentication is needed") == 1
    assert "Severity: submitted as high, current rating medium" in text
    assert "take another look at the rating" in text
    with pytest.raises(TrackerError):
        followup_draft(report, now="2026-03-01", request="severity")
    with pytest.raises(TrackerError):
        followup_draft(report, now="2026-03-01", request="severity", points=["Fix it or I will go public"])
    with pytest.raises(TrackerError):
        followup_draft(report, now="2026-03-01", points=[1, 2])
    with pytest.raises(TrackerError):
        followup_draft(report, now="2026-03-01", points=["p"] * 30)


def test_severity_reassessment_draft_has_four_parts_in_order():
    text = severity_reassessment_draft(lifecycle(cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), points=[
        "The request succeeds without a session cookie", "Invoices of any account id are returned",
    ])
    headings = ["**What was reported**", "**What the current rating assumes**",
                "**Facts that point to a different rating**", "**What is requested**"]
    positions = [text.index(heading) for heading in headings]
    assert positions == sorted(positions)
    assert "weakness class: IDOR" in text and "submitted severity: high" in text
    assert "submitted on 2026-01-02 (UTC)" in text and "CVSS" in text
    assert "currently rated medium, changed on 2026-01-10" in text
    assert 'reads: "Requires a valid session."' in text
    assert "- The request succeeds without a session cookie" in text
    assert "Could you review the rating against the facts above?" in text
    assert pressure_hits(text) == []


def test_severity_reassessment_draft_assumptions_placeholder_and_errors():
    report = play(make_report(), ("2026-01-02", "submitted"), ("2026-01-06", "triaged"))
    blank = severity_reassessment_draft(report, points=["The request succeeds without a session cookie"])
    assert "No final rating is recorded in my notes yet." in blank
    assert "[Summarise the reasoning you were given" in blank
    given = severity_reassessment_draft(lifecycle(), points=["Fact one"], tone="formal",
                                        assumptions=["A valid session is required", "You have until Friday to fix it"])
    assert "- A valid session is required" in given and "until Friday" not in given
    assert "Requires a valid session." not in given
    assert "1 point was left out" in given and given.startswith("Dear Acme security team,")
    for bad in ([], None, ["   "], ["I will go public tomorrow"]):
        with pytest.raises(TrackerError):
            severity_reassessment_draft(report, points=bad)
    with pytest.raises(TypeError):
        severity_reassessment_draft(report)


def test_drafts_escape_markdown_from_report_fields_and_points():
    report = play(make_report(title="[x](http://evil.example) <b>", program="Acme | **Corp**"),
                  ("2026-01-02", "submitted"), ("2026-01-06", "triaged"),
                  ("2026-01-07", "severity-changed", {"severity": "low", "note": "![img](http://evil.example/a.png)"}))
    for text in (
        followup_draft(report, now="2026-03-01", points=["see <script>alert(1)</script> and `id`"]),
        severity_reassessment_draft(report, points=["see <script>alert(1)</script> and `id`"]),
    ):
        assert "](http" not in text and "<b>" not in text and "<script>" not in text
        assert "http://" not in text and "**Corp**" not in text
        assert "&lt;script&gt;" in text


# --------------------------------------------------------------------------- statistics

def stats_set():
    return [
        lifecycle(id="a1", weakness="IDOR"),
        decided("a2", "idor", "accepted", severity_claimed="medium"),
        decided("x1", "XSS", "informative"),
        decided("x2", "XSS", "informative"),
        decided("x3", "xss", "duplicate"),
        decided("x4", "XSS", "accepted", program="Globex", platform="bugcrowd"),
        decided("n1", "CSRF", "not-applicable", program="Globex", platform="bugcrowd"),
        play(make_report(id="p1", weakness="SSRF"), ("2026-04-01", "submitted")),
        make_report(id="d1", weakness=""),
    ]


def test_stats_counts_and_rates():
    data = stats(stats_set())
    assert data["total"] == 9
    assert data["by_status"] == {
        "draft": 1, "submitted": 1, "duplicate": 1, "informative": 2, "not-applicable": 1,
        "accepted": 2, "resolved": 1,
    }
    assert list(data["by_status"]) == [name for name in STATUSES if name in data["by_status"]]
    assert data["by_platform"] == {"hackerone": 7, "bugcrowd": 2}
    assert data["by_program"] == {"Acme": 7, "Globex": 2}
    assert data["by_weakness"] == {"XSS": 4, "IDOR": 2, "CSRF": 1, "SSRF": 1, "unspecified": 1}
    assert data["outcomes"] == {
        "accepted": 3, "duplicate": 1, "informative": 2, "not-applicable": 1, "out-of-scope": 0,
        "pending": 2, "unknown": 0,
    }
    assert data["decided"] == 7
    assert data["rates"] == {
        "acceptance": round(3 / 7, 4), "duplicate": round(1 / 7, 4), "informative": round(2 / 7, 4),
        "not_applicable": round(1 / 7, 4), "out_of_scope": 0.0,
    }
    json.dumps(data)


def test_stats_severity_agreement_and_direction():
    reports = [
        make_report(id="1", severity_claimed="high", severity_final="high"),
        make_report(id="2", severity_claimed="high", severity_final="low"),
        make_report(id="3", severity_claimed="medium", severity_final="high"),
        make_report(id="4", severity_claimed="critical", severity_final="medium"),
        make_report(id="5", severity_claimed="high"),
    ]
    severity = stats(reports)["severity"]
    assert severity == {
        "compared": 4, "agreed": 1, "raised": 1, "lowered": 2, "agreement_rate": 0.25,
        "average_change": -0.75, "direction": "lowered",
    }
    assert stats(reports)["by_severity_final"] == {"low": 1, "medium": 1, "high": 2, "unspecified": 1}
    assert stats([reports[4]])["severity"]["direction"] is None
    assert list(stats(reports)["by_severity_claimed"]) == ["medium", "high", "critical"]
    assert SEVERITY_ORDER == ("info", "low", "medium", "high", "critical")


def test_stats_bounties_per_currency_use_decimals_and_no_conversion():
    reports = [
        make_report(id="1", bounty_amount="100.10", bounty_currency="USD"),
        make_report(id="2", bounty_amount="200.20", bounty_currency="usd"),
        make_report(id="3", bounty_amount=Decimal("0.30"), bounty_currency="USD"),
        make_report(id="4", bounty_amount=500, bounty_currency="EUR"),
        make_report(id="5", bounty_amount="1000", bounty_currency="EUR"),
        make_report(id="6", bounty_amount="42"),
        make_report(id="7", bounty_amount="0", bounty_currency="USD"),
        make_report(id="8"),
    ]
    bounties = stats(reports)["bounties"]
    assert bounties == {
        "EUR": {"count": 2, "total": "1500", "median": "750", "max": "1000"},
        "USD": {"count": 3, "total": "300.60", "median": "100.10", "max": "200.20"},
        "unspecified": {"count": 1, "total": "42", "median": "42", "max": "42"},
    }
    # 0.1 + 0.2 style sums stay exact
    exact = [make_report(id=str(i), bounty_amount="0.1", bounty_currency="USD") for i in range(3)]
    assert stats(exact)["bounties"]["USD"]["total"] == "0.3"


def test_stats_median_response_times_and_monthly_activity():
    data = stats(stats_set(), now="2026-04-11")
    times = data["response_times"]
    assert times["first_response"] == {"count": 7, "median_seconds": 5 * DAY, "median_days": 5.0}
    assert times["triage"]["count"] == 7 and times["triage"]["median_days"] == 5.0
    assert times["bounty"] == {"count": 1, "median_seconds": 18 * DAY, "median_days": 18.0}
    assert times["resolution"] == {"count": 1, "median_seconds": 30 * DAY, "median_days": 30.0}
    assert data["monthly"] == {
        "2026-01": {"submitted": 1, "triaged": 1, "resolved": 0, "bounty_awards": 1},
        "2026-02": {"submitted": 0, "triaged": 0, "resolved": 1, "bounty_awards": 0},
        "2026-03": {"submitted": 6, "triaged": 6, "resolved": 0, "bounty_awards": 0},
        "2026-04": {"submitted": 1, "triaged": 0, "resolved": 0, "bounty_awards": 0},
    }
    assert data["open"] == {"waiting_on_researcher": 1, "waiting_on_program": 3, "median_waiting_seconds": 36 * DAY}
    assert data["now"] == "2026-04-11T00:00:00Z"
    assert stats(stats_set())["open"]["median_waiting_seconds"] is None


def test_stats_per_weakness_outcomes_group_case_insensitively():
    outcome = stats(stats_set())["by_weakness_outcome"]
    assert outcome["XSS"] == {
        "total": 4, "accepted": 1, "duplicate": 1, "informative": 2, "not-applicable": 0,
        "out-of-scope": 0, "pending": 0, "unknown": 0, "decided": 4, "acceptance_rate": 0.25,
    }
    assert outcome["IDOR"]["accepted"] == 2 and outcome["IDOR"]["acceptance_rate"] == 1.0
    assert outcome["SSRF"]["pending"] == 1 and outcome["SSRF"]["acceptance_rate"] is None
    assert "xss" not in outcome and "idor" not in outcome


def test_stats_classify_closed_reports_from_their_history():
    closed_dup = play(decided("c1", "XSS", "duplicate"), ("2026-03-10", "closed"))
    disclosed = play(lifecycle(id="c2"), ("2026-03-10", "disclosed"))
    unknown = make_report(id="c3", status="closed")
    paid = make_report(id="c4", status="closed", bounty_amount="50", bounty_currency="USD")
    data = stats([closed_dup, disclosed, unknown, paid])
    assert data["outcomes"]["duplicate"] == 1 and data["outcomes"]["accepted"] == 2
    assert data["outcomes"]["unknown"] == 1 and data["decided"] == 3


def test_stats_of_nothing():
    data = stats([])
    assert data["total"] == 0 and data["decided"] == 0 and data["bounties"] == {}
    assert data["rates"]["acceptance"] is None and data["monthly"] == {}
    assert lessons([]) == []


def test_lessons_are_neutral_counts():
    found = lessons(stats_set())
    assert "3 of 7 decided reports were accepted." in found
    assert "2 of 7 decided reports were closed as informative." in found
    assert "Reports in class XSS were closed as informative 2 of 4 times." in found
    assert "Reports in class XSS were accepted 1 of 4 times." in found
    assert "Reports in class IDOR were accepted 2 of 2 times." in found
    assert not any("CSRF" in line or "SSRF" in line for line in found)
    assert any(line.startswith("The final severity matched the claimed severity in 0 of 1") for line in found)
    assert any(line.startswith("Median time to first response was 5.0 days across 7 reports") for line in found)
    assert any("bounty in USD: total 750.00" in line for line in found)
    assert found[-1].startswith("These observations rest on 7 decided reports")
    assert all(isinstance(line, str) and line.endswith(".") for line in found)
    judgement = ("should", "bad", "poor", "weak", "fault", "unfair", "wrong")
    assert not any(word in line.lower() for line in found for word in judgement)


def test_lessons_without_decisions():
    assert lessons([play(make_report(), ("2026-01-02", "submitted"))]) == [
        "No decision is recorded yet for the tracked reports (1).",
    ]


# --------------------------------------------------------------------------- JSON

def test_json_round_trip_is_lossless_and_versioned():
    reports = stats_set() + [dataclasses.replace(lifecycle(id="z9", tags=("web", "api"), notes="line one\nline two"),
                                                 disclosure_date="2026-05-01")]
    text = to_json(reports)
    document = json.loads(text)
    assert document["version"] == FORMAT_VERSION and document["kind"] == "raven.reportkit.tracker"
    assert len(document["reports"]) == len(reports)
    assert document["reports"][0]["bounty_amount"] == "750.00"
    loaded = from_json(text)
    assert loaded == reports
    assert to_json(loaded) == text
    assert from_json(text.encode("utf-8")) == reports
    assert from_json(to_json([report.to_dict() for report in reports])) == reports
    assert from_json(to_json([])) == []


def _document(**changes):
    report = lifecycle().to_dict()
    report.update(changes.pop("report", {}))
    document = {"version": 1, "reports": [report]}
    document.update(changes)
    return json.dumps(document)


@pytest.mark.parametrize("text", [
    "", "not json", "[]", "null", "{}", '{"version": 1}', '{"reports": []}',
    '{"version": 2, "reports": []}', '{"version": "1", "reports": []}', '{"version": true, "reports": []}',
    '{"version": 1, "reports": {}}', '{"version": 1, "reports": [], "extra": 1}',
    '{"version": 1, "kind": "something.else", "reports": []}',
    '{"version": 1, "reports": [42]}', '{"version": 1, "reports": [{}]}',
    '{"version": 1, "reports": [{"id": 5}]}', '{"version": 1, "reports": [{"id": " "}]}',
    '{"version": 1, "reports": [{"id": "1", "bounty_amount": 1.5}]}',
    '{"version": 1, "reports": [{"id": "1", "bounty_amount": 15}]}',
    '{"version": 1, "reports": [{"id": "1", "bounty_amount": NaN}]}',
    '{"version": 1, "reports": [{"id": "1", "bounty_amount": "-1"}]}',
    '{"version": 1, "reports": [{"id": "1", "status": "open"}]}',
    '{"version": 1, "reports": [{"id": "1", "severity_final": "severe"}]}',
    '{"version": 1, "reports": [{"id": "1", "tags": "web"}]}',
    '{"version": 1, "reports": [{"id": "1", "tags": [1]}]}',
    '{"version": 1, "reports": [{"id": "1", "events": {}}]}',
    '{"version": 1, "reports": [{"id": "1", "events": [[]]}]}',
    '{"version": 1, "reports": [{"id": "1", "events": [{"kind": "triaged"}]}]}',
    '{"version": 1, "reports": [{"id": "1", "events": [{"timestamp": "soon", "kind": "triaged"}]}]}',
    '{"version": 1, "reports": [{"id": "1", "events": [{"timestamp": "2026-01-02", "kind": "boom"}]}]}',
    '{"version": 1, "reports": [{"id": "1", "events": [{"timestamp": "2026-01-02", "kind": "note", "x": 1}]}]}',
    '{"version": 1, "reports": [{"id": "1", "unknown_field": "x"}]}',
    '{"version": 1, "reports": [{"id": "1"}, {"id": "1"}]}',
    '{"version": 1, "reports": [{"id": "1", "id": "2"}]}',
    '{"version": 1, "version": 1, "reports": []}',
    '{"version": 1, "reports": [{"id": "1", "title": null}]}',
    '{"version": 1, "reports": [{"id": "1", "disclosure_date": "tomorrow"}]}',
])
def test_from_json_is_strict(text):
    with pytest.raises(TrackerError):
        from_json(text)


def test_from_json_rejects_other_strictness_breaks():
    with pytest.raises(TrackerError) as caught:
        from_json(_document(report={"title": "t" * 301}))
    assert "longer than 300" in str(caught.value)
    out_of_order = lifecycle().to_dict()
    out_of_order["events"].reverse()
    with pytest.raises(TrackerError) as caught:
        from_json(json.dumps({"version": 1, "reports": [out_of_order]}))
    assert "earlier than the event before it" in str(caught.value)
    with pytest.raises(TrackerError):
        from_json(_document(report={"tags": ["t"] * 33}))
    for bad in (None, 5, ["{}"], b"\xff\xfe\x00"):
        with pytest.raises(TrackerError):
            from_json(bad)


def test_from_json_caps(monkeypatch):
    text = to_json(stats_set())
    monkeypatch.setattr(mod, "MAX_REPORTS", 3)
    with pytest.raises(TrackerError):
        from_json(text)
    with pytest.raises(TrackerError):
        to_json(stats_set())
    with pytest.raises(TrackerError):
        stats(stats_set())
    monkeypatch.setattr(mod, "MAX_REPORTS", 10_000)
    monkeypatch.setattr(mod, "MAX_JSON_CHARS", 100)
    with pytest.raises(TrackerError) as caught:
        from_json(text)
    assert "larger than 100" in str(caught.value)
    monkeypatch.setattr(mod, "MAX_JSON_CHARS", 16_000_000)
    monkeypatch.setattr(mod, "MAX_EVENTS_PER_REPORT", 2)
    with pytest.raises(TrackerError):
        from_json(text)


def test_from_json_survives_deep_nesting_and_huge_numbers():
    for hostile in ('{"version": 1, "reports": ' + "[" * 100_000, '{"version": ' + "9" * 10_000 + ', "reports": []}',
                    '{"version": 1, "reports": [{"id": "1", "tags": ' + "[" * 5_000 + "]" * 5_000 + "}]}"):
        with pytest.raises(TrackerError):
            from_json(hostile)


def test_to_json_rejects_duplicate_ids_but_not_across_platforms():
    with pytest.raises(TrackerError):
        to_json([make_report(), make_report()])
    assert len(from_json(to_json([make_report(), make_report(platform="bugcrowd")]))) == 2
    with pytest.raises(TrackerError):
        to_json(make_report())


# --------------------------------------------------------------------------- CSV import

CSV_TEXT = (
    "Report ID,Title,State,Severity,Total Bounty,Currency,Created At,Closed At,Program,Weakness,Asset\n"
    "101,Stored XSS in profile,Resolved,High,\"$1,500.00\",USD,2026-01-02 10:00:00 UTC,2026-02-01,acme,XSS,app.acme.example\n"
    "102,Open redirect,Informative,low,,,2026-01-05T08:00:00Z,2026-01-07T08:00:00Z,acme,Open Redirect,\n"
    "103,IDOR on invoices,Needs more info,P2,,,2026-02-01,,globex,IDOR,api.globex.example\n"
    "104,Cache issue,New,none,500 EUR,,2026-02-10,,globex,,\n"
)


def test_csv_import_maps_headers_states_and_values():
    result = import_platform_csv(CSV_TEXT, platform="HackerOne")
    assert isinstance(result, CsvImportResult)
    assert (result.rows, result.skipped, result.warnings) == (4, 0, ())
    assert result.columns["id"] == "Report ID" and result.columns["bounty"] == "Total Bounty"
    first, second, third, fourth = result.reports
    assert (first.id, first.platform, first.program, first.status) == ("101", "hackerone", "acme", "resolved")
    assert first.title == "Stored XSS in profile" and first.weakness == "XSS" and first.asset == "app.acme.example"
    assert first.severity_final == "high" and first.severity_claimed == ""
    assert first.bounty_amount == Decimal("1500.00") and first.bounty_currency == "USD"
    assert [(event.kind, event.timestamp, event.actor) for event in first.events] == [
        ("submitted", "2026-01-02T10:00:00Z", "researcher"), ("resolved", "2026-02-01T00:00:00Z", "program"),
    ]
    assert second.status == "informative" and sla_metrics(second).time_to_triage_seconds == 2 * DAY
    assert third.status == "needs-more-info" and third.severity_final == "high" and len(third.events) == 1
    assert fourth.status == "submitted" and fourth.severity_final == "info"
    assert fourth.bounty_amount == Decimal("500") and fourth.bounty_currency == "EUR"
    assert from_json(to_json(result.reports)) == list(result.reports)
    json.dumps(result.to_dict())


def test_csv_import_neutralises_formula_prefixes():
    text = (
        "id,title,status,program,weakness\n"
        "1,\"=HYPERLINK(\"\"http://evil.example\"\",\"\"x\"\")\",new,+cmd,@SUM(A1)\n"
        "2,  -2+3,new,\"=cmd|' /C calc'!A0\",ok\n"
        "=7,fine,new,,\n"
    )
    result = import_platform_csv(text, platform="test")
    one, two, three = result.reports
    assert one.title.startswith("'=HYPERLINK(") and one.program == "'+cmd" and one.weakness == "'@SUM(A1)"
    assert two.title == "'-2+3" and two.program.startswith("'=cmd|") and two.weakness == "ok"
    assert three.id == "'=7" and three.title == "fine"
    for report in result.reports:
        for value in (report.id, report.title, report.program, report.weakness, report.asset):
            assert not value.startswith(("=", "+", "-", "@"))


def test_csv_import_skips_unknown_states_and_accepts_a_state_map():
    text = "id,title,state\n1,a,Pending triage\n2,b,triaged\n3,c,\n"
    result = import_platform_csv(text, platform="test")
    assert [report.id for report in result.reports] == ["2"]
    assert result.skipped == 2 and len(result.warnings) == 2
    assert "line 2" in result.warnings[0] and "Pending triage" in result.warnings[0] and "state_map" in result.warnings[0]
    mapped = import_platform_csv(text, platform="test", state_map={"pending TRIAGE": "submitted"})
    assert [(report.id, report.status) for report in mapped.reports] == [("1", "submitted"), ("2", "triaged")]
    for bad in ({"x": "open"}, {"": "closed"}, ["x"], {5: "closed"}):
        with pytest.raises(TrackerError):
            import_platform_csv(text, platform="test", state_map=bad)


def test_csv_import_warns_about_unreadable_values_and_duplicates():
    text = (
        "id,title,status,severity,bounty,created,closed\n"
        "1,a,resolved,9.8,\"1.500,00\",01/02/2026,2026-02-01\n"
        "1,dup,resolved,low,,,\n"
        ",no id,resolved,low,,,\n"
        "2,b,resolved,low,-50,2026-03-01,2026-02-01\n"
        "3,c,resolved,low,0.00,2026-03-01,2026-03-02\n"
    )
    result = import_platform_csv(text, platform="test")
    assert [report.id for report in result.reports] == ["1", "2", "3"]
    assert (result.rows, result.skipped) == (5, 2)
    joined = "\n".join(result.warnings)
    assert "severity '9.8'" in joined and "bounty '1.500,00'" in joined and "created date '01/02/2026'" in joined
    assert "already read" in joined and "the id is empty" in joined
    assert "bounty '-50'" in joined and "closed date is earlier than the created date" in joined
    first, second, third = result.reports
    assert first.severity_final == "" and first.bounty_amount is None
    assert [event.kind for event in first.events] == ["resolved"]
    assert [event.kind for event in second.events] == ["submitted"]
    assert third.bounty_amount is None and len(third.events) == 2


def test_csv_import_handles_semicolons_bom_nul_and_ragged_rows():
    text = "\ufeffReference;Name;Status;Reward\r\nA-1;Title one;Accepted;250\r\n\r\nA-2;Title\x00 two\r\nA-3;x;closed;10;extra;cells\r\n"
    result = import_platform_csv(text.encode("utf-8"), platform="YesWeHack")
    assert [(report.id, report.status) for report in result.reports] == [("A-1", "accepted"), ("A-3", "closed")]
    assert result.reports[0].bounty_amount == Decimal("250") and result.reports[0].bounty_currency == ""
    assert result.skipped == 1
    no_status = import_platform_csv("id,title\n5,only title\n", platform="x")
    assert no_status.reports[0].status == "submitted" and "no state/status column" in no_status.warnings[0]


@pytest.mark.parametrize("text", ["", "\n\n", "title,state\na,new\n", "just a sentence without columns"])
def test_csv_import_needs_a_header_with_an_id_column(text):
    with pytest.raises(TrackerError):
        import_platform_csv(text, platform="test")


def test_csv_import_argument_and_size_checks(monkeypatch):
    with pytest.raises(TrackerError):
        import_platform_csv(CSV_TEXT, platform="")
    with pytest.raises(TrackerError):
        import_platform_csv(12345, platform="test")
    with pytest.raises(TypeError):
        import_platform_csv(CSV_TEXT)
    with pytest.raises(TrackerError):
        import_platform_csv('id,title\n1,"' + "x" * 200_000 + '"\n', platform="test")
    monkeypatch.setattr(mod, "MAX_CSV_CHARS", 50)
    with pytest.raises(TrackerError):
        import_platform_csv(CSV_TEXT, platform="test")
    monkeypatch.setattr(mod, "MAX_CSV_CHARS", 4_000_000)
    monkeypatch.setattr(mod, "MAX_REPORTS", 2)
    capped = import_platform_csv(CSV_TEXT, platform="test")
    assert len(capped.reports) == 2 and "only the first 2 rows" in capped.warnings[-1]


def test_csv_import_caps_warnings():
    text = "id,state\n" + "".join(f"{i},mystery\n" for i in range(500))
    result = import_platform_csv(text, platform="test")
    assert result.reports == () and result.skipped == 500
    assert len(result.warnings) == 201 and result.warnings[-1] == "further warnings were suppressed"


# --------------------------------------------------------------------------- redaction

def secret_report():
    report = make_report(
        id="s1",
        title="Key " + AWS_ID + " exposed in bundle",
        notes="Authorization: Bearer " + BEARER + "\npassword=" + PASSWORD,
        asset="https://admin:" + URL_PASSWORD + "@internal.acme.example/",
        tags=["token=" + PREFIXED],
    )
    return play(
        report,
        ("2026-01-02", "submitted", {"note": "Sent with api_key=" + PREFIXED}),
        ("2026-01-05", "needs-more-info", {"note": "Please confirm password=" + PASSWORD}),
        ("2026-01-06", "info-provided", {"note": "Authorization: Bearer " + BEARER}),
        ("2026-01-07", "triaged"),
        ("2026-01-08", "severity-changed", {"severity": "low", "note": "Key " + AWS_ID + " is a test key"}),
    )


def test_secrets_never_appear_in_any_output():
    report = secret_report()
    outputs = [
        json.dumps(report.to_dict()),
        to_json([report]),
        json.dumps(timeline(report)),
        render_timeline_markdown(report),
        json.dumps(sla_metrics(report, now="2026-03-01").to_dict()),
        json.dumps(needs_attention([report], now="2027-01-01")),
        followup_draft(report, now="2026-03-01", points=["The key " + AWS_ID + " signs requests", "token=" + PREFIXED]),
        severity_reassessment_draft(report, points=["Bearer " + BEARER + " is accepted"],
                                    assumptions=["password=" + PASSWORD + " is rotated"]),
        json.dumps(stats([report])),
        "\n".join(lessons([report])),
    ]
    for text in outputs:
        for secret in SECRETS:
            assert secret not in text
    assert "redacted" in outputs[1].lower()
    assert from_json(to_json([report])) == [report]


def test_secrets_are_redacted_on_csv_import_and_in_errors():
    text = "id,title,state,program\n9,Leaked " + AWS_ID + ",new,token=" + PREFIXED + "\n10,x,password=" + PASSWORD + ",p\n"
    result = import_platform_csv(text, platform="test")
    dumped = json.dumps(result.to_dict())
    for secret in SECRETS:
        assert secret not in dumped
    assert result.skipped == 1
    with pytest.raises(TrackerError) as caught:
        make_report(status="password=" + PASSWORD)
    assert PASSWORD not in str(caught.value)
    with pytest.raises(TrackerError) as caught:
        Event("Bearer " + BEARER, "submitted")
    assert BEARER not in str(caught.value)


# --------------------------------------------------------------------------- determinism and bounds

def test_outputs_are_deterministic_and_independent_of_input_order():
    reports = stats_set() + attention_set()
    for index, report in enumerate(reports):
        reports[index] = dataclasses.replace(report, id=f"{report.id}-{index}")
    backwards = list(reversed(reports))
    assert stats(reports, now="2026-04-11") == stats(backwards, now="2026-04-11")
    assert json.dumps(stats(reports), sort_keys=False) == json.dumps(stats(list(reports)), sort_keys=False)
    assert needs_attention(reports, now="2026-04-11") == needs_attention(backwards, now="2026-04-11")
    assert sorted(lessons(reports)) == sorted(lessons(backwards))
    assert to_json(reports) == to_json(list(reports))
    assert followup_draft(reports[0], now="2026-04-11") == followup_draft(reports[0], now="2026-04-11")
    assert render_timeline_markdown(reports[0]) == render_timeline_markdown(reports[0].to_dict())


def test_inputs_are_not_mutated():
    report = lifecycle()
    data = report.to_dict()
    snapshot = json.dumps(data, sort_keys=True)
    apply_event(data, {"timestamp": "2026-03-01", "kind": "disclosed"})
    stats([data])
    needs_attention([data], now="2026-03-01")
    assert json.dumps(data, sort_keys=True) == snapshot


def test_generators_are_accepted_and_bounded(monkeypatch):
    assert stats(report for report in stats_set())["total"] == 9
    monkeypatch.setattr(mod, "MAX_REPORTS", 5)

    def endless():
        index = 0
        while True:
            index += 1
            yield make_report(id=str(index))

    with pytest.raises(TrackerError):
        stats(endless())


def test_one_megabyte_of_hostile_input_is_handled_quickly():
    started = time.perf_counter()
    hostile_cell = ("=" * 40 + "a:" * 40 + "token=" + "A" * 40 + " ") * 4
    big_csv = "id,title,state,bounty,created\n" + "".join(
        f"{index},{hostile_cell},new,{'9' * 30},{'2' * 30}\n" for index in range(1_700)
    )
    assert len(big_csv) > 1_000_000
    result = import_platform_csv(big_csv, platform="test")
    assert len(result.reports) == 1_700

    note = "(" * 250_000 + "a:b=" * 125_000 + "\\|" * 125_000
    assert len(note) >= 1_000_000
    report = play(make_report(title=note, notes=note), ("2026-01-02", "submitted", {"note": note}),
                  ("2026-01-03", "triaged", {"note": note}))
    assert len(report.title) <= 300 and len(report.events[0].note) <= 4_000
    render_timeline_markdown(report)
    followup_draft(report, now="2026-03-01", points=[note[:600], "or " * 200])
    severity_reassessment_draft(report, points=["a " * 300])

    big_json = '{"version": 1, "reports": [{"id": "1", "notes": "' + "A" * 1_000_000 + '"}]}'
    with pytest.raises(TrackerError):
        from_json(big_json)
    with pytest.raises(TrackerError):
        Event("2026-01-02" + "0" * 1_000_000, "submitted")

    reports = list(result.reports)
    stats(reports, now="2026-03-01")
    lessons(reports)
    needs_attention(reports, now="2026-03-01")
    assert from_json(to_json(reports)) == reports
    assert time.perf_counter() - started < 2.0
