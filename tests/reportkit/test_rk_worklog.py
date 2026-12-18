"""Engagement work log: entries, chain, day rendering, summary, handoff, JSON, merge, search."""
import dataclasses
import json
import re
import time
from datetime import date, datetime, timedelta, timezone

import pytest

from raven.analyzers.base import Signal
from raven.reportkit import worklog as mod
from raven.reportkit.worklog import (
    GENESIS_DIGEST,
    KINDS,
    MAX_BODY_CHARS,
    MAX_GAP_MINUTES,
    MAX_TAGS,
    MAX_TITLE_CHARS,
    Entry,
    MergeResult,
    RenderedLog,
    SearchResult,
    Summary,
    VerifyResult,
    WorkLog,
    add_entry,
    amend,
    from_json,
    handoff,
    head_digest,
    mask_text,
    merge,
    render_day,
    render_markdown,
    search,
    split_by_day,
    summarize,
    to_json,
    to_signals,
    verify,
)

# Fake credential-shaped values, always assembled from pieces.
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJzdWIiOiIxMjM0NTY3ODkwIn0" + "." + "sIgNaTuRe_part-0123456789"
BEARER = "Zx9" + "Qw7Lm2Pk4Rt6Vb8Nc0Yd1Fg3Hj5"
HEXTOK = "9f8e7d6c5b4a" + "39281706f5e4d3c2"
PASSWORD = "Tr0ub4dor" + "9x"
BASIC = "dXNlcjpw" + "YXNzd29yZDEyMw=="
GH_TOKEN = "gh" + "p_" + "a1B2c3D4" * 5
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
STRIPE_KEY = "sk" + "_live_" + "a1b2c3d4e5f6g7h8i9j0k1l2"
SLACK_TOKEN = "xo" + "xb-" + "123456789012-abcdefghijkl"
GOOGLE_KEY = "AI" + "za" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
PEM_BODY = "MIIEvQ" + "IBADANBgkqhkiG9w0BAQEFAASC"
PEM = "-----BEGIN " + "RSA PRIVATE " + "KEY-----\n" + PEM_BODY + "\n-----END " + "RSA PRIVATE " + "KEY-----"

SECRET_CASES = [
    ("Authorization: Bearer " + BEARER, BEARER),
    ("saw Bearer " + JWT + " in the request", JWT),
    ("Cookie: session=" + HEXTOK + "; theme=dark", HEXTOK),
    ("Set-Cookie: sid=" + HEXTOK, HEXTOK),
    ("password: " + PASSWORD, PASSWORD),
    ('{"password": "' + PASSWORD + '"}', PASSWORD),
    ("https://admin:" + PASSWORD + "@host.example/path", PASSWORD),
    ("api_key=" + HEXTOK, HEXTOK),
    ("X-Api-Key: " + HEXTOK, HEXTOK),
    ("the token " + HEXTOK + " was in the page", HEXTOK),
    ("client_secret=" + BEARER, BEARER),
    ("Authorization: Basic " + BASIC, BASIC),
    ("session_id: " + HEXTOK, HEXTOK),
    ("found " + GH_TOKEN + " in a bundle", GH_TOKEN),
    ("found " + AWS_ID + " in a bundle", AWS_ID),
    ("found " + STRIPE_KEY + " in a bundle", STRIPE_KEY),
    ("found " + SLACK_TOKEN + " in a bundle", SLACK_TOKEN),
    ("found " + GOOGLE_KEY + " in a bundle", GOOGLE_KEY),
    (PEM, PEM_BODY),
    ("-----BEGIN " + "PRIVATE " + "KEY-----\n" + PEM_BODY + "AgEAAoIBAQ", PEM_BODY),      # no end marker
    ("git clone https://" + GH_TOKEN + "@git.example/x.git", GH_TOKEN),
    ("pwd='" + PASSWORD + "&3'", PASSWORD),
]

BENIGN = [
    "Basic authentication observed on /admin",
    "token validation happens server-side",
    "the key observation is that auth works",
    "password: required for login",
    "sha256 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    "see https://example.com/a?b=c@d",
    "author: someone",
    "Bearer authentication",
    "session 3 notes",
]


def T(hour, minute=0, day=18, off="+02:00"):
    return "2026-12-%02dT%02d:%02d:00%s" % (day, hour, minute, off)


def new_log(**kw):
    fields = dict(program="Example Program", platform="ExamplePlatform", engagement_id="eng-1",
                  timezone="Asia/Jerusalem")
    fields.update(kw)
    return WorkLog(**fields)


def sample_log():
    log = new_log()
    log = add_entry(log, "recon", "Mapped the API", "Listed endpoints", when=T(9), target="api",
                    tags=["API", "rest"], duration_minutes=25)                                   # 1
    log = add_entry(log, "hypothesis", "Order id may not be bound to the session", when=T(9, 30), target="api")  # 2
    log = add_entry(log, "todo", "Compare the response for identity B by hand", when=T(9, 35), target="api",
                    refs=[2])                                                                    # 3
    log = add_entry(log, "test", "Compared two identities", "Responses differ in one field", when=T(10),
                    target="api", duration_minutes=40, refs=[2])                                 # 4
    log = add_entry(log, "result-candidate", "Review candidate: order field differs", when=T(10, 45),
                    target="api", refs=[2])                                                      # 5
    log = add_entry(log, "hypothesis", "Export job may skip the tenant check", when=T(11), target="export")  # 6
    log = add_entry(log, "blocked", "Need a second test account", when=T(11, 5), target="export")            # 7
    log = add_entry(log, "decision", "Draft the report for the order field first", when=T(11, 10), target="api")  # 8
    log = add_entry(log, "break", "Lunch", when=T(12), duration_minutes=30)                      # 9
    return log


def all_output(log, with_merge=True):
    """Every text the module can produce for a log, joined."""
    parts = [
        to_json(log),
        to_json(log, indent=2),
        render_markdown(log).text,
        "\n".join(split_by_day(log).values()),
        handoff(log).text,
        json.dumps(summarize(log, infer_gaps=True).to_dict()),
        json.dumps(search(log, kind="observation").to_dict()),
        json.dumps(verify(log).to_dict()),
        json.dumps([signal.to_dict() for signal in to_signals(log)]),
        repr(log),
    ]
    if with_merge:
        parts.append(json.dumps(merge(log, log).to_dict()))
    return "\n".join(parts)


# --------------------------------------------------------------------------- entries

def test_add_entry_returns_new_log_and_leaves_the_old_one():
    log = new_log()
    grown = add_entry(log, "note", "First step", "Looked at the landing page", when=T(8))
    assert log.entries == ()
    assert len(grown.entries) == 1
    entry = grown.entries[0]
    assert (entry.seq, entry.kind, entry.title, entry.body) == (1, "note", "First step", "Looked at the landing page")
    assert entry.when == "2026-12-18T08:00:00+02:00"
    assert entry.prev_digest == GENESIS_DIGEST
    assert re.fullmatch(r"[0-9a-f]{64}", entry.digest)
    assert entry.masked is False


def test_sequence_and_chain_grow_one_by_one():
    log = sample_log()
    assert [e.seq for e in log.entries] == list(range(1, 10))
    for before, after in zip(log.entries, log.entries[1:]):
        assert after.prev_digest == before.digest
    assert len({e.digest for e in log.entries}) == 9


def test_every_documented_kind_is_accepted():
    assert len(KINDS) == 15 and "report-submitted" in KINDS and "scope-question" in KINDS
    log = new_log()
    for index, kind in enumerate(KINDS):
        log = add_entry(log, kind, f"step {index}", when=T(8, index))
    assert [e.kind for e in log.entries] == list(KINDS)


def test_entry_needs_a_time_and_now_is_only_a_fallback():
    log = new_log()
    with pytest.raises(ValueError, match="never reads the clock"):
        add_entry(log, "note", "No time given")
    from_now = add_entry(log, "note", "Injected now", now=T(7))
    assert from_now.entries[0].when == T(7)
    both = add_entry(log, "note", "When wins", when=T(6), now=T(7))
    assert both.entries[0].when == T(6)


def test_aware_datetime_is_accepted_and_naive_is_rejected():
    log = new_log()
    stamp = datetime(2026, 12, 18, 14, 5, 59, 999000, tzinfo=timezone(timedelta(hours=5, minutes=30)))
    assert add_entry(log, "note", "From a datetime", when=stamp).entries[0].when == "2026-12-18T14:05:59+05:30"
    with pytest.raises(ValueError, match="offset"):
        add_entry(log, "note", "Naive", when=datetime(2026, 12, 18, 14, 5))


@pytest.mark.parametrize("kwargs", [
    {"kind": "exploit"},
    {"kind": None},
    {"title": ""},
    {"title": "   \n\t "},
    {"title": 42},
    {"body": b"bytes"},
    {"target": ["api"]},
    {"tags": "idor"},
    {"tags": ["bad tag!"]},
    {"tags": ["x" * 41]},
    {"tags": [1]},
    {"tags": ["t%d" % i for i in range(MAX_TAGS + 1)]},
    {"refs": "#1"},
    {"refs": [True]},
    {"refs": [0]},
    {"refs": [""]},
    {"refs": [{"seq": 1}]},
    {"refs": ["r%d" % i for i in range(21)]},
    {"duration_minutes": True},
    {"duration_minutes": -1},
    {"duration_minutes": 1441},
    {"duration_minutes": 12.5},
    {"duration_minutes": "30"},
])
def test_add_entry_rejects_bad_fields_with_value_error(kwargs):
    fields = {"kind": "note", "title": "A step", "when": T(8)}
    fields.update(kwargs)
    kind = fields.pop("kind")
    title = fields.pop("title")
    with pytest.raises(ValueError):
        add_entry(new_log(), kind, title, **fields)


def test_title_and_body_are_clipped_to_their_caps():
    log = add_entry(new_log(), "note", "t" * 500, "b" * 20_000, when=T(8))
    entry = log.entries[0]
    assert len(entry.title) == MAX_TITLE_CHARS and entry.title.endswith("\u2026")
    assert len(entry.body) == MAX_BODY_CHARS and entry.body.endswith("\u2026")
    assert verify(log).ok


def test_control_and_bidi_override_characters_are_removed():
    title = "Line one\r\nline\ttwo\x00\x1b[31m \u202egnp.exe\u202c\ufeff"
    body = "first\r\nsecond\x07\u2028third\u200b  \n\n"
    entry = add_entry(new_log(), "note", title, body, when=T(8)).entries[0]
    assert entry.title == "Line one line two[31m gnp.exe"
    assert entry.body == "first\nsecond\nthird"
    assert not any(ord(c) < 32 and c != "\n" for c in entry.title + entry.body)


def test_tags_are_lowercased_and_deduplicated_in_order():
    entry = add_entry(new_log(), "note", "Tagged", when=T(8), tags=["IDOR", " graphql ", "idor", "api/v2"]).entries[0]
    assert entry.tags == ("idor", "graphql", "api/v2")


def test_refs_accept_numbers_and_text_and_must_point_backwards():
    log = add_entry(new_log(), "note", "First", when=T(8))
    log = add_entry(log, "note", "Second", when=T(8, 1), refs=[1, "#001", "report draft v2", 1])
    assert log.entries[1].refs == ("#1", "report draft v2")
    with pytest.raises(ValueError, match="earlier entry"):
        add_entry(log, "note", "Forward", when=T(8, 2), refs=[3])
    with pytest.raises(ValueError, match="earlier entry"):
        add_entry(new_log(), "note", "Self", when=T(8), refs=["#1"])


def test_amend_appends_a_note_and_never_edits_the_original():
    log = sample_log()
    fixed = amend(log, 1, "It was 30 minutes, not 25", T(13))
    assert fixed.entries[:9] == log.entries
    note = fixed.entries[-1]
    assert (note.seq, note.kind, note.refs, note.tags) == (10, "note", ("#1",), ("correction",))
    assert note.title == "Correction to #1" and note.body == "It was 30 minutes, not 25"
    assert note.target == "api"
    assert fixed.entries[0].duration_minutes == 25
    assert verify(fixed).ok


@pytest.mark.parametrize("seq, text", [(99, "x"), (0, "x"), ("1", "x"), (True, "x"), (1, ""), (1, None)])
def test_amend_rejects_unknown_entries_and_empty_text(seq, text):
    with pytest.raises(ValueError):
        amend(sample_log(), seq, text, T(13))


def test_functions_accept_dict_and_json_text_as_the_log():
    log = sample_log()
    as_dict = log.to_dict()
    as_text = to_json(log)
    assert add_entry(as_dict, "note", "More", when=T(13)) == add_entry(as_text, "note", "More", when=T(13))
    assert verify(as_dict).ok and verify(as_text).ok
    assert render_markdown(as_dict).text == render_markdown(log).text
    assert summarize(as_text).to_dict() == summarize(log).to_dict()
    for bad in (None, 5, ["x"], object()):
        with pytest.raises(ValueError):
            verify(bad)


def test_log_refuses_to_grow_past_the_entry_cap(monkeypatch):
    log = sample_log()
    monkeypatch.setattr(mod, "MAX_ENTRIES", 9)
    with pytest.raises(ValueError, match="at most 9"):
        add_entry(log, "note", "One too many", when=T(13))


def test_header_labels_are_validated():
    with pytest.raises(ValueError):
        WorkLog(program="")
    with pytest.raises(ValueError):
        WorkLog(program="p", platform=3)
    with pytest.raises(ValueError):
        WorkLog(program="p", entries="nope")
    assert WorkLog(program="  Example \n Program ").program == "Example Program"


# --------------------------------------------------------------------------- time parsing

@pytest.mark.parametrize("given, canonical", [
    ("2026-12-18T14:05:00+02:00", "2026-12-18T14:05:00+02:00"),
    ("2026-12-18T14:05Z", "2026-12-18T14:05:00+00:00"),
    ("2026-12-18t14:05:09z", "2026-12-18T14:05:09+00:00"),
    ("2026-12-18 14:05:09+0200", "2026-12-18T14:05:09+02:00"),
    ("2026-12-18T14:05:09+02", "2026-12-18T14:05:09+02:00"),
    ("2026-12-18T14:05:09.987654-05:30", "2026-12-18T14:05:09-05:30"),
    ("2026-12-18T14:05:09,5-00:00", "2026-12-18T14:05:09+00:00"),
    ("2026-12-18T00:00:00+14:00", "2026-12-18T00:00:00+14:00"),
    ("2026-12-18T23:59:59-12:00", "2026-12-18T23:59:59-12:00"),
    ("2028-02-29T12:00:00+05:45", "2028-02-29T12:00:00+05:45"),
    ("  1970-01-01T00:00:00Z  ", "1970-01-01T00:00:00+00:00"),
])
def test_iso_times_with_offsets_are_normalised(given, canonical):
    assert add_entry(new_log(), "note", "Timed", when=given).entries[0].when == canonical


@pytest.mark.parametrize("bad", [
    "2026-12-18T14:05:00",            # no offset
    "2026-12-18",                     # date only
    "14:05+02:00",
    "2026-02-30T10:00:00Z",
    "2027-02-29T10:00:00Z",
    "2026-13-01T10:00:00Z",
    "2026-12-18T24:00:00Z",
    "2026-12-18T10:60:00Z",
    "2026-12-18T10:00:60Z",
    "2026-12-18T10:00:00+14:01",
    "2026-12-18T10:00:00-12:30",
    "2026-12-18T10:00:00+02:60",
    "2026-12-18T10:00:00+2",
    "1969-12-31T23:59:59Z",
    "3000-01-01T00:00:00Z",
    "2026-12-18T10:00:00Z trailing",
    "2026-12-18T10:00:00Z\x00",
    "\u0662\u0660\u0662\u0666-12-18T10:00:00Z",   # non-ASCII digits
    "2026-12-18T10:00:00 UTC",
    "",
    "Z" * 5000,
    20261218,
    None,
    ["2026-12-18T10:00:00Z"],
])
def test_bad_times_raise_value_error(bad):
    with pytest.raises(ValueError):
        Entry(seq=1, when=bad, kind="note", title="Timed")


def test_same_instant_in_two_offsets_compares_equal():
    a = Entry(seq=1, when="2026-12-18T14:00:00+02:00", kind="note", title="a")
    b = Entry(seq=2, when="2026-12-18T07:00:00-05:00", kind="note", title="b")
    c = Entry(seq=3, when="2026-12-18T12:00:01Z", kind="note", title="c")
    assert a.instant == b.instant == c.instant - 1
    assert (a.date, a.clock, a.offset) == ("2026-12-18", "14:00", "+02:00")
    assert a.instant == 1797595200


# --------------------------------------------------------------------------- day grouping and rendering

def test_days_follow_each_entry_own_offset_across_midnight():
    log = new_log()
    log = add_entry(log, "note", "Late evening in New York", when="2026-03-01T23:30:00-05:00")
    log = add_entry(log, "note", "Just after midnight in Jerusalem", when="2026-03-02T00:30:00+02:00")
    log = add_entry(log, "note", "Last second of the year far east", when="2026-12-31T23:59:59+14:00")
    log = add_entry(log, "note", "First second of the year far west", when="2027-01-01T00:00:00-12:00")
    pages = split_by_day(log)
    assert list(pages) == ["2026-03-01", "2026-03-02", "2026-12-31", "2027-01-01"]
    assert "Late evening in New York" in pages["2026-03-01"]
    assert "Just after midnight in Jerusalem" in pages["2026-03-02"]
    # In UTC the second entry is earlier than the first; the local dates still decide the day.
    assert log.entries[1].instant < log.entries[0].instant
    assert "Just after midnight" not in pages["2026-03-01"]
    assert render_markdown(log).days == ("2026-03-01", "2026-03-02", "2026-12-31", "2027-01-01")


def test_render_day_line_shape_header_and_footer():
    log = sample_log()
    page = render_day(log, "2026-12-18")
    assert isinstance(page, RenderedLog) and str(page) == page.text
    lines = page.text.splitlines()
    assert lines[0] == "# Work log 2026-12-18 (Friday): Example Program"
    assert "Platform: ExamplePlatform \u00b7 Engagement: eng-1 \u00b7 Timezone label: Asia/Jerusalem" in lines
    assert "- 09:00 [recon] Mapped the API: Listed endpoints" in lines
    assert "  (#1 \u00b7 target: api \u00b7 25 min \u00b7 tags: api, rest)" in lines
    assert "- 10:00 [test] Compared two identities: Responses differ in one field" in lines
    assert "- 12:00 [break] Lunch" in lines
    assert lines[-1] == (
        "**Day total**: 9 entries (recon 1, hypothesis 2, test 1, result-candidate 1, decision 1, blocked 1, "
        "todo 1, break 1) \u00b7 stated duration 1 h 35 min (3 of 9 with a duration)"
    )
    assert (page.truncated, page.entries_total, page.entries_shown, page.days) == (False, 9, 9, ("2026-12-18",))
    assert page.notes and page.to_dict()["text"] == page.text


def test_render_day_accepts_a_date_object_and_handles_an_empty_day():
    log = sample_log()
    assert render_day(log, date(2026, 12, 18)).text == render_day(log, "2026-12-18").text
    empty = render_day(log, "2026-12-19")
    assert "No entries on this date." in empty.text and empty.entries_total == 0
    for bad in ("18/12/2026", "2026-02-30", "2026-12-18T10:00:00Z", 20261218, None, datetime(2026, 12, 18)):
        with pytest.raises(ValueError):
            render_day(log, bad)


def test_entries_inside_a_day_are_listed_in_time_order():
    log = new_log()
    log = add_entry(log, "note", "Written second, happened first", when=T(15))
    log = add_entry(log, "note", "Written first, happened later", when=T(9))
    log = add_entry(log, "note", "Same minute, later entry", when=T(9))
    text = render_day(log, "2026-12-18").text
    order = [text.index("#2"), text.index("#3"), text.index("#1")]
    assert order == sorted(order)


def test_mixed_offsets_inside_one_day_show_the_offset():
    log = new_log()
    log = add_entry(log, "note", "Before the flight", when="2026-12-18T08:00:00+02:00")
    log = add_entry(log, "note", "After the flight", when="2026-12-18T20:00:00-05:00")
    text = render_day(log, "2026-12-18").text
    assert "- 08:00 (+02:00) [note] Before the flight" in text
    assert "- 20:00 (-05:00) [note] After the flight" in text
    single = render_day(add_entry(new_log(), "note", "One zone", when=T(8)), "2026-12-18").text
    assert "- 08:00 [note] One zone" in single


def test_markdown_from_untrusted_text_is_escaped():
    log = add_entry(
        new_log(program="Prog [x](http://evil.example)"),
        "observation",
        "<script>alert(1)</script> [click](https://evil.example) `code` |cell|",
        "intro line\n# fake heading\n- fake item\n1. fake number\n> quote\nvisit www.evil.example now",
        when=T(8),
        target="**bold**_target_",
    )
    text = render_markdown(log).text
    assert "<script>" not in text and "\\<script\\>" in text
    assert "\\[click\\](https:\\/\\/evil.example)" in text and "Prog \\[x\\](http:\\/\\/evil.example)" in text
    assert re.search(r"(?<!\\)\[(?:click|x)", text) is None        # no bracket of untrusted text is left bare
    assert "https://" not in text and "https:\\/\\/evil.example" in text
    assert "www.evil" not in text
    assert "\n  \\# fake heading" in text and "\n  \\- fake item" in text and "\n  1\\. fake number" in text
    assert "\\`code\\`" in text and "\\|cell\\|" in text and "\\*\\*bold\\*\\*\\_target\\_" in text
    # No line of untrusted text starts a block of its own.
    for line in text.splitlines():
        assert not line.startswith(("# fake", "- fake", "1. fake", ">"))


def test_render_markdown_header_states_span_and_chain_state():
    log = sample_log()
    doc = render_markdown(log)
    lines = doc.text.splitlines()
    assert lines[0] == "# Work log: Example Program"
    assert "Entries: 9 over 1 day \u00b7 first 2026-12-18T09:00:00+02:00 \u00b7 last 2026-12-18T12:00:00+02:00" in lines
    assert f"Integrity chain: verifies, head `{head_digest(log)}`" in lines
    assert "## 2026-12-18 (Friday)" in lines
    broken = dataclasses.replace(log, entries=(dataclasses.replace(log.entries[0], title="Edited"),) + log.entries[1:])
    assert "Integrity chain: does not verify, first problem at #1" in render_markdown(broken).text
    assert "Entries: 0" in render_markdown(new_log()).text


def test_split_by_day_matches_render_day_for_every_date():
    log = sample_log()
    log = add_entry(log, "note", "Next morning", when=T(8, day=19))
    pages = split_by_day(log)
    assert list(pages) == ["2026-12-18", "2026-12-19"]
    for day, text in pages.items():
        assert text == render_day(log, day).text
        assert text.endswith("\n")
    assert split_by_day(new_log()) == {}


def test_rendering_is_cut_at_the_cap_with_a_flag_and_a_visible_line(monkeypatch):
    log = new_log()
    for index in range(60):
        log = add_entry(log, "note", f"step {index}", "x" * 150, when=T(8 + index // 10, index % 60, day=18 + index // 30))
    monkeypatch.setattr(mod, "MAX_RENDER_CHARS", 4_000)
    doc = render_markdown(log)
    assert doc.truncated is True and 0 < doc.entries_shown < doc.entries_total == 60
    assert "[truncated:" in doc.text and len(doc.text) <= 4_000
    page = render_day(log, "2026-12-18")
    assert page.truncated is True and "[truncated:" in page.text and len(page.text) <= 4_000
    assert "**Day total**: 30 entries" in page.text      # the footer still counts every entry
    assert "[truncated:" in split_by_day(log)["2026-12-18"]


# --------------------------------------------------------------------------- integrity chain

def test_verify_passes_on_a_fresh_log_and_on_an_empty_one():
    result = verify(sample_log())
    assert isinstance(result, VerifyResult)
    assert (result.ok, result.entries, result.first_broken, result.errors, result.notes) == (True, 9, None, (), ())
    assert result.head_digest == sample_log().entries[-1].digest
    assert result.limits and json.dumps(result.to_dict())
    empty = verify(new_log())
    assert empty.ok and empty.head_digest == GENESIS_DIGEST == head_digest(new_log())


@pytest.mark.parametrize("change", [
    {"title": "Mapped the API (edited)"},
    {"body": "Listed endpoints and more"},
    {"when": "2026-12-18T09:00:01+02:00"},
    {"kind": "note"},
    {"target": "web"},
    {"tags": ("api",)},
    {"refs": ("ticket-7",)},
    {"duration_minutes": 26},
    {"duration_minutes": None},
    {"masked": True},
])
def test_any_edited_field_breaks_the_chain_at_that_entry(change):
    log = sample_log()
    edited = dataclasses.replace(log.entries[0], **change)
    result = verify(dataclasses.replace(log, entries=(edited,) + log.entries[1:]))
    assert result.ok is False
    assert result.first_broken == {
        "index": 0, "seq": 1, "code": "digest-mismatch", "message": "stored digest does not match the entry fields",
    }
    assert result.error_count == 1


def test_a_recomputed_digest_still_breaks_the_next_link():
    log = sample_log()
    forged = mod._sealed(log.entries[2].prev_digest, **{
        "seq": 3, "when": log.entries[2].when, "kind": "todo", "title": "Rewritten later", "target": "api",
    })
    result = verify(dataclasses.replace(log, entries=log.entries[:2] + (forged,) + log.entries[3:]))
    assert result.ok is False
    assert (result.first_broken["seq"], result.first_broken["code"]) == (4, "broken-link")


def test_removed_and_reordered_entries_are_reported():
    log = sample_log()
    removed = verify(dataclasses.replace(log, entries=log.entries[:3] + log.entries[4:]))
    assert removed.ok is False and removed.first_broken["code"] == "broken-link" and removed.first_broken["seq"] == 5
    assert [n["code"] for n in removed.notes] == ["seq-gap"]
    swapped = verify(dataclasses.replace(log, entries=log.entries[:2] + (log.entries[3], log.entries[2]) + log.entries[4:]))
    codes = {(e["seq"], e["code"]) for e in swapped.errors}
    assert (3, "non-increasing-seq") in codes and (4, "broken-link") in codes
    doubled = verify(dataclasses.replace(log, entries=log.entries[:2] + (log.entries[1],) + log.entries[2:]))
    assert (2, "duplicate-seq") in {(e["seq"], e["code"]) for e in doubled.errors}


def test_time_going_backwards_is_a_note_not_an_error():
    log = add_entry(sample_log(), "note", "Clock was wrong on the laptop", when=T(7))
    result = verify(log)
    assert result.ok is True and result.errors == ()
    assert result.notes == ({
        "index": 9, "seq": 10, "code": "time-backwards", "message": "time is earlier than the entry before it",
    },)


def test_tampering_in_the_json_text_is_detected_after_loading():
    data = json.loads(to_json(sample_log()))
    data["entries"][4]["title"] = "Review candidate: nothing differs"
    result = verify(from_json(json.dumps(data)))
    assert result.ok is False and result.first_broken["seq"] == 5


def test_a_cut_tail_needs_the_head_digest_kept_elsewhere():
    # Documented limit: a shorter prefix is still a valid chain; only the head digest differs.
    log = sample_log()
    shorter = dataclasses.replace(log, entries=log.entries[:5])
    assert verify(shorter).ok is True
    assert head_digest(shorter) != head_digest(log)
    assert any("end of a log" in limit for limit in verify(shorter).limits)


def test_a_reference_to_no_earlier_entry_is_noted_and_kept_as_text_by_merge():
    first = mod._sealed(GENESIS_DIGEST, seq=1, when=T(8), kind="note", title="Points nowhere", refs=("#5",))
    log = dataclasses.replace(new_log(), entries=(first,))
    result = verify(log)
    assert result.ok is True and [n["code"] for n in result.notes] == ["dangling-ref"]
    merged = merge(log, log)
    assert merged.log.entries[0].refs == ("unresolved #5",)
    assert [c["kind"] for c in merged.conflicts] == ["unresolved-ref"]
    assert summarize(log).counts["open_todos"] == 0


def test_error_lists_are_capped_with_a_truncated_flag():
    log = new_log()
    for index in range(250):
        log = add_entry(log, "note", f"step {index}", when=T(8, index % 60))
    bad = tuple(dataclasses.replace(e, title=e.title + " x") for e in log.entries)
    result = verify(dataclasses.replace(log, entries=bad))
    assert result.error_count == 250 and len(result.errors) == 200 and result.truncated is True


# --------------------------------------------------------------------------- credential masking

@pytest.mark.parametrize("text, secret", SECRET_CASES)
def test_credential_shaped_text_never_comes_back_out(text, secret):
    log = add_entry(new_log(), "observation", text, "context line\n" + text + "\nafter", when=T(8),
                    target=text[:150], refs=[text])
    entry = log.entries[0]
    assert entry.masked is True
    out = all_output(log)
    assert secret not in out
    assert secret[5:] not in out
    assert "redacted" in entry.title or "*" in entry.title
    assert verify(log).ok


@pytest.mark.parametrize("text", BENIGN)
def test_ordinary_text_is_left_alone(text):
    entry = add_entry(new_log(), "note", text, text, when=T(8)).entries[0]
    assert (entry.title, entry.body, entry.masked) == (text, text, False)


@pytest.mark.parametrize("text, secret", SECRET_CASES)
def test_masking_is_stable_when_applied_again(text, secret):
    once, changed = mask_text(text)
    assert changed is True and secret not in once
    assert mask_text(once) == (once, False)
    log = add_entry(new_log(), "note", text, text, when=T(8))
    assert from_json(to_json(log)) == log and verify(from_json(to_json(log))).ok


def test_a_raw_credential_typed_into_the_file_is_masked_on_load_and_flagged():
    data = json.loads(to_json(sample_log()))
    data["entries"][1]["body"] = "Authorization: Bearer " + BEARER
    loaded = from_json(json.dumps(data))
    assert loaded.entries[1].masked is True
    assert BEARER not in all_output(loaded, with_merge=False)      # merge refuses a broken chain
    result = verify(loaded)
    assert result.ok is False and result.first_broken["seq"] == 2


def test_tags_targets_and_header_labels_do_not_carry_credentials():
    with pytest.raises(ValueError, match="credential"):
        add_entry(new_log(), "note", "Tagged", when=T(8), tags=["token:" + HEXTOK])
    log = WorkLog(program="Example", platform="api_key=" + HEXTOK, engagement_id="eng", timezone="tz")
    assert HEXTOK not in to_json(log)
    with pytest.raises(ValueError):
        mask_text(None)
    assert mask_text("nothing here") == ("nothing here", False)


def test_a_secret_split_by_the_input_cut_does_not_leak_its_head():
    # A long masked value in front keeps the text near the 32,000 character input cut inside the body cap.
    front = "token=" + "a1" * 12_500 + " "
    text = front + "word " * 1_396 + "token=" + HEXTOK + "f" * 200
    assert text.index(HEXTOK) == 31_993                      # seven characters of the value sit before the cut
    assert HEXTOK[:7] in mod._mask(text[:32_000])            # a plain cut would leave them readable
    entry = add_entry(new_log(), "note", "Long paste", text, when=T(8)).entries[0]
    assert len(entry.body) < MAX_BODY_CHARS and entry.body.endswith("word")
    assert HEXTOK[:7] not in entry.body
    masked, changed = mask_text(text)
    assert changed is True and HEXTOK[:7] not in masked


# --------------------------------------------------------------------------- summary

def test_time_per_target_and_kind_uses_stated_durations_only():
    summary = summarize(sample_log())
    assert isinstance(summary, Summary)
    assert summary.stated_minutes_total == 95 and summary.estimated_minutes_total == 0
    assert summary.gaps_estimated is False
    assert [(r["name"], r["stated_minutes"], r["estimated_minutes"], r["entries"]) for r in summary.time_by_target] == [
        ("api", 65, 0, 6), ("(no target)", 30, 0, 1), ("export", 0, 0, 2),
    ]
    by_kind = {r["name"]: r["stated_minutes"] for r in summary.time_by_kind}
    assert by_kind == {"test": 40, "break": 30, "recon": 25, "hypothesis": 0, "blocked": 0, "decision": 0,
                       "result-candidate": 0, "todo": 0}
    assert summary.counts_by_kind["hypothesis"] == 2 and summary.counts_by_kind["note"] == 0
    assert (summary.first_when, summary.last_when) == (T(9), T(12))


def test_gap_estimates_are_opt_in_capped_and_labelled():
    log = new_log()
    log = add_entry(log, "recon", "Read the docs", when=T(9), target="a")                       # gap 10 -> 10
    log = add_entry(log, "test", "Tried the form", when=T(9, 10), target="a")                   # gap 170 -> 30
    log = add_entry(log, "test", "Stated", when=T(12), target="b", duration_minutes=5)          # stated, no estimate
    log = add_entry(log, "note", "Clock went back", when=T(11, 59), target="b")                 # sorts before #3
    log = add_entry(log, "note", "Last one", when=T(12, 20), target="b")                        # no next entry
    plain = summarize(log)
    assert plain.estimated_minutes_total == 0 and plain.stated_minutes_total == 5
    estimated = summarize(log, infer_gaps=True)
    assert estimated.gaps_estimated is True
    assert estimated.stated_minutes_total == 5
    assert estimated.estimated_minutes_total == 10 + MAX_GAP_MINUTES + 1
    rows = {r["name"]: (r["stated_minutes"], r["estimated_minutes"]) for r in estimated.time_by_target}
    assert rows == {"a": (0, 40), "b": (5, 1)}
    assert any("estimates" in note for note in estimated.notes)
    assert not any("estimates" in note for note in plain.notes)
    with pytest.raises(ValueError):
        summarize(log, infer_gaps="yes")


def test_open_items_close_only_through_references():
    log = sample_log()
    summary = summarize(log)
    assert [i["seq"] for i in summary.open_todos] == [3]
    assert [i["seq"] for i in summary.open_hypotheses] == [6]          # 2 has a result that names it
    assert [i["seq"] for i in summary.blocked] == [7]
    assert [i["seq"] for i in summary.candidates_without_draft] == [5]
    assert summary.counts == {"open_todos": 1, "open_hypotheses": 1, "blocked": 1, "candidates_without_draft": 1,
                              "decided_targets": 1}
    log = add_entry(log, "done", "Unrelated chore finished", when=T(13))             # names nothing
    assert [i["seq"] for i in summarize(log).open_todos] == [3]
    log = add_entry(log, "done", "Compared by hand", when=T(13, 5), refs=[3])
    log = add_entry(log, "done", "Got the second account", when=T(13, 6), refs=["#7"])
    log = add_entry(log, "result-negative", "Tenant check is applied", when=T(13, 10), refs=[6])
    log = add_entry(log, "report-drafted", "Draft written", when=T(13, 30), refs=[5])
    closed = summarize(log)
    assert closed.open_todos == closed.open_hypotheses == closed.blocked == closed.candidates_without_draft == ()
    assert summarize(log, until=T(13, 8)).counts["open_hypotheses"] == 1      # judged as of that time


def test_last_decision_per_target_is_the_latest_one():
    log = sample_log()
    log = add_entry(log, "decision", "Stop on export until the account arrives", when=T(13), target="export")
    log = add_entry(log, "decision", "Report first, then retest", when=T(13, 5), target="api")
    log = add_entry(log, "decision", "End of day", when=T(18))
    assert [(d["target"], d["seq"], d["title"]) for d in summarize(log).last_decisions] == [
        ("(no target)", 12, "End of day"),
        ("api", 11, "Report first, then retest"),
        ("export", 10, "Stop on export until the account arrives"),
    ]


def test_summary_window_is_inclusive_since_and_exclusive_until():
    log = sample_log()
    window = summarize(log, since=T(10), until=T(11, 5))
    assert window.entries_in_window == 3 and window.entries_total == 9
    assert (window.since, window.until) == (T(10), T(11, 5))
    assert window.stated_minutes_total == 40
    assert summarize(log, since="2026-12-18T08:00:00Z").entries_in_window == 6   # 10:00 local and later
    assert summarize(log, since=T(23)).entries_in_window == 0
    with pytest.raises(ValueError, match="earlier than since"):
        summarize(log, since=T(11), until=T(10))
    with pytest.raises(ValueError):
        summarize(log, since="2026-12-18")
    with pytest.raises(ValueError):
        summarize(log, until="yesterday")


def test_summary_says_what_was_measured_and_serialises():
    data = summarize(sample_log(), infer_gaps=True).to_dict()
    assert data["measured"] and len(data["notes"]) >= 3
    assert json.loads(json.dumps(data)) == data
    empty = summarize(new_log())
    assert (empty.entries_total, empty.first_when, empty.time_by_target) == (0, None, ())


# --------------------------------------------------------------------------- handoff

def test_handoff_lists_where_work_stopped_and_what_is_next():
    block = handoff(sample_log())
    assert isinstance(block, RenderedLog) and block.truncated is False
    lines = block.text.splitlines()
    assert lines[0] == "## Handoff: Example Program"
    assert "As of 2026-12-18T12:00:00+02:00 (#9), 9 entries." in lines
    stopped = lines.index("### Where I stopped")
    assert lines[stopped + 2] == "- 2026-12-18 12:00 [break] Lunch (#9)"
    assert "- [todo] Compare the response for identity B by hand (#3, 2026-12-18, target: api)" in lines
    assert "- [result-candidate] Review candidate: order field differs (#5, 2026-12-18, target: api) - no report drafted" in lines
    assert "- [hypothesis] Export job may skip the tenant check (#6, 2026-12-18, target: export) - no recorded result" in lines
    assert "- [blocked] Need a second test account (#7, 2026-12-18, target: export)" in lines
    assert "- api: Draft the report for the order field first (#8, 2026-12-18)" in lines


def test_handoff_limit_caps_every_section_and_flags_the_cut():
    log = new_log()
    for index in range(8):
        log = add_entry(log, "todo", f"todo {index}", when=T(8, index))
    block = handoff(log, limit=3)
    assert block.truncated is True
    assert block.text.count("- [todo]") == 3 and "- ... and 5 more" in block.text
    assert block.text.count(" [todo] todo") == 6          # three recent entries plus three open todos
    assert handoff(log, limit=20).truncated is False
    for bad in (0, -1, 201, "5", None, True):
        with pytest.raises(ValueError):
            handoff(log, limit=bad)
    assert "No entries yet." in handoff(new_log()).text
    assert handoff(sample_log()).text.count("- none recorded") == 0
    assert handoff(add_entry(new_log(), "note", "Only one", when=T(8))).text.count("- none recorded") == 3


# --------------------------------------------------------------------------- JSON

def test_json_round_trip_is_exact_and_deterministic():
    log = amend(sample_log(), 2, "Wording fix", T(13))
    text = to_json(log)
    assert text == to_json(log) == to_json(from_json(text))
    assert from_json(text) == log
    assert from_json(text.encode("utf-8")) == log
    assert from_json(to_json(log, indent=2)) == log
    data = json.loads(text)
    assert (data["format"], data["version"]) == ("raven-worklog", 1)
    assert list(data["entries"][0]) == sorted(data["entries"][0])
    assert verify(from_json(text)).ok
    with pytest.raises(ValueError):
        to_json(log, indent=99)


def _valid():
    return json.loads(to_json(sample_log()))


def _mutated(path, value):
    data = _valid()
    node = data
    for key in path[:-1]:
        node = node[key]
    if value is _DROP:
        del node[path[-1]]
    else:
        node[path[-1]] = value
    return json.dumps(data)


_DROP = object()

HOSTILE_JSON = [
    "",
    "not json",
    "[]",
    "null",
    '"text"',
    "{",
    "[" * 100_000,
    '{"a":' * 50_000,
    '{"program": "p", "entries": NaN}',
    '{"program": "p", "program": "q"}',
    '{"program": "p", "extra": 1}',
    '{"entries": []}',
    b"\xff\xfe{}",
    _mutated(["format"], "other-format"),
    _mutated(["version"], 2),
    _mutated(["version"], True),
    _mutated(["program"], 7),
    _mutated(["program"], ""),
    _mutated(["entries"], {"0": {}}),
    _mutated(["entries"], "entries"),
    _mutated(["entries", 0], "entry"),
    _mutated(["entries", 0, "digest"], _DROP),
    _mutated(["entries", 0, "digest"], "ABCDEF" + "0" * 58),
    _mutated(["entries", 0, "digest"], ""),
    _mutated(["entries", 0, "prev_digest"], None),
    _mutated(["entries", 0, "seq"], True),
    _mutated(["entries", 0, "seq"], 0),
    _mutated(["entries", 0, "seq"], 1.0),
    _mutated(["entries", 0, "seq"], 10 ** 30),
    _mutated(["entries", 0, "when"], "2026-12-18T09:00:00"),
    _mutated(["entries", 0, "kind"], "exploit"),
    _mutated(["entries", 0, "title"], None),
    _mutated(["entries", 0, "tags"], "api"),
    _mutated(["entries", 0, "refs"], {"a": 1}),
    _mutated(["entries", 0, "masked"], "false"),
    _mutated(["entries", 0, "duration_minutes"], "25"),
    _mutated(["entries", 0, "surprise"], 1),
    12345,
    None,
]


@pytest.mark.parametrize("text", HOSTILE_JSON, ids=range(len(HOSTILE_JSON)))
def test_hostile_json_raises_value_error_only(text):
    with pytest.raises(ValueError):
        from_json(text)


def test_json_caps_on_text_size_and_entry_count(monkeypatch):
    text = to_json(sample_log())
    monkeypatch.setattr(mod, "MAX_JSON_CHARS", len(text) - 1)
    with pytest.raises(ValueError, match="larger than"):
        from_json(text)
    with pytest.raises(ValueError, match="larger than"):
        from_json(text.encode("utf-8"))
    with pytest.raises(ValueError, match="larger than"):
        to_json(sample_log())
    monkeypatch.setattr(mod, "MAX_JSON_CHARS", 20_000_000)
    monkeypatch.setattr(mod, "MAX_ENTRIES", 8)
    with pytest.raises(ValueError, match="at most 8"):
        from_json(text)


def test_lone_surrogates_and_non_ascii_text_survive_a_round_trip():
    data = _valid()
    raw = json.dumps(data).replace("Mapped the API", "Mapped \\ud800the API")
    loaded = from_json(raw)
    assert loaded.entries[0].title == "Mapped the API"
    to_json(loaded).encode("utf-8")
    log = add_entry(new_log(program="\u0628\u0631\u0646\u0627\u0645\u062c"), "note", "\u0645\u0644\u0627\u062d\u0638\u0629 \u200f\u0623\u0648\u0644\u0649",
                    "\u05d1\u05d3\u05d9\u05e7\u05d4 \u2714", when=T(8))
    assert from_json(to_json(log)) == log
    assert "\u0645\u0644\u0627\u062d\u0638\u0629" in render_markdown(log).text


# --------------------------------------------------------------------------- merge

def _forked():
    base = sample_log()
    left = add_entry(base, "test", "Laptop: checked the export job", when=T(14), target="export", refs=[6])
    left = add_entry(left, "result-negative", "Laptop: tenant check holds", when=T(15), target="export", refs=[6, 10])
    right = add_entry(base, "note", "Phone: idea for the invoice page", when=T(14, 30), target="billing")
    right = add_entry(right, "done", "Phone: second account arrived", when=T(15, 30), refs=[7, 10])
    return base, left, right


def test_merge_keeps_shared_entries_once_and_orders_the_rest_by_time():
    base, left, right = _forked()
    result = merge(left, right)
    assert isinstance(result, MergeResult)
    assert (result.shared, result.only_a, result.only_b) == (9, 2, 2)
    merged = result.log
    assert [e.seq for e in merged.entries] == list(range(1, 14))
    assert merged.entries[:9] == base.entries
    assert [e.title for e in merged.entries[9:]] == [
        "Laptop: checked the export job",
        "Phone: idea for the invoice page",
        "Laptop: tenant check holds",
        "Phone: second account arrived",
    ]
    assert verify(merged).ok and verify(merged).notes == ()
    assert [c["kind"] for c in result.conflicts] == ["sequence"] and result.conflicts[0]["seq"] == 10
    assert result.notes and json.dumps(result.to_dict())


def test_merge_rewrites_sequence_references_to_the_new_numbers():
    _, left, right = _forked()
    merged = merge(left, right).log
    # "#10" meant a different entry on each machine; after the merge each points at its own.
    assert merged.entries[11].refs == ("#6", "#10")       # laptop result -> laptop test, now #10
    assert merged.entries[12].refs == ("#7", "#11")       # phone done -> phone note, now #11
    summary = summarize(merged)
    assert [i["seq"] for i in summary.blocked] == []
    assert [i["seq"] for i in summary.open_hypotheses] == []


def test_merge_with_itself_changes_nothing_and_order_of_arguments_does_not_matter():
    _, left, right = _forked()
    same = merge(left, left)
    assert same.log == left and same.conflicts == () and (same.shared, same.only_a, same.only_b) == (11, 0, 0)
    assert merge(left, right).log.entries == merge(right, left).log.entries
    assert merge(to_json(left), right.to_dict()).log == merge(left, right).log


def test_merge_lists_header_content_and_amendment_conflicts():
    base = sample_log()
    left = amend(base, 1, "It was 30 minutes", T(14))
    left = add_entry(left, "note", "Session notes", "written on the laptop", when=T(16), target="api")
    right = dataclasses.replace(base, platform="OtherPlatform", timezone="")
    right = amend(right, 1, "It was 20 minutes", T(14, 5))
    right = add_entry(right, "note", "Session notes", "written on the phone", when=T(16), target="api")
    result = merge(left, right)
    kinds = [c["kind"] for c in result.conflicts]
    assert kinds == ["header", "sequence", "content", "amendment"]
    header = result.conflicts[0]
    assert (header["field"], header["a"], header["b"], header["kept"]) == ("platform", "ExamplePlatform", "OtherPlatform", "a")
    assert result.log.platform == "ExamplePlatform" and result.log.timezone == "Asia/Jerusalem"
    content = result.conflicts[2]
    assert content["title"] == "Session notes" and content["seqs"] == [12, 13]
    amendment = result.conflicts[3]
    assert amendment["seq"] == 1 and amendment["seqs"] == [10, 11]
    bodies = [e.body for e in result.log.entries if e.title == "Session notes"]
    assert sorted(bodies) == ["written on the laptop", "written on the phone"]      # both sides kept
    assert verify(result.log).ok


def test_merge_refuses_a_log_that_does_not_verify():
    log = sample_log()
    broken = dataclasses.replace(log, entries=(dataclasses.replace(log.entries[0], title="Edited"),) + log.entries[1:])
    with pytest.raises(ValueError, match="log_b does not verify"):
        merge(log, broken)
    with pytest.raises(ValueError, match="log_a does not verify"):
        merge(broken, log)


def test_merge_keeps_identical_repeated_entries_and_respects_the_cap(monkeypatch):
    log = new_log()
    log = add_entry(log, "break", "Coffee", when=T(10))
    log = add_entry(log, "break", "Coffee", when=T(10))          # same step twice at the same second
    other = add_entry(log, "break", "Coffee", when=T(10))
    result = merge(log, other)
    assert len(result.log.entries) == 3 and (result.shared, result.only_b) == (2, 1)
    _, left, right = _forked()
    monkeypatch.setattr(mod, "MAX_ENTRIES", 12)
    with pytest.raises(ValueError, match="more than 12"):
        merge(left, right)


# --------------------------------------------------------------------------- search

def test_search_combines_criteria_and_ignores_case():
    log = sample_log()
    found = search(log, text="ORDER")
    assert isinstance(found, SearchResult)
    assert [e.seq for e in found.matches] == [2, 5, 8] and found.total_matched == 3 and found.scanned == 9
    assert [e.seq for e in search(log, text="order", kind="hypothesis").matches] == [2]
    assert [e.seq for e in search(log, tag="REST").matches] == [1]
    assert [e.seq for e in search(log, target="EXP").matches] == [6, 7]
    assert [e.seq for e in search(log, kind="break", target="api").matches] == []
    assert [e.seq for e in search(log, text="differ in one field").matches] == [4]      # body text
    assert len(search(log).matches) == 9
    assert json.dumps(found.to_dict()) and found.notes


def test_search_is_bounded_and_validates_its_arguments():
    log = sample_log()
    limited = search(log, target="api", limit=2)
    assert len(limited.matches) == 2 and limited.total_matched == 6 and limited.truncated is True
    for kwargs in ({"kind": "exploit"}, {"text": ""}, {"text": 5}, {"tag": "bad tag"}, {"tag": 3},
                   {"target": " "}, {"limit": 0}, {"limit": 1001}, {"limit": "3"}):
        with pytest.raises(ValueError):
            search(log, **kwargs)
    assert search(log, text="(.*)+$").matches == ()               # text is a plain substring, never a pattern


# --------------------------------------------------------------------------- signals

def test_signals_count_open_items_at_info_level():
    log = sample_log()
    log = add_entry(log, "hypothesis", "Webhook URL may be reusable", when=T(13), target="hooks")
    log = add_entry(log, "hypothesis", "Invite link may outlive the member", when=T(13, 5), target="team")
    signals = to_signals(log)
    assert all(isinstance(s, Signal) for s in signals)
    by_kind = {s.kind: s for s in signals}
    assert set(by_kind) == {"worklog.open-hypotheses", "worklog.open-todos", "worklog.candidates-without-draft",
                            "worklog.blocked-open"}
    hyp = by_kind["worklog.open-hypotheses"]
    assert hyp.title == "3 hypotheses have no recorded result"
    assert (hyp.severity, hyp.analyzer, hyp.evidence) == ("info", "worklog", "#6, #10, #11")
    assert hyp.detail == {"count": 3, "seqs": [6, 10, 11], "truncated": False}
    assert by_kind["worklog.open-todos"].title == "1 todo is open"
    assert by_kind["worklog.candidates-without-draft"].title == "1 review candidate has no drafted report"
    assert {s.severity for s in signals} == {"info"}
    assert to_signals(new_log()) == []


def test_signals_report_masking_time_order_and_a_chain_mismatch():
    log = add_entry(new_log(), "observation", "Header seen", "Authorization: Bearer " + BEARER, when=T(9))
    log = add_entry(log, "note", "Earlier note", when=T(8))
    edited = dataclasses.replace(log, entries=(dataclasses.replace(log.entries[0], title="Edited"), log.entries[1]))
    signals = to_signals(edited)
    assert signals[0].kind == "worklog.chain-mismatch" and signals[0].severity == "low"
    assert signals[0].title == "Integrity chain does not match the entries (1 problem)"
    titles = {s.kind: s.title for s in signals}
    assert titles["worklog.masked-entries"] == "1 entry had credential-shaped text masked"
    assert titles["worklog.time-backwards"] == "1 entry has a time earlier than the entry before"
    assert BEARER not in json.dumps([s.to_dict() for s in signals])


def test_fixed_wording_never_states_a_verdict():
    log = sample_log()
    fixed = "\n".join([
        " ".join(s.title for s in to_signals(log)),
        " ".join(summarize(log, infer_gaps=True).notes),
        " ".join(verify(log).limits),
        " ".join(merge(log, log).notes),
        " ".join(search(log).notes),
        handoff(new_log()).text,
        mod.__doc__,
    ]).lower()
    for word in ("vulnerable", "exploitable", "confirmed"):
        assert word not in fixed


# --------------------------------------------------------------------------- determinism, purity, performance

def test_two_identical_builds_give_identical_output():
    one, two = sample_log(), sample_log()
    assert one == two and head_digest(one) == head_digest(two)
    assert to_json(one) == to_json(two)
    assert render_markdown(one).text == render_markdown(two).text
    assert split_by_day(one) == split_by_day(two)
    assert handoff(one).text == handoff(two).text
    assert summarize(one, infer_gaps=True).to_dict() == summarize(two, infer_gaps=True).to_dict()
    assert [s.to_dict() for s in to_signals(one)] == [s.to_dict() for s in to_signals(two)]


def test_module_is_offline_and_never_reads_the_clock():
    with open(mod.__file__, encoding="utf-8") as handle:
        source = handle.read()
    for forbidden in ("import socket", "import os", "import subprocess", "import time", "urllib", "requests",
                      ".now(", "utcnow", "today(", "time.time", "pickle", "random"):
        assert forbidden not in source, forbidden
    assert re.search(r"(?<![A-Za-z_.])(?:open|eval|exec|__import__)\(", source) is None
    assert set(mod.__all__) <= set(dir(mod))


def test_one_megabyte_of_hostile_text_is_handled_quickly():
    blobs = [
        "eyJ" * 350_000,
        "token=" * 170_000,
        "://a:" * 200_000,
        "cookie: a=b\n" * 85_000,
        ("-----BEGIN " + "PRIVATE " + "KEY-----\n") * 40_000,
        "password: " + "x" * 1_000_000,
        "key-" * 250_000,
        "\u202e\u0660 token \u0661" * 110_000,
    ]
    started = time.perf_counter()
    log = new_log()
    for index, blob in enumerate(blobs):
        log = add_entry(log, "note", "paste " + blob, blob, when=T(8, index), target=blob[:4_000])
        mask_text(blob)
    render_markdown(log)
    assert time.perf_counter() - started < 2.0
    assert all(len(e.body) <= MAX_BODY_CHARS and len(e.title) <= MAX_TITLE_CHARS for e in log.entries)


def test_twenty_thousand_entries_stay_fast():
    started = time.perf_counter()
    log = new_log()
    for index in range(20_000):
        log = add_entry(
            log,
            KINDS[index % len(KINDS)],
            f"step {index}",
            f"what was seen at step {index}",
            when="2026-%02d-%02dT%02d:%02d:00+02:00" % (1 + index // 14_400, 1 + (index // 1_440) % 10,
                                                        (index // 60) % 24, index % 60),
            target=f"target-{index % 7}",
            duration_minutes=index % 5,
            refs=[index] if index else [],
        )
    assert len(log.entries) == 20_000
    assert verify(log).ok
    summary = summarize(log, infer_gaps=True)
    assert summary.entries_in_window == 20_000
    doc = render_markdown(log)
    assert doc.truncated is False and doc.entries_shown == 20_000
    assert len(split_by_day(log)) == len(doc.days)
    assert search(log, text="step 19999").total_matched == 1
    assert handoff(log).text and to_signals(log)
    restored = from_json(to_json(log))
    assert restored.entries[-1].digest == log.entries[-1].digest
    assert time.perf_counter() - started < 15.0
