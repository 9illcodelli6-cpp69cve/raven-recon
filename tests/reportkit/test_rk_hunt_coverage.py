"""Hunt coverage ledger: plan, records, summary, checklist, merge, JSON, Markdown, signals."""
import dataclasses
import json
import re
import time
from datetime import date, datetime, timedelta, timezone

import pytest

from raven.analyzers.base import Signal
from raven.reportkit import hunt_coverage as mod
from raven.reportkit.hunt_coverage import (
    CATALOGUE,
    STATUSES,
    SURFACE_KINDS,
    CoverageSummary,
    Ledger,
    ReviewClass,
    SurfaceItem,
    build_plan,
    cells,
    from_json,
    ledger_from_dict,
    merge,
    next_steps,
    progress_by_day,
    record,
    render_matrix_markdown,
    render_progress_markdown,
    render_summary_markdown,
    summarize,
    to_json,
    to_signals,
)

# Every secret is assembled from pieces so the file never holds a credential-shaped literal.
BEARER = "tok" + "9aB7" * 6
PASSWORD = "hunter2" + "Passw0rd"
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
PREFIXED = "sk_" "live_" + "a1B2c3D4" * 3
URL_PASSWORD = "p4ss" + "W0rd99"
JWT = "eyJ" + "hbGciOiJIUzI1NiJ9" + "." + "eyJ" + "zdWIiOiIxMjM0NTYifQ" + "." + "s1gnatur3Part_x-9"
GH_TOKEN = "gh" + "p_" + "A1b2C3d4E5" * 4
SECRET_TEXTS = (
    (BEARER, f"Authorization: Bearer {BEARER}"),
    (PASSWORD, f"login used password={PASSWORD} on staging"),
    (AWS_ID, f"key id {AWS_ID} seen in bundle"),
    (PREFIXED, f"bundle holds {PREFIXED}"),
    (URL_PASSWORD, f"https://admin:{URL_PASSWORD}@host.example/x"),
    (JWT, f"token {JWT} decoded by hand"),
    (BEARER, f"Cookie: session={BEARER}; theme=dark"),
    (GH_TOKEN, f"workflow log shows {GH_TOKEN}"),
    (PASSWORD, '{"api_key": "' + PASSWORD + '"}'),
)

# Wording the module must never produce: these are verdicts or instructions, not review notes.
VERDICT_RE = re.compile(r"vulnerab|exploit|confirmed|payload|bypass|\battack", re.IGNORECASE)

NOTE = "compared the responses for two identities by hand"

HIGH = {"id": "c-high", "title": "High class", "question": "Is the high heading reviewed?",
        "applies_to": ["endpoint"], "weight": 5}
LOW = {"id": "c-low", "title": "Low class", "question": "Is the low heading reviewed?",
       "applies_to": ["endpoint", "host"], "weight": 1}
PAY = {"id": "e-pay", "kind": "endpoint", "label": "GET /api/pay/{id}", "tags": ["payment"], "in_scope": True}
LIST = {"id": "e-list", "kind": "endpoint", "label": "GET /api/list", "in_scope": True}
HOST = {"id": "h-api", "kind": "host", "label": "api.example.test", "in_scope": True}


def small():
    return build_plan([PAY, LIST, HOST], classes=[HIGH, LOW])


def status_of(ledger, item_id, class_id):
    return next(c.status for c in cells(ledger) if c.item_id == item_id and c.class_id == class_id)


def all_output(ledger):
    """Every text the module can produce for a ledger, joined, for leak checks."""
    parts = [
        to_json(ledger),
        json.dumps(ledger.to_dict()),
        json.dumps(summarize(ledger).to_dict()),
        json.dumps(next_steps(ledger, 50).to_dict()),
        json.dumps(progress_by_day(ledger).to_dict()),
        json.dumps([c.to_dict() for c in cells(ledger)]),
        json.dumps([s.to_dict() for s in to_signals(ledger)]),
        render_matrix_markdown(ledger),
        render_summary_markdown(ledger),
        render_progress_markdown(ledger),
    ]
    return "\n".join(parts)


# ----------------------------------------------------------------------------- catalogue

REQUIRED_CLASS_IDS = (
    "access-control-object", "access-control-function", "object-property-exposure", "mass-assignment",
    "auth-login", "auth-reset", "auth-mfa", "auth-session", "auth-logout", "oauth-oidc-sso", "jwt-handling",
    "xss-reflected", "xss-stored", "xss-dom", "injection-sql", "injection-nosql", "injection-command",
    "injection-template", "ssrf-parameters", "open-redirect", "file-upload", "file-download-path",
    "csrf-state-change", "cors", "caching", "rate-limits", "business-logic", "race-atomicity",
    "graphql-introspection", "graphql-batching", "graphql-field-authz", "websocket-authz",
    "api-versions-shadow", "info-errors-debug", "info-source-maps", "info-secrets-js",
    "subdomain-dns-hygiene", "mobile-deep-links", "mobile-exported-components", "mobile-storage",
    "contract-access-control", "contract-reentrancy", "contract-arithmetic", "contract-oracle",
    "contract-upgradeability", "contract-signatures", "contract-initialisers", "dependency-config", "ci-config",
)


def test_catalogue_covers_the_required_review_classes():
    ids = [cls.id for cls in CATALOGUE]
    assert len(ids) == len(set(ids)) <= mod.MAX_CLASSES
    assert set(REQUIRED_CLASS_IDS) <= set(ids)
    assert ids == sorted(ids)


def test_catalogue_entries_are_well_formed_and_every_kind_is_used():
    used = set()
    for cls in CATALOGUE:
        assert cls.title and cls.question and 1 <= cls.weight <= 5
        assert cls.applies_to and set(cls.applies_to) <= set(SURFACE_KINDS)
        used.update(cls.applies_to)
    assert used == set(SURFACE_KINDS)


def test_catalogue_wording_is_neutral_and_untouched_by_masking():
    for cls in CATALOGUE:
        text = f"{cls.title} {cls.question} {' '.join(cls.aliases)}"
        assert not VERDICT_RE.search(text), cls.id
        assert "*" not in text and "redacted" not in text
    assert "atomicity" in next(c for c in CATALOGUE if c.id == "race-atomicity").question


def test_race_and_injection_classes_are_headings_only():
    for cls in CATALOGUE:
        if cls.id.startswith("injection-"):
            assert cls.question.startswith("Review heading:")
        # No characters that only make sense inside test input.
        assert not re.search(r"[<>'\"`$;]|\.\./|%[0-9a-f]{2}", cls.question), cls.id


# ----------------------------------------------------------------------------- build_plan

def test_build_plan_creates_every_applicable_cell_as_todo():
    ledger = small()
    grid = cells(ledger)
    assert [(c.item_id, c.class_id) for c in grid] == [
        ("e-list", "c-high"), ("e-list", "c-low"), ("e-pay", "c-high"), ("e-pay", "c-low"), ("h-api", "c-low"),
    ]
    assert {c.status for c in grid} == {"todo"}
    assert ledger.state == () and ledger.records == () and ledger.truncated == ()


def test_build_plan_with_default_catalogue_uses_applies_to():
    ledger = build_plan([{"kind": "contract", "label": "Vault.sol"}, {"kind": "js-bundle", "label": "main.js"}])
    by_item = {}
    for cell in cells(ledger):
        by_item.setdefault(cell.kind, set()).add(cell.class_id)
    assert by_item["contract"] == {c.id for c in CATALOGUE if "contract" in c.applies_to}
    assert "contract-reentrancy" in by_item["contract"] and "xss-dom" in by_item["js-bundle"]
    assert "access-control-object" not in by_item["contract"]


def test_auto_item_key_is_stable_and_explicit_id_is_kept():
    first = build_plan([{"kind": "endpoint", "label": "GET /api/orders/{id}"}])
    second = build_plan([{"kind": "endpoint", "label": "GET /api/orders/{id}"}])
    assert first.items[0].id == second.items[0].id
    assert first.items[0].id.startswith("endpoint-") and len(first.items[0].id) == len("endpoint-") + 12
    assert small().items[0].id == "e-list"


def test_build_plan_is_independent_of_input_order():
    forward = build_plan([PAY, LIST, HOST], classes=[HIGH, LOW])
    backward = build_plan([HOST, LIST, PAY], classes=[LOW, HIGH])
    assert forward == backward
    assert to_json(forward) == to_json(backward)


def test_repeated_item_is_left_out_once_and_noted():
    ledger = build_plan([PAY, dict(PAY), LIST], classes=[HIGH])
    assert [item.id for item in ledger.items] == ["e-list", "e-pay"]
    assert any("repeated an id" in note for note in ledger.plan_notes)


def test_program_exclusions_mark_cells_instead_of_dropping_them():
    ledger = build_plan(
        [{"id": "e1", "kind": "endpoint", "label": "POST /api/login"}, {"id": "h1", "kind": "host", "label": "h"}],
        program_exclusions=["Rate limiting", "missing headers", "cors"],
    )
    assert ledger.exclusions == ("cors", "rate-limits", "security-headers")
    assert status_of(ledger, "e1", "rate-limits") == "excluded-by-program"
    assert status_of(ledger, "h1", "security-headers") == "excluded-by-program"
    assert status_of(ledger, "e1", "cors") == "excluded-by-program"
    assert status_of(ledger, "e1", "access-control-object") == "todo"
    assert summarize(ledger).totals["by_status"]["excluded-by-program"] == 4


def test_unmatched_or_partial_exclusion_excludes_nothing_and_is_reported():
    ledger = build_plan([LIST], program_exclusions=["self xss", "csrf on logout", "access"])
    assert ledger.exclusions == ()
    assert sum("matched no review class" in note for note in ledger.plan_notes) == 3


def test_out_of_scope_item_gets_no_cells_and_takes_no_record():
    off = {"id": "e-off", "kind": "endpoint", "label": "GET /partner/x", "in_scope": False}
    ledger = build_plan([PAY, off], classes=[HIGH])
    assert [c.item_id for c in cells(ledger)] == ["e-pay"]
    assert summarize(ledger).out_of_scope_items == 1
    assert "(out of scope)" in render_matrix_markdown(ledger)
    with pytest.raises(ValueError, match="out of scope"):
        record(ledger, "e-off", "c-high", "in-progress")


def test_classes_may_be_catalogue_ids_dicts_or_objects():
    custom = ReviewClass("my-check", "My check", "Is my heading reviewed?", ("host",), 2)
    ledger = build_plan([HOST, LIST], classes=["cors", LOW, custom])
    assert [cls.id for cls in ledger.classes] == ["c-low", "cors", "my-check"]
    assert {c.class_id for c in cells(ledger) if c.item_id == "h-api"} == {"c-low", "cors", "my-check"}


@pytest.mark.parametrize("classes", [
    "cors", [], ["no-such-class"], [{"id": "X y", "title": "t", "question": "q", "applies_to": ["host"]}],
    [{"id": "a", "title": "", "question": "q", "applies_to": ["host"]}],
    [{"id": "a", "title": "t", "question": "q", "applies_to": []}],
    [{"id": "a", "title": "t", "question": "q", "applies_to": ["planet"]}],
    [{"id": "a", "title": "t", "question": "q", "applies_to": ["host"], "weight": 9}],
    [{"id": "a", "title": "t", "question": "q", "applies_to": ["host"], "weight": True}],
    [LOW, dict(LOW)], [7],
])
def test_build_plan_rejects_bad_classes(classes):
    with pytest.raises(ValueError):
        build_plan([HOST], classes=classes)


@pytest.mark.parametrize("items", [
    None, "GET /x", {"kind": "endpoint"}, [7], ["GET /x"],
    [{"kind": "planet", "label": "x"}], [{"kind": "endpoint"}], [{"kind": "endpoint", "label": "   "}],
    [{"kind": "endpoint", "label": 5}], [{"kind": "endpoint", "label": "x", "tags": "auth"}],
    [{"kind": "endpoint", "label": "x", "tags": [1]}], [{"kind": "endpoint", "label": "x", "tags": ["a b c!"]}],
    [{"kind": "endpoint", "label": "x", "in_scope": "yes"}], [{"kind": "endpoint", "label": "x", "id": "bad id"}],
    [{"kind": "endpoint", "label": "x", "id": 5}], [{"kind": "endpoint", "label": "x", "notes": ["n"]}],
    [{"kind": "endpoint", "label": "x", "id": AWS_ID}],
])
def test_build_plan_rejects_bad_items(items):
    with pytest.raises(ValueError):
        build_plan(items)


def test_build_plan_rejects_bad_exclusions():
    with pytest.raises(ValueError):
        build_plan([HOST], program_exclusions="cors")
    with pytest.raises(ValueError):
        build_plan([HOST], program_exclusions=[None])


# ----------------------------------------------------------------------------- record

def test_record_returns_a_new_ledger_and_leaves_the_old_one_alone():
    before = small()
    after = record(before, "e-pay", "c-high", "tested-nothing-found", note=NOTE, evidence_ref="notes/day1.md")
    assert before.state == () and before.records == ()
    assert status_of(after, "e-pay", "c-high") == "tested-nothing-found"
    assert after.state[0].note == NOTE and after.state[0].evidence_ref == "notes/day1.md"
    assert after.state[0].when == ""  # no clock is read
    with pytest.raises(dataclasses.FrozenInstanceError):
        after.state = ()


@pytest.mark.parametrize("note", ["", "   ", "ok", "n/a", "-", "....", "\u202e\u202e\u202e", "1 2 3"])
def test_nothing_found_needs_a_note_that_says_what_was_looked_at(note):
    with pytest.raises(ValueError, match="needs a note"):
        record(small(), "e-pay", "c-high", "tested-nothing-found", note=note)


def test_not_applicable_and_reported_need_a_reason_or_reference():
    ledger = small()
    with pytest.raises(ValueError):
        record(ledger, "e-pay", "c-high", "not-applicable")
    with pytest.raises(ValueError):
        record(ledger, "e-pay", "c-high", "reported")
    done = record(ledger, "e-pay", "c-high", "reported", evidence_ref="report 12345")
    assert status_of(done, "e-pay", "c-high") == "reported"
    skipped = record(ledger, "e-list", "c-high", "not-applicable", note="endpoint takes no object reference")
    assert status_of(skipped, "e-list", "c-high") == "not-applicable"


@pytest.mark.parametrize("item, class_id, status", [
    ("nope", "c-high", "todo"), ("e-pay", "nope", "todo"), ("e-pay", "c-high", "done"),
    ("e-pay", "c-high", None), ("e-pay", None, "todo"), (None, "c-high", "todo"), (7, "c-high", "todo"),
    ("h-api", "c-high", "in-progress"), ({"label": "x"}, "c-high", "todo"), ("x" * 100_000, "c-high", "todo"),
])
def test_record_rejects_unknown_targets_and_statuses(item, class_id, status):
    with pytest.raises(ValueError):
        record(small(), item, class_id, status)


def test_record_rejects_non_text_note_and_bad_ledger():
    with pytest.raises(ValueError):
        record(small(), "e-pay", "c-high", "in-progress", note=["x"])
    with pytest.raises(ValueError):
        record(small(), "e-pay", "c-high", "in-progress", evidence_ref=5)
    for bad in (None, 5, ["x"], "not json", {"format": "other"}):
        with pytest.raises(ValueError):
            record(bad, "e-pay", "c-high", "in-progress")


def test_record_accepts_item_by_label_dict_or_object():
    ledger = small()
    by_label = record(ledger, "GET /api/pay/{id}", "c-high", "in-progress")
    by_dict = record(ledger, {"id": "e-pay"}, "c-high", "in-progress")
    by_object = record(ledger, ledger.items[1], "c-high", "in-progress")
    assert by_label == by_dict == by_object
    auto = build_plan([{"kind": "endpoint", "label": "GET /a"}], classes=[HIGH])
    moved = record(auto, {"kind": "endpoint", "label": "GET /a"}, "c-high", "blocked", note="no second account")
    assert moved.state[0].status == "blocked"


def test_ambiguous_label_is_refused():
    ledger = build_plan(
        [{"id": "a", "kind": "endpoint", "label": "GET /same"}, {"id": "b", "kind": "endpoint", "label": "GET /same"}],
        classes=[HIGH],
    )
    with pytest.raises(ValueError, match="more than one"):
        record(ledger, "GET /same", "c-high", "in-progress")


def test_cell_of_an_excluded_class_takes_no_work_record():
    ledger = build_plan([LIST], program_exclusions=["rate-limits"])
    with pytest.raises(ValueError, match="excluded by the programme"):
        record(ledger, "e-list", "rate-limits", "tested-nothing-found", note=NOTE)
    assert status_of(ledger, "e-list", "rate-limits") == "excluded-by-program"


def test_transitions_are_light_but_a_report_cannot_fall_back_to_todo():
    ledger = record(small(), "e-pay", "c-high", "candidate", note="response differs for identity B")
    ledger = record(ledger, "e-pay", "c-high", "reported", evidence_ref="report 1")
    with pytest.raises(ValueError, match="cannot go from reported to todo"):
        record(ledger, "e-pay", "c-high", "todo")
    reopened = record(ledger, "e-pay", "c-high", "tested-nothing-found", note="closed as not reproducible, rechecked")
    assert status_of(reopened, "e-pay", "c-high") == "tested-nothing-found"
    assert [r.status for r in reopened.records] == ["candidate", "reported", "tested-nothing-found"]
    assert len(reopened.state) == 1
    assert set(mod.ALLOWED_TRANSITIONS) == set(STATUSES)


@pytest.mark.parametrize("secret, text", SECRET_TEXTS)
def test_secrets_in_note_and_evidence_never_come_out(secret, text):
    ledger = record(small(), "e-pay", "c-high", "tested-nothing-found",
                    note=f"reviewed access by hand. {text}", evidence_ref=text, when="2026-12-01")
    out = all_output(ledger)
    assert secret not in out
    assert secret[:10] not in out
    assert "reviewed access by hand" in out


@pytest.mark.parametrize("secret, text", SECRET_TEXTS)
def test_secrets_in_labels_item_notes_and_exclusions_never_come_out(secret, text):
    ledger = build_plan(
        [{"kind": "endpoint", "label": f"GET /cb {text}", "notes": text, "tags": ["auth"]}],
        program_exclusions=[text],
    )
    out = all_output(ledger)
    assert secret not in out and secret[:10] not in out


def test_query_string_token_in_label_is_masked_but_path_stays_readable():
    ledger = build_plan([{"kind": "endpoint", "label": f"GET /oauth/cb?state=1&access_token={BEARER}"}])
    label = ledger.items[0].label
    assert label.startswith("GET /oauth/cb?state=1&access_token=") and BEARER not in label


def test_private_key_block_is_removed_whole():
    body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + "x9Y8z7" * 20
    pem = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + body + "\n-----END " + "RSA PRIVATE KEY-----"
    ledger = record(small(), "e-pay", "c-high", "in-progress", note=f"found in repo: {pem} end of note")
    note = ledger.state[0].note
    assert "[private key removed]" in note and "MIIEvQ" not in note and "x9Y8z7" not in note
    assert note.endswith("end of note")


def test_note_is_clipped_single_line_and_free_of_control_characters():
    raw = "line one\nline two\t\x00\x1b[31m \u202egnp.exe " + "word " * 400
    note = record(small(), "e-pay", "c-high", "in-progress", note=raw).state[0].note
    assert len(note) <= mod.MAX_NOTE_CHARS and note.endswith("…")
    assert "\n" not in note and "\x00" not in note and "\x1b" not in note and "\u202e" not in note
    assert note.startswith("line one line two")


def test_secret_straddling_the_length_limit_leaves_no_prefix():
    for pad in range(mod.MAX_NOTE_CHARS - 40, mod.MAX_NOTE_CHARS + 2):
        raw = "a" * 3 + " " + "b " * ((pad - 4) // 2) + GH_TOKEN
        note = record(small(), "e-pay", "c-high", "in-progress", note=raw).state[0].note
        assert len(note) <= mod.MAX_NOTE_CHARS
        assert GH_TOKEN[:9] not in note


def test_cleaning_is_idempotent_so_stored_text_is_stable():
    for _secret, text in SECRET_TEXTS:
        once = mod._clean(f"note {text} tail", mod.MAX_NOTE_CHARS)
        assert mod._clean(once, mod.MAX_NOTE_CHARS) == once
    nasty = "secret='" + PASSWORD + " api_key\":\"" + PASSWORD + " token: \"" + PASSWORD
    once = mod._clean(nasty, 200)
    assert PASSWORD not in once and mod._clean(once, 200) == once


def test_ordinary_review_notes_are_not_mangled():
    for text in (NOTE, "session: rotation checked on login", "token handling reviewed; none in the URL",
                 "GET /orders/3fa85f64-5717-4562-b3fc-2c963f66afa6", "POST /oauth/token",
                 "checked getUserOrdersV2ByAccountId operation"):
        assert mod._clean(text, 500) == text


@pytest.mark.parametrize("value, expected", [
    ("2026-12-01", "2026-12-01T00:00:00Z"),
    ("2026-12-01T10:30:00Z", "2026-12-01T10:30:00Z"),
    ("2026-12-01 12:30:00+02:00", "2026-12-01T10:30:00Z"),
    ("2026-12-01T10:30:00.999", "2026-12-01T10:30:00Z"),
    (datetime(2026, 12, 1, 10, 30, tzinfo=timezone(timedelta(hours=-5))), "2026-12-01T15:30:00Z"),
    (datetime(2026, 12, 1, 10, 30), "2026-12-01T10:30:00Z"),
    (date(2026, 12, 1), "2026-12-01T00:00:00Z"),
    (None, ""), ("", ""),
])
def test_when_is_normalised_to_utc(value, expected):
    ledger = record(small(), "e-pay", "c-high", "in-progress", when=value)
    assert ledger.state[0].when == expected


@pytest.mark.parametrize("value", [
    "yesterday", "2026-13-01", "01/12/2026", 1764583200, 1.5, True, ["2026-12-01"], "1969-12-31",
    "3000-01-01", "0001-01-01T00:00:00+14:00", "2026-12-01" + " " * 60, "9" * 5000,
])
def test_bad_when_is_a_value_error(value):
    with pytest.raises(ValueError):
        record(small(), "e-pay", "c-high", "in-progress", when=value)


# ----------------------------------------------------------------------------- summarize

def test_summary_percentages_per_kind_class_and_overall():
    ledger = record(small(), "e-pay", "c-high", "tested-nothing-found", note=NOTE)
    ledger = record(ledger, "e-pay", "c-low", "candidate", note="response differs for identity B")
    summary = summarize(ledger)
    assert summary.totals["cells"] == 5 and summary.totals["applicable"] == 5
    assert summary.totals["tested"] == 2 and summary.totals["percent"] == 40.0
    assert summary.by_kind == (
        {"kind": "endpoint", "items": 2, "cells": 4, "applicable": 4, "tested": 2, "percent": 50.0},
        {"kind": "host", "items": 1, "cells": 1, "applicable": 1, "tested": 0, "percent": 0.0},
    )
    by_class = {row["class_id"]: row for row in summary.by_class}
    assert by_class["c-high"]["percent"] == 50.0 and by_class["c-low"]["percent"] == 33.3
    assert sum(summary.totals["by_status"].values()) == 5


def test_not_applicable_and_excluded_cells_leave_the_denominator():
    ledger = build_plan([PAY, LIST, HOST], classes=[HIGH, LOW, "cors"], program_exclusions=["cors"])
    ledger = record(ledger, "e-list", "c-high", "not-applicable", note="endpoint takes no object reference")
    ledger = record(ledger, "e-pay", "c-high", "tested-nothing-found", note=NOTE)
    summary = summarize(ledger)
    assert summary.totals["cells"] == 8 and summary.totals["applicable"] == 4
    assert summary.totals["percent"] == 25.0
    cors = next(row for row in summary.by_class if row["class_id"] == "cors")
    assert cors["applicable"] == 0 and cors["excluded_by_program"] is True
    assert "cors" not in summary.classes_never_tested


def test_untested_cells_are_ranked_by_class_weight_times_tag_factor():
    summary = summarize(small())
    ranked = [(row["item_id"], row["class_id"], row["priority"], row["high_priority"]) for row in summary.untested]
    assert ranked == [
        ("e-pay", "c-high", 15, True), ("e-list", "c-high", 5, True), ("e-pay", "c-low", 3, False),
        ("e-list", "c-low", 1, False), ("h-api", "c-low", 1, False),
    ]
    assert summary.untested_total == 5


def test_items_with_zero_tested_classes_and_classes_never_tested():
    ledger = record(small(), "e-pay", "c-high", "tested-nothing-found", note=NOTE)
    summary = summarize(ledger)
    assert [row["item_id"] for row in summary.items_without_tested] == ["e-list", "h-api"]
    assert summary.items_without_tested_total == 2
    assert summary.classes_never_tested == ("c-low",)


def test_fresh_plan_is_not_ready_and_names_what_blocks_it():
    summary = summarize(small())
    assert summary.ready_to_conclude is False
    reasons = [(row["reason"], row["item_id"], row["class_id"]) for row in summary.blockers]
    assert ("high-priority-todo", "e-pay", "c-high") in reasons
    assert ("high-priority-todo", "e-list", "c-high") in reasons
    assert ("item-has-no-tested-class", "h-api", "") in reasons
    assert summary.blockers_total == len(summary.blockers) == 5


def test_ready_only_after_high_priority_cells_and_every_item_are_covered():
    ledger = record(small(), "e-pay", "c-high", "tested-nothing-found", note=NOTE)
    assert summarize(ledger).ready_to_conclude is False
    ledger = record(ledger, "e-list", "c-high", "tested-nothing-found", note=NOTE)
    assert summarize(ledger).ready_to_conclude is False  # the host was never looked at
    ledger = record(ledger, "h-api", "c-low", "tested-nothing-found", note="read the DNS records by hand")
    summary = summarize(ledger)
    assert summary.ready_to_conclude is True and summary.blockers == ()
    assert summary.untested_total == 2  # low-priority cells may stay open


@pytest.mark.parametrize("status, note, reason", [
    ("in-progress", "", "high-priority-in-progress"),
    ("blocked", "no second account yet", "high-priority-blocked"),
    ("candidate", "response differs for identity B", "candidate-open"),
])
def test_unfinished_high_priority_work_keeps_the_pass_open(status, note, reason):
    ledger = record(small(), "e-list", "c-high", "tested-nothing-found", note=NOTE)
    ledger = record(ledger, "h-api", "c-low", "tested-nothing-found", note="read the DNS records by hand")
    ledger = record(ledger, "e-pay", "c-low", "tested-nothing-found", note=NOTE)
    ledger = record(ledger, "e-pay", "c-high", status, note=note)
    summary = summarize(ledger)
    assert summary.ready_to_conclude is False
    assert [row["reason"] for row in summary.blockers] == [reason]


def test_empty_plan_can_never_be_concluded():
    for ledger in (build_plan([]), build_plan([dict(PAY, in_scope=False)], classes=[HIGH])):
        summary = summarize(ledger)
        assert summary.ready_to_conclude is False
        assert summary.blockers[0]["reason"] == "plan-has-no-applicable-cells"
        assert summary.totals["percent"] == 0.0


def test_marking_everything_not_applicable_without_notes_is_impossible():
    ledger = small()
    for cell in cells(ledger):
        with pytest.raises(ValueError):
            record(ledger, cell.item_id, cell.class_id, "not-applicable", note="")
        with pytest.raises(ValueError):
            record(ledger, cell.item_id, cell.class_id, "excluded-by-program")


def test_result_objects_say_what_was_measured_and_carry_limits():
    ledger = small()
    for result in (summarize(ledger), next_steps(ledger), progress_by_day(ledger)):
        data = result.to_dict()
        assert data["measured"] and data["limits"]
        json.dumps(data)
    assert isinstance(summarize(ledger), CoverageSummary)


# ----------------------------------------------------------------------------- next_steps

def test_next_steps_lists_the_highest_priority_cells_with_their_question():
    steps = next_steps(small(), limit=3)
    assert [(s.item_id, s.class_id) for s in steps] == [("e-pay", "c-high"), ("e-list", "c-high"), ("e-pay", "c-low")]
    assert steps.steps[0].question == "Is the high heading reviewed?"
    assert len(steps) == 3 and steps.open_total == 5 and steps.truncated is True
    assert next_steps(small(), limit=50).truncated is False


def test_next_steps_puts_started_work_first_and_skips_blocked_and_settled_cells():
    ledger = record(small(), "h-api", "c-low", "in-progress")
    ledger = record(ledger, "e-pay", "c-high", "blocked", note="no second account yet")
    ledger = record(ledger, "e-list", "c-high", "tested-nothing-found", note=NOTE)
    steps = next_steps(ledger)
    assert [(s.item_id, s.class_id, s.status) for s in steps] == [
        ("e-pay", "c-low", "todo"), ("h-api", "c-low", "in-progress"), ("e-list", "c-low", "todo"),
    ]
    assert steps.blocked_total == 1 and steps.open_total == 3


def test_next_steps_with_default_catalogue_asks_neutral_questions():
    ledger = build_plan([{"kind": "endpoint", "label": "GET /api/orders/{id}", "tags": ["pii"]}])
    steps = next_steps(ledger, limit=200)
    assert steps.steps[0].class_id.startswith("access-control") and steps.steps[0].priority == 15
    for step in steps:
        assert step.question.endswith("?") and not VERDICT_RE.search(step.question)


@pytest.mark.parametrize("limit", [0, -1, 201, 2.5, "10", None, True])
def test_next_steps_rejects_a_bad_limit(limit):
    with pytest.raises(ValueError):
        next_steps(small(), limit=limit)


# ----------------------------------------------------------------------------- merge

def test_merge_keeps_the_latest_record_per_cell():
    base = small()
    older = record(base, "e-pay", "c-high", "in-progress", when="2026-12-01T09:00:00Z")
    newer = record(base, "e-pay", "c-high", "tested-nothing-found", note=NOTE, when="2026-12-02T09:00:00Z")
    for merged in (merge(older, newer), merge(newer, older)):
        assert status_of(merged, "e-pay", "c-high") == "tested-nothing-found"
        assert [r.when[:10] for r in merged.records] == ["2026-12-01", "2026-12-02"]
    assert merge(older, newer) == merge(newer, older)


def test_merge_treats_an_undated_record_as_oldest():
    base = small()
    undated = record(base, "e-pay", "c-high", "tested-nothing-found", note=NOTE)
    dated = record(base, "e-pay", "c-high", "in-progress", when="2026-12-01")
    assert status_of(merge(undated, dated), "e-pay", "c-high") == "in-progress"
    assert status_of(merge(dated, undated), "e-pay", "c-high") == "in-progress"


def test_merge_tie_keeps_the_cell_visible_and_is_deterministic():
    base = small()
    closed = record(base, "e-pay", "c-high", "tested-nothing-found", note=NOTE, when="2026-12-01")
    lead = record(base, "e-pay", "c-high", "candidate", note="response differs for identity B", when="2026-12-01")
    assert status_of(merge(closed, lead), "e-pay", "c-high") == "candidate"
    assert merge(closed, lead) == merge(lead, closed)
    assert to_json(merge(closed, lead)) == to_json(merge(lead, closed))


def test_merge_unites_items_classes_and_work_on_different_cells():
    left = record(build_plan([PAY], classes=[HIGH]), "e-pay", "c-high", "tested-nothing-found", note=NOTE)
    right = record(build_plan([HOST, dict(PAY, tags=["admin"])], classes=[LOW]), "h-api", "c-low", "in-progress")
    merged = merge(left, right)
    assert [item.id for item in merged.items] == ["e-pay", "h-api"]
    assert merged.items[0].tags == ("admin", "payment")
    assert [cls.id for cls in merged.classes] == ["c-high", "c-low"]
    assert status_of(merged, "e-pay", "c-high") == "tested-nothing-found"
    assert status_of(merged, "h-api", "c-low") == "in-progress"
    assert status_of(merged, "e-pay", "c-low") == "todo"
    assert merged == merge(right, left)


def test_merge_with_itself_and_out_of_scope_wins():
    ledger = record(small(), "e-pay", "c-high", "tested-nothing-found", note=NOTE, when="2026-12-01")
    same = merge(ledger, ledger)
    assert same.state == ledger.state and same.records == ledger.records
    off = build_plan([dict(PAY, in_scope=False), LIST, HOST], classes=[HIGH, LOW])
    merged = merge(ledger, off)
    assert next(item for item in merged.items if item.id == "e-pay").in_scope is False
    assert all(cell.item_id != "e-pay" for cell in cells(merged))
    assert merged.state == () and any("no cell in the plan" in note for note in merged.plan_notes)


def test_merge_unites_exclusions_and_rejects_conflicting_definitions():
    plain = build_plan([LIST], classes=["cors", "rate-limits"])
    excluded = build_plan([LIST], classes=["cors", "rate-limits"], program_exclusions=["cors"])
    assert merge(plain, excluded).exclusions == ("cors",)
    with pytest.raises(ValueError, match="kind"):
        merge(build_plan([PAY], classes=[LOW]), build_plan([dict(PAY, kind="host")], classes=[LOW]))
    with pytest.raises(ValueError, match="differently"):
        merge(build_plan([PAY], classes=[LOW]), build_plan([PAY], classes=[dict(LOW, weight=4)]))
    with pytest.raises(ValueError):
        merge(small(), None)


def test_merge_accepts_dict_and_json_forms():
    left = record(small(), "e-pay", "c-high", "in-progress", when="2026-12-01")
    right = record(small(), "e-list", "c-high", "in-progress", when="2026-12-02")
    assert merge(left.to_dict(), to_json(right)) == merge(left, right)


# ----------------------------------------------------------------------------- JSON

def worked():
    ledger = build_plan([PAY, LIST, HOST, {"kind": "auth-flow", "label": "Password reset", "tags": ["auth"]}],
                        program_exclusions=["rate limiting"])
    ledger = record(ledger, "e-pay", "access-control-object", "tested-nothing-found", note=NOTE,
                    evidence_ref="notes/day1.md#L10", when="2026-12-01T09:15:00Z")
    ledger = record(ledger, "e-pay", "business-logic", "candidate", note="total differs after step reorder",
                    when="2026-12-01T11:00:00Z")
    ledger = record(ledger, "Password reset", "auth-reset", "in-progress", when="2026-12-02T08:00:00Z")
    return record(ledger, "h-api", "cors", "blocked", note="needs a second origin")


def test_json_round_trip_is_exact_and_canonical():
    ledger = worked()
    text = to_json(ledger)
    assert text.isascii() and "\n" not in text
    back = from_json(text)
    assert back == ledger and to_json(back) == text
    assert from_json(text.encode()) == ledger
    assert ledger_from_dict(json.loads(text)) == ledger
    assert from_json(to_json(ledger, indent=2)) == ledger
    data = json.loads(text)
    assert data["format"] == "raven.hunt-coverage" and data["version"] == 1
    assert data["truncated"] == {"items": False, "classes": False, "cells": False, "records": False}


def test_functions_accept_ledger_dict_or_json_text():
    ledger = worked()
    as_dict, as_text = ledger.to_dict(), to_json(ledger)
    assert summarize(as_dict).to_dict() == summarize(as_text).to_dict() == summarize(ledger).to_dict()
    assert next_steps(as_text).to_dict() == next_steps(ledger).to_dict()
    assert [s.to_dict() for s in to_signals(as_dict)] == [s.to_dict() for s in to_signals(ledger)]
    assert render_matrix_markdown(as_text) == render_matrix_markdown(ledger)
    assert record(as_dict, "e-list", "cors", "in-progress") == record(ledger, "e-list", "cors", "in-progress")


def _edited(change):
    data = json.loads(to_json(worked()))
    change(data)
    return json.dumps(data)


def _set(path, value):
    def change(data):
        node = data
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
    return change


@pytest.mark.parametrize("change", [
    _set(["format"], "other"), _set(["version"], 2), _set(["version"], True), _set(["version"], "1"),
    _set(["extra"], 1), _set(["items"], {}), _set(["classes"], "all"), _set(["state"], None),
    _set(["records"], 5), _set(["exclusions"], ["no-such-class"]), _set(["exclusions"], "cors"),
    _set(["truncated"], {"moon": True}), _set(["truncated"], {"items": "yes"}), _set(["truncated"], []),
    _set(["plan_notes"], [5]), _set(["plan_notes"], ["n"] * 500),
    _set(["items", 0, "kind"], "planet"), _set(["items", 0, "id"], None), _set(["items", 0, "extra"], 1),
    _set(["items", 0, "label"], ""), _set(["items", 0, "tags"], ["UPPER CASE!"]),
    _set(["items", 0, "id"], "e-pay"), _set(["items", 0, "in_scope"], 1),
    _set(["classes", 0, "weight"], 0), _set(["classes", 0, "applies_to"], ["planet"]),
    _set(["classes", 0, "id"], "access-control-object"), _set(["classes", 0, "extra"], 1), _set(["classes", 0], "cors"),
    _set(["state", 0, "status"], "pwned"), _set(["state", 0, "item_id"], "ghost"),
    _set(["state", 0, "class_id"], "contract-oracle"), _set(["state", 0, "extra"], 1),
    _set(["state", 0, "when"], "soon"), _set(["state", 0, "when"], 5), _set(["state", 0, "note"], 5),
    _set(["records", 0, "note"], ""), _set(["records", 0, "item_id"], 7), _set(["records", 0], []),
])
def test_from_json_rejects_tampered_ledgers(change):
    with pytest.raises(ValueError):
        from_json(_edited(change))


def test_from_json_rejects_a_second_state_record_for_one_cell():
    data = json.loads(to_json(worked()))
    data["state"].append(dict(data["state"][0]))
    with pytest.raises(ValueError, match="more than one record"):
        from_json(json.dumps(data))


def test_empty_nothing_found_claim_cannot_be_smuggled_in_through_json():
    data = json.loads(to_json(worked()))
    target = next(rec for rec in data["state"] if rec["status"] == "tested-nothing-found")
    target["note"] = "ok"
    with pytest.raises(ValueError, match="needs a note"):
        from_json(json.dumps(data))


@pytest.mark.parametrize("text", [
    "", "   ", "not json", "[]", "null", "5", '"text"', "{", '{"format": "raven.hunt-coverage"}',
    '{"format": "raven.hunt-coverage", "format": "raven.hunt-coverage", "version": 1, "items": [], "classes": []}',
    '{"format": "raven.hunt-coverage", "version": NaN, "items": [], "classes": []}',
    '{"format": "raven.hunt-coverage", "version": 1' + "9" * 6000 + ', "items": [], "classes": []}',
    "[" * 100_000, '{"a":' * 50_000, "\x00\x01\x02",
])
def test_from_json_rejects_malformed_text_with_value_error(text):
    with pytest.raises(ValueError):
        from_json(text)


@pytest.mark.parametrize("value", [None, 5, 1.5, ["{}"], object()])
def test_from_json_and_ledger_from_dict_reject_wrong_types(value):
    with pytest.raises(ValueError):
        from_json(value)
    with pytest.raises(ValueError):
        ledger_from_dict(value)


def test_from_json_enforces_the_size_cap_before_parsing():
    started = time.perf_counter()
    with pytest.raises(ValueError, match="larger than the cap"):
        from_json(" " * (mod.MAX_JSON_CHARS + 1))
    with pytest.raises(ValueError, match="larger than the cap"):
        from_json(b" " * (mod.MAX_JSON_CHARS + 1))
    assert time.perf_counter() - started < 1.0


def test_from_json_enforces_count_caps(monkeypatch):
    text = to_json(worked())
    for name in ("MAX_ITEMS", "MAX_CLASSES", "MAX_RECORDS"):
        with monkeypatch.context() as patch:
            patch.setattr(mod, name, 1)
            with pytest.raises(ValueError, match="too many"):
                from_json(text)
    with monkeypatch.context() as patch:
        patch.setattr(mod, "MAX_CELLS", 2)
        with pytest.raises(ValueError):
            from_json(text)


def test_secret_written_into_json_by_hand_is_masked_on_load():
    data = json.loads(to_json(worked()))
    data["state"][0]["note"] = f"reviewed access by hand password={PASSWORD}"
    data["items"][0]["label"] = f"GET /x?api_key={AWS_ID}"
    data["plan_notes"] = [f"Authorization: Bearer {BEARER}"]
    out = all_output(from_json(json.dumps(data)))
    assert PASSWORD not in out and AWS_ID not in out and BEARER not in out


def test_to_json_drops_history_before_exceeding_the_cap(monkeypatch):
    ledger = worked()
    without_history = len(to_json(dataclasses.replace(ledger, records=())))
    monkeypatch.setattr(mod, "MAX_JSON_CHARS", without_history + 60)
    text = to_json(ledger)
    data = json.loads(text)
    assert data["records"] == [] and data["truncated"]["records"] is True
    assert len(data["state"]) == len(ledger.state)
    monkeypatch.setattr(mod, "MAX_JSON_CHARS", 100)
    with pytest.raises(ValueError, match="larger than the JSON cap"):
        to_json(ledger)
    with pytest.raises(ValueError):
        to_json(ledger, indent=50)


# ----------------------------------------------------------------------------- caps

def test_item_cap_sets_the_truncated_flag(monkeypatch):
    monkeypatch.setattr(mod, "MAX_ITEMS", 3)
    ledger = build_plan([{"kind": "host", "label": f"h{n}.example.test"} for n in range(10)], classes=[LOW])
    assert len(ledger.items) == 3 and ledger.truncated == ("items",)
    summary = summarize(ledger)
    assert summary.truncated["items"] is True and summary.ready_to_conclude is False
    assert summary.blockers[0]["reason"] == "plan-was-cut-by-a-cap"
    assert any(s.kind == "hunt-coverage.plan-truncated" for s in to_signals(ledger))


def test_class_cap_sets_the_truncated_flag(monkeypatch):
    monkeypatch.setattr(mod, "MAX_CLASSES", 2)
    ledger = build_plan([HOST], classes=["cors", "caching", "security-headers"])
    assert [cls.id for cls in ledger.classes] == ["caching", "cors"] and ledger.truncated == ("classes",)


def test_cell_cap_cuts_the_matrix_and_refuses_records_beyond_it(monkeypatch):
    monkeypatch.setattr(mod, "MAX_CELLS", 3)
    ledger = small()
    assert ledger.truncated == ("cells",)
    assert [(c.item_id, c.class_id) for c in cells(ledger)] == [
        ("e-list", "c-high"), ("e-list", "c-low"), ("e-pay", "c-high"),
    ]
    with pytest.raises(ValueError, match="cell cap"):
        record(ledger, "h-api", "c-low", "in-progress")
    assert summarize(ledger).ready_to_conclude is False
    assert from_json(to_json(ledger)) == ledger


def test_history_cap_drops_the_oldest_records_but_keeps_current_state(monkeypatch):
    monkeypatch.setattr(mod, "MAX_RECORDS", 3)
    ledger = small()
    for n, (item, cls) in enumerate([("e-pay", "c-high"), ("e-pay", "c-low"), ("e-list", "c-high"),
                                     ("e-list", "c-low"), ("h-api", "c-low")]):
        ledger = record(ledger, item, cls, "in-progress", when=f"2026-12-0{n + 1}")
    assert len(ledger.records) == 3 and ledger.truncated == ("records",)
    assert [r.when[:10] for r in ledger.records] == ["2026-12-03", "2026-12-04", "2026-12-05"]
    assert len(ledger.state) == 5 and summarize(ledger).totals["by_status"]["in-progress"] == 5
    assert progress_by_day(ledger).history_truncated is True


def test_documented_caps_have_the_agreed_values():
    assert (mod.MAX_ITEMS, mod.MAX_CLASSES, mod.MAX_CELLS, mod.MAX_RECORDS, mod.MAX_JSON_CHARS) == (
        5_000, 100, 200_000, 20_000, 5_000_000,
    )


# ----------------------------------------------------------------------------- Markdown

def test_matrix_markdown_shows_status_codes_per_kind():
    text = render_matrix_markdown(record(small(), "e-pay", "c-high", "tested-nothing-found", note=NOTE))
    assert "## endpoint (2 items)" in text and "## host (1 item)" in text
    assert "| Item | c-high | c-low |" in text
    assert "| GET /api/pay/{id} | N | T |" in text and "| api.example.test | T |" in text
    assert "N = tested-nothing-found" in text


def test_matrix_markdown_is_bounded():
    ledger = build_plan([{"kind": "host", "label": f"h{n:02d}.example.test"} for n in range(30)], classes=[LOW, "cors"])
    text = render_matrix_markdown(ledger, max_rows=5, max_columns=1)
    assert text.count("| h") == 5
    assert "_25 more items not shown._" in text and "_1 more classes not shown for this kind._" in text
    for bad in (0, 501, "5", True):
        with pytest.raises(ValueError):
            render_matrix_markdown(ledger, max_rows=bad)


def test_markdown_escapes_untrusted_label_text():
    hostile = "x | y <img src=z> [a](http://evil.example) `code` www.evil.example"
    ledger = record(build_plan([{"id": "e1", "kind": "endpoint", "label": hostile}], classes=[HIGH]),
                    "e1", "c-high", "in-progress", note="see <b>bold</b> | [l](https://evil.example)", when="2026-12-01")
    for text in (render_matrix_markdown(ledger), render_summary_markdown(ledger), render_progress_markdown(ledger)):
        assert not re.search(r"(?<!\\)<(?:img|b)", text) and "](http" not in text
        assert "http://" not in text and "https://" not in text and " www.evil" not in text
        assert "x \\| y" in text


def test_summary_markdown_has_every_section_and_accepts_a_summary_object():
    ledger = worked()
    text = render_summary_markdown(ledger)
    for heading in ("# Coverage summary", "## By surface kind", "## By review class",
                    "## What blocks closing the pass", "## Open cells by priority", "## Limits"):
        assert heading in text
    assert "Ready to conclude: no" in text and "(excluded by programme)" in text
    assert render_summary_markdown(summarize(ledger)) == text
    short = render_summary_markdown(ledger, max_rows=1)
    assert "more not shown" in short and len(short) < len(text)


def test_progress_by_day_counts_dated_records():
    progress = progress_by_day(worked())
    assert [(day["date"], day["records"], day["tested"]) for day in progress.days] == [
        ("2026-12-01", 2, 2), ("2026-12-02", 1, 0),
    ]
    assert progress.days[0]["by_status"] == {"tested-nothing-found": 1, "candidate": 1}
    assert progress.undated == 1


def test_progress_markdown_lists_days_newest_first():
    text = render_progress_markdown(worked())
    assert text.index("## 2026-12-02 (1 record)") < text.index("## 2026-12-01 (2 records)")
    assert "- 09:15 GET /api/pay/{id} / Access control per object" in text
    assert "_1 records carry no timestamp._" in text
    assert "_1 earlier days not shown._" in render_progress_markdown(worked(), max_days=1)
    assert "_No records yet._" in render_progress_markdown(small())


# ----------------------------------------------------------------------------- signals

def test_signal_counts_endpoints_with_object_identifiers_lacking_access_review():
    items = [{"kind": "endpoint", "label": f"GET /api/orders/{{id}}/part{n}"} for n in range(12)]
    items += [{"kind": "endpoint", "label": "GET /api/health"}, {"kind": "endpoint", "label": "GET /api/u/42"},
              {"kind": "endpoint", "label": "GET /api/tagged", "tags": ["object-id"]},
              {"kind": "endpoint", "label": "GET /api/o/3fa85f64-5717-4562-b3fc-2c963f66afa6"}]
    signals = to_signals(build_plan(items))
    gap = next(s for s in signals if s.kind == "hunt-coverage.access-control-gap")
    assert gap.title == "No access-control review recorded for 15 endpoints with object identifiers"
    assert gap.detail["count"] == 15 and len(gap.detail["sample_item_ids"]) == 10


def test_access_gap_signal_goes_away_once_the_review_is_recorded():
    ledger = build_plan([{"id": "e1", "kind": "endpoint", "label": "GET /api/orders/{id}"}])
    assert any(s.kind == "hunt-coverage.access-control-gap" for s in to_signals(ledger))
    assert "1 endpoint with" in next(s.title for s in to_signals(ledger) if s.kind.endswith("access-control-gap"))
    done = record(ledger, "e1", "access-control-object", "tested-nothing-found", note=NOTE)
    assert not any(s.kind == "hunt-coverage.access-control-gap" for s in to_signals(done))


def test_signals_are_info_level_sorted_bounded_and_worded_as_observations():
    signals = to_signals(worked())
    assert signals and all(isinstance(s, Signal) for s in signals)
    assert {s.severity for s in signals} == {"info"} and {s.analyzer for s in signals} == {"hunt_coverage"}
    assert len(signals) <= mod.MAX_SIGNALS
    assert [(s.kind, s.location) for s in signals] == sorted((s.kind, s.location) for s in signals)
    kinds = {s.kind for s in signals}
    assert {"hunt-coverage.high-priority-open", "hunt-coverage.candidates-open", "hunt-coverage.blocked-cells",
            "hunt-coverage.items-without-review", "hunt-coverage.class-not-reviewed"} <= kinds
    for s in signals:
        assert not VERDICT_RE.search(s.title)


def test_fully_covered_small_plan_emits_no_gap_signals():
    ledger = small()
    for cell in cells(ledger):
        ledger = record(ledger, cell.item_id, cell.class_id, "tested-nothing-found", note=NOTE)
    assert to_signals(ledger) == []
    summary = summarize(ledger)
    assert summary.ready_to_conclude is True and summary.totals["percent"] == 100.0


def test_no_output_uses_verdict_wording():
    out = all_output(worked()) + all_output(build_plan([{"kind": kind, "label": f"item {kind}"} for kind in SURFACE_KINDS]))
    assert not VERDICT_RE.search(out)


# ----------------------------------------------------------------------------- determinism, purity, speed

def test_same_input_gives_identical_output_every_time():
    assert all_output(worked()) == all_output(worked())
    assert hash(worked()) == hash(worked())
    assert isinstance(worked(), Ledger) and isinstance(worked().items[0], SurfaceItem)


def test_module_imports_nothing_that_reaches_outside_the_process():
    with open(mod.__file__, encoding="utf-8") as handle:
        source = handle.read()
    imported = set(re.findall(r"^(?:import|from)\s+([A-Za-z_.]+)", source, flags=re.MULTILINE))
    assert imported <= {"__future__", "hashlib", "json", "re", "collections.abc", "dataclasses", "datetime",
                        "functools", "typing", "raven.analyzers.base"}
    for word in ("open(", "eval(", "exec(", "pickle", "datetime.now", "utcnow", "time.time", ".today("):
        assert word not in source
    assert sorted(mod.__all__) == sorted(set(mod.__all__)) and all(hasattr(mod, name) for name in mod.__all__)


def test_one_megabyte_hostile_note_is_handled_quickly():
    hostile = [
        ("password=" + "A1b2" * 10 + " ") * 25_000,
        "=" * 1_000_000,
        ("a" * 31 + "=") * 31_250,
        "Cookie: " + "a=b;" * 250_000,
        "eyJ" + "a" * 1_000_000,
        "-----BEGIN " * 90_000,
        "\"'" * 500_000,
        "token: " * 143_000,
    ]
    started = time.perf_counter()
    ledger = small()
    for text in hostile:
        assert len(text) >= 990_000
        ledger = record(ledger, "e-pay", "c-high", "in-progress", note=text, evidence_ref=text)
        assert len(ledger.state[0].note) <= mod.MAX_NOTE_CHARS
        build_plan([{"kind": "host", "label": text, "notes": text}], classes=[LOW], program_exclusions=[text])
    assert time.perf_counter() - started < 2.0


def test_largest_plan_is_summarised_in_reasonable_time():
    items = [{"kind": "endpoint", "label": f"GET /api/r{n}/{{id}}", "tags": ["pii"] if n % 7 == 0 else []}
             for n in range(mod.MAX_ITEMS + 50)]
    started = time.perf_counter()
    ledger = build_plan(items)
    assert len(ledger.items) == mod.MAX_ITEMS and "items" in ledger.truncated
    summary = summarize(ledger)
    assert summary.totals["cells"] == mod.MAX_ITEMS * 20 <= mod.MAX_CELLS
    assert len(summary.untested) == mod.MAX_SUMMARY_ROWS and summary.truncated["untested"] is True
    assert len(summary.blockers) == mod.MAX_BLOCKERS and summary.truncated["blockers"] is True
    assert len(next_steps(ledger, 200)) == 200 and len(to_signals(ledger)) <= mod.MAX_SIGNALS
    text = to_json(ledger)
    assert len(text) < mod.MAX_JSON_CHARS and from_json(text) == ledger
    assert len(render_matrix_markdown(ledger, max_rows=500)) <= mod.MAX_MARKDOWN_CHARS + 100
    assert time.perf_counter() - started < 10.0
