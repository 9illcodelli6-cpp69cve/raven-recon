"""Tests for raven.toolkit.ops_hunt_report (coverage ledger, write-up scaffolds, work log).

Everything runs offline on inline data.  The registry is isolated so only the
module under test is loaded.  Fake secrets are built from pieces so that no
credential-shaped literal appears in this file.
"""
from __future__ import annotations

import builtins
import copy
import datetime
import json
import os
import re
import socket
import subprocess
import time

import pytest

from raven import toolkit
from raven.scope import Scope
from raven.toolkit import OpContext, ops_hunt_report

OPS = ops_hunt_report.operations()
OP_IDS = [op.id for op in OPS]
BY_ID = {op.id: op for op in OPS}
WRAPPED = ("hunt_coverage", "poc_scaffold", "worklog")

H_PLAN = "reportkit.hunt_coverage_plan"
H_RECORD = "reportkit.hunt_coverage_record"
H_SUMMARY = "reportkit.hunt_coverage_summary"
H_NEXT = "reportkit.hunt_coverage_next"
H_MARKDOWN = "reportkit.hunt_coverage_markdown"
H_CATALOGUE = "reportkit.hunt_coverage_catalogue"
P_STEPS = "reportkit.poc_scaffold_steps"
P_EXPECTED = "reportkit.poc_scaffold_expected"
P_FOUNDRY = "reportkit.poc_scaffold_foundry"
P_CHECKLIST = "reportkit.poc_scaffold_checklist"
P_ASSEMBLE = "reportkit.poc_scaffold_assemble"
W_ADD = "reportkit.worklog_add"
W_AMEND = "reportkit.worklog_amend"
W_RENDER = "reportkit.worklog_render"
W_SUMMARY = "reportkit.worklog_summary"
W_VERIFY = "reportkit.worklog_verify"
W_HANDOFF = "reportkit.worklog_handoff"
HUNT_OPS = [H_PLAN, H_RECORD, H_SUMMARY, H_NEXT, H_MARKDOWN, H_CATALOGUE]
POC_OPS = [P_STEPS, P_EXPECTED, P_FOUNDRY, P_CHECKLIST, P_ASSEMBLE]
LOG_OPS = [W_ADD, W_AMEND, W_RENDER, W_SUMMARY, W_VERIFY, W_HANDOFF]
STATE_OPS = [H_PLAN, H_RECORD, W_ADD, W_AMEND]
LEDGER_READERS = [H_RECORD, H_SUMMARY, H_NEXT, H_MARKDOWN]
LOG_READERS = [W_AMEND, W_RENDER, W_SUMMARY, W_VERIFY, W_HANDOFF]

# Fake secrets, built from pieces.
JWT = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NSJ9", "c2ln" + "bmF0dXJlMTIzNDU2"))
OPAQUE = "zq" + "7Kp0Lm3Xv9Rt" * 2
PASSWORD = "hunter" + "2" + "Pass" + "9" * 6
SESSION = "sess" + "A1b2C3d4" * 3
SECRETS = (JWT, OPAQUE, PASSWORD, SESSION)
NOW = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc).timestamp()
WHEN = "2026-01-20T10:00:00+02:00"

LEDGER = BY_ID[H_RECORD].example["ledger"]
LOG = BY_ID[W_AMEND].example["log"]
REQUESTS = BY_ID[P_STEPS].example["requests"]
NOTE = "Compared both test accounts by hand; the second one was refused."


@pytest.fixture(autouse=True)
def isolated_registry(monkeypatch):
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_hunt_report",))
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def run(op_id, params=None, scope=None, now=None):
    out = toolkit.run_operation(op_id, params, context=OpContext(scope=scope, now=now))
    json.dumps(out)
    return out


def ok(op_id, params=None, scope=None, now=None):
    out = run(op_id, params, scope, now)
    assert out["ok"] is True, out
    assert "truncated" not in out
    return out["result"]


def fail(op_id, params=None, scope=None, now=None, code="invalid_input"):
    out = run(op_id, params, scope, now)
    assert out["ok"] is False, out
    assert out["error"]["code"] == code, out
    assert "result" not in out
    return out["error"]["message"]


def assert_no_secret(value):
    text = json.dumps(value, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text


def example(op_id, **changes):
    params = copy.deepcopy(dict(BY_ID[op_id].example))
    params.update(changes)
    return params


def scope_for(*hosts):
    return Scope(include=list(hosts), exclude=[], ports=[443])


def record(ledger=None, **changes):
    params = {"ledger": copy.deepcopy(LEDGER if ledger is None else ledger), "item": "login",
              "class_id": "auth-login", "status": "in-progress", "when": WHEN}
    params.update(changes)
    return params


def entry(**changes):
    params = {"log": copy.deepcopy(LOG), "kind": "note", "title": "Read the client routes",
              "when": WHEN}
    params.update(changes)
    return params


class Tripwire:
    """A scope stand-in that records every attribute an operation asks for."""

    def __init__(self):
        self.touched = []

    def __getattr__(self, name):
        if not name.startswith("__"):
            self.touched.append(name)
        raise AttributeError(name)


# --------------------------------------------------------------------------- catalogue

def test_registry_loads_only_this_module_without_errors():
    assert toolkit.load_errors() == {}
    assert sorted(op.id for op in toolkit.list_operations()) == sorted(OP_IDS)


def test_ids_are_unique_and_in_a_stable_order():
    assert len(OP_IDS) == len(set(OP_IDS)) == 17
    assert OP_IDS == HUNT_OPS + POC_OPS + LOG_OPS
    assert [op.id for op in ops_hunt_report.operations()] == OP_IDS


def test_every_wrapped_module_has_operations_and_nothing_else_is_registered():
    for module in WRAPPED:
        assert any(op_id.startswith("reportkit.%s_" % module) for op_id in OP_IDS), module
    assert all(any(op_id.startswith("reportkit.%s_" % module) for module in WRAPPED) for op_id in OP_IDS)


def test_module_exports_only_operations():
    assert ops_hunt_report.__all__ == ["operations"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_id_format_and_group(op_id):
    assert re.fullmatch(r"reportkit\.[a-z][a-z0-9_]*", op_id)
    assert BY_ID[op_id].group == "reportkit" and "reportkit" in toolkit.GROUPS


@pytest.mark.parametrize("op_id", OP_IDS)
def test_title_summary_tags_and_returns(op_id):
    op = BY_ID[op_id]
    assert op.title.strip() and len(op.title) <= 40
    assert "offline" in op.summary and op.summary.rstrip().endswith(".")
    assert 2 <= len(op.tags) <= 5 and all(re.fullmatch(r"[a-z0-9-]+", tag) for tag in op.tags)
    assert op.returns == ("text" if op_id == H_MARKDOWN else "json")
    wording = (op.title + " " + op.summary + " " + " ".join(p.description for p in op.params)).lower()
    for banned in ("vulnerab", "exploit", "confirmed", "attack", "payload", "bypass"):
        assert banned not in wording


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_are_declared_with_valid_types_caps_and_descriptions(op_id):
    for param in BY_ID[op_id].params:
        assert param.type in toolkit.PARAM_TYPES
        assert param.description.strip(), param.name
        if param.type in ("string", "text"):
            assert 0 < param.max_chars <= 32_000, param.name
        assert param.name not in ("scope", "path", "file", "style", "now")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_describe_is_json_serialisable(op_id):
    described = toolkit.describe(BY_ID[op_id])
    assert json.loads(json.dumps(described))["id"] == op_id
    assert described["example"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_runs_ok_and_is_not_trivial(op_id):
    result = ok(op_id, example(op_id))
    assert result
    assert len(json.dumps(result)) > 200


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_uses_example_hosts_and_no_credential_shapes(op_id):
    text = json.dumps(toolkit.describe(BY_ID[op_id])["example"])
    for host in re.findall(r"https?://([A-Za-z0-9.-]+)", text):
        assert host == "example.com" or host.endswith(".example.com"), host
    shapes = ("ey" + r"J[A-Za-z0-9_-]{8,}\.", "AK" + r"IA[A-Z0-9]{12}", "gh" + r"[pousr]_[A-Za-z0-9]{20}",
              "xo" + r"x[abp]-", r"[sr]k_" + "live_", "AI" + r"za[A-Za-z0-9_-]{20}",
              "BEGIN " + r"[A-Z ]*PRIVATE " + "KEY")
    assert not re.search("|".join(shapes), text)


@pytest.mark.parametrize("op_id", STATE_OPS)
def test_state_changing_summaries_say_who_saves(op_id):
    assert "saving it is up to you" in BY_ID[op_id].summary
    result = ok(op_id, example(op_id))
    assert result["saved"] is False and "Nothing was saved" in result["note"]


@pytest.mark.parametrize("op_id", POC_OPS)
def test_scaffold_summaries_and_results_say_nothing_was_sent(op_id):
    assert "text that nothing sent or ran" in BY_ID[op_id].summary
    result = ok(op_id, example(op_id))
    assert result["sent"] is False and "Nothing was sent, run" in result["note"]
    assert isinstance(result["text"], str) and result["notes"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_parameter_is_an_error_envelope(op_id):
    fail(op_id, example(op_id, scope={"include": ["*"]}), code="unknown_parameter")


@pytest.mark.parametrize("op_id", [op.id for op in OPS if any(p.required for p in op.params)])
def test_missing_required_parameter_is_an_error_envelope(op_id):
    assert "missing required parameter" in fail(op_id, {}, code="missing_parameter")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_must_be_an_object(op_id):
    fail(op_id, ["not", "an", "object"])


def test_all_examples_together_are_fast():
    started = time.perf_counter()
    for _ in range(3):
        for op_id in OP_IDS:
            ok(op_id, example(op_id))
    assert time.perf_counter() - started < 2.5


def test_examples_are_deterministic():
    for op_id in OP_IDS:
        assert ok(op_id, example(op_id)) == ok(op_id, example(op_id))


def test_no_file_socket_process_or_clock_is_used(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("an operation reached outside its parameters")

    monkeypatch.setattr(builtins, "open", refuse)
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(os, "system", refuse)
    monkeypatch.setattr(os, "getenv", refuse)
    monkeypatch.setattr(time, "time", refuse)
    for op_id in OP_IDS:
        ok(op_id, example(op_id))


@pytest.mark.parametrize("op_id", [op_id for op_id in OP_IDS if op_id != P_STEPS])
def test_only_the_steps_operation_reads_the_scope(op_id):
    wire = Tripwire()
    ok(op_id, example(op_id), scope=wire)
    assert wire.touched == []


# --------------------------------------------------------------------------- hunt_coverage: plan

def test_plan_builds_todo_cells_and_keeps_out_of_scope_items_without_cells():
    result = ok(H_PLAN, example(H_PLAN))
    ledger = result["ledger"]
    assert ledger["format"] == "raven.hunt-coverage" and ledger["state"] == []
    assert [item["id"] for item in ledger["items"]] == ["orders-read", "login", "legacy-host"]
    assert result["totals"]["items"] == 2 and result["totals"]["tested"] == 0
    assert result["totals"]["by_status"]["excluded-by-program"] == 2
    assert result["totals"]["by_status"]["todo"] == 2
    assert result["ready_to_conclude"] is False


def test_plan_without_classes_uses_the_whole_catalogue():
    items = [{"kind": "graphql", "label": "POST /graphql", "in_scope": True}]
    result = ok(H_PLAN, {"items": items})
    catalogue = ok(H_CATALOGUE, {})
    assert len(result["ledger"]["classes"]) == catalogue["count"] > 30
    assert result["ledger"]["items"][0]["id"].startswith("graphql-")
    assert ok(H_PLAN, {"items": items, "classes": []})["ledger"] == result["ledger"]


def test_plan_reports_an_exclusion_that_matches_nothing():
    result = ok(H_PLAN, example(H_PLAN, exclusions="social engineering\nrate limiting"))
    assert any("social engineering" in note for note in result["plan_notes"])
    assert result["ledger"]["exclusions"] == ["rate-limits"]


@pytest.mark.parametrize("items", [{"kind": "endpoint"}, "nope", 5, [5], [{"kind": "castle", "label": "x"}],
                                   [{"kind": "endpoint"}], [{"kind": "endpoint", "label": "x", "tags": "a"}]])
def test_plan_rejects_malformed_items(items):
    fail(H_PLAN, {"items": items})


def test_plan_rejects_unknown_class_and_wrong_class_type():
    assert "unknown review class" in fail(H_PLAN, example(H_PLAN, classes=["no-such-class"]))
    fail(H_PLAN, example(H_PLAN, classes={"id": "cors"}))


def test_plan_cleans_hostile_labels_and_masks_credentials():
    label = "GET /a\x00\u202e/b?token=" + OPAQUE + " [x](https://example.com) " + "A" * 5000
    result = ok(H_PLAN, {"items": [{"kind": "endpoint", "label": label, "notes": "Bearer " + JWT}],
                         "classes": ["cors"]})
    item = result["ledger"]["items"][0]
    assert_no_secret(result)
    assert "\x00" not in item["label"] and "\u202e" not in item["label"] and len(item["label"]) <= 200
    text = ok(H_MARKDOWN, {"ledger": result["ledger"], "view": "matrix"})
    assert "[x](https://example.com)" not in text


def test_a_large_plan_is_planned_recorded_and_summarised_quickly():
    items = [{"kind": "endpoint", "label": "GET /api/items/%d/{id}" % index, "tags": ["object-id"],
              "in_scope": True} for index in range(2500)]
    started = time.perf_counter()
    plan = ok(H_PLAN, {"items": items})
    assert plan["totals"]["items"] == 2500 and plan["totals"]["cells"] >= 50_000
    recorded = ok(H_RECORD, {"ledger": plan["ledger"], "item": "GET /api/items/7/{id}", "class_id": "cors",
                             "status": "tested-nothing-found", "note": NOTE, "when": WHEN})
    assert recorded["totals"]["tested"] == 1
    assert ok(H_SUMMARY, {"ledger": recorded["ledger"]})["untested_total"] >= 49_999
    assert len(ok(H_NEXT, {"ledger": recorded["ledger"], "limit": 200})["steps"]) == 200
    assert len(ok(H_MARKDOWN, {"ledger": recorded["ledger"], "view": "matrix"})) <= 200_100
    assert time.perf_counter() - started < 5


def test_plan_refuses_a_ledger_too_large_to_return(monkeypatch):
    monkeypatch.setattr(ops_hunt_report, "_STATE_BUDGET", 500)
    message = fail(H_PLAN, example(H_PLAN), code="too_large")
    assert "too large to return" in message


# --------------------------------------------------------------------------- hunt_coverage: record

def test_record_returns_an_updated_ledger_and_leaves_the_input_alone():
    before = copy.deepcopy(LEDGER)
    params = record(note="Reading the failed sign-in responses.")
    result = ok(H_RECORD, params)
    assert params["ledger"] == before
    assert result["recorded"] == {"item_id": "login", "class_id": "auth-login", "status": "in-progress",
                                  "note": "Reading the failed sign-in responses.", "evidence_ref": "",
                                  "when": "2026-01-20T08:00:00Z"}
    assert len(result["ledger"]["records"]) == len(before["records"]) + 1
    assert result["totals"]["by_status"]["in-progress"] == 1


def test_record_of_nothing_found_without_a_note_is_refused():
    out = run(H_RECORD, record(status="tested-nothing-found"))
    assert out["ok"] is False and "result" not in out
    assert out["error"]["code"] == "invalid_input"
    assert "needs a note" in out["error"]["message"]
    assert "needs a note" in fail(H_RECORD, record(status="tested-nothing-found", note="ok"))
    assert "needs a note" in fail(H_RECORD, record(status="not-applicable", note=" "))


def test_record_of_nothing_found_with_a_note_counts_as_tested():
    result = ok(H_RECORD, record(status="tested-nothing-found", note=NOTE, evidence_ref="worklog #4"))
    assert result["totals"]["tested"] == 2 and result["totals"]["percent"] == 100.0
    assert result["recorded"]["evidence_ref"] == "worklog #4"


def test_record_takes_the_time_from_when_then_the_context_and_never_invents_one():
    params = record()
    del params["when"]
    assert "when is required" in fail(H_RECORD, params)
    assert ok(H_RECORD, params, now=NOW)["recorded"]["when"] == "2026-01-02T03:04:05Z"
    assert ok(H_RECORD, record(), now=NOW)["recorded"]["when"] == "2026-01-20T08:00:00Z"
    assert "when is required" in fail(H_RECORD, dict(params, when="   "))


@pytest.mark.parametrize("now", [float("nan"), float("inf"), True, "2026-01-01", 1e30, -1e30])
def test_record_refuses_an_unusable_context_clock(now):
    params = record()
    del params["when"]
    assert "when is required" in fail(H_RECORD, params, now=now)


@pytest.mark.parametrize("changes, expected", [
    ({"item": "no-such-item"}, "unknown surface item"),
    ({"class_id": "no-such-class"}, "unknown review class"),
    ({"class_id": "security-headers"}, "does not apply"),
    ({"item": "legacy-host", "class_id": "security-headers"}, "out of scope"),
    ({"item": "login", "class_id": "rate-limits"}, "excluded by the programme"),
    ({"when": "yesterday"}, "ISO 8601"),
    ({"status": "reported"}, "needs a note or an evidence reference"),
])
def test_record_rejects_cells_and_times_it_cannot_take(changes, expected):
    assert expected in fail(H_RECORD, record(**changes))


def test_record_status_must_be_a_known_status_and_fields_are_bounded():
    assert "must be one of" in fail(H_RECORD, record(status="exploited"))
    fail(H_RECORD, record(note="n" * 2001), code="too_large")
    fail(H_RECORD, record(item="i" * 201), code="too_large")
    kept = ok(H_RECORD, record(note="word " * 300))["recorded"]["note"]
    assert len(kept) <= 500 and kept.endswith("\u2026")


def test_record_never_returns_a_credential_from_a_note():
    note = ("Looked at the session: Authorization: Bearer " + JWT + " and cookie: sid=" + SESSION
            + " and api_key=" + OPAQUE)
    result = ok(H_RECORD, record(status="tested-nothing-found", note=note, evidence_ref="token=" + OPAQUE))
    assert_no_secret(result)
    assert_no_secret(ok(H_SUMMARY, {"ledger": result["ledger"]}))
    assert_no_secret(ok(H_MARKDOWN, {"ledger": result["ledger"], "view": "progress"}))


def test_record_accepts_the_ledger_as_json_text():
    as_text = ok(H_RECORD, record(ledger=json.dumps(LEDGER)))
    assert as_text == ok(H_RECORD, record())


@pytest.mark.parametrize("op_id", LEDGER_READERS)
@pytest.mark.parametrize("ledger", [[], 5, "", "nope", "[" * 3000, {"format": "other"}, {"items": "x"},
                                    {"format": "raven.hunt-coverage", "version": 1, "surprise": 1}])
def test_ledger_operations_reject_a_malformed_ledger(op_id, ledger):
    params = record(ledger=ledger) if op_id == H_RECORD else {"ledger": ledger}
    fail(op_id, params)


def test_a_ledger_edited_to_claim_nothing_found_without_a_note_is_refused():
    ledger = copy.deepcopy(ok(H_RECORD, record(status="tested-nothing-found", note=NOTE))["ledger"])
    for row in ledger["state"] + ledger["records"]:
        if row["item_id"] == "login":
            row["note"] = ""
    assert "needs a note" in fail(H_SUMMARY, {"ledger": ledger})


# --------------------------------------------------------------------------- hunt_coverage: views

def test_summary_reports_figures_open_cells_and_signals():
    result = ok(H_SUMMARY, {"ledger": LEDGER})
    assert result["totals"]["tested"] == 1 and result["totals"]["applicable"] == 2
    assert result["ready_to_conclude"] is False and result["blockers_total"] >= 1
    assert result["out_of_scope_items"] == 1
    assert [row["item_id"] for row in result["untested"]] == ["login"]
    assert result["limits"] and result["measured"]
    kinds = {signal["kind"] for signal in result["signals"]}
    assert "hunt-coverage.high-priority-open" in kinds
    assert all(signal["severity"] == "info" for signal in result["signals"])


def test_next_lists_open_cells_with_their_question_and_honours_the_limit():
    plan = ok(H_PLAN, {"items": BY_ID[H_PLAN].example["items"]})["ledger"]
    result = ok(H_NEXT, {"ledger": plan, "limit": 3})
    assert len(result["steps"]) == 3 and result["truncated"] is True
    priorities = [step["priority"] for step in result["steps"]]
    assert priorities == sorted(priorities, reverse=True)
    assert all(step["question"].endswith("?") and step["status"] == "todo" for step in result["steps"])
    assert len(ok(H_NEXT, {"ledger": plan})["steps"]) == 10


@pytest.mark.parametrize("limit", [0, -1, 201, 10 ** 12])
def test_next_rejects_a_limit_out_of_range(limit):
    assert "limit must be" in fail(H_NEXT, {"ledger": LEDGER, "limit": limit})


@pytest.mark.parametrize("view, marker", [("summary", "# Coverage summary"), ("matrix", "# Coverage matrix"),
                                           ("progress", "2026-01-15")])
def test_markdown_renders_each_view_as_text(view, marker):
    text = ok(H_MARKDOWN, {"ledger": LEDGER, "view": view})
    assert isinstance(text, str) and marker in text and len(text) < 200_001


def test_markdown_rejects_a_bad_view_and_row_cap():
    assert "must be one of" in fail(H_MARKDOWN, {"ledger": LEDGER, "view": "html"})
    assert "max_rows" in fail(H_MARKDOWN, {"ledger": LEDGER, "max_rows": 0})
    assert "max_rows" in fail(H_MARKDOWN, {"ledger": LEDGER, "view": "matrix", "max_rows": 10 ** 6})
    assert "Password login" not in ok(H_MARKDOWN, {"ledger": LEDGER, "view": "matrix", "max_rows": 1})


def test_catalogue_lists_classes_and_filters_by_kind():
    everything = ok(H_CATALOGUE, {})
    graphql = ok(H_CATALOGUE, {"kind": "graphql"})
    assert everything["kind"] == "all" and everything["count"] == len(everything["classes"])
    assert 0 < graphql["count"] < everything["count"]
    assert all("graphql" in cls["applies_to"] and cls["question"] for cls in graphql["classes"])
    assert "tested-nothing-found" in everything["statuses"] and "endpoint" in everything["surface_kinds"]
    assert "no test input" in everything["note"]
    assert "must be one of" in fail(H_CATALOGUE, {"kind": "castle"})


# --------------------------------------------------------------------------- poc_scaffold: steps

def secret_requests():
    return [
        {"method": "POST", "url": "https://api.example.com/login?api_key=" + OPAQUE,
         "headers": {"Authorization": "Bearer " + JWT, "Cookie": "session=" + SESSION + "; theme=dark",
                     "Content-Type": "application/json"},
         "body": json.dumps({"user": "tester", "password": PASSWORD}),
         "note": "Sign in as the first test account", "identity": "user A"},
        {"method": "GET", "url": "https://api.example.com/orders/1001",
         "headers": [["Cookie", "session=" + SESSION], ["X-Trace", "abc"]],
         "note": "Read the order again with the same session", "identity": "user A"},
    ]


def test_steps_replace_credentials_with_placeholders():
    result = ok(P_STEPS, example(P_STEPS))
    assert result["kind"] == "steps" and result["measured"]["rendered"] == 2
    assert "<BEARER_TOKEN_USER_A>" in result["text"] and "<SESSION_COOKIE_USER_B>" in result["text"]
    assert "second test account" in result["text"]
    for request in REQUESTS:
        for value in request["headers"].values():
            if value != "application/json":
                assert value.split(" ")[-1].split("=")[-1] not in json.dumps(result)
    assert {entry["placeholder"] for entry in result["placeholders"]} == {
        "<BEARER_TOKEN_USER_A>", "<SESSION_COOKIE_USER_B>"}


def test_steps_never_return_a_credential_that_went_in():
    result = ok(P_STEPS, {"requests": secret_requests(), "title": "Session token " + JWT})
    assert_no_secret(result)
    assert result["measured"]["rendered"] == 2 and "X-Trace: abc" in result["text"]
    assert '"user": "tester"' in result["text"] and '"password": "<PASSWORD_USER_A>"' in result["text"]
    assert len(result["placeholders"]) >= 4


def test_steps_mask_known_secrets_wherever_they_appear():
    marker = "blue" + "Harbour" + "77"
    requests = [{"method": "GET", "url": "https://api.example.com/x/" + marker,
                 "headers": {"X-Note": marker}, "note": "The value " + marker + " is shown"}]
    assert marker in json.dumps(ok(P_STEPS, {"requests": requests}))
    assert marker not in json.dumps(ok(P_STEPS, {"requests": requests, "known_secrets": [marker]}))


def test_steps_omit_an_out_of_scope_host_when_the_context_has_a_scope():
    requests = copy.deepcopy(REQUESTS)
    requests.insert(1, {"method": "GET", "url": "https://partner.example.net/api/orders/1001",
                        "headers": {"Cookie": "session=" + SESSION}, "note": "Third-party call"})
    scope = scope_for("api.example.com")
    result = ok(P_STEPS, {"requests": requests}, scope=scope)
    assert result["measured"]["scope_checked"] is True and result["measured"]["omitted"] == 1
    assert result["omitted"] == [{"step": 2, "host": "partner.example.net", "in_scope": False,
                                  "reason": result["omitted"][0]["reason"]}]
    assert "partner.example.net" not in result["text"]
    assert "request to an out-of-scope host omitted" in result["text"]
    assert result["measured"]["rendered"] == 2
    assert any(signal["kind"] == "poc_scaffold.out-of-scope-omitted" for signal in result["signals"])
    assert_no_secret(result)
    assert scope.include == ["api.example.com"] and scope.exclude == [] and scope.ports == [443]


def test_steps_without_a_scope_say_that_scope_was_not_checked():
    result = ok(P_STEPS, example(P_STEPS))
    assert result["measured"]["scope_checked"] is False and result["omitted"] == []
    assert "Scope was not checked" in result["text"]
    assert any(signal["kind"] == "poc_scaffold.scope-not-checked" for signal in result["signals"])


@pytest.mark.parametrize("scope", [{"include": ["*.example.com"]}, "api.example.com", ["api.example.com"], 1])
def test_steps_refuse_a_context_scope_that_is_not_a_scope(scope):
    message = fail(P_STEPS, example(P_STEPS), scope=scope, code="operation_failed")
    assert "nothing was rendered" in message
    fail(P_STEPS, example(P_STEPS), scope=Tripwire(), code="operation_failed")


def test_steps_cannot_take_a_scope_or_a_style_from_parameters():
    names = {param.name for param in BY_ID[P_STEPS].params}
    assert names == {"requests", "title", "placeholders", "known_secrets"}
    fail(P_STEPS, example(P_STEPS, style="curl"), code="unknown_parameter")
    result = ok(P_STEPS, example(P_STEPS))
    assert result["measured"]["style"] == "raw" and "curl " not in result["text"]


@pytest.mark.parametrize("requests", ["GET https://example.com/", {"url": "https://example.com/"}, [5],
                                      ["GET /"], [{"method": 5, "url": "https://example.com/"}],
                                      [{"url": None}]])
def test_steps_reject_malformed_requests(requests):
    fail(P_STEPS, {"requests": requests})


def test_steps_reject_too_many_requests_and_bad_placeholders():
    one = {"method": "GET", "url": "https://api.example.com/"}
    fail(P_STEPS, {"requests": [one] * 2001}, code="too_large")
    fail(P_STEPS, {"requests": [one], "placeholders": ["user A"]})
    result = ok(P_STEPS, {"requests": [one] * 250})
    assert result["truncated"] is True and result["measured"]["requests_used"] == 200


def test_steps_survive_hostile_notes_urls_and_bodies():
    requests = [
        {"method": "GET", "url": "https://api.example.com/a\x00b", "note": "x\u202e\x07" + "`" * 400},
        {"method": "GE T", "url": "not a url", "note": "<script>alert(1)</script>"},
        {"method": "POST", "url": "https://api.example.com/p", "headers": {"Content-Type": "text/plain"},
         "body": "```\n" * 2000 + "{" * 50000, "note": "[click](https://example.com)"},
    ]
    result = ok(P_STEPS, {"requests": requests, "title": "\x00" * 100})
    assert "\x00" not in result["text"] and "\u202e" not in result["text"]
    assert "<script>" not in result["text"] and "[click](https://example.com)" not in result["text"]
    assert result["measured"]["not_rendered"] >= 1
    assert len(result["text"]) <= 500_000


# --------------------------------------------------------------------------- poc_scaffold: the rest

def test_expected_writes_one_row_per_pair():
    result = ok(P_EXPECTED, {"expected": "403 for user B\n404 for a missing order",
                             "actual": ["200 with the order", "404"]})
    lines = result["text"].splitlines()
    assert lines[0] == "| Expected behaviour | Observed behaviour |" and len(lines) == 4
    assert "403 for user B" in lines[2] and "200 with the order" in lines[2]
    assert result["measured"] == {"rows_given": 2, "rows_shown": 2}


def test_expected_needs_one_side_and_masks_credentials_and_table_breaks():
    fail(P_EXPECTED, {}, code="missing_parameter")
    fail(P_EXPECTED, {"expected": [], "actual": ""}, code="missing_parameter")
    fail(P_EXPECTED, {"expected": [["nested"]]})
    result = ok(P_EXPECTED, {"expected": ["The token is refused | extra column"],
                             "actual": ["Authorization: Bearer " + JWT + " was accepted"]})
    assert_no_secret(result)
    assert "\\|" in result["text"] and "TODO" not in result["text"]


def test_foundry_skeleton_is_comments_and_todo_markers():
    result = ok(P_FOUNDRY, example(P_FOUNDRY))
    text = result["text"]
    assert "contract VaultPocTest is Test {" in text and "function test_withdraw_accounting() public {" in text
    assert 'import "src/Vault.sol";' in text and "// note: Commit under review: see the report" in text
    assert text.count("TODO") >= 4 and "createSelectFork" not in text
    assert result["measured"]["fork"] is False and result["kind"] == "foundry_skeleton"
    forked = ok(P_FOUNDRY, {"contract_name": "Vault", "fork": True, "actors": ["alice", "bob"]})
    assert "NOTHING MAY BE BROADCAST" in forked["text"] and "address internal alice;" in forked["text"]
    assert "broadcast" in " ".join(forked["notes"])


@pytest.mark.parametrize("changes", [
    {"contract_name": "Vault {} contract X"},
    {"contract_name": "contract"},
    {"contract_name": "Vault", "test_name": "x(); selfdestruct"},
    {"contract_name": "Vault", "solidity_version": "0.8.20; import 'x'"},
    {"contract_name": "Vault", "imports": ["../../etc/passwd"]},
    {"contract_name": "Vault", "imports": ["/abs/Path.sol"]},
    {"contract_name": "Vault", "actors": ["a b"]},
    {"contract_name": "Vault", "notes": ["x\u2028y"]},
    {"contract_name": "Vault", "notes": ["n"] * 21},
    {"contract_name": "Vault", "fork": "maybe"},
    {"contract_name": "Vault\n}"},
])
def test_foundry_rejects_anything_that_could_add_code(changes):
    fail(P_FOUNDRY, changes)
    fail(P_FOUNDRY, {"contract_name": "V" * 65}, code="too_large")


def test_foundry_note_with_a_credential_is_masked():
    result = ok(P_FOUNDRY, {"contract_name": "Vault", "notes": ["rpc token=" + OPAQUE + " used locally"]})
    assert_no_secret(result)


@pytest.mark.parametrize("kind", ["web", "api", "mobile", "smart-contract"])
def test_checklist_for_each_kind(kind):
    result = ok(P_CHECKLIST, {"kind": kind})
    assert "(%s)" % kind in result["text"] and result["text"].count("- [ ]") == result["measured"]["items"] == 7
    assert "nothing was checked" in result["notes"][0]


def test_checklist_rejects_an_unknown_kind():
    assert "must be one of" in fail(P_CHECKLIST, {"kind": "desktop"})


def test_assemble_joins_operation_results_and_keeps_their_placeholders():
    steps = ok(P_STEPS, {"requests": secret_requests()})
    sections = {
        "title": "Order of another account is returned",
        "summary": "The order endpoint returned an order of the first test account.",
        "steps": steps,
        "expected_vs_actual": ok(P_EXPECTED, example(P_EXPECTED)),
        "skeleton": ok(P_FOUNDRY, example(P_FOUNDRY)),
        "checklist": ok(P_CHECKLIST, {"kind": "api"})["text"],
    }
    result = ok(P_ASSEMBLE, {"sections": sections})
    text = result["text"]
    assert result["kind"] == "document" and result["measured"]["sections_missing"] == []
    assert text.startswith("# Order of another account is returned\n")
    assert "NOT SUBMITTED" in text and "```solidity" in text and "- [ ]" in text
    for entry in steps["placeholders"]:
        assert text.count(entry["placeholder"]) == steps["text"].count(entry["placeholder"])
    assert steps["text"].split("### Steps")[1].strip() in text
    assert {entry["placeholder"] for entry in result["placeholders"]} == {
        entry["placeholder"] for entry in steps["placeholders"]}
    assert_no_secret(result)


def test_assemble_masks_credentials_in_sections_given_as_text():
    steps = ("1. Sign in\n\n   ```http\n   GET /orders/1 HTTP/1.1\n   Host: api.example.com\n"
             "   Authorization: Bearer " + OPAQUE + "\n   Cookie: session=" + SESSION + "\n   ```\n\n"
             "2. Compare with <SESSION_COOKIE_USER_B> at /x?api_key=<API_KEY_1>&token=" + OPAQUE + "\n"
             "   Cookie: sid=<SESSION_COOKIE_USER_A>; csrftoken=" + SESSION + "\n")
    result = ok(P_ASSEMBLE, {"sections": {
        "title": "Token " + JWT, "summary": "Used password=" + PASSWORD + " and " + JWT,
        "steps": steps, "checklist": {"text": "- [ ] api_key=" + OPAQUE, "kind": "checklist"},
        "skeleton": "// secret: " + JWT}})
    assert_no_secret(result)
    text = result["text"]
    assert "GET /orders/1 HTTP/1.1" in text and "Host: api.example.com" in text
    for name in ("<SESSION_COOKIE_USER_B>", "<API_KEY_1>", "<SESSION_COOKIE_USER_A>"):
        assert text.count(name) == 1
    assert "api_key=<API_KEY_1>" in text and "Cookie: sid=<SESSION_COOKIE_USER_A>" in text


def test_assemble_marks_missing_sections_and_rejects_unknown_ones():
    result = ok(P_ASSEMBLE, {"sections": {"title": "Only a title"}})
    assert result["text"].count("TODO") >= 5
    assert result["measured"]["sections_present"] == ["title"]
    assert "unknown section" in fail(P_ASSEMBLE, {"sections": {"impact": "x"}})
    fail(P_ASSEMBLE, {"sections": ["title"]})
    fail(P_ASSEMBLE, {"sections": {"steps": 5}})


def test_assemble_bounds_a_huge_hostile_section():
    huge = ("<A> token=" + OPAQUE + "\n") * 30_000 + "```\n" * 1000 + "\x00\u202e" * 1000
    started = time.perf_counter()
    result = ok(P_ASSEMBLE, {"sections": {"steps": huge, "checklist": "<" * 400_000}})
    assert time.perf_counter() - started < 4
    assert result["truncated"] is True and len(result["text"]) <= 500_000
    assert any("cut before it was read" in note for note in result["notes"])
    assert_no_secret(result)
    assert "\x00" not in result["text"]


# --------------------------------------------------------------------------- worklog: add and amend

def test_add_starts_a_new_log_with_a_sealed_first_entry():
    result = ok(W_ADD, {"program": "Example program", "platform": "example-platform", "timezone": "UTC",
                        "kind": "recon", "title": "Read the policy page", "when": WHEN,
                        "tags": "policy\nscope", "duration_minutes": "15"})
    log = result["log"]
    assert log["format"] == "raven-worklog" and log["program"] == "Example program"
    assert result["entries"] == 1 and result["entry"]["seq"] == 1
    assert result["entry"]["when"] == WHEN and result["entry"]["tags"] == ["policy", "scope"]
    assert result["entry"]["prev_digest"] == "0" * 64
    assert result["head_digest"] == result["entry"]["digest"] and result["chain_ok"] is True
    assert result["day"]["date"] == "2026-01-20" and "Read the policy page" in result["day"]["markdown"]
    assert ok(W_VERIFY, {"log": log})["ok"] is True


def test_add_extends_a_log_without_changing_the_one_passed_in():
    before = copy.deepcopy(LOG)
    params = example(W_ADD)
    result = ok(W_ADD, params)
    assert params["log"] == before
    assert result["entries"] == len(before["entries"]) + 1 and result["entry"]["seq"] == 4
    assert result["entry"]["refs"] == ["#2"] and result["entry"]["duration_minutes"] == 25
    assert result["entry"]["prev_digest"] == before["entries"][-1]["digest"]
    assert result["log"]["entries"][:3] == before["entries"] and result["chain_ok"] is True
    summary = ok(W_SUMMARY, {"log": result["log"]})
    assert summary["open_hypotheses"] == [] and len(summary["open_todos"]) == 1


def test_add_needs_a_log_or_a_program_but_not_both():
    fail(W_ADD, {"kind": "note", "title": "x", "when": WHEN}, code="missing_parameter")
    fail(W_ADD, {"kind": "note", "title": "x", "when": WHEN, "platform": "p"}, code="missing_parameter")
    assert "only used to start a new log" in fail(W_ADD, entry(program="Other program"))
    assert "only used to start a new log" in fail(W_ADD, entry(timezone="UTC"))


def test_add_takes_the_time_from_when_then_the_context_and_never_invents_one():
    params = entry()
    del params["when"]
    assert "when is required" in fail(W_ADD, params)
    assert ok(W_ADD, params, now=NOW)["entry"]["when"] == "2026-01-02T03:04:05+00:00"
    assert ok(W_ADD, params, now=int(NOW) + 0.9)["entry"]["when"] == "2026-01-02T03:04:05+00:00"
    assert ok(W_ADD, entry(), now=NOW)["entry"]["when"] == WHEN
    assert ok(W_ADD, entry(when="2026-01-20T08:00:00Z"))["entry"]["when"] == "2026-01-20T08:00:00+00:00"
    for now in (float("nan"), True, "now", 1e40):
        assert "when is required" in fail(W_ADD, params, now=now)
    assert "when is required" in fail(W_AMEND, {"log": LOG, "seq": 1, "text": "x"})


@pytest.mark.parametrize("changes, expected", [
    ({"when": "2026-01-20T10:00:00"}, "offset"),
    ({"when": "tomorrow"}, "ISO 8601"),
    ({"when": "2026-02-30T10:00:00Z"}, "calendar date"),
    ({"kind": "exploit"}, "must be one of"),
    ({"refs": ["#99"]}, "does not name an earlier entry"),
    ({"duration_minutes": 100000}, "duration"),
    ({"duration_minutes": "soon"}, "must be an integer"),
    ({"tags": ["Not A Tag!"]}, "tag"),
    ({"tags": ["t%d" % index for index in range(21)]}, "tags"),
    ({"title": "   "}, "title"),
])
def test_add_rejects_bad_fields(changes, expected):
    assert expected in fail(W_ADD, entry(**changes))


def test_add_never_returns_a_credential_from_an_entry():
    body = ("Request used Authorization: Bearer " + JWT + "\nCookie: session=" + SESSION
            + "\npassword=" + PASSWORD + " and api_key=" + OPAQUE)
    result = ok(W_ADD, entry(title="Session " + JWT, body=body, target="https://user:" + PASSWORD
                             + "@api.example.com", refs=["token=" + OPAQUE]))
    assert_no_secret(result)
    assert result["entry"]["masked"] is True and result["chain_ok"] is True
    for op_id, extra in ((W_RENDER, {}), (W_RENDER, {"split": True}), (W_SUMMARY, {}), (W_HANDOFF, {}),
                         (W_VERIFY, {})):
        assert_no_secret(ok(op_id, dict(extra, log=result["log"])))
    signals = ok(W_SUMMARY, {"log": result["log"]})["signals"]
    assert any(signal["kind"] == "worklog.masked-entries" for signal in signals)


def test_add_cleans_hostile_text_and_refuses_oversized_fields():
    result = ok(W_ADD, entry(title="a\x00b\u202ec\r\nd " + "[x](https://example.com) " * 20,
                             body="line\x07one\r\n<script>alert(1)</script>\n" + "B" * 20_000))
    assert "\x00" not in json.dumps(result, ensure_ascii=False)
    assert "\u202e" not in result["entry"]["title"] and "\n" not in result["entry"]["title"]
    assert len(result["entry"]["title"]) <= 200 and len(result["entry"]["body"]) <= 8_000
    assert "<script>" not in result["day"]["markdown"]
    assert "[x](https://example.com)" not in result["day"]["markdown"]
    fail(W_ADD, entry(body="B" * 32_001), code="too_large")
    fail(W_ADD, entry(title="T" * 801), code="too_large")
    fail(W_ADD, entry(when="2" * 65), code="too_large")


def test_add_refuses_a_log_too_large_to_return(monkeypatch):
    monkeypatch.setattr(ops_hunt_report, "_STATE_BUDGET", 800)
    assert "too large to return" in fail(W_ADD, entry(), code="too_large")


def test_add_cuts_a_long_day_view_but_never_the_log(monkeypatch):
    monkeypatch.setattr(ops_hunt_report, "_VIEW_CHARS", 300)
    result = ok(W_ADD, example(W_ADD))
    assert result["day"]["truncated"] is True and "view cut" in result["day"]["markdown"]
    assert len(result["log"]["entries"]) == 4 and ok(W_VERIFY, {"log": result["log"]})["ok"] is True


@pytest.mark.parametrize("op_id", [W_ADD] + LOG_READERS)
@pytest.mark.parametrize("log", [[], 5, "", "nope", "{" * 3000, {"entries": []}, {"program": ""},
                                 {"program": "P", "format": "other"}, {"program": "P", "surprise": 1},
                                 {"program": "P", "entries": [{"seq": 1}]}])
def test_log_operations_reject_a_malformed_log(op_id, log):
    params = {"log": log}
    if op_id == W_ADD:
        params.update(kind="note", title="x", when=WHEN)
    if op_id == W_AMEND:
        params.update(seq=1, text="x", when=WHEN)
    fail(op_id, params)


def test_amend_appends_a_note_that_references_the_entry():
    result = ok(W_AMEND, example(W_AMEND))
    assert result["entry"]["kind"] == "note" and result["entry"]["refs"] == ["#1"]
    assert result["entry"]["title"] == "Correction to #1" and result["entry"]["tags"] == ["correction"]
    assert result["entry"]["target"] == "api.example.com"
    assert result["log"]["entries"][0] == LOG["entries"][0] and result["chain_ok"] is True
    assert ok(W_AMEND, {"log": LOG, "seq": 2, "text": "Typo"}, now=NOW)["entry"]["seq"] == 4


def test_amend_rejects_an_unknown_entry_and_an_empty_text():
    assert "no entry with sequence number 9" in fail(W_AMEND, example(W_AMEND, seq=9))
    assert "correction text is required" in fail(W_AMEND, example(W_AMEND, text="  \n "))
    fail(W_AMEND, example(W_AMEND, seq=0))
    fail(W_AMEND, example(W_AMEND, seq="first"))


# --------------------------------------------------------------------------- worklog: views

def two_day_log():
    first = ok(W_ADD, entry(kind="blocked", title="Waiting for a second test account",
                            when="2026-01-16T09:00:00+00:00", target="api.example.com"))
    return ok(W_ADD, {"log": first["log"], "kind": "decision", "title": "Stay on the order endpoints",
                      "when": "2026-01-16T10:00:00+00:00", "target": "api.example.com"})["log"]


def test_render_whole_log_one_day_and_one_page_per_day():
    log = two_day_log()
    whole = ok(W_RENDER, {"log": log})
    assert whole["text"].startswith("# Work log: Example program") and whole["entries_shown"] == 5
    assert whole["days"] == ["2026-01-15", "2026-01-16"] and whole["truncated"] is False
    day = ok(W_RENDER, {"log": log, "date": "2026-01-16"})
    assert day["entries_shown"] == 2 and "Stay on the order endpoints" in day["text"]
    assert "Listed the order endpoints" not in day["text"]
    pages = ok(W_RENDER, {"log": log, "split": True})
    assert [page["date"] for page in pages["pages"]] == ["2026-01-15", "2026-01-16"]
    assert pages["pages"][1]["markdown"] == day["text"] and pages["pages_omitted"] == 0
    assert "Saving the text is up to you" in " ".join(whole["notes"])


def test_render_rejects_a_bad_date_and_conflicting_options():
    assert "YYYY-MM-DD" in fail(W_RENDER, {"log": LOG, "date": "15/01/2026"})
    assert "real calendar date" in fail(W_RENDER, {"log": LOG, "date": "2026-02-30"})
    assert "not both" in fail(W_RENDER, {"log": LOG, "date": "2026-01-15", "split": True})
    assert ok(W_RENDER, {"log": LOG, "date": "2030-01-01"})["entries_shown"] == 0


def test_render_caps_the_text_and_counts_pages_left_out(monkeypatch):
    log = two_day_log()
    monkeypatch.setattr(ops_hunt_report, "_TEXT_BUDGET", 400)
    whole = ok(W_RENDER, {"log": log})
    assert whole["truncated"] is True and "output cut at the size limit" in whole["text"]
    assert len(whole["text"]) < 500
    pages = ok(W_RENDER, {"log": log, "split": True})
    assert pages["truncated"] is True and pages["days"] == 2
    assert pages["pages_omitted"] + len(pages["pages"]) == 2 and pages["pages_omitted"] >= 1


def test_summary_lists_open_items_stated_time_and_signals():
    result = ok(W_SUMMARY, {"log": two_day_log()})
    assert result["entries_total"] == 5 and result["stated_minutes_total"] == 40
    assert [row["title"] for row in result["open_todos"]] == ["Read the login flow of the mobile client"]
    assert len(result["open_hypotheses"]) == 1 and len(result["blocked"]) == 1
    assert result["last_decisions"][0]["title"] == "Stay on the order endpoints"
    kinds = {signal["kind"] for signal in result["signals"]}
    assert {"worklog.open-todos", "worklog.open-hypotheses", "worklog.blocked-open"} <= kinds
    assert result["gaps_estimated"] is False
    estimated = ok(W_SUMMARY, {"log": LOG, "infer_gaps": True})
    assert estimated["gaps_estimated"] is True and estimated["estimated_minutes_total"] > 0


def test_summary_window_and_its_errors():
    result = ok(W_SUMMARY, {"log": two_day_log(), "since": "2026-01-16T00:00:00Z"})
    assert result["entries_in_window"] == 2 and result["entries_total"] == 5
    assert "earlier than since" in fail(W_SUMMARY, {"log": LOG, "since": "2026-01-16T00:00:00Z",
                                                    "until": "2026-01-15T00:00:00Z"})
    assert "offset" in fail(W_SUMMARY, {"log": LOG, "since": "2026-01-16"})
    assert "true or false" in fail(W_SUMMARY, {"log": LOG, "infer_gaps": "maybe"})


def test_verify_accepts_an_untouched_log_and_names_the_first_changed_entry():
    assert ok(W_VERIFY, {"log": LOG}) == dict(ok(W_VERIFY, {"log": json.dumps(LOG)}))
    good = ok(W_VERIFY, {"log": LOG})
    assert good["ok"] is True and good["entries"] == 3 and good["first_broken"] is None
    assert good["head_digest"] == LOG["entries"][-1]["digest"] and good["limits"]
    edited = copy.deepcopy(LOG)
    edited["entries"][1]["title"] = "Something else entirely"
    bad = ok(W_VERIFY, {"log": edited})
    assert bad["ok"] is False and bad["first_broken"]["seq"] == 2 and bad["error_count"] >= 1
    shorter = copy.deepcopy(LOG)
    del shorter["entries"][1]
    assert ok(W_VERIFY, {"log": shorter})["ok"] is False
    appended = ok(W_ADD, entry(log=edited))
    assert appended["chain_ok"] is False


def test_handoff_says_where_the_work_stopped_and_what_is_next():
    result = ok(W_HANDOFF, {"log": two_day_log()})
    text = result["text"]
    assert text.startswith("## Handoff: Example program")
    assert "As of 2026-01-16T10:00:00+00:00 (#5), 5 entries." in text
    assert "Read the login flow of the mobile client" in text
    assert "Waiting for a second test account" in text
    assert ok(W_HANDOFF, {"log": LOG})["text"] == ok(W_HANDOFF, example(W_HANDOFF))["text"]


@pytest.mark.parametrize("limit", [0, -5, 201])
def test_handoff_rejects_a_limit_out_of_range(limit):
    assert "limit must be between 1 and 200" in fail(W_HANDOFF, {"log": LOG, "limit": limit})
