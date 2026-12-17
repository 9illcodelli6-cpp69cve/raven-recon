"""Tests for raven.toolkit.ops_extra_report (policy reader, assertions, request collections).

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
from raven.importers import scope_import
from raven.reportkit import program_policy
from raven.reqlab import assertions, collection
from raven.scope import Scope
from raven.toolkit import OpContext, ops_extra_report

OPS = ops_extra_report.operations()
OP_IDS = [op.id for op in OPS]
BY_ID = {op.id: op for op in OPS}
WRAPPED = {"program_policy": "reportkit", "assertions": "reqlab", "collection": "reqlab"}

P_PARSE = "reportkit.program_policy_parse"
P_SCOPE = "reportkit.program_policy_scope_proposal"
P_CHECK = "reportkit.program_policy_checklist"
P_DIFF = "reportkit.program_policy_diff"
A_EVAL = "reqlab.assertions_evaluate"
A_RETEST = "reqlab.assertions_retest"
A_PARSE = "reqlab.assertions_parse"
A_PRESET = "reqlab.assertions_preset"
C_SUMMARY = "reqlab.collection_summary"
C_EXPORT = "reqlab.collection_export"
C_PLAN = "reqlab.collection_plan"
C_DIFF = "reqlab.collection_diff"
POLICY_OPS = [P_PARSE, P_SCOPE, P_CHECK, P_DIFF]
ASSERTION_OPS = [A_EVAL, A_RETEST, A_PARSE, A_PRESET]
COLLECTION_OPS = [C_SUMMARY, C_EXPORT, C_PLAN, C_DIFF]

# Fake secrets, built from pieces.
TOKEN = "tok" + "A1b2C3d4" * 3
PASSWORD = "hunter" + "2" + "Pass" + "9" * 6
OPAQUE = "zq" + "7Kp0Lm3Xv9Rt" * 2
JWT = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NSJ9", "c2ln" + "bmF0dXJlMTIzNDU2"))
SECRETS = (TOKEN, PASSWORD, OPAQUE, JWT)
BEARER = "Bearer " + JWT
NOW = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc).timestamp()

POLICY = BY_ID[P_PARSE].example["text"]
SECRET_POLICY = (
    POLICY + "\n## Test accounts\n"
    "Log in as tester@example.com with password " + PASSWORD + " on staging.example.com.\n"
    "Use session_token=" + TOKEN + " for the API.\n"
    "Authorization: " + BEARER + "\n")
LOOSER_POLICY = POLICY.replace("5 requests", "50 requests").replace("- blog.example.com\n", "")

CHECKS = BY_ID[A_EVAL].example["assertions"]
DENIED = {"status": 403, "headers": {"Content-Type": "application/json"},
          "body": '{"error": "forbidden"}', "elapsed_ms": 120,
          "url": "https://api.example.com/invoices/4711"}
LEAKED = dict(DENIED, status=200, body='{"invoice": "invoice 4711", "total": 12}')
SECRET_BODY = json.dumps({"access_token": TOKEN, "user": "bob", "jwt": JWT, "password": PASSWORD})
SECRET_RESPONSE = {
    "status": 200,
    "headers": {"Set-Cookie": "sid=" + TOKEN, "Authorization": "Bearer " + TOKEN},
    "body": SECRET_BODY,
    "url": "https://user:" + PASSWORD + "@api.example.com/x?api_key=" + TOKEN,
}
SECRET_CHECKS = (
    'status == 201\njson $.access_token == "nope"\nbody contains "zzz"\n'
    'header set-cookie contains "nothing"\nheader authorization exists\njson $.jwt == "x"\n')

COLLECTION = BY_ID[C_SUMMARY].example["text"]
COLLECTION_NEW = BY_ID[C_DIFF].example["new"]


def collection_data():
    return json.loads(COLLECTION)


def secret_collection():
    data = collection_data()
    data["redacted"] = False
    data["contains_secrets"] = True
    body = data["collection"]
    body["environments"][0]["variables"][0] = {"name": "token", "secret": True, "value": OPAQUE}
    body["environments"][0]["variables"].append(
        {"name": "password", "secret": False, "value": PASSWORD})
    body["root"]["items"].append({
        "type": "request", "id": "req-secret", "name": "Secret",
        "notes": "the admin password " + PASSWORD + " was seen",
        "request": {
            "method": "POST",
            "url": "https://api.example.com/login?api_key=" + TOKEN + "&q=1",
            "headers": [{"name": "Authorization", "value": BEARER},
                        {"name": "Cookie", "value": "sid=" + TOKEN},
                        {"name": "X-Trace", "value": OPAQUE}],
            "body": json.dumps({"password": PASSWORD, "note": "token " + TOKEN, "user": "bob"}),
        },
    })
    return json.dumps(data)


SECRET_COLLECTION = secret_collection()


def many_secrets_collection(count, nested=0):
    data = collection_data()
    data["redacted"] = False
    data["contains_secrets"] = True
    variables = [{"name": "s%d" % index, "secret": True, "value": "val%05dXYZ" % index}
                 for index in range(count)]
    variables += [{"name": "n%d" % index, "secret": True, "value": "{{s0}}-nest%d" % index}
                  for index in range(nested)]
    data["collection"]["environments"][0]["variables"] = variables
    data["collection"]["root"]["items"] = [{
        "type": "request", "id": "r1", "name": "R1",
        "request": {"method": "GET", "url": "https://api.example.com/p/{{s1}}",
                    "headers": [{"name": "X-Trace", "value": "{{s2}}"}],
                    "body": "plain {{s3}} text"}}]
    return json.dumps(data)


def big_collection(count):
    data = collection_data()
    items = data["collection"]["root"]["items"]
    for index in range(count):
        items.append({
            "type": "request", "id": "req-%d" % index, "name": "R %d" % index,
            "request": {"method": "POST", "url": "{{base}}/items/%d?x=%d" % (index, index),
                        "headers": [{"name": "X-Tag", "value": "v-{{user}}"}],
                        "body": '{"k": "{{user}}", "pad": "' + "p" * 300 + '"}'}})
    return json.dumps(data)


HOSTILE = {
    "nul": "\x00" * 5000,
    "control": "".join(chr(index) for index in range(1, 32)) * 300,
    "brackets": "[" * 100000,
    "braces": "{" * 100000,
    "angles": "<" * 50000 + ">" * 50000,
    "nested-json": "[" * 5000 + "]" * 5000,
    "nested-object": '{"a":' * 5000 + "1" + "}" * 5000,
    "padding": " " * 300000 + "x",
    "letters": "a" * 600001,
    "bidi": "\u202e\u2066" * 5000 + "example.com",
    "references": "{{a}}" * 60000,
    "marks": "[redacted]" * 60000,
    "spoken": "password a1b2c3 " * 50000,
}
TEXT_OPS = [(P_PARSE, "text"), (P_SCOPE, "text"), (P_CHECK, "text"), (P_DIFF, "new"),
            (A_EVAL, "assertions"), (A_EVAL, "body"), (A_RETEST, "assertions"),
            (A_PARSE, "assertions"), (C_SUMMARY, "text"), (C_EXPORT, "text"),
            (C_PLAN, "text"), (C_DIFF, "new")]
PAGED_OPS = [C_SUMMARY, C_PLAN]


@pytest.fixture(autouse=True)
def isolated_registry(monkeypatch):
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_extra_report",))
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


def fail(op_id, params=None, scope=None, code="invalid_input"):
    out = run(op_id, params, scope)
    assert out["ok"] is False, out
    assert out["error"]["code"] == code, out
    assert "result" not in out
    return out["error"]["message"]


def assert_no_secret(value):
    text = json.dumps(value, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text


def example(op_id, **changes):
    params = dict(BY_ID[op_id].example)
    params.update(changes)
    return params


def scope_for(*hosts):
    return Scope(include=list(hosts), exclude=[], ports=[443])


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
    assert len(OP_IDS) == len(set(OP_IDS)) == 12
    assert OP_IDS == POLICY_OPS + ASSERTION_OPS + COLLECTION_OPS
    assert [op.id for op in ops_extra_report.operations()] == OP_IDS


def test_every_wrapped_module_has_two_to_four_operations():
    for module, group in WRAPPED.items():
        mine = [op_id for op_id in OP_IDS if op_id.startswith("%s.%s_" % (group, module))]
        assert 2 <= len(mine) <= 4, (module, mine)
    assert sum(1 for op_id in OP_IDS
               if any(op_id.startswith("%s.%s_" % (group, module))
                      for module, group in WRAPPED.items())) == len(OP_IDS)


def test_module_exports_only_operations():
    assert ops_extra_report.__all__ == ["operations"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_id_format_group_and_prefix(op_id):
    assert re.fullmatch(r"[a-z]+\.[a-z0-9_]+", op_id)
    group, name = op_id.split(".", 1)
    assert group in toolkit.GROUPS
    module = next(module for module in WRAPPED if name.startswith(module + "_"))
    assert WRAPPED[module] == group


@pytest.mark.parametrize("op_id", OP_IDS)
def test_title_summary_tags_and_returns(op_id):
    op = BY_ID[op_id]
    assert op.title and len(op.title) <= 40
    assert op.summary.endswith(".") and "offline" in op.summary.lower()
    assert 2 <= len(op.tags) <= 5
    assert all(re.fullmatch(r"[a-z0-9]+", tag) for tag in op.tags)
    assert op.returns == "json"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_summaries_do_not_claim_verdicts(op_id):
    text = (BY_ID[op_id].title + " " + BY_ID[op_id].summary).lower()
    for word in ("vulnerable", "vulnerabilit", "exploit", "confirmed finding"):
        assert word not in text


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_are_valid_and_bounded(op_id):
    names = []
    for param in BY_ID[op_id].params:
        names.append(param.name)
        assert param.type in toolkit.PARAM_TYPES
        assert param.description and "\n" not in param.description
        if param.type in ("string", "text"):
            assert 0 < param.max_chars <= toolkit.MAX_INPUT_CHARS
        if param.type == "enum":
            assert param.choices
            assert param.required or param.default in param.choices
    assert len(names) == len(set(names))
    for banned in ("scope", "path", "file", "redact", "mask", "overrides", "seed", "now"):
        assert banned not in names


@pytest.mark.parametrize("op_id", OP_IDS)
def test_describe_is_json_serialisable(op_id):
    described = toolkit.describe(BY_ID[op_id])
    assert json.loads(json.dumps(described))["id"] == op_id
    assert described["example"] and described["group"] == op_id.split(".", 1)[0]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_runs_ok_and_is_not_trivial(op_id):
    result = ok(op_id, dict(BY_ID[op_id].example))
    assert isinstance(result, dict) and len(json.dumps(result)) > 300
    assert result["note"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_examples_use_only_example_hosts(op_id):
    text = json.dumps(dict(BY_ID[op_id].example))
    hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", text))
    hosts |= set(re.findall(r"\b([a-z0-9.-]+\.(?:com|org|net|io))\b", text))
    for host in hosts:
        assert host == "example.com" or host.endswith(".example.com"), host


@pytest.mark.parametrize("op_id", OP_IDS)
def test_examples_hold_no_credential(op_id):
    text = json.dumps(dict(BY_ID[op_id].example))
    assert "Bearer {{token}}" in text or "Bearer" not in text
    assert ok(op_id, example(op_id))["masked_values"] == 0


@pytest.mark.parametrize("op_id", OP_IDS)
def test_results_are_deterministic(op_id):
    first = run(op_id, example(op_id))
    second = run(op_id, example(op_id))
    first.pop("elapsed_ms", None)
    second.pop("elapsed_ms", None)
    assert first == second


@pytest.mark.parametrize("op_id", OP_IDS)
def test_every_result_reports_cuts_and_masked_values(op_id):
    result = ok(op_id, example(op_id))
    assert result["output_cuts"] == {"items": 0, "strings": 0}
    assert isinstance(result["masked_values"], int)
    assert list(result)[-3:] == ["masked_values", "output_cuts", "note"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_missing_required_parameter_is_an_error_envelope(op_id):
    out = run(op_id, {})
    assert out["ok"] is False and out["error"]["code"] == "missing_parameter"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_and_scope_parameters_are_rejected(op_id):
    # A scope can never be supplied, widened or edited through request parameters.
    for extra in ({"scope": {"include": ["*"]}}, {"path": "/etc/passwd"}, {"redact": False},
                  {"include": ["*.example.com"]}, {"apply": True}):
        fail(op_id, example(op_id, **extra), code="unknown_parameter")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_wrong_parameter_type_is_an_error_envelope(op_id):
    params = BY_ID[op_id].params
    target = next((param for param in params if param.required), params[0])
    for value in (None, ["x"], {"a": 1}, True):
        out = run(op_id, example(op_id, **{target.name: value}))
        assert out["ok"] is False
        assert out["error"]["code"] in ("invalid_input", "missing_parameter"), out


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_given_as_a_non_object_are_rejected(op_id):
    for params in ("text", ["a"], 7):
        out = run(op_id, params)
        assert out["ok"] is False and "result" not in out


def test_all_examples_run_fast():
    started = time.perf_counter()
    for op in OPS:
        ok(op.id, dict(op.example))
    assert time.perf_counter() - started < 2.0


def test_no_network_file_process_or_environment_access(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("an operation must stay offline and pure")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    monkeypatch.setattr(builtins, "open", forbidden)
    context = OpContext(scope=scope_for("api.example.com"), now=NOW)
    results = [toolkit.run_operation(op.id, dict(op.example), context=context) for op in OPS]
    results.append(toolkit.run_operation(C_PLAN, {"text": SECRET_COLLECTION,
                                                 "environment": "account-a"}, context=context))
    results.append(toolkit.run_operation(C_EXPORT, {"text": SECRET_COLLECTION}))
    results.append(toolkit.run_operation(P_SCOPE, {"text": SECRET_POLICY}))
    results.append(toolkit.run_operation(A_EVAL, dict(SECRET_RESPONSE, assertions=SECRET_CHECKS)))
    monkeypatch.undo()
    assert all(out["ok"] is True for out in results), [o for o in results if not o["ok"]]


def test_inputs_are_not_mutated():
    responses = [copy.deepcopy(SECRET_RESPONSE), copy.deepcopy(LEAKED)]
    baseline = copy.deepcopy(DENIED)
    headers = copy.deepcopy(SECRET_RESPONSE["headers"])
    markers = ["invoice 4711"]
    ok(A_RETEST, {"assertions": CHECKS, "responses": responses, "baseline": baseline})
    ok(A_EVAL, {"assertions": CHECKS, "status": 200, "headers": headers, "baseline": baseline})
    ok(A_PRESET, {"name": "access-denied", "markers": markers})
    assert responses == [SECRET_RESPONSE, LEAKED] and baseline == DENIED
    assert headers == SECRET_RESPONSE["headers"] and markers == ["invoice 4711"]


@pytest.mark.parametrize("op_id", [op_id for op_id in OP_IDS if op_id != C_PLAN])
def test_only_the_plan_reads_the_workspace_scope(op_id):
    tripwire = Tripwire()
    with_scope = ok(op_id, example(op_id), scope=tripwire)
    assert tripwire.touched == []
    assert with_scope == ok(op_id, example(op_id))


@pytest.mark.parametrize("op_id,name", TEXT_OPS)
@pytest.mark.parametrize("label", sorted(HOSTILE))
def test_hostile_text_never_raises_and_stays_bounded(op_id, name, label):
    started = time.perf_counter()
    out = run(op_id, example(op_id, **{name: HOSTILE[label]}))
    assert time.perf_counter() - started < 3.0
    assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS
    if not out["ok"]:
        assert out["error"]["code"] in ("invalid_input", "too_large"), out
        assert len(out["error"]["message"]) < 1000


@pytest.mark.parametrize("op_id", PAGED_OPS)
def test_limit_and_offset_ranges_are_enforced(op_id):
    for changes in ({"limit": 0}, {"limit": 501}, {"limit": -1}, {"offset": -1},
                    {"offset": 10 ** 9}, {"limit": "ten"}, {"limit": 1.5}):
        fail(op_id, example(op_id, **changes))


# --------------------------------------------------------------------------- program_policy

def test_policy_parse_returns_a_structured_summary():
    result = ok(P_PARSE, {"text": POLICY, "platform": "hackerone"})
    assert result["platform"] == "hackerone" and result["truncated"] is False
    assert result["assets"] == {"in_scope": 2, "out_of_scope": 1, "unclear": 0}
    assert result["max_requests_per_second"] == 5.0
    assert result["rate_limit_status"] == "stated"
    assert any("5.0 requests per second" in line for line in result["checklist"])
    assert result["questions"] and isinstance(result["conflicts"], list)
    assert result["applied"] is False
    assert "not permission" in result["note"]


def test_policy_parse_matches_the_wrapped_module():
    result = ok(P_PARSE, {"text": POLICY})
    direct = program_policy.parse_policy(POLICY).to_dict()
    assert result["questions"] == direct["questions"]
    assert result["checklist"] == direct["checklist"]
    assert result["scope"] == json.loads(json.dumps(direct["scope"]))
    assert set(direct) <= set(result)


def test_policy_parse_puts_the_actionable_parts_first():
    result = ok(P_PARSE, {"text": POLICY})
    assert list(result)[:6] == ["platform", "truncated", "warnings", "conflicts", "questions",
                                "checklist"]


@pytest.mark.parametrize("params,code,needle", [
    ({"text": "   "}, "invalid_input", "empty"),
    ({"text": ""}, "invalid_input", "empty"),
    ({"text": POLICY, "platform": "no such platform!!"}, "invalid_input", "platform"),
    ({"text": POLICY, "platform": "x" * 41}, "too_large", "platform"),
    ({"text": "a" * 2_000_001}, "too_large", "text"),
])
def test_policy_parse_rejects_bad_input(params, code, needle):
    assert needle in fail(P_PARSE, params, code=code)


@pytest.mark.parametrize("op_id", [P_PARSE, P_SCOPE, P_CHECK])
def test_policy_operations_mask_credentials_quoted_from_the_text(op_id):
    result = ok(op_id, {"text": SECRET_POLICY})
    assert_no_secret(result)


def test_policy_parse_counts_what_it_masked():
    result = ok(P_PARSE, {"text": SECRET_POLICY})
    assert result["masked_values"] >= 1
    assert "staging.example.com" in json.dumps(result)


def test_policy_parse_says_when_the_text_was_not_read_completely():
    result = ok(P_PARSE, {"text": "- a%d.example.com\n" * 100000})
    assert result["truncated"] is True
    assert len(json.dumps(result)) < 400000


def test_policy_scope_proposal_is_a_proposal_for_a_person():
    result = ok(P_SCOPE, {"text": POLICY})
    assert result["status"] == "proposal"
    assert result["applied"] is False and result["needs_confirmation"] is True
    proposal = result["proposal"]
    assert proposal["include"] == ["*.example.com", "api.example.com"]
    assert proposal["exclude"] == ["blog.example.com"]
    assert proposal["needs_review"] is True
    assert "proposal for a person to confirm" in result["note"]
    assert "Nothing was applied" in result["note"]
    assert result["policy"]["assets"]["in_scope"] == 2


def test_policy_scope_proposal_says_so_in_its_summary():
    summary = BY_ID[P_SCOPE].summary.lower()
    assert "proposal" in summary and "confirm" in summary and "never applied" in summary


def test_policy_scope_proposal_never_builds_or_applies_a_scope(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("a proposal must never be turned into a scope")

    monkeypatch.setattr(scope_import.ScopeProposal, "to_scope", forbidden)
    result = ok(P_SCOPE, {"text": POLICY})
    assert result["applied"] is False
    assert "scope" not in result and "scope" not in result["proposal"]


def test_policy_scope_proposal_does_not_touch_the_workspace_scope():
    scope = scope_for("other.example.com")
    before = copy.deepcopy(vars(scope))
    tripwire = Tripwire()
    assert ok(P_SCOPE, {"text": POLICY}, scope=scope) == ok(P_SCOPE, {"text": POLICY},
                                                            scope=tripwire)
    assert vars(scope) == before and tripwire.touched == []


def test_policy_scope_proposal_never_widens_what_the_module_read():
    text = POLICY.replace("- api.example.com\n", "- api.example.com\n- *\n- *.com\n")
    result = ok(P_SCOPE, {"text": text})
    direct = program_policy.parse_policy(text).to_scope_proposal()
    assert result["proposal"]["include"] == list(direct.include)
    assert result["proposal"]["exclude"] == list(direct.exclude)
    assert "*" not in result["proposal"]["include"]
    assert "*.com" not in result["proposal"]["include"]
    assert "blog.example.com" not in result["proposal"]["include"]


def test_policy_scope_proposal_shows_no_include_rule_without_every_exclusion(monkeypatch):
    monkeypatch.setattr(ops_extra_report, "_SCOPE_ITEMS", 1)
    proposal = ok(P_SCOPE, {"text": POLICY})["proposal"]
    assert proposal["include"] == [] and proposal["can_build_scope"] is False
    assert proposal["exclude"] == ["blog.example.com"]
    assert "no include rule is returned" in proposal["warnings"][0]


def test_policy_scope_proposal_without_assets_cannot_build_a_scope():
    result = ok(P_SCOPE, {"text": "Be nice. Report issues by email."})
    assert result["proposal"]["include"] == []
    assert result["proposal"]["can_build_scope"] is False
    assert result["applied"] is False


def test_policy_checklist_lists_what_to_check_first():
    result = ok(P_CHECK, {"text": POLICY})
    assert len(result["checklist"]) >= 4 and result["questions"]
    assert result["rate_limit_status"] == "stated"
    assert result["max_requests_per_second"] == 5.0
    assert result["automation_allowed"] == "unclear"
    assert result["unclear_means"] == program_policy.ASK_PROGRAM
    assert result["applied"] is False


def test_policy_checklist_reports_contradictions():
    text = POLICY + "\n## More scope\n- blog.example.com is in scope\n"
    result = ok(P_CHECK, {"text": text})
    direct = program_policy.parse_policy(text)
    assert len(result["conflicts"]) == len(direct.conflicts())
    assert result["questions"] == direct.questions()


def test_policy_checklist_needs_text():
    assert "text" in fail(P_CHECK, {"platform": "hackerone"}, code="missing_parameter")


def test_policy_diff_lists_stricter_changes():
    result = ok(P_DIFF, example(P_DIFF))
    assert result["rate_limit"] == {"old": 5.0, "new": 2.0, "changed": True}
    assert result["scope"]["added_out_of_scope"] == ["status.example.com"]
    assert result["stricter"] and result["loosens"] is False
    assert result["unchanged"] is False and result["applied"] is False


def test_policy_diff_flags_a_looser_reading_for_confirmation():
    result = ok(P_DIFF, {"old": POLICY, "new": LOOSER_POLICY})
    assert result["loosens"] is True and result["looser"]
    assert "confirmed on the live policy page" in result["note"]
    assert result["applied"] is False


def test_policy_diff_of_the_same_text_is_unchanged():
    result = ok(P_DIFF, {"old": POLICY, "new": POLICY})
    assert result["unchanged"] is True and result["stricter"] == [] and result["looser"] == []


def test_policy_diff_masks_credentials():
    assert_no_secret(ok(P_DIFF, {"old": POLICY, "new": SECRET_POLICY}))
    assert_no_secret(ok(P_DIFF, {"old": SECRET_POLICY, "new": POLICY}))


@pytest.mark.parametrize("params,code", [
    ({"old": POLICY}, "missing_parameter"),
    ({"new": POLICY}, "missing_parameter"),
    ({"old": " ", "new": POLICY}, "invalid_input"),
    ({"old": POLICY, "new": "\n\n"}, "invalid_input"),
    ({"old": POLICY, "new": "b" * 2_000_001}, "too_large"),
])
def test_policy_diff_rejects_bad_input(params, code):
    fail(P_DIFF, params, code=code)


# --------------------------------------------------------------------------- assertions

def test_assertions_evaluate_reports_every_check():
    result = ok(A_EVAL, dict(DENIED, assertions=CHECKS))
    assert result["passed"] is True
    assert result["counts"] == {"total": 5, "pass": 5, "fail": 0, "error": 0}
    assert [item["outcome"] for item in result["outcomes"]] == ["pass"] * 5
    assert result["status"] == 403 and result["sent"] is False
    assert "nothing was sent" in result["note"]


def test_assertions_evaluate_reports_failures_as_measurements():
    result = ok(A_EVAL, dict(LEAKED, assertions=CHECKS))
    assert result["passed"] is False and result["worst_severity"] == "high"
    failed = [item for item in result["outcomes"] if item["outcome"] == "fail"]
    assert {item["index"] for item in failed} == {0, 2, 3}
    assert any(item["severity"] == "high" for item in failed)
    assert "not a verdict" in result["note"]


def test_assertions_evaluate_matches_the_wrapped_module():
    result = ok(A_EVAL, dict(LEAKED, assertions=CHECKS))
    direct = assertions.evaluate(assertions.parse_assertions(CHECKS), LEAKED).to_dict()
    assert result["counts"] == direct["counts"]
    assert [item["outcome"] for item in result["outcomes"]] == [
        item["outcome"] for item in direct["outcomes"]]


@pytest.mark.parametrize("headers", [
    {"Content-Type": "application/json", "X-Frame-Options": "DENY"},
    [["Content-Type", "application/json"], ["X-Frame-Options", "DENY"]],
    "Content-Type: application/json\nX-Frame-Options: DENY",
])
def test_assertions_evaluate_accepts_headers_in_three_forms(headers):
    checks = "header content-type contains json\nheader x-frame-options == DENY\n"
    result = ok(A_EVAL, {"assertions": checks, "status": 200, "headers": headers})
    assert result["passed"] is True


def test_assertions_evaluate_compares_with_a_baseline():
    checks = "body same_as\njson $ same_shape\n"
    params = {"assertions": checks, "status": 200, "body": '{"a": 1}'}
    without = ok(A_EVAL, params)
    assert without["counts"]["error"] == 2 and without["passed"] is False
    result = ok(A_EVAL, dict(params, baseline={"status": 200, "body": '{"a": 2}'}))
    assert [item["outcome"] for item in result["outcomes"]] == ["fail", "pass"]


def test_assertions_evaluate_works_without_any_response_data():
    result = ok(A_EVAL, {"assertions": "status == 200\nbody contains x\n"})
    assert result["passed"] is False and result["counts"]["total"] == 2


def test_assertions_evaluate_reports_the_position_of_a_syntax_error():
    message = fail(A_EVAL, {"assertions": "status == 200\nstatus === 200\n", "status": 200})
    assert "line 2" in message and "column" in message


@pytest.mark.parametrize("params,code,needle", [
    ({"assertions": "# only a comment\n"}, "invalid_input", "no check"),
    ({"assertions": "   "}, "invalid_input", "empty"),
    ({"assertions": "status == 200", "status": 99}, "invalid_input", "status"),
    ({"assertions": "status == 200", "status": 1000}, "invalid_input", "status"),
    ({"assertions": "status == 200", "status": "ok"}, "invalid_input", "status"),
    ({"assertions": "status == 200", "elapsed_ms": -1}, "invalid_input", "elapsed_ms"),
    ({"assertions": "status == 200", "baseline": [1]}, "invalid_input", "baseline"),
    ({"assertions": "status == 200", "baseline": {"statu": 1}}, "invalid_input", "unknown key"),
    ({"assertions": "status == 200", "baseline": {"body": 5}}, "invalid_input", "body"),
    ({"assertions": "status == 200", "baseline": {"headers": 5}}, "invalid_input", "headers"),
    ({"assertions": "status == 200", "url": "u" * 8193}, "too_large", "url"),
    ({"assertions": "status == 200", "body": "b" * 1_000_001}, "too_large", "body"),
    ({"assertions": "a" * 100_001}, "too_large", "assertions"),
    ({"assertions": "status == 200\n" * 201}, "too_large", "200 checks"),
    ({"assertions": 'body matches "(a+)+$"'}, "invalid_input", "pattern refused"),
])
def test_assertions_evaluate_rejects_bad_input(params, code, needle):
    assert needle in fail(A_EVAL, params, code=code)


def test_assertions_evaluate_refuses_work_that_would_take_too_long():
    started = time.perf_counter()
    message = fail(A_EVAL, {"assertions": "body no_error_text\n" * 5, "status": 500,
                            "body": "Traceback (most recent call last):\n" * 28000},
                   code="too_large")
    assert time.perf_counter() - started < 1.0
    assert "too often" in message


def test_assertions_evaluate_allows_many_cheap_checks_on_a_large_body():
    checks = "".join('body contains "zz%d"\n' % index for index in range(150))
    result = ok(A_EVAL, {"assertions": checks, "status": 200, "body": "a" * 1_000_000})
    assert result["counts"] == {"total": 150, "pass": 0, "fail": 150, "error": 0}
    assert len(json.dumps(result)) < 400000


def test_assertions_evaluate_masks_response_values():
    result = ok(A_EVAL, dict(SECRET_RESPONSE, assertions=SECRET_CHECKS))
    assert_no_secret(result)
    assert result["counts"]["fail"] >= 4
    assert "api.example.com" in result["url"]


def test_assertions_evaluate_masks_a_credential_written_into_a_check():
    checks = 'header authorization == "Bearer ' + TOKEN + '"\nbody contains "' + JWT + '"\n'
    assert_no_secret(ok(A_EVAL, {"assertions": checks, "status": 200, "body": "x"}))


def test_assertions_errors_do_not_echo_a_credential():
    for text in ("status === " + TOKEN, "header authorization " + TOKEN + " x",
                 TOKEN + " == 1", 'body matches "(' + TOKEN + '+)+$"'):
        for op_id in (A_EVAL, A_PARSE):
            out = run(op_id, {"assertions": text})
            assert out["ok"] is False
            assert_no_secret(out)


def test_assertions_retest_summarises_several_captures():
    result = ok(A_RETEST, {"assertions": CHECKS, "responses": [DENIED, LEAKED, DENIED]})
    summary = result["summary"]
    assert summary["reports"] == 3 and summary["passed"] == 2 and summary["not_passed"] == 1
    assert summary["all_passed"] is False and summary["worst_severity"] == "high"
    assert summary["inconsistent"] == [0, 2, 3]
    assert [row["passed"] for row in summary["per_report"]] == [True, False, True]
    assert [len(report["not_passed"]) for report in result["reports"]] == [0, 3, 0]
    assert result["sent"] is False


def test_assertions_retest_matches_the_wrapped_module():
    result = ok(A_RETEST, {"assertions": CHECKS, "responses": [DENIED, LEAKED]})
    items = assertions.parse_assertions(CHECKS)
    direct = assertions.summarize(assertions.evaluate_many(items, [DENIED, LEAKED]))
    assert result["summary"]["counts"] == direct["counts"]
    assert result["summary"]["inconsistent"] == direct["inconsistent"]


def test_assertions_retest_accepts_json_text_and_a_baseline():
    responses = json.dumps([{"status": 200, "body": '{"a": 1}'}, {"status": 200, "body": "[]"}])
    result = ok(A_RETEST, {"assertions": "json $ same_shape\n", "responses": responses,
                           "baseline": {"body": '{"a": 5}'}})
    assert [row["passed"] for row in result["summary"]["per_report"]] == [True, False]


@pytest.mark.parametrize("params,code,needle", [
    ({"assertions": "status == 200", "responses": []}, "invalid_input", "JSON array"),
    ({"assertions": "status == 200", "responses": {"status": 200}}, "invalid_input", "array"),
    ({"assertions": "status == 200", "responses": [1]}, "invalid_input", "responses[0]"),
    ({"assertions": "status == 200", "responses": [{"status": 200}, {"code": 1}]},
     "invalid_input", "responses[1]"),
    ({"assertions": "status == 200", "responses": [{"status": 200}] * 51}, "too_large", "50"),
    ({"assertions": "status == 200", "responses": "not json"}, "invalid_input", ""),
    ({"assertions": "# nothing", "responses": [{"status": 200}]}, "invalid_input", "no check"),
    ({"assertions": "status == 200"}, "missing_parameter", "responses"),
    ({"assertions": "status == 200", "responses": [{"status": 200, "body": "b" * 1_000_001}]},
     "too_large", "body"),
])
def test_assertions_retest_rejects_bad_input(params, code, needle):
    assert needle in fail(A_RETEST, params, code=code)


def test_assertions_retest_masks_response_values():
    result = ok(A_RETEST, {"assertions": SECRET_CHECKS,
                           "responses": [SECRET_RESPONSE, {"status": 500, "body": SECRET_BODY}]})
    assert_no_secret(result)
    assert result["summary"]["all_passed"] is False


def test_assertions_retest_bounds_the_work_over_all_responses():
    responses = [{"status": 500, "body": "Traceback (most recent call last):\n" * 2800}] * 50
    started = time.perf_counter()
    fail(A_RETEST, {"assertions": "body no_error_text\n", "responses": responses},
         code="too_large")
    assert time.perf_counter() - started < 1.5


def test_assertions_retest_large_run_stays_under_the_output_budget():
    checks = "".join("json $..x%d exists\n" % index for index in range(200))
    responses = [{"status": 200, "body": '{"a": [1, 2, 3]}'}] * 50
    out = run(A_RETEST, {"assertions": checks, "responses": responses})
    assert out["ok"] is True and "truncated" not in out
    assert len(json.dumps(out, ensure_ascii=False)) < 1_400_000
    assert out["result"]["output_cuts"]["items"] > 0
    assert out["result"]["summary"]["reports"] == 50


def test_assertions_parse_returns_canonical_text_and_structure():
    result = ok(A_PARSE, {"assertions": CHECKS})
    assert result["count"] == 5 and len(result["assertions"]) == 5 and result["omitted"] == 0
    assert result["text"].splitlines()[0] == "status in [401, 403, 404]"
    first = result["assertions"][0]
    assert first["target"] == "status" and first["operator"] == "in"
    assert first["expected"] == [401, 403, 404]
    assert result["assertions"][2]["severity"] == "high"
    assert result["needs_baseline"] is False and result["evaluated"] is False


def test_assertions_parse_text_round_trips():
    first = ok(A_PARSE, {"assertions": CHECKS})["text"]
    assert ok(A_PARSE, {"assertions": first})["text"] == first
    assert first == assertions.format_assertions(assertions.parse_assertions(CHECKS))


def test_assertions_parse_of_comments_only_is_empty():
    result = ok(A_PARSE, {"assertions": "# nothing here\n\n"})
    assert result["count"] == 0 and result["text"] == "" and result["assertions"] == []


def test_assertions_parse_marks_checks_that_need_a_baseline():
    assert ok(A_PARSE, {"assertions": "json $ same_shape\n"})["needs_baseline"] is True


@pytest.mark.parametrize("text,needle", [
    ("status === 200", "line 1"),
    ("status == 200\nnonsense here now\n", "line 2"),
    ('body matches "(a|b)*c"', "pattern refused"),
    ("   ", "empty"),
])
def test_assertions_parse_rejects_bad_input(text, needle):
    assert needle in fail(A_PARSE, {"assertions": text})


def test_assertions_parse_returns_the_text_as_written_and_says_so():
    checks = 'header authorization == "Bearer ' + TOKEN + '"\n'
    result = ok(A_PARSE, {"assertions": checks})
    # The conversion returns what the operator wrote; the display entries are masked.
    assert TOKEN in result["text"]
    assert TOKEN not in json.dumps(result["assertions"])
    assert "as written" in result["note"] and "as written" in BY_ID[A_PARSE].summary
    assert "as written" in BY_ID[A_PRESET].summary


def test_assertions_parse_lists_at_most_a_bounded_number_of_entries():
    result = ok(A_PARSE, {"assertions": "status == 200\n" * 700})
    assert result["count"] == 700 and len(result["assertions"]) == 500
    assert result["omitted"] == 200 and result["text"].count("\n") == 699


def test_assertions_preset_builds_checks_that_evaluate():
    built = ok(A_PRESET, example(A_PRESET))
    assert built["preset"] == "access-denied" and built["count"] == 2
    assert "status in [401, 403]" in built["text"] and "invoice 4711" in built["text"]
    assert built["evaluated"] is False
    assert ok(A_EVAL, dict(DENIED, assertions=built["text"]))["passed"] is True
    assert ok(A_EVAL, dict(LEAKED, assertions=built["text"]))["passed"] is False


@pytest.mark.parametrize("params,count,baseline", [
    ({"name": "access-denied", "markers": ["a", "b"]}, 3, False),
    ({"name": "no-server-error"}, 1, False),
    ({"name": "no-stack-trace"}, 1, False),
    ({"name": "no-stack-trace", "categories": ["stack-trace", "database-error"]}, 1, False),
    ({"name": "security-headers-present", "header_names": ["Content-Security-Policy"]}, 1, False),
    ({"name": "not-cached"}, 4, False),
    ({"name": "not-cached", "header_names": ["x-cache"]}, 3, False),
    ({"name": "json-shape-unchanged"}, 1, True),
    ({"name": "json-shape-unchanged", "selector": "$.data"}, 1, True),
])
def test_assertions_preset_builds_every_preset(params, count, baseline):
    result = ok(A_PRESET, params)
    assert result["count"] == count == len(result["assertions"])
    assert result["needs_baseline"] is baseline
    assert ok(A_PARSE, {"assertions": result["text"]})["count"] == count


def test_assertions_preset_names_follow_the_wrapped_module():
    name = next(param for param in BY_ID[A_PRESET].params if param.name == "name")
    assert list(name.choices) == sorted(assertions.PRESETS)
    assert set(ops_extra_report._PRESET_PARAMS) == set(assertions.PRESETS)


def test_assertions_preset_applies_severity_and_case():
    result = ok(A_PRESET, {"name": "access-denied", "markers": ["Invoice 4711"],
                           "ignore_case": True, "severity": "low"})
    assert all(item["severity"] == "low" for item in result["assertions"])
    assert result["assertions"][1]["ignore_case"] is True
    default = ok(A_PRESET, {"name": "access-denied", "markers": ["x"], "severity": "default"})
    assert all(item["severity"] == "high" for item in default["assertions"])


@pytest.mark.parametrize("params,code,needle", [
    ({"name": "access-denied"}, "missing_parameter", "markers"),
    ({"name": "security-headers-present"}, "missing_parameter", "header_names"),
    ({"name": "nope"}, "invalid_input", "name"),
    ({"name": "access-denied", "markers": []}, "invalid_input", "markers"),
    ({"name": "access-denied", "markers": ["m"] * 51}, "invalid_input", "markers"),
    ({"name": "access-denied", "markers": ["m" * 501]}, "invalid_input", "markers"),
    ({"name": "access-denied", "markers": ["x"], "statuses": ["abc"]}, "invalid_input", "status"),
    ({"name": "access-denied", "markers": ["x"], "statuses": ["99"]}, "invalid_input", "status"),
    ({"name": "access-denied", "markers": ["x"], "header_names": ["a"]}, "invalid_input",
     "not used"),
    ({"name": "no-server-error", "ignore_case": True}, "invalid_input", "not used"),
    ({"name": "no-server-error", "markers": ["x"]}, "invalid_input", "not used"),
    ({"name": "not-cached", "selector": "$"}, "invalid_input", "not used"),
    ({"name": "no-stack-trace", "categories": ["nonsense"]}, "invalid_input", "categories"),
    ({"name": "json-shape-unchanged", "selector": "$["}, "invalid_input", "selector"),
    ({"name": "no-server-error", "severity": "urgent"}, "invalid_input", "severity"),
])
def test_assertions_preset_rejects_bad_input(params, code, needle):
    assert needle in fail(A_PRESET, params, code=code)


# --------------------------------------------------------------------------- collection

def test_collection_summary_lists_folders_requests_and_environments():
    result = ok(C_SUMMARY, {"text": COLLECTION})
    assert result["name"] == "Shop API" and result["id"] == "col-example-shop"
    assert result["counts"] == {"requests": 3, "folders": 1, "environments": 2}
    assert [entry["kind"] for entry in result["entries"]] == ["folder", "request", "request",
                                                              "request"]
    assert result["entries"][1]["url"] == "{{base}}/orders/{{order_id}}"
    assert result["coverage"]["total"] == 3 and result["coverage"]["done"] == 1
    assert result["page"] == {"offset": 0, "limit": 50, "returned": 4, "total": 4, "omitted": 0}
    assert result["sent"] is False


def test_collection_summary_names_variables_but_never_returns_a_value():
    result = ok(C_SUMMARY, {"text": SECRET_COLLECTION})
    first = result["environments"][0]
    assert first["names"] == ["order_id", "password", "token", "user"]
    assert first["secret"] == ["password", "token"] and first["unset_secrets"] == []
    assert result["environments"][1]["unset_secrets"] == ["token"]
    text = json.dumps(result)
    assert "alice" not in text and '"1001"' not in text
    assert_no_secret(result)


def test_collection_summary_masks_urls_by_name_and_by_known_value():
    data = json.loads(SECRET_COLLECTION)
    data["collection"]["root"]["items"].append({
        "type": "request", "id": "req-pasted", "name": "Pasted",
        "request": {"method": "GET", "url": "https://api.example.com/t/" + OPAQUE + "/x",
                    "headers": []}})
    result = ok(C_SUMMARY, {"text": json.dumps(data)})
    urls = {entry["id"]: entry["url"] for entry in result["entries"] if entry["kind"] == "request"}
    assert urls["req-pasted"] == "https://api.example.com/t/[redacted]/x"
    assert urls["req-secret"] == "https://api.example.com/login?api_key=[redacted]&q=1"
    assert_no_secret(result)


def test_collection_summary_of_a_folder_with_paging():
    result = ok(C_SUMMARY, {"text": COLLECTION, "folder": "Orders", "limit": 1, "offset": 1})
    assert result["folder"] == "Orders"
    assert result["counts"]["requests"] == 2 and result["counts"]["folders"] == 0
    assert result["page"] == {"offset": 1, "limit": 1, "returned": 1, "total": 2, "omitted": 1}
    assert [entry["id"] for entry in result["entries"]] == ["req-order-note"]


@pytest.mark.parametrize("params,needle", [
    ({"text": "not json"}, "not valid JSON"),
    ({"text": "{}"}, "schema"),
    ({"text": "[1, 2]"}, ""),
    ({"text": json.dumps({"schema": "other", "version": "1.0", "collection": {}})}, "schema"),
    ({"text": COLLECTION, "folder": "Nope"}, "Nope"),
    ({"text": COLLECTION, "folder": "../../etc"}, ".."),
    ({"text": "  "}, "empty"),
])
def test_collection_summary_rejects_bad_input(params, needle):
    assert needle in fail(C_SUMMARY, params)


def test_collection_folder_is_a_label_inside_the_document_never_a_path(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("a folder is never a file-system path")

    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(os, "stat", forbidden)
    monkeypatch.setattr(os, "listdir", forbidden)
    outs = [toolkit.run_operation(op_id, {"text": COLLECTION, "folder": folder})
            for op_id in (C_SUMMARY, C_PLAN) for folder in ("/etc", "C:\\Windows", "Orders")]
    monkeypatch.undo()
    assert [out["ok"] for out in outs] == [False, False, True] * 2


def test_collection_large_document_is_paged_and_bounded():
    text = big_collection(1500)
    result = ok(C_SUMMARY, {"text": text, "limit": 500})
    assert result["counts"]["requests"] == 1503
    assert result["page"]["returned"] == 500 and result["page"]["omitted"] == 1004
    assert len(json.dumps(result)) < 400000


def test_collection_export_raven_document_is_masked_and_loads_back():
    result = ok(C_EXPORT, {"text": SECRET_COLLECTION, "format": "raven"})
    assert result["format"] == "raven" and result["masked"] is True
    assert result["loads_back"] is True and result["sent"] is False
    assert result["chars"] == len(result["text"]) and result["requests"] == 4
    document = json.loads(result["text"])
    assert document["redacted"] is True and document["contains_secrets"] is False
    assert_no_secret(result)
    assert collection.from_json(result["text"]).name == "Shop API"


def test_collection_export_defaults_to_the_raven_format():
    assert ok(C_EXPORT, {"text": COLLECTION})["format"] == "raven"


def test_collection_export_postman_is_masked():
    result = ok(C_EXPORT, {"text": SECRET_COLLECTION, "format": "postman"})
    exported = json.loads(result["text"])
    assert "v2.1.0" in exported["info"]["schema"] and exported["info"]["name"] == "Shop API"
    assert result["loads_back"] is None and result["masked"] is True
    assert_no_secret(result)
    assert "api_key=[redacted]&q=1" in result["text"]


@pytest.mark.parametrize("export_format", ["raven", "postman"])
def test_collection_export_keeps_references_and_plain_values(export_format):
    result = ok(C_EXPORT, {"text": COLLECTION, "format": export_format})
    assert "{{base}}/orders/{{order_id}}" in result["text"]
    assert "{{user}}" in result["text"] and "status.example.com/health" in result["text"]
    assert result["masked_values"] == 0


def test_collection_export_hides_a_credential_named_variable_declared_public():
    result = ok(C_EXPORT, {"text": SECRET_COLLECTION})
    variables = json.loads(result["text"])["collection"]["environments"][0]["variables"]
    by_name = {entry["name"]: entry for entry in variables}
    assert by_name["password"] == {"name": "password", "redacted": True, "secret": True}
    assert by_name["token"] == {"name": "token", "redacted": True, "secret": True}
    assert by_name["user"]["value"] == "alice"
    assert result["secret_by_name"] == ["password"]


@pytest.mark.parametrize("op_id", COLLECTION_OPS)
def test_collection_results_name_variables_masked_because_of_their_name(op_id):
    plain = {"old": COLLECTION, "new": COLLECTION_NEW} if op_id == C_DIFF else {"text": COLLECTION}
    assert ok(op_id, plain)["secret_by_name"] == []
    secret = ({"old": COLLECTION, "new": SECRET_COLLECTION} if op_id == C_DIFF
              else {"text": SECRET_COLLECTION})
    result = ok(op_id, secret)
    assert result["secret_by_name"] == ["password"] and "secret_by_name" in result["note"]


def test_collection_export_has_no_way_to_turn_masking_off(monkeypatch):
    calls = []
    real_json, real_postman = collection.to_json, collection.to_postman

    def spy_json(*args, **kwargs):
        calls.append(kwargs.get("redact"))
        return real_json(*args, **kwargs)

    def spy_postman(*args, **kwargs):
        calls.append(kwargs.get("redact"))
        return real_postman(*args, **kwargs)

    monkeypatch.setattr(collection, "to_json", spy_json)
    monkeypatch.setattr(collection, "to_postman", spy_postman)
    for export_format in ("raven", "postman"):
        ok(C_EXPORT, {"text": SECRET_COLLECTION, "format": export_format})
    assert calls and all(value is True for value in calls)
    for extra in ({"redact": False}, {"mask": False}, {"masked": False}, {"secrets": True},
                  {"include_secrets": True}, {"raw": True}):
        fail(C_EXPORT, example(C_EXPORT, **extra), code="unknown_parameter")
    assert "always" in BY_ID[C_EXPORT].summary and "masked" in BY_ID[C_EXPORT].summary


@pytest.mark.parametrize("op_id", COLLECTION_OPS)
def test_collection_result_is_withheld_when_masking_would_be_partial(op_id):
    text = many_secrets_collection(300)
    params = {"old": text, "new": COLLECTION} if op_id == C_DIFF else {"text": text}
    out = run(op_id, params)
    assert out["ok"] is False and out["error"]["code"] == "too_large"
    assert "withheld" in out["error"]["message"]
    assert "val00001XYZ" not in json.dumps(out)


def test_collection_export_with_many_maskable_secrets_still_works():
    result = ok(C_EXPORT, {"text": many_secrets_collection(200)})
    assert "val00001XYZ" not in result["text"] and result["loads_back"] is True


def test_collection_export_refuses_instead_of_cutting(monkeypatch):
    monkeypatch.setattr(ops_extra_report, "_EXPORT_CAP", 500)
    assert "larger than" in fail(C_EXPORT, {"text": COLLECTION}, code="too_large")


def test_collection_export_of_a_large_document_is_complete():
    text = big_collection(1500)
    out = run(C_EXPORT, {"text": text})
    assert out["ok"] is True and "truncated" not in out
    assert out["result"]["output_cuts"] == {"items": 0, "strings": 0}
    assert len(collection.from_json(out["result"]["text"]).requests()) == 1503


@pytest.mark.parametrize("params,code", [
    ({"text": COLLECTION, "format": "har"}, "invalid_input"),
    ({"text": "{}"}, "invalid_input"),
    ({"format": "raven"}, "missing_parameter"),
    ({"text": "x" * 2_000_001}, "too_large"),
])
def test_collection_export_rejects_bad_input(params, code):
    fail(C_EXPORT, params, code=code)


def test_collection_plan_is_a_description_that_says_nothing_was_sent():
    result = ok(C_PLAN, example(C_PLAN))
    assert result["dry_run"] is True and result["sent"] is False
    assert result["folder"] == "Orders" and result["environment"] == "account-a"
    assert result["counts"]["total"] == 2 and len(result["steps"]) == 2
    assert all(step["sent"] is False for step in result["steps"])
    assert result["steps"][0]["url"] == "https://api.example.com/orders/1001"
    assert result["steps"][0]["missing"] == ["token"]
    assert result["steps"][1]["body"] == '{"author": "alice", "text": "hello"}'
    assert "nothing was sent" in result["note"]
    assert "sent false" in BY_ID[C_PLAN].summary


def test_collection_plan_without_a_scope_says_it_was_not_checked():
    result = ok(C_PLAN, {"text": COLLECTION, "environment": "account-b"})
    assert result["scope_checked"] is False
    assert {step["verdict"] for step in result["steps"]} == {collection.VERDICT_UNCHECKED}
    assert result["steps"][0]["url"] == "https://api.example.com/orders/2002"


def test_collection_plan_labels_scope_from_the_context_only():
    scope = scope_for("api.example.com")
    before = copy.deepcopy(vars(scope))
    result = ok(C_PLAN, {"text": COLLECTION, "environment": "account-a"}, scope=scope)
    assert result["scope_checked"] is True
    assert [step["verdict"] for step in result["steps"]] == [
        collection.VERDICT_IN_SCOPE, collection.VERDICT_IN_SCOPE, "blocked: out of scope"]
    assert [step["blocked"] for step in result["steps"]] == [False, False, True]
    assert result["counts"]["blocked"] == 1
    assert vars(scope) == before
    other = ok(C_PLAN, {"text": COLLECTION, "environment": "account-a"},
               scope=scope_for("status.example.com"))
    assert [step["blocked"] for step in other["steps"]] == [True, True, False]


def test_collection_plan_fails_closed_on_a_broken_scope():
    result = ok(C_PLAN, {"text": COLLECTION, "environment": "account-a"}, scope=Tripwire())
    assert result["scope_checked"] is True
    assert all(step["blocked"] is True for step in result["steps"])


def test_collection_plan_takes_scope_and_time_from_the_context(monkeypatch):
    calls = []
    real = collection.Collection.plan_run

    def spy(self, *args, **kwargs):
        calls.append((args, dict(kwargs)))
        return real(self, *args, **kwargs)

    monkeypatch.setattr(collection.Collection, "plan_run", spy)
    scope = scope_for("api.example.com")
    ok(C_PLAN, example(C_PLAN), scope=scope, now=NOW)
    ok(C_PLAN, example(C_PLAN))
    assert calls[0][0] == ("Orders", "account-a")
    assert set(calls[0][1]) == {"scope", "now"}
    assert calls[0][1]["scope"] is scope and calls[0][1]["now"] == NOW
    assert calls[1][1] == {"scope": None}
    for extra in ({"overrides": {"base": "https://other.example.com"}}, {"seed": 1},
                  {"now": "2026-01-01"}, {"scope": ["*"]}):
        fail(C_PLAN, example(C_PLAN, **extra), code="unknown_parameter")


def test_collection_plan_uses_the_context_clock_for_dynamic_values():
    text = COLLECTION.replace("/notes", "/notes?t={{$timestamp}}")
    params = {"text": text, "folder": "Orders", "environment": "account-a"}
    timed = ok(C_PLAN, params, now=NOW)["steps"][1]
    assert timed["url"] == "https://api.example.com/orders/1001/notes?t=%d" % int(NOW)
    assert timed == ok(C_PLAN, params, now=NOW)["steps"][1]
    untimed = ok(C_PLAN, params)["steps"][1]
    assert untimed["url"].endswith("?t={{$timestamp}}") and untimed["dynamic"] == ["$timestamp"]


def test_collection_plan_pages_steps_and_cuts_bodies():
    result = ok(C_PLAN, {"text": COLLECTION, "environment": "account-a", "limit": 1,
                         "offset": 1, "max_body_chars": 10})
    assert result["page"] == {"offset": 1, "limit": 1, "returned": 1, "total": 3, "omitted": 2}
    step = result["steps"][0]
    assert step["id"] == "req-order-note" and step["body"] == '{"author":'
    assert step["body_truncated"] is True and step["body_chars"] == 36
    assert result["output_cuts"]["strings"] == 1
    assert result["counts"]["total"] == 3


@pytest.mark.parametrize("params,needle", [
    ({"text": COLLECTION, "environment": "nope"}, "nope"),
    ({"text": COLLECTION, "folder": "Missing"}, "Missing"),
    ({"text": COLLECTION, "max_body_chars": -1}, "max_body_chars"),
    ({"text": COLLECTION, "max_body_chars": 100_001}, "max_body_chars"),
    ({"text": "{}"}, "schema"),
])
def test_collection_plan_rejects_bad_input(params, needle):
    assert needle in fail(C_PLAN, params)


def test_collection_plan_masks_rendered_secrets():
    result = ok(C_PLAN, {"text": SECRET_COLLECTION, "environment": "account-a"},
                scope=scope_for("api.example.com"))
    assert_no_secret(result)
    step = result["steps"][-1]
    assert step["headers"]["Authorization"] == "[redacted]"
    assert step["headers"]["Cookie"] == "[redacted]"
    assert step["headers"]["X-Trace"] == "[redacted]"
    assert step["url"] == "https://api.example.com/login?api_key=[redacted]&q=1"
    assert '"user": "bob"' in step["body"]
    assert result["masked_values"] >= 1


def test_collection_plan_masks_a_secret_of_another_environment():
    # The value is stored as a secret of account-a and pasted into a request; the plan is
    # rendered for account-b, whose own values are the only ones the wrapped plan masks.
    data = json.loads(SECRET_COLLECTION)
    data["collection"]["root"]["items"].append({
        "type": "request", "id": "req-pasted", "name": "Pasted",
        "request": {"method": "POST", "url": "https://api.example.com/t/" + OPAQUE,
                    "headers": [{"name": "X-Note", "value": "seen " + OPAQUE}],
                    "body": "value " + OPAQUE + " end"}})
    result = ok(C_PLAN, {"text": json.dumps(data), "environment": "account-b"})
    assert_no_secret(result)
    step = result["steps"][-1]
    assert step["url"] == "https://api.example.com/t/[redacted]"
    assert step["body"] == "value [redacted] end"


def test_collection_plan_is_withheld_when_rendered_secrets_cannot_all_be_masked():
    text = many_secrets_collection(10, nested=70)
    message = fail(C_PLAN, {"text": text, "environment": "account-a"}, code="too_large")
    assert "withheld" in message
    assert ok(C_PLAN, {"text": text, "environment": "account-b"})["sent"] is False


def test_collection_plan_of_a_large_document_stays_bounded():
    text = big_collection(1500)
    out = run(C_PLAN, {"text": text, "environment": "account-a", "limit": 500,
                       "max_body_chars": 100000}, scope=scope_for("api.example.com"))
    assert out["ok"] is True and "truncated" not in out
    assert out["result"]["page"]["returned"] == 500
    assert out["result"]["counts"]["total"] == 1503
    assert len(json.dumps(out, ensure_ascii=False)) < 1_400_000


def test_collection_diff_lists_added_removed_and_changed_requests():
    result = ok(C_DIFF, {"old": COLLECTION, "new": COLLECTION_NEW})
    assert result["same"] is False
    assert result["counts"] == {"added": 1, "removed": 1, "changed": 2}
    assert result["added"][0]["id"] == "req-profile"
    assert result["removed"][0]["id"] == "req-health"
    changes = {entry["id"]: entry["changes"] for entry in result["changed"]}
    assert changes["req-order-read"] == [{"field": "status", "old": "tested", "new": "finding"}]
    assert changes["req-order-note"] == [{"field": "method", "old": "POST", "new": "PUT"}]
    assert result["omitted"] == {"added": 0, "removed": 0, "changed": 0}
    assert result["sent"] is False


def test_collection_diff_of_the_same_document_is_same():
    result = ok(C_DIFF, {"old": COLLECTION, "new": COLLECTION})
    assert result["same"] is True and result["unchanged"] == 3
    assert result["counts"] == {"added": 0, "removed": 0, "changed": 0}


def test_collection_diff_caps_each_list_and_counts_the_rest():
    result = ok(C_DIFF, {"old": COLLECTION, "new": big_collection(30), "limit": 5})
    assert result["counts"]["added"] == 30 and len(result["added"]) == 5
    assert result["omitted"]["added"] == 25


def test_collection_diff_masks_changed_values():
    changed = json.loads(SECRET_COLLECTION)
    request = changed["collection"]["root"]["items"][-1]
    request["notes"] = "now the password " + PASSWORD + " and " + OPAQUE + " were seen"
    request["request"]["url"] = "https://api.example.com/login?api_key=" + TOKEN + "&q=2"
    request["request"]["headers"][0]["value"] = "Bearer " + TOKEN
    result = ok(C_DIFF, {"old": SECRET_COLLECTION, "new": json.dumps(changed)})
    assert result["counts"]["changed"] == 1 and result["changed"][0]["changes"]
    assert_no_secret(result)
    assert_no_secret(ok(C_DIFF, {"old": COLLECTION, "new": SECRET_COLLECTION}))


@pytest.mark.parametrize("params,code", [
    ({"old": COLLECTION}, "missing_parameter"),
    ({"new": COLLECTION}, "missing_parameter"),
    ({"old": COLLECTION, "new": "{}"}, "invalid_input"),
    ({"old": "nope", "new": COLLECTION}, "invalid_input"),
    ({"old": COLLECTION, "new": COLLECTION, "limit": 0}, "invalid_input"),
    ({"old": COLLECTION, "new": COLLECTION, "limit": 501}, "invalid_input"),
])
def test_collection_diff_rejects_bad_input(params, code):
    fail(C_DIFF, params, code=code)


def test_collection_errors_do_not_echo_a_credential():
    data = json.loads(SECRET_COLLECTION)
    data["collection"]["root"]["items"][-1]["request"]["method"] = "Bearer " + TOKEN
    broken = json.dumps(data)
    for op_id, params in ((C_SUMMARY, {"text": broken}), (C_EXPORT, {"text": broken}),
                          (C_PLAN, {"text": SECRET_COLLECTION, "environment": TOKEN}),
                          (C_SUMMARY, {"text": SECRET_COLLECTION, "folder": OPAQUE}),
                          (C_DIFF, {"old": broken, "new": COLLECTION})):
        out = run(op_id, params)
        assert out["ok"] is False
        assert_no_secret(out)


# --------------------------------------------------------------------------- masking helpers

def test_masking_keeps_references_and_earlier_marks():
    cuts = ops_extra_report._Cuts(references=True)
    text = "api_key={{key}}&done=[redacted]&enc=%5Bredacted%5D&session_token=" + TOKEN
    masked = cuts.mask(text, url=True)
    assert masked.startswith("api_key={{key}}&done=[redacted]&enc=%5Bredacted%5D&")
    assert TOKEN not in masked and cuts.masked == 1
    plain = ops_extra_report._Cuts()
    assert plain.mask("Authorization: [redacted]") == "Authorization: [redacted]"
    assert plain.masked == 0


def test_masking_hides_a_value_that_follows_a_credential_word():
    cuts = ops_extra_report._Cuts()
    masked = cuts.mask("log in with password " + PASSWORD + " and the token " + TOKEN + " today")
    assert PASSWORD not in masked and TOKEN not in masked and cuts.masked == 2
    assert masked.startswith("log in with password ") and masked.endswith(" today")
    assert cuts.mask("the password policy and token types are documented") == (
        "the password policy and token types are documented")


def test_known_values_are_masked_in_plain_encoded_and_json_forms():
    secret = "p@ss " + '"' + "Zq9" + "/x"
    known = ops_extra_report._Known([secret, "ab", None, "{{ref}}", OPAQUE])
    text = "a " + secret + " b p%40ss%20%22Zq9%2Fx c " + json.dumps(secret)[1:-1] + " " + OPAQUE
    masked, count = known.mask(text)
    assert count == 4 and "Zq9" not in masked and OPAQUE not in masked
    assert known.mask("ab {{ref}} plain") == ("ab {{ref}} plain", 0)
    long_secret = "L0ng" * 60
    assert ops_extra_report._Known([long_secret]).mask("x" + long_secret + "y") == (
        "x[redacted]y", 1)


def test_cut_strings_are_masked_across_the_cut():
    cuts = ops_extra_report._Cuts()
    text = "a" * 990 + " session_token=" + TOKEN + " tail"
    shown = cuts.text(text, 1000)
    assert TOKEN[:8] not in shown and cuts.strings == 1 and shown.endswith("chars]")


def test_error_messages_are_short_and_masked():
    message = ops_extra_report._safe_message(
        ValueError("bad value " + OPAQUE + " near Authorization: " + BEARER + " " + "x" * 900))
    assert OPAQUE not in message and JWT not in message and len(message) < 400


def test_output_budget_counts_structure_and_cuts_lists():
    cuts = ops_extra_report._Cuts(budget=2000)
    shown = ops_extra_report._shrink({"rows": [{"k": ""} for _ in range(5000)]}, cuts)
    assert len(json.dumps(shown)) <= 2100 and cuts.items > 0
    deep = value = []
    for _ in range(40):
        value.append([])
        value = value[0]
    flat = json.dumps(ops_extra_report._shrink(deep, ops_extra_report._Cuts()))
    assert "nested too deeply" in flat
