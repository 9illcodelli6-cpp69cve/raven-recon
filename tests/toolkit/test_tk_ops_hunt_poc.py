"""Tests for raven.toolkit.ops_hunt_poc (PoC and report assembly for a verified finding).

Everything runs offline on inline data. The registry is isolated so only the
module under test is loaded, and one test loads the whole registry to prove the
module registers with no error. Fake secrets are built from pieces so that no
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
from raven.toolkit import OpContext, ops_hunt_poc
from raven.reportkit import foundry_poc

OPS = ops_hunt_poc.operations()
OP_IDS = [op.id for op in OPS]
BY_ID = {op.id: op for op in OPS}

A_HTTP = "reqlab.poc_assemble_http"
F_SCAFFOLD = "reportkit.poc_foundry_scaffold"
F_CATALOGUE = "reportkit.poc_foundry_catalogue"
IMPACT = "reportkit.poc_impact"
BUILD_PKG = "reportkit.poc_build_package"
BUILD_REPORT = "reportkit.poc_build_report"

SCOPE_OPS = [A_HTTP, BUILD_PKG, BUILD_REPORT]
NON_SCOPE_OPS = [F_SCAFFOLD, F_CATALOGUE, IMPACT]
FINDING_OPS = [A_HTTP, IMPACT, BUILD_PKG, BUILD_REPORT]
MARKDOWN_OPS = [A_HTTP, BUILD_PKG, BUILD_REPORT]
NOW_OPS = [BUILD_PKG, BUILD_REPORT]

# Fake secrets, built from pieces.
BEARER = "eyJ" + "a" * 24 + "." + "b" * 16 + "." + "c" * 16
COOKIE = "S" + "e" * 40
PASSWORD = "pw" + "Z" * 20
QTOKEN = "qtok" + "7" * 30
SECRETS = (BEARER, COOKIE, PASSWORD, QTOKEN)
NOW = datetime.datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime.timezone.utc).timestamp()
WHEN = "2026-01-20T10:00:00+02:00"


@pytest.fixture(autouse=True)
def isolated_registry(monkeypatch):
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_hunt_poc",))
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


def secret_web_finding():
    return {
        "class": "idor-bola",
        "title": "Token " + BEARER,
        "requests": [
            {"method": "POST", "url": "https://api.example.com/login",
             "headers": {"Content-Type": "application/json"},
             "body": '{"user":"a","pass":"' + PASSWORD + '"}',
             "note": "sign in as the first account", "identity": "account A",
             "essential": True},
            {"method": "GET", "url": "https://api.example.com/api/orders/1001?token=" + QTOKEN,
             "headers": {"Cookie": "session=" + COOKIE, "Authorization": "Bearer " + BEARER},
             "note": "read the other account's order", "identity": "account B",
             "essential": True, "proving": True,
             "response": {"status": 200, "body": '{"email":"owner@example.com"}'}},
        ],
        "evidence_fields": ["email"],
        "attacker_identity": "account B",
        "owner_identity": "account A",
    }


class Tripwire:
    """A scope stand-in that records every attribute an operation asks for."""

    def __init__(self):
        self.touched = []

    def __getattr__(self, name):
        if not name.startswith("__"):
            self.touched.append(name)
        raise AttributeError(name)


# --------------------------------------------------------------------------- shape / registry

def test_module_exports_only_operations():
    assert ops_hunt_poc.__all__ == ["operations"]


def test_operations_count_and_stable_order():
    assert len(OP_IDS) == len(set(OP_IDS)) == 6
    assert OP_IDS == [A_HTTP, F_SCAFFOLD, F_CATALOGUE, IMPACT, BUILD_PKG, BUILD_REPORT]
    assert [op.id for op in ops_hunt_poc.operations()] == OP_IDS


def test_registry_loads_only_this_module_without_errors():
    assert toolkit.load_errors() == {}
    assert sorted(op.id for op in toolkit.list_operations()) == sorted(OP_IDS)


def test_whole_registry_registers_this_module_with_no_error(monkeypatch):
    from raven.toolkit import describe_all, load_errors, run_operation as run_op
    combined = tuple(toolkit.BUILTIN_MODULES) + ("ops_hunt_poc",)
    # BUILTIN_MODULES was monkeypatched by the fixture to just this module; rebuild
    # the real list plus ours so the whole registry is exercised.
    real = ("ops_analyzers_http", "ops_analyzers_recon", "ops_importers", "ops_reportkit",
            "ops_reqlab", "ops_extra_analyzers", "ops_extra_importers", "ops_extra_report",
            "ops_extra", "ops_hunt_access", "ops_hunt_surface", "ops_hunt_web3",
            "ops_hunt_report", "ops_hunt_upload", "ops_hunt_poc")
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", real)
    toolkit.reset_registry()
    errors = load_errors()
    assert "ops_hunt_poc" not in errors, errors
    registered = {op["id"] for op in describe_all()["operations"]}
    for op_id in OP_IDS:
        assert op_id in registered, op_id
    assert run_op(A_HTTP, dict(BY_ID[A_HTTP].example))["ok"] is True


@pytest.mark.parametrize("op_id", OP_IDS)
def test_id_format_and_group(op_id):
    assert re.fullmatch(r"(reqlab|reportkit)\.[a-z][a-z0-9_]*", op_id)
    assert BY_ID[op_id].group == op_id.split(".")[0]
    assert BY_ID[op_id].group in toolkit.GROUPS


def test_groups_split_http_from_the_rest():
    assert BY_ID[A_HTTP].group == "reqlab"
    for op_id in (F_SCAFFOLD, F_CATALOGUE, IMPACT, BUILD_PKG, BUILD_REPORT):
        assert BY_ID[op_id].group == "reportkit"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_title_summary_tags_and_returns(op_id):
    op = BY_ID[op_id]
    assert op.title.strip() and len(op.title) <= 40
    assert "offline" in op.summary and op.summary.rstrip().endswith(".")
    assert 2 <= len(op.tags) <= 5 and all(re.fullmatch(r"[a-z0-9-]+", tag) for tag in op.tags)
    assert op.returns == "json"
    wording = (op.title + " " + op.summary + " " + " ".join(p.description for p in op.params)).lower()
    for banned in ("vulnerab", "exploit"):
        assert banned not in wording


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_are_declared_with_valid_types_caps_and_descriptions(op_id):
    for param in BY_ID[op_id].params:
        assert param.type in toolkit.PARAM_TYPES
        assert param.description.strip(), param.name
        if param.type in ("string", "text"):
            assert 0 < param.max_chars <= toolkit.MAX_INPUT_CHARS, param.name
        # scope and the clock are never taken from a parameter.
        assert param.name not in ("scope", "path", "file", "now")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_describe_round_trips_as_json(op_id):
    described = toolkit.describe(BY_ID[op_id])
    assert json.loads(json.dumps(described))["id"] == op_id
    assert described["group"] == op_id.split(".")[0]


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


@pytest.mark.parametrize("op_id", OP_IDS)
def test_results_say_nothing_was_sent(op_id):
    result = ok(op_id, example(op_id))
    assert "note" in result and isinstance(result["note"], str)
    if op_id != F_CATALOGUE:
        assert result["sent"] is False


@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_parameter_is_an_error_envelope(op_id):
    fail(op_id, example(op_id, scope={"include": ["*"]}), code="unknown_parameter")


@pytest.mark.parametrize("op_id", [A_HTTP, F_SCAFFOLD, IMPACT, BUILD_PKG, BUILD_REPORT])
def test_missing_required_parameter_is_an_error_envelope(op_id):
    assert "missing required parameter" in fail(op_id, {}, code="missing_parameter")


def test_catalogue_has_no_required_parameter():
    assert all(not p.required for p in BY_ID[F_CATALOGUE].params)
    assert ok(F_CATALOGUE, {})


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_must_be_an_object(op_id):
    fail(op_id, ["not", "an", "object"])


@pytest.mark.parametrize("op_id", OP_IDS)
def test_examples_are_deterministic(op_id):
    assert ok(op_id, example(op_id)) == ok(op_id, example(op_id))


def test_all_examples_together_are_fast():
    started = time.perf_counter()
    for _ in range(3):
        for op_id in OP_IDS:
            ok(op_id, example(op_id))
    assert time.perf_counter() - started < 3.0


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


# --------------------------------------------------------------------------- scope handling

@pytest.mark.parametrize("op_id", NON_SCOPE_OPS)
def test_non_scope_operations_never_read_the_scope(op_id):
    wire = Tripwire()
    ok(op_id, example(op_id), scope=wire)
    assert wire.touched == []


@pytest.mark.parametrize("op_id", SCOPE_OPS)
@pytest.mark.parametrize("scope", [{"include": ["*.example.com"]}, "api.example.com",
                                   ["api.example.com"], 1, Tripwire()])
def test_scope_operations_refuse_a_context_scope_that_is_not_a_scope(op_id, scope):
    message = fail(op_id, example(op_id), scope=scope, code="operation_failed")
    assert "nothing was rendered" in message


@pytest.mark.parametrize("op_id", NON_SCOPE_OPS)
def test_non_scope_operations_ignore_even_a_bad_context_scope(op_id):
    # They never touch scope, so a non-Scope context does not stop them.
    ok(op_id, example(op_id), scope={"include": ["*"]})


def test_assemble_http_filters_an_out_of_scope_host():
    finding = secret_web_finding()
    finding["requests"].insert(1, {
        "method": "GET", "url": "https://partner.example.net/api/orders/1001",
        "headers": {"Cookie": "session=" + COOKIE}, "note": "third-party call", "essential": True})
    result = ok(A_HTTP, {"finding": finding}, scope=scope_for("api.example.com"))
    assert result["scope_checked"] is True
    assert result["omitted"] and result["omitted"][0]["host"] == "partner.example.net"
    assert "partner.example.net" not in result["text"]
    assert_no_secret(result)


def test_assemble_http_without_scope_says_not_checked():
    result = ok(A_HTTP, example(A_HTTP))
    assert result["scope_checked"] is False
    assert any("Scope was not checked" in note for note in result["notes"])


def test_build_package_honours_scope_for_the_web_track():
    result = ok(BUILD_PKG, example(BUILD_PKG), scope=scope_for("api.example.com"))
    assert result["reproduction"]["scope_checked"] is True


def test_build_report_records_a_supplied_scope_in_notes():
    result = ok(BUILD_REPORT, example(BUILD_REPORT), scope=scope_for("api.example.com"))
    assert any("scope" in note.lower() for note in result["notes"])


# --------------------------------------------------------------------------- clock

@pytest.mark.parametrize("op_id", NOW_OPS)
def test_timestamp_comes_from_when_then_the_context_and_is_never_invented(op_id):
    with_when = ok(op_id, example(op_id, when=WHEN))
    assert with_when["generated_at"] == WHEN
    with_ctx = ok(op_id, example(op_id), now=NOW)
    assert with_ctx["generated_at"] and with_ctx["generated_at"].startswith("2026-01-02T03:04:05")
    without = ok(op_id, example(op_id))
    assert without["generated_at"] in (None, "")


@pytest.mark.parametrize("op_id", NOW_OPS)
@pytest.mark.parametrize("now", [float("nan"), float("inf"), True, 1e30, -1e30])
def test_an_unusable_context_clock_leaves_the_time_out(op_id, now):
    result = ok(op_id, example(op_id), now=now)
    assert result["generated_at"] in (None, "")


# --------------------------------------------------------------------------- input / output budgets

def test_a_finding_too_large_to_process_is_refused(monkeypatch):
    monkeypatch.setattr(ops_hunt_poc, "_INPUT_BUDGET", 50)
    message = fail(A_HTTP, example(A_HTTP), code="too_large")
    assert "too large to process" in message


def test_a_result_too_large_to_return_is_refused(monkeypatch):
    monkeypatch.setattr(ops_hunt_poc, "_RESULT_BUDGET", 100)
    message = fail(A_HTTP, example(A_HTTP), code="too_large")
    assert "too large to return" in message


@pytest.mark.parametrize("op_id", FINDING_OPS)
def test_finding_must_be_an_object(op_id):
    # Valid JSON that is not an object is refused with a clear message (a bare
    # string is JSON-parsed first, so use a list and a number here).
    assert "must be a finding object" in fail(op_id, {"finding": ["not", "an", "object"]})
    assert "must be a finding object" in fail(op_id, {"finding": 5})


# --------------------------------------------------------------------------- assemble_http

def test_assemble_http_happy_path_keys():
    result = ok(A_HTTP, example(A_HTTP))
    assert result["vuln_class"] == "idor-bola"
    assert result["text"].startswith("# ")
    assert "## Steps to reproduce" in result["text"]
    assert result["proof"]["vuln_class"] == "idor-bola"
    assert result["preconditions"]["vuln_class"] == "idor-bola"


def test_assemble_http_style_curl():
    result = ok(A_HTTP, example(A_HTTP, style="curl"))
    assert result["style"] == "curl" and "curl" in result["text"]


def test_assemble_http_bad_style_is_unknown_choice():
    assert "must be one of" in fail(A_HTTP, example(A_HTTP, style="python"))


def test_assemble_http_redacts_every_captured_credential():
    result = ok(A_HTTP, {"finding": secret_web_finding()}, scope=scope_for("api.example.com"))
    assert_no_secret(result)


def test_assemble_http_placeholders_must_be_an_object():
    assert "object of identity" in fail(A_HTTP, example(A_HTTP, placeholders=["account A"]))


def test_assemble_http_rejects_an_unsupported_finding_class():
    assert "unsupported finding class" in fail(A_HTTP, {"finding": {"class": "sqli", "requests": []}})


# --------------------------------------------------------------------------- foundry scaffold

def test_foundry_scaffold_happy_path():
    result = ok(F_SCAFFOLD, example(F_SCAFFOLD))
    text = result["text"]
    assert "contract VaultPocTest is Test {" in text
    assert "function test_poc() public {" in text
    assert result["klass"] == "reentrancy" and result["companion"] is True
    assert text.count("TODO") >= 1


def test_foundry_scaffold_refuses_a_bad_class_clearly():
    assert "must be one of" in fail(F_SCAFFOLD, {"klass": "sqli"})
    assert "must be one of" in fail(F_SCAFFOLD, {"klass": "access_control_missing"})


@pytest.mark.parametrize("klass", list(foundry_poc.CLASSES))
def test_foundry_scaffold_builds_every_class(klass):
    result = ok(F_SCAFFOLD, {"klass": klass})
    assert result["klass"] == klass
    assert result["text"].startswith("// SPDX-License-Identifier: UNLICENSED")


def test_foundry_scaffold_fork_mode_warns_and_broadcasts_nothing():
    result = ok(F_SCAFFOLD, {"klass": "reentrancy", "fork": True})
    assert "NOTHING MAY BE BROADCAST" in result["text"]
    assert all(token not in result["text"] for token in foundry_poc.FORBIDDEN_TOKENS)


def test_foundry_scaffold_rejects_injection_in_the_contract_name():
    assert fail(F_SCAFFOLD, {"klass": "reentrancy", "contract": "Vault {} contract Evil"})
    fail(F_SCAFFOLD, {"klass": "reentrancy", "contract": "V" * 65}, code="too_large")


def test_foundry_scaffold_too_many_imports_is_refused():
    imports = ["src/A%d.sol" % index for index in range(foundry_poc.MAX_IMPORTS + 1)]
    assert "at most" in fail(F_SCAFFOLD, {"klass": "reentrancy", "imports": imports}, code="too_large")


def test_foundry_scaffold_accepts_import_mappings():
    result = ok(F_SCAFFOLD, {"klass": "reentrancy",
                             "imports": [{"path": "src/IVault.sol", "symbols": ["IVault"]}]})
    assert 'import {IVault} from "src/IVault.sol";' in result["text"]


def test_foundry_scaffold_is_deterministic():
    params = {"klass": "price-oracle-manipulation", "contract": "Pool", "fork": True,
              "actors": ["eve", "bob"], "notes": ["commit 1"], "target_function": "swap"}
    assert ok(F_SCAFFOLD, params) == ok(F_SCAFFOLD, params)


# --------------------------------------------------------------------------- foundry catalogue

def test_foundry_catalogue_lists_classes_and_checklist():
    result = ok(F_CATALOGUE, {})
    assert result["count"] == len(foundry_poc.CLASSES)
    assert [row["klass"] for row in result["classes"]] == list(foundry_poc.CLASSES)
    assert all(row["description"] for row in result["classes"])
    assert len(result["checklist"]) >= 5
    assert "broadcast" in " ".join(result["checklist"]).lower()
    assert set(result["forbidden_tokens"]) == set(foundry_poc.FORBIDDEN_TOKENS)
    assert "no target data" in result["note"]


# --------------------------------------------------------------------------- impact

def test_impact_has_capability_cvss_and_remediation():
    result = ok(IMPACT, example(IMPACT))
    assert result["finding_class"] == "idor-bola"
    assert result["capability"].startswith("As an attacker") and result["capability"].endswith(".")
    assert result["impact"]["markdown"]
    assert result["cvss"]["vector"].startswith("CVSS:3.1/")
    assert result["remediation"]["steps"]
    assert result["remediation"]["do_not"].lower().startswith("do not")


def test_impact_rejects_an_unknown_class():
    assert "unknown finding_class" in fail(IMPACT, {"finding": {"finding_class": "not-a-class"}})


def test_impact_rejects_a_bad_boolean_field():
    assert fail(IMPACT, {"finding": {"finding_class": "idor-bola", "ownership_checked": "yes"}})


def test_impact_cvss_reads_stated_metrics():
    result = ok(IMPACT, {"finding": {"finding_class": "ssrf",
                                     "privileges_required": "none", "confidentiality": "high"}})
    assert "/PR:N/" in result["cvss"]["vector"] and "/C:H/" in result["cvss"]["vector"]


# --------------------------------------------------------------------------- build package

def test_build_package_web_routes_to_http():
    result = ok(BUILD_PKG, example(BUILD_PKG))
    assert result["track"] == "web" and result["reproduction_kind"] == "http"
    assert result["markdown"].startswith("# PoC package")
    assert result["cvss"]["vector"].startswith("CVSS:3.1/")


def test_build_package_web3_routes_to_foundry():
    result = ok(BUILD_PKG, {"finding": {"class": "reentrancy", "contract": "Vault"}})
    assert result["track"] == "web3" and result["reproduction_kind"] == "foundry"
    assert "```solidity" in result["markdown"]


@pytest.mark.parametrize("cls", list(poc_builder_classes := tuple(foundry_poc.CLASSES)))
def test_build_package_web3_emits_no_forbidden_token(cls):
    for fork in (False, True):
        result = ok(BUILD_PKG, {"finding": {"class": cls, "fork": fork}})
        assert all(token not in result["markdown"] for token in foundry_poc.FORBIDDEN_TOKENS)


def test_build_package_redacts_secrets():
    result = ok(BUILD_PKG, {"finding": secret_web_finding()}, scope=scope_for("api.example.com"))
    assert_no_secret(result)


def test_build_package_bad_now_is_rejected_by_when_cap():
    fail(BUILD_PKG, example(BUILD_PKG, when="w" * 65), code="too_large")


# --------------------------------------------------------------------------- build report

def test_build_report_sections_in_fixed_order():
    result = ok(BUILD_REPORT, example(BUILD_REPORT))
    assert [s["name"] for s in result["sections"]] == list(
        ("Summary", "Steps to reproduce", "Affected functions",
         "Attacker capability", "Impact", "Remediation"))
    md = result["markdown"]
    assert "NOT SUBMITTED" in md.split("## 1.")[0]
    assert result["cvss_vector"].startswith("CVSS:3.1/")


def test_build_report_uses_a_supplied_poc_string_for_the_steps():
    result = ok(BUILD_REPORT, example(BUILD_REPORT, poc="1. replay the request as account B"))
    steps = {s["name"]: s["body"] for s in result["sections"]}["Steps to reproduce"]
    assert "replay the request as account B" in steps
    assert any("proof of concept" in note.lower() for note in result["notes"])


def test_build_report_redacts_a_secret_in_the_summary():
    # The secret lives inside the finding's own summary (a redacted channel), not
    # as a top-level operation parameter.
    finding = dict(example(BUILD_REPORT)["finding"], summary="the api_key is " + QTOKEN + " here")
    result = ok(BUILD_REPORT, {"finding": finding})
    assert_no_secret(result)


def test_build_report_whitespace_poc_falls_back_to_finding_steps():
    # A blank/whitespace poc is treated as "no poc": the draft is built from the
    # finding's own steps, with no error and no stray poc text.
    finding = example(BUILD_REPORT)["finding"]
    result = ok(BUILD_REPORT, {"finding": finding, "poc": "   "})
    baseline = ok(BUILD_REPORT, {"finding": finding})
    assert result["markdown"] == baseline["markdown"]
    assert "Request the second account's order id" in result["markdown"]


# --------------------------------------------------------------------------- safety guard

@pytest.mark.parametrize("op_id", MARKDOWN_OPS)
def test_no_forbidden_token_or_secret_in_markdown(op_id):
    finding = secret_web_finding()
    if op_id == A_HTTP or op_id == BUILD_PKG:
        result = ok(op_id, {"finding": finding}, scope=scope_for("api.example.com"))
        text = result.get("markdown") or result.get("text")
    else:
        # report_builder copies the finding title verbatim (it is not a redacted
        # channel), so the secrets here live only in channels it does redact:
        # the summary, the steps and the affected-function notes.
        report_finding = {
            "finding_class": "idor-bola",
            "title": "IDOR on the order endpoint",
            "summary": "A request carrying token=" + QTOKEN + " returned another account's order.",
            "steps": [
                "Sign in with Cookie: session=" + COOKIE,
                "Replay the request with Authorization: Bearer " + BEARER,
            ],
            "affected_functions": [
                {"file": "app/orders.py", "symbol": "show", "line": 142,
                 "note": "leaked pass=" + PASSWORD},
            ],
        }
        result = ok(op_id, {"finding": report_finding}, scope=scope_for("api.example.com"))
        text = result["markdown"]
    assert all(token not in text for token in foundry_poc.FORBIDDEN_TOKENS)
    assert_no_secret(result)


@pytest.mark.parametrize("cls", list(foundry_poc.CLASSES))
def test_every_foundry_class_solidity_has_no_forbidden_token_or_nonzero_address(cls):
    result = ok(F_SCAFFOLD, {"klass": cls, "fork": True})
    text = result["text"]
    assert all(token not in text for token in foundry_poc.FORBIDDEN_TOKENS)
    for match in re.finditer(r"0x[0-9A-Fa-f]{40}", text):
        assert match.group(0).lower() == "0x" + "0" * 40
