import builtins
import copy
import csv
import io
import json
import os
import re
import socket
import subprocess
import time

import pytest

from raven import toolkit
from raven.reportkit import export as rk_export
from raven.reportkit import templates as rk_templates
from raven.reportkit import tracker as rk_tracker
from raven.reportkit import triage_check as rk_triage
from raven.scope import Scope
from raven.toolkit import OpContext, Operation, ops_reportkit

GROUP = "reportkit"
WRAPPED = ("cvss", "taxonomy", "templates", "triage_check", "export", "tracker")
OPS = ops_reportkit.operations()
OP_IDS = [op.id for op in OPS]

# Fake credentials, always built from pieces so no credential-shaped literal exists in this file.
FAKE_TOKEN = "gh" + "p_" + "A1b2C3d4E5" * 4
FAKE_PASSWORD = "s3cr3t" + "-Passw0rd-" + "XYZ"
FAKE_JWT = ("ey" + "JhbGciOiJIUzI1NiJ9" + "." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0"
            + "." + "abcDEF123456ghiJKL7890")
SECRETS = (FAKE_TOKEN, FAKE_PASSWORD, FAKE_JWT)
SECRET_TEXT = f"v {FAKE_TOKEN} password={FAKE_PASSWORD} Authorization: Bearer {FAKE_JWT}"

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"


@pytest.fixture(autouse=True)
def _clean_registry():
    toolkit.reset_registry()
    # Register explicitly so the tests do not depend on the built-in loader or on sibling modules.
    for op in ops_reportkit.operations():
        toolkit.register(op, replace_existing=True)
    yield
    toolkit.reset_registry()


def run(name, params=None, **kwargs):
    out = toolkit.run_operation(f"{GROUP}.{name}", params, **kwargs)
    json.dumps(out)  # every envelope is JSON-safe
    return out


def ok(name, params=None, **kwargs):
    out = run(name, params, **kwargs)
    assert out["ok"] is True, out
    assert "truncated" not in out
    return out["result"]


def err(name, params=None, **kwargs):
    out = run(name, params, **kwargs)
    assert out["ok"] is False, out
    assert out["operation"] == f"{GROUP}.{name}"
    assert out["error"]["message"]
    return out["error"]


def example(name):
    return copy.deepcopy(dict(toolkit.get_operation(f"{GROUP}.{name}").example))


def assert_no_secret(value):
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text


def report(**changes):
    data = example("templates_render")["report"]
    data.update(changes)
    return data


def tracker_doc():
    return example("tracker_update")["tracker"]


# --------------------------------------------------------------------------- catalogue

def test_operations_returns_operation_objects():
    assert len(OPS) >= len(WRAPPED)
    assert all(isinstance(op, Operation) for op in OPS)
    assert ops_reportkit.__all__ == ["operations"]


def test_ids_are_unique_and_stable():
    assert len(set(OP_IDS)) == len(OP_IDS)
    assert [op.id for op in ops_reportkit.operations()] == OP_IDS


@pytest.mark.parametrize("module", WRAPPED)
def test_every_wrapped_module_has_an_operation(module):
    hits = [op_id for op_id in OP_IDS if op_id.split(".", 1)[1].startswith(module + "_")]
    assert 1 <= len(hits) <= 4


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_id_format_and_module_prefix(op):
    assert re.fullmatch(r"reportkit\.[a-z][a-z0-9_]*", op.id)
    assert op.group == GROUP
    name = op.id.split(".", 1)[1]
    assert any(name == module or name.startswith(module + "_") for module in WRAPPED)


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_title_summary_tags_and_returns(op):
    assert op.title.strip() and len(op.title) <= 60
    assert op.summary.strip().endswith(".")
    assert "offline" in op.summary.lower()
    assert "vulnerab" not in op.summary.lower()
    assert 2 <= len(op.tags) <= 5
    assert all(tag == tag.lower() and tag.strip() for tag in op.tags)
    assert op.returns in ("json", "text", "signals")


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_params_are_well_formed(op):
    for param in op.params:
        assert param.type in toolkit.PARAM_TYPES
        assert param.description.strip()
        if param.type in ("string", "text"):
            assert 0 < param.max_chars <= 1_000_000
        if param.type == "enum":
            assert param.choices
            assert param.default is None or param.default in param.choices
    assert any(param.required for param in op.params) or op.example is not None


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_describe_is_json_serialisable(op):
    described = toolkit.describe(op)
    assert json.loads(json.dumps(described))["id"] == op.id
    assert described["group"] == GROUP
    assert "example" in described


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_example_runs_ok_and_is_not_trivial(op):
    out = toolkit.run_operation(op.id, dict(op.example))
    assert out["ok"] is True, out
    assert out["returns"] == op.returns
    assert "truncated" not in out
    assert len(json.dumps(out["result"])) > 150
    if op.returns == "text":
        assert isinstance(out["result"], str)
    else:
        assert isinstance(out["result"], dict)


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_example_is_deterministic_and_not_mutated(op):
    before = copy.deepcopy(dict(op.example))
    first = toolkit.run_operation(op.id, dict(op.example))["result"]
    second = toolkit.run_operation(op.id, dict(op.example))["result"]
    assert first == second
    assert dict(op.example) == before


def test_examples_use_example_hosts_only():
    text = json.dumps([dict(op.example) for op in OPS])
    hosts = re.findall(r"https?://([A-Za-z0-9.-]+)", text)
    hosts += re.findall(r"Host: ([A-Za-z0-9.-]+)", text)
    assert hosts
    assert all(host == "example.com" or host.endswith(".example.com") for host in hosts)


def test_builtin_loader_registers_the_module():
    toolkit.reset_registry()
    assert "ops_reportkit" in toolkit.BUILTIN_MODULES
    assert "ops_reportkit" not in toolkit.load_errors()
    listed = {op.id for op in toolkit.list_operations(GROUP)}
    assert set(OP_IDS) <= listed


def test_draft_export_and_tracker_summaries_state_their_limits():
    by_id = {op.id.split(".", 1)[1]: op.summary.lower() for op in OPS}
    assert "nothing is submitted" in by_id["templates_render"]
    assert "nothing is sent" in by_id["tracker_draft"]
    assert "nothing is submitted" in by_id["triage_check_run"]
    assert "no file is written" in by_id["export_render"]
    for name, summary in by_id.items():
        if name.startswith("tracker_") and name != "tracker_draft":
            assert "nothing is stored" in summary, name


def test_all_examples_run_fast():
    started = time.perf_counter()
    for op in OPS:
        assert toolkit.run_operation(op.id, dict(op.example))["ok"] is True
    assert time.perf_counter() - started < 2.0


def test_no_operation_touches_files_sockets_or_processes(monkeypatch):
    for op in OPS:  # warm up lazy imports before the guards go in
        toolkit.run_operation(op.id, dict(op.example))

    def forbidden(*args, **kwargs):
        raise AssertionError("an operation tried to leave the process")

    monkeypatch.setattr(builtins, "open", forbidden)
    monkeypatch.setattr(io, "open", forbidden)
    monkeypatch.setattr(os, "open", forbidden)
    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    results = [toolkit.run_operation(op.id, dict(op.example)) for op in OPS]
    monkeypatch.undo()
    assert all(result["ok"] is True for result in results), [r for r in results if not r["ok"]]


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_unknown_parameter_is_an_error_envelope(op):
    params = dict(op.example)
    params["path"] = "/tmp/out.txt"
    out = toolkit.run_operation(op.id, params)
    assert out["ok"] is False and out["error"]["code"] == "unknown_parameter"


@pytest.mark.parametrize("op", OPS, ids=OP_IDS)
def test_hostile_values_never_raise_or_truncate(op):
    hostile = ("[" * 4000 + "]" * 4000, '{"a":' * 2000 + "1" + "}" * 2000, 7, True, [1, [2, [3]]],
               "\x00\x1b[31m\u202e\r\n" * 40, "A" * 250_000, {}, "null")
    for param in op.params:
        for value in hostile:
            params = dict(op.example)
            params[param.name] = value
            out = toolkit.run_operation(op.id, params)
            json.dumps(out)
            assert "truncated" not in out
            if not out["ok"]:
                assert out["error"]["code"] != "operation_failed", (param.name, out)


# --------------------------------------------------------------------------- cvss

def test_cvss_score_v31_base_score_and_explanations():
    result = ok("cvss_score", {"vector": VECTOR})
    assert result["version"] == "3.1" and result["scored"] is True
    assert result["scores"]["base"] == 6.5
    assert result["scores"]["severity"] == "Medium"
    assert result["scores"]["raven_severity"] == "medium"
    assert [row["metric"] for row in result["explained"]][:2] == ["Attack Vector", "Attack Complexity"]
    assert len(result["explained"]) == 8


def test_cvss_score_normalises_metric_order_and_v2():
    shuffled = ok("cvss_score", {"vector": "CVSS:3.1/A:N/I:N/C:H/S:U/UI:N/PR:L/AC:L/AV:N"})
    assert shuffled["vector"] == VECTOR
    legacy = ok("cvss_score", {"vector": "AV:N/AC:L/Au:N/C:P/I:P/A:P"})
    assert legacy["version"] == "2.0" and legacy["scores"]["base"] == 7.5


def test_cvss_score_v4_is_explained_but_not_scored():
    result = ok("cvss_score", {"vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"})
    assert result["scored"] is False and result["scores"] is None
    assert result["nomenclature"] == "CVSS-B"
    assert "not implemented" in result["note"]
    assert len(result["explained"]) == 11


def test_cvss_score_missing_and_invalid_vector():
    assert err("cvss_score", {})["code"] == "missing_parameter"
    assert err("cvss_score", {"vector": "CVSS:3.1/AV:Q/AC:L"})["code"] == "invalid_input"
    assert err("cvss_score", {"vector": "not a vector"})["code"] == "invalid_input"
    assert err("cvss_score", {"vector": ["CVSS:3.1"]})["code"] == "invalid_input"


def test_cvss_score_hostile_vector_is_bounded_and_not_echoed():
    assert err("cvss_score", {"vector": "CVSS:3.1/" + "AV:N/" * 400})["code"] == "too_large"
    error = err("cvss_score", {"vector": "CVSS:3.1/AV:" + FAKE_TOKEN})
    assert_no_secret(error)
    assert err("cvss_score", {"vector": "CVSS:3.1/AV:N\x00\x1b[2J/AC:L"})["code"] == "invalid_input"


def test_cvss_build_accepts_short_and_long_names():
    result = ok("cvss_build", {"version": "3.1", "metrics": {
        "attack_vector": "network", "AC": "L", "PR": "N", "user_interaction": "required",
        "S": "C", "C": "L", "I": "L", "A": "N"}})
    assert result["vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"
    assert result["scores"]["base"] == 6.1


def test_cvss_build_accepts_a_json_string_and_defaults_to_v31():
    result = ok("cvss_build", {"metrics": json.dumps(
        {"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"})})
    assert result["version"] == "3.1" and result["scores"]["base"] == 9.8
    assert result["scores"]["severity"] == "Critical"


@pytest.mark.parametrize("metrics", [
    ["AV", "N"], "text", 5, {"AV": "N"}, {"bogus": "N"}, {"version": "3.1"},
    {"AV": 5}, {"AV": ["N"]}, {"": "N"}, {FAKE_TOKEN: "N"},
])
def test_cvss_build_rejects_bad_metrics(metrics):
    error = err("cvss_build", {"metrics": metrics})
    assert error["code"] in ("invalid_input", "missing_parameter")
    assert_no_secret(error)


def test_cvss_build_rejects_unknown_version_and_missing_metrics():
    assert err("cvss_build", {"metrics": {"AV": "N"}, "version": "9.9"})["code"] == "invalid_input"
    assert err("cvss_build", {})["code"] == "missing_parameter"
    assert err("cvss_build", {"metrics": {f"m{i}": "N" for i in range(80)}})["code"] == "invalid_input"


def test_cvss_suggest_builds_a_reviewable_vector():
    result = ok("cvss_suggest", {"traits": {"auth_required": True, "confidentiality": "high",
                                            "integrity": "low"}})
    assert result["vector"] == "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N"
    assert result["scores"]["base"] == 7.1
    assert "review" in result["note"].lower()


def test_cvss_suggest_rejects_unknown_traits_and_shapes():
    assert err("cvss_suggest", {"traits": {"typo_trait": True}})["code"] == "invalid_input"
    assert err("cvss_suggest", {"traits": {"confidentiality": "enormous"}})["code"] == "invalid_input"
    assert err("cvss_suggest", {"traits": ["auth_required"]})["code"] == "invalid_input"
    assert err("cvss_suggest", {})["code"] == "missing_parameter"
    assert_no_secret(err("cvss_suggest", {"traits": {FAKE_TOKEN: FAKE_TOKEN}}))


# --------------------------------------------------------------------------- taxonomy

def test_taxonomy_search_ranks_idor_first():
    result = ok("taxonomy_search", {"text": "idor"})
    assert result["count"] == len(result["matches"]) >= 1
    assert result["matches"][0]["id"] == "CWE-639"
    assert "cwe.mitre.org" in result["note"]


def test_taxonomy_search_limit_is_enforced():
    assert ok("taxonomy_search", {"text": "injection", "limit": 2})["count"] == 2
    assert ok("taxonomy_search", {"text": "injection", "limit": "1"})["count"] == 1
    for bad in (0, -5, 51, 10_000):
        assert err("taxonomy_search", {"text": "injection", "limit": bad})["code"] == "invalid_input"
    assert err("taxonomy_search", {"text": "injection", "limit": "many"})["code"] == "invalid_input"


def test_taxonomy_search_missing_hostile_and_no_echo():
    assert err("taxonomy_search", {})["code"] == "missing_parameter"
    assert err("taxonomy_search", {"text": "x" * 5000})["code"] == "too_large"
    result = ok("taxonomy_search", {"text": SECRET_TEXT + " sql injection \x00\u202e"})
    assert_no_secret(result)
    assert ok("taxonomy_search", {"text": "\x00\x01\x02"})["count"] == 0


def test_taxonomy_cwe_lookup_with_owasp_mapping():
    result = ok("taxonomy_cwe", {"cwe": "CWE-79"})
    assert result["found"] is True and result["cwe"]["id"] == 79
    assert result["owasp_top10_2021"] == ["A03:2021"]
    assert result["parents"] and result["parents"][0]["cwe_id"] == "CWE-74"
    assert ok("taxonomy_cwe", {"cwe": 639})["owasp_api_2023"] == ["API1:2023"]
    assert ok("taxonomy_cwe", {"cwe": " cwe_79 "})["cwe"]["cwe_id"] == "CWE-79"


def test_taxonomy_cwe_outside_subset_and_invalid():
    missing = ok("taxonomy_cwe", {"cwe": "999999"})
    assert missing["found"] is False and missing["cwe_id"] == "CWE-999999"
    for bad in ("", "CWE-", "seventy-nine", "CWE-79; DROP", "0", FAKE_TOKEN[:30]):
        error = err("taxonomy_cwe", {"cwe": bad})
        assert error["code"] in ("invalid_input", "missing_parameter")
        assert_no_secret(error)
    assert err("taxonomy_cwe", {})["code"] == "missing_parameter"
    assert err("taxonomy_cwe", {"cwe": "9" * 100})["code"] == "too_large"


@pytest.mark.parametrize("family, first", [
    ("top10-2021", "A01:2021"), ("api-2023", "API1:2023"), ("mobile-2024", "M1:2024")])
def test_taxonomy_owasp_lists_ten_categories(family, first):
    result = ok("taxonomy_owasp", {"family": family})
    assert result["count"] == 10 and result["categories"][0]["id"] == first
    assert ok("taxonomy_owasp", {"family": family, "category": "1"})["category"]["id"] == first


def test_taxonomy_owasp_category_by_keyword_lists_cwes():
    result = ok("taxonomy_owasp", {"category": "injection"})
    assert result["found"] is True and result["category"]["id"] == "A03:2021"
    listed = {entry["cwe_id"]: entry["name"] for entry in result["cwes"]}
    assert "SQL Injection" in listed["CWE-89"] and "CWE-79" in listed
    assert ok("taxonomy_owasp", {"family": "mobile-2024", "category": "M1"})["cwes"]


def test_taxonomy_owasp_unknown_category_and_bad_family():
    result = ok("taxonomy_owasp", {"category": "zzzz-nothing " + FAKE_TOKEN})
    assert result["found"] is False
    assert_no_secret(result)
    assert err("taxonomy_owasp", {"family": "top10-1999"})["code"] == "invalid_input"
    assert err("taxonomy_owasp", {"category": "x" * 500})["code"] == "too_large"


def test_taxonomy_label_finding_suggests_without_copying_text():
    finding = {"title": "Stored XSS in profile bio",
               "description": "Script saved in the bio runs for other users. " + SECRET_TEXT}
    result = ok("taxonomy_label_finding", {"finding": finding})
    assert result["cwe"] == "CWE-79" and result["owasp"] == "A03:2021"
    assert "not a verdict" in result["note"]
    assert_no_secret(result)
    assert "profile bio" not in json.dumps(result)


def test_taxonomy_label_finding_keeps_declared_cwe_and_rejects_bad_input():
    declared = ok("taxonomy_label_finding", {"finding": {"title": "Something odd", "cwe": "CWE-918"}})
    assert declared["cwe"] == "CWE-918" and declared["source"] != "suggested"
    assert err("taxonomy_label_finding", {})["code"] == "missing_parameter"
    assert err("taxonomy_label_finding", {"finding": ["title"]})["code"] == "invalid_input"
    assert err("taxonomy_label_finding", {"finding": "{not json"})["code"] == "invalid_input"
    assert err("taxonomy_label_finding", {"finding": {"title": "x" * 300_000}})["code"] == "too_large"


# --------------------------------------------------------------------------- templates

def test_templates_render_starts_with_draft_notice_and_keeps_backbone():
    text = ok("templates_render", {"report": report()})
    assert rk_templates.DRAFT_MARKER in text.splitlines()[0]
    assert "nothing was sent to any platform" in text
    assert "IDOR in invoice download" in text
    order = [text.index(heading) for heading in ("## Summary", "## Steps", "## Impact", "## Remediation")]
    assert order == sorted(order)
    assert "CVSS 6.5" in text


@pytest.mark.parametrize("platform", rk_templates.PLATFORM_IDS)
def test_templates_render_every_platform_and_format(platform):
    for fmt in rk_templates.FORMATS:
        text = ok("templates_render", {"report": report(), "platform": platform, "format": fmt})
        assert rk_templates.DRAFT_MARKER in text
        assert "GET /api/v1/invoices/{id}" in text
    plain = ok("templates_render", {"report": report(), "platform": platform, "format": "plain"})
    marked = ok("templates_render", {"report": report(), "platform": platform, "format": "markdown"})
    assert "\n## " in marked and "\n## " not in plain and "`" not in plain


def test_templates_render_leaves_todo_placeholders_instead_of_inventing():
    text = ok("templates_render", {"report": {"title": "Only a title for now"}})
    assert text.count("TODO") >= 4
    assert "Only a title for now" in text


def test_templates_render_missing_and_invalid_parameters():
    assert err("templates_render", {})["code"] == "missing_parameter"
    assert err("templates_render", {"report": ["a", "b"]})["code"] == "invalid_input"
    assert err("templates_render", {"report": "plain text"})["code"] == "invalid_input"
    assert err("templates_render", {"report": report(), "platform": "pastebin"})["code"] == "invalid_input"
    assert err("templates_render", {"report": report(), "format": "pdf"})["code"] == "invalid_input"


def test_templates_render_redacts_evidence_and_malformed_vector():
    evidence = [{"label": "request",
                 "request": f"GET /me HTTP/1.1\nHost: api.example.com\nAuthorization: Bearer {FAKE_JWT}\n"
                            f"Cookie: sid={FAKE_PASSWORD}\n",
                 "response": json.dumps({"api_key": FAKE_TOKEN})}]
    for vector in (SECRET_TEXT, FAKE_TOKEN, {"v": FAKE_TOKEN}):
        text = ok("templates_render", {"report": report(evidence=evidence, cvss_vector=vector,
                                                         summary=SECRET_TEXT, impact=SECRET_TEXT)})
        assert_no_secret(text)
        assert rk_templates.REDACTED in text


def test_templates_render_keeps_a_valid_vector_unchanged():
    text = ok("templates_render", {"report": report(cvss_vector="  " + VECTOR + "  ")})
    assert VECTOR in text and "not a well-formed" not in text


def test_templates_render_hostile_text_is_cleaned_and_bounded():
    hostile = "<script>alert(1)</script> \u202e\x00\x1b[31m [x](javascript:1) " * 200
    text = ok("templates_render", {"report": report(title=hostile, summary=hostile,
                                                     steps_to_reproduce=[hostile] * 5)})
    assert "\u202e" not in text and "\x00" not in text and "\x1b" not in text
    assert len(text) < 200_000
    assert err("templates_render", {"report": report(summary="A" * 700_000)})["code"] == "too_large"
    deep = {"title": "t", "platform_fields": {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {
        "i": {"j": {"k": {"l": {"m": 1}}}}}}}}}}}}}}
    assert err("templates_render", {"report": deep})["code"] == "too_large"


def test_templates_render_wrong_field_types_do_not_crash():
    weird = {"title": {"a": 1}, "summary": ["x"], "asset": 5, "steps_to_reproduce": "one string",
             "affected_components": 5, "evidence": "text", "references": 7, "platform_fields": ["x"],
             "cvss_score": "NaN", "severity": [1]}
    text = ok("templates_render", {"report": weird, "platform": "bugcrowd"})
    assert rk_templates.DRAFT_MARKER in text


def test_templates_quality_scores_complete_and_incomplete_drafts():
    full = ok("templates_quality", {"report": report()})
    assert full["max_score"] == 100 and full["score"] >= 70
    assert full["title_suggestions"] and "allows" in full["title_suggestions"][0]
    assert "nothing was submitted" in full["note"]
    thin = ok("templates_quality", {"report": {"title": "bug"}})
    assert thin["score"] < 30 and thin["rating"] != full["rating"]
    assert any(line.startswith("missing: summary") for line in thin["issues"])
    assert {item["id"] for item in thin["criteria"]} >= {"title", "steps", "impact"}


def test_templates_quality_errors_and_redaction():
    assert err("templates_quality", {})["code"] == "missing_parameter"
    assert err("templates_quality", {"report": 12})["code"] == "invalid_input"
    noisy = report(title=SECRET_TEXT, weakness=FAKE_TOKEN, attacker_capabilities=[SECRET_TEXT],
                   affected_components=[{"endpoint": "GET /x?token=" + FAKE_TOKEN, "parameter": FAKE_TOKEN}],
                   evidence=[{"request": SECRET_TEXT}], cvss_vector=FAKE_TOKEN)
    assert_no_secret(ok("templates_quality", {"report": noisy}))


def test_templates_redact_evidence_masks_and_labels():
    text = (f"POST /login HTTP/1.1\nHost: api.example.com\nCookie: sid={FAKE_PASSWORD}\n"
            f"Authorization: Bearer {FAKE_JWT}\n\nuser=test&password={FAKE_PASSWORD}&token={FAKE_TOKEN}")
    result = ok("templates_redact_evidence", {"text": text})
    assert_no_secret(result)
    assert "Host: api.example.com" in result["text"]
    assert any("Cookie" in label for label in result["redacted"])
    assert any("Authorization" in label for label in result["redacted"])
    assert result["input_truncated"] is False


def test_templates_redact_evidence_bounds_and_errors():
    long_text = "GET / HTTP/1.1\n" + "X-Filler: a\n" * 5000
    result = ok("templates_redact_evidence", {"text": long_text})
    assert result["input_truncated"] is True
    assert len(result["text"]) <= rk_templates.MAX_EVIDENCE_SCAN_CHARS
    assert ok("templates_redact_evidence", {"text": "plain body"})["redacted"] == []
    assert err("templates_redact_evidence", {})["code"] == "missing_parameter"
    assert err("templates_redact_evidence", {"text": "a" * 200_001})["code"] == "too_large"
    assert err("templates_redact_evidence", {"text": {"a": 1}})["code"] == "invalid_input"


def test_templates_platforms_lists_all_or_one():
    everything = ok("templates_platforms", {})
    assert everything["count"] == len(rk_templates.PLATFORM_IDS)
    assert [p["id"] for p in everything["platforms"]] == list(rk_templates.PLATFORM_IDS)
    assert everything["backbone"][0] == "summary" and "markdown" in everything["formats"]
    one = ok("templates_platforms", {"platform": "immunefi"})
    assert one["count"] == 1 and one["platforms"][0]["name"] == "Immunefi"
    assert err("templates_platforms", {"platform": "nowhere"})["code"] == "invalid_input"


# --------------------------------------------------------------------------- triage_check

def scope_check(result):
    return next(check for check in result["checks"] if check["id"] == "scope.asset")


def test_triage_run_returns_every_check_and_advice():
    result = ok("triage_check_run", example("triage_check_run"))
    assert [check["id"] for check in result["checks"]] == list(rk_triage.CHECK_IDS)
    assert result["readiness"] in rk_triage.READINESS_LEVELS
    assert sum(result["counts"].values()) == len(rk_triage.CHECK_IDS)
    assert scope_check(result)["outcome"] == "pass" and result["scope_source"] == "request"
    assert "Nothing was submitted" in result["advice"]
    assert "not a verdict" in result["note"]


def test_triage_run_without_context_reports_scope_unknown():
    result = ok("triage_check_run", {"report": report()})
    assert result["scope_source"] == "none"
    assert scope_check(result)["outcome"] == "unknown"


def test_triage_run_blocks_an_out_of_scope_asset():
    context = {"in_scope": ["*.example.com"], "out_of_scope_assets": ["api.example.com"]}
    result = ok("triage_check_run", {"report": report(), "context": context})
    assert result["readiness"] == "blocked"
    assert scope_check(result)["outcome"] == "fail" and scope_check(result)["blocking"] is True


def test_triage_run_workspace_scope_cannot_be_widened_by_the_request():
    params = {"report": report(), "context": {"in_scope": ["*.example.com", "api.example.com"]}}
    narrow = OpContext(scope=Scope(["other.example.org"], [], [443]))
    result = ok("triage_check_run", params, context=narrow)
    assert result["scope_source"] == "workspace"
    assert scope_check(result)["outcome"] == "fail" and result["readiness"] == "blocked"
    assert narrow.scope.include == ["other.example.org"]  # the workspace scope is not edited


def test_triage_run_uses_workspace_scope_when_it_covers_the_asset():
    covering = OpContext(scope=Scope(["*.example.com"], [], [443]))
    result = ok("triage_check_run", {"report": report()}, context=covering)
    assert result["scope_source"] == "workspace" and scope_check(result)["outcome"] == "pass"
    still_excluded = ok("triage_check_run", {"report": report(), "context": {
        "out_of_scope_assets": ["api.example.com"]}}, context=covering)
    assert scope_check(still_excluded)["outcome"] == "fail"


def test_triage_run_ignores_a_context_scope_that_is_not_a_scope():
    result = ok("triage_check_run", {"report": report()}, context=OpContext(scope=object()))
    assert result["scope_source"] == "none"


def test_triage_run_flags_a_commonly_excluded_class():
    draft = {"title": "Missing security headers on the home page", "asset": "https://www.example.com",
             "weakness": "Missing X-Frame-Options header", "severity": "low",
             "summary": "The X-Frame-Options and Content-Security-Policy headers are missing."}
    result = ok("triage_check_run", {"report": draft, "context": {"in_scope": ["*.example.com"]}})
    assert "security-headers" in result["matched_classes"]
    assert result["readiness"] == "likely-not-applicable"


def test_triage_run_missing_and_invalid_parameters():
    assert err("triage_check_run", {})["code"] == "missing_parameter"
    assert err("triage_check_run", {"report": "text"})["code"] == "invalid_input"
    assert err("triage_check_run", {"report": report(), "context": ["*.example.com"]})["code"] == "invalid_input"
    assert err("triage_check_run", {"report": report(), "context": "{broken"})["code"] == "invalid_input"


def test_triage_run_redacts_and_survives_hostile_input():
    noisy = report(title=SECRET_TEXT, summary=SECRET_TEXT, impact=SECRET_TEXT, cvss_vector=FAKE_TOKEN,
                   steps_to_reproduce=[f"curl -H 'Authorization: Bearer {FAKE_JWT}' https://api.example.com/"],
                   evidence=[{"request": f"GET / HTTP/1.1\nCookie: sid={FAKE_PASSWORD}\n"}])
    context = {"in_scope": [SECRET_TEXT], "known_issues": [SECRET_TEXT], "previous_titles": [SECRET_TEXT],
               "excluded_issue_classes": [SECRET_TEXT], "safe_harbour_notes": SECRET_TEXT}
    assert_no_secret(ok("triage_check_run", {"report": noisy, "context": context}))
    big = "ab " * 60_000
    started = time.perf_counter()
    result = ok("triage_check_run", {"report": report(summary=big, impact=big, steps_to_reproduce=[big]),
                                     "context": {"in_scope": {"a": 1}, "known_issues": 5}})
    assert time.perf_counter() - started < 2.0
    assert len(json.dumps(result)) < 60_000
    assert err("triage_check_run", {"report": report(), "context": {"known_issues": ["x" * 250_000]}})["code"] == "too_large"


def test_triage_excluded_classes_lists_all_or_one():
    everything = ok("triage_check_excluded_classes", {})
    assert everything["count"] == len(rk_triage.EXCLUDED_CLASSES) == len(everything["classes"])
    assert "not any program's policy" in everything["note"]
    one = ok("triage_check_excluded_classes", {"class_id": " Self-XSS "})
    assert one["count"] == 1 and one["classes"][0]["id"] == "self-xss"
    assert one["classes"][0]["reportable_if"]


def test_triage_excluded_classes_unknown_id_is_not_echoed():
    error = err("triage_check_excluded_classes", {"class_id": FAKE_TOKEN})
    assert error["code"] == "invalid_input"
    assert_no_secret(error)
    assert err("triage_check_excluded_classes", {"class_id": "x" * 100})["code"] == "too_large"
    assert err("triage_check_excluded_classes", {"class_id": ["self-xss"]})["code"] == "invalid_input"


# --------------------------------------------------------------------------- export

ITEMS = [
    {"title": "Strict-Transport-Security header is missing", "severity": "low",
     "url": "https://www.example.com/", "kind": "headers.hsts-missing", "cwe": 319},
    {"title": "Invoice of another account is returned", "severity": "high", "status": "confirmed",
     "url": "https://api.example.com/api/v1/invoices/1001", "cwe": 639,
     "evidence": "GET /api/v1/invoices/1001 as account B returned 200"},
]


def test_export_render_markdown_returns_content_and_file_hints():
    result = ok("export_render", {"items": ITEMS, "format": "markdown", "name": "weekly review",
                                  "title": "Weekly review"})
    assert result["format"] == "markdown" and result["extension"] == ".md"
    assert result["media_type"].startswith("text/markdown")
    assert result["suggested_filename"] == "weekly-review.md"
    assert result["item_count"] == 2 and result["written"] is False
    assert result["content"].startswith("# Weekly review")
    assert "Invoice of another account is returned" in result["content"]
    assert rk_export.REVIEW_NOTICE in result["content"]
    assert "No file was written" in result["note"]


@pytest.mark.parametrize("fmt", list(rk_export.FORMATS))
def test_export_render_every_format(fmt):
    result = ok("export_render", {"items": ITEMS, "format": fmt})
    spec = rk_export.FORMATS[fmt]
    assert result["extension"] == spec.extension and result["media_type"] == spec.media_type
    assert result["suggested_filename"] == "raven-export" + spec.extension
    content = result["content"]
    assert isinstance(content, str) and "Invoice of another account" in content
    if fmt in ("sarif", "json", "defectdojo"):
        assert isinstance(json.loads(content), dict)
    elif fmt == "jsonl":
        assert [json.loads(line)["severity"] for line in content.splitlines()] == ["high", "low"]
    elif fmt == "junit":
        assert content.lstrip().startswith("<?xml") and "<skipped" in content
    elif fmt == "html":
        assert "<script" not in content.lower() and "Content-Security-Policy" in content


def test_export_render_sarif_marks_candidates_for_review():
    log = json.loads(ok("export_render", {"items": ITEMS, "format": "sarif"})["content"])
    assert log["version"] == "2.1.0"
    kinds = sorted(result["kind"] for result in log["runs"][0]["results"])
    assert kinds == ["fail", "review"]


def test_export_render_csv_columns_and_formula_protection():
    items = [{"title": "=HYPERLINK(\"https://www.example.com\")", "severity": "medium",
              "description": "+cmd|' /C calc'!A0", "url": "https://www.example.com/"}]
    result = ok("export_render", {"items": items, "format": "csv", "columns": ["severity", "title", "description"]})
    rows = list(csv.reader(io.StringIO(result["content"])))
    assert rows[0] == ["severity", "title", "description"]
    assert rows[1][0] == "medium" and rows[1][1].startswith("'=") and rows[1][2].startswith("'+")
    as_text = ok("export_render", {"items": items, "format": "csv", "columns": "title\nseverity"})
    assert as_text["content"].splitlines()[0] == "title,severity"


def test_export_render_unknown_column_is_rejected_without_echo():
    error = err("export_render", {"items": ITEMS, "format": "csv", "columns": ["title", FAKE_TOKEN]})
    assert error["code"] == "invalid_input" and "choose from" in error["message"]
    assert_no_secret(error)


def test_export_render_markdown_grouping_and_html_escaping():
    grouped = ok("export_render", {"items": ITEMS, "format": "markdown", "group_by": "status"})
    assert "## Confirmed" in grouped["content"] or "## confirmed" in grouped["content"].lower()
    hostile = [{"title": "<script>alert(1)</script>", "description": "<img src=x onerror=alert(1)>",
                "url": "javascript:alert(1)", "severity": "high"}]
    page = ok("export_render", {"items": hostile, "format": "html", "title": "<b>t</b>"})["content"]
    assert "<script>" not in page and "<img" not in page and "<b>t</b>" not in page
    assert "&lt;script&gt;" in page
    assert err("export_render", {"items": ITEMS, "format": "markdown", "group_by": "owner"})["code"] == "invalid_input"


def test_export_render_missing_and_invalid_parameters():
    assert err("export_render", {"format": "csv"})["code"] == "missing_parameter"
    assert err("export_render", {"items": ITEMS})["code"] == "missing_parameter"
    assert err("export_render", {"items": ITEMS, "format": "docx"})["code"] == "invalid_input"
    assert err("export_render", {"items": "just text", "format": "csv"})["code"] == "invalid_input"
    assert err("export_render", {"items": 7, "format": "csv"})["code"] == "invalid_input"
    assert err("export_render", {"items": [["a"], "b"], "format": "csv"})["code"] == "invalid_input"


def test_export_render_accepts_one_object_and_an_empty_list():
    single = ok("export_render", {"items": ITEMS[0], "format": "json"})
    assert single["item_count"] == 1
    empty = ok("export_render", {"items": [], "format": "csv"})
    assert empty["item_count"] == 0 and empty["content"].splitlines()[0].startswith("id,")


def test_export_render_suggested_filename_is_never_a_path():
    for name in ("../../etc/passwd", "C:\\Windows\\win.ini", "a/b\x00c", "con", "..", "x" * 80):
        result = ok("export_render", {"items": ITEMS, "format": "json", "name": name})
        filename = result["suggested_filename"]
        assert filename.endswith(".json") and re.fullmatch(r"[A-Za-z0-9_-]+\.json", filename)
    assert err("export_render", {"items": ITEMS, "format": "json", "name": "n" * 200})["code"] == "too_large"


SECRET_SHAPES = {
    "text": lambda: SECRET_TEXT,
    "token": lambda: FAKE_TOKEN,
    "value_object": lambda: {"x": FAKE_TOKEN, "note": SECRET_TEXT},
    "key_object": lambda: {FAKE_TOKEN: "x", SECRET_TEXT: "y", "password=" + FAKE_PASSWORD: 1},
    "list": lambda: [FAKE_TOKEN, SECRET_TEXT],
    "rows": lambda: [{FAKE_TOKEN: FAKE_TOKEN, "request": SECRET_TEXT,
                      "headers": {FAKE_TOKEN: FAKE_TOKEN, "Authorization": "Bearer " + FAKE_JWT}}],
    "deep": lambda: {"a": {"b": {FAKE_TOKEN: {SECRET_TEXT: [{FAKE_TOKEN: SECRET_TEXT}]}}}},
}
ITEM_KEYS = ("title", "name", "severity", "asset", "url", "endpoint", "target", "location", "description",
             "summary", "details", "evidence", "mitigation", "remediation", "recommendation", "fix", "cwe",
             "cvss", "cvss_vector", "vector", "status", "references", "confidence", "rule_id", "kind", "id",
             "analyzer", "source", "ref", "detail")


@pytest.mark.parametrize("fmt", list(rk_export.FORMATS))
def test_export_render_redacts_every_field_shape(fmt):
    for make in SECRET_SHAPES.values():
        item = {key: make() for key in ITEM_KEYS}
        result = ok("export_render", {"items": [item], "format": fmt, "name": "n " + FAKE_TOKEN,
                                      "title": SECRET_TEXT})
        assert_no_secret(result)
        assert result["redaction_count"] > 0


def test_export_render_counts_redactions_and_keeps_plain_keys():
    items = [{"title": "Token in response", "evidence": f"Authorization: Bearer {FAKE_JWT}",
              "detail": {"api_key": FAKE_TOKEN, "plain": "kept", "status_code": 200}}]
    result = ok("export_render", {"items": items, "format": "json"})
    assert_no_secret(result)
    assert result["redaction_count"] >= 2
    document = json.loads(result["content"])
    assert document["items"][0]["detail"]["plain"] == "kept"
    assert document["items"][0]["detail"]["status_code"] == 200


def test_export_render_refuses_instead_of_truncating():
    too_many = [{"title": f"Item {i}"} for i in range(5001)]
    assert err("export_render", {"items": too_many, "format": "csv"})["code"] == "too_large"
    bulky = [{"title": f"Item {i}", "description": "d" * 700, "evidence": "e" * 700} for i in range(1200)]
    started = time.perf_counter()
    error = err("export_render", {"items": bulky, "format": "sarif"})
    assert error["code"] == "too_large" and "fewer items" in error["message"]
    assert time.perf_counter() - started < 3.0
    deep = [{"title": "t", "detail": {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": {"j": {
        "k": {"l": 1}}}}}}}}}}}}}]
    assert err("export_render", {"items": deep, "format": "json"})["code"] == "too_large"


def test_export_items_orders_by_severity_and_marks_candidates():
    signal_like = {"analyzer": "headers", "kind": "headers.csp-missing", "title": "CSP header is missing",
                   "severity": "medium", "confidence": 0.9, "location": "https://www.example.com/",
                   "evidence": "", "detail": {}, "references": ["https://www.example.com/docs"]}
    result = ok("export_items", {"items": ITEMS + [signal_like]})
    assert result["item_count"] == 3
    assert [item["severity"] for item in result["items"]] == ["high", "medium", "low"]
    assert [item["status"] for item in result["items"]] == ["confirmed", "candidate", "candidate"]
    middle = result["items"][1]
    assert middle["rule_id"] == "headers.csp-missing" and middle["url"] == "https://www.example.com/"
    assert result["note"] == rk_export.REVIEW_NOTICE
    reordered = ok("export_items", {"items": [signal_like] + ITEMS[::-1]})
    assert reordered["items"] == result["items"]


def test_export_items_errors_redaction_and_bounds():
    assert err("export_items", {})["code"] == "missing_parameter"
    assert err("export_items", {"items": "text"})["code"] == "invalid_input"
    assert err("export_items", {"items": [1, 2]})["code"] == "invalid_input"
    for make in SECRET_SHAPES.values():
        result = ok("export_items", {"items": [{key: make() for key in ITEM_KEYS}]})
        assert_no_secret(result)
    unknown = ok("export_items", {"items": [{"title": "t", "severity": "catastrophic", "status": "maybe"}]})
    assert unknown["items"][0]["severity"] == "info" and unknown["items"][0]["status"] == "candidate"
    wide = [{"title": f"Item {i}", "description": "d" * 400} for i in range(5000)]
    assert err("export_items", {"items": wide})["code"] == "too_large"


def test_export_redact_text_masks_credentials():
    text = (f"curl https://user:{FAKE_PASSWORD}@api.example.com/v1 -H 'Authorization: Bearer {FAKE_JWT}' "
            f"-d 'api_key={FAKE_TOKEN}'")
    result = ok("export_redact_text", {"text": text})
    assert_no_secret(result)
    assert result["replacements"] >= 2 and "api.example.com" in result["text"]
    assert ok("export_redact_text", {"text": "nothing secret here"}) == {
        "text": "nothing secret here", "replacements": 0, "note": result["note"]}


def test_export_redact_text_url_mode_errors_and_hostile_input():
    url = f"https://api.example.com/cb?token={FAKE_TOKEN}&page=2"
    result = ok("export_redact_text", {"text": url, "url": True})
    assert_no_secret(result)
    assert "REDACTED" in result["text"] and "[" not in result["text"] and "page=2" in result["text"]
    assert err("export_redact_text", {})["code"] == "missing_parameter"
    assert err("export_redact_text", {"text": "a" * 500_001})["code"] == "too_large"
    assert err("export_redact_text", {"text": "x", "url": "perhaps"})["code"] == "invalid_input"
    started = time.perf_counter()
    hostile = ("password=" + "=" * 50 + " Bearer " + "\x00\u202e" + "a:" * 100 + "\n") * 1500
    out = ok("export_redact_text", {"text": hostile[:500_000]})
    assert time.perf_counter() - started < 2.0
    assert isinstance(out["replacements"], int)


# --------------------------------------------------------------------------- tracker

def events_of(result, index=0):
    return result["tracker"]["reports"][index]["events"]


def test_tracker_update_applies_an_event_and_returns_the_data():
    params = example("tracker_update")
    before = copy.deepcopy(params)
    result = ok("tracker_update", params)
    assert result["previous_status"] == "triaged" and result["status"] == "accepted"
    assert result["added"] is False and result["event_applied"] is True
    assert result["tracker"]["version"] == rk_tracker.FORMAT_VERSION
    assert [event["kind"] for event in events_of(result)][-1] == "accepted"
    assert len(events_of(result)) == 4
    assert result["saved"] is False and "Nothing was saved or sent" in result["note"]
    assert params == before  # the tracker passed in is not changed


def test_tracker_update_output_round_trips_as_input():
    first = ok("tracker_update", example("tracker_update"))
    second = ok("tracker_update", {"tracker": json.dumps(first["tracker"]), "report_id": "R-1001",
                                   "event": {"timestamp": "2026-02-01", "kind": "bounty-awarded",
                                             "amount": "500", "currency": "USD"}})
    assert second["tracker"]["reports"][0]["bounty_amount"] == "500"
    assert rk_tracker.from_json(json.dumps(second["tracker"]))[0].status == "accepted"
    summary = ok("tracker_summary", {"tracker": second["tracker"]})
    assert summary["stats"]["bounties"]["USD"]["count"] == 1


def test_tracker_update_adds_a_report_to_empty_or_existing_data():
    fresh = ok("tracker_update", {"report": {"id": "N-1", "title": "New report", "platform": "Example"}})
    assert fresh["added"] is True and fresh["report_count"] == 1 and fresh["status"] == "draft"
    assert fresh["tracker"]["reports"][0]["platform"] == "example"
    grown = ok("tracker_update", {"tracker": tracker_doc(),
                                  "report": {"id": "R-2", "platform": "example-platform", "title": "Second"},
                                  "event": {"timestamp": "2026-02-02T08:00:00+02:00", "kind": "submitted"}})
    assert grown["report_count"] == 2 and grown["status"] == "submitted" and grown["report_id"] == "R-2"
    assert events_of(grown, 1)[0]["timestamp"] == "2026-02-02T06:00:00Z"
    as_list = ok("tracker_update", {"tracker": tracker_doc()["reports"],
                                    "report": {"id": "R-3", "title": "Third"}})
    assert as_list["report_count"] == 2


def test_tracker_update_rejects_duplicates_and_empty_requests():
    duplicate = err("tracker_update", {"tracker": tracker_doc(),
                                       "report": {"id": "R-1001", "platform": "example-platform"}})
    assert duplicate["code"] == "invalid_input" and "already exists" in duplicate["message"]
    assert err("tracker_update", {"tracker": tracker_doc()})["code"] == "missing_parameter"
    assert err("tracker_update", {})["code"] == "missing_parameter"
    mismatch = err("tracker_update", {"report": {"id": "A-1"}, "report_id": "B-2"})
    assert mismatch["code"] == "invalid_input"
    assert err("tracker_update", {"report": {"title": "no id"}})["code"] == "invalid_input"


def test_tracker_update_state_machine_and_force():
    doc = tracker_doc()
    wrong = err("tracker_update", {"tracker": doc, "report_id": "R-1001",
                                   "event": {"timestamp": "2026-03-01", "kind": "disclosed"}})
    assert wrong["code"] == "invalid_input" and "TransitionError" in wrong["message"]
    older = {"timestamp": "2025-12-01", "kind": "note", "note": "imported history"}
    assert err("tracker_update", {"tracker": doc, "report_id": "R-1001", "event": older})["code"] == "invalid_input"
    forced = ok("tracker_update", {"tracker": doc, "report_id": "R-1001", "event": older, "force": True})
    assert events_of(forced)[0]["kind"] == "note" and forced["status"] == "triaged"


def test_tracker_update_unknown_missing_and_ambiguous_ids():
    doc = tracker_doc()
    event = {"timestamp": "2026-03-01", "kind": "note"}
    assert err("tracker_update", {"tracker": doc, "report_id": "nope", "event": event})["code"] == "invalid_input"
    assert err("tracker_update", {"tracker": doc, "event": event})["code"] == "missing_parameter"
    twin = copy.deepcopy(doc)
    twin["reports"].append({"id": "R-1001", "platform": "other-platform", "title": "Same id elsewhere"})
    ambiguous = err("tracker_update", {"tracker": twin, "report_id": "R-1001", "event": event})
    assert "platform" in ambiguous["message"]
    chosen = ok("tracker_update", {"tracker": twin, "report_id": "R-1001", "platform": "Other-Platform",
                                   "event": event})
    assert len(events_of(chosen, 1)) == 1 and len(events_of(chosen, 0)) == 3


@pytest.mark.parametrize("bad", [
    "\"text\"", 5, {"reports": []}, {"version": 99, "reports": []}, {"version": 1, "reports": "x"},
    {"version": 1, "reports": [{"id": "1", "path": "/etc/passwd"}]},
    {"version": 1, "reports": [{"id": "1", "status": "pwned"}]},
    {"version": 1, "reports": [{"id": "1", "bounty_amount": 12.5}]},
    {"version": 1, "reports": [{"id": "1"}, {"id": "1"}]},
    [{"id": "1", "events": [{"timestamp": "yesterday", "kind": "note"}]}],
    [["not", "an", "object"]],
])
def test_tracker_data_is_validated_strictly(bad):
    for name, extra in (("tracker_summary", {}),
                        ("tracker_update", {"report_id": "1", "event": {"timestamp": "2026-01-01", "kind": "note"}}),
                        ("tracker_draft", {"report_id": "1", "kind": "reassessment", "points": ["fact"]})):
        error = err(name, dict(extra, tracker=bad))
        assert error["code"] == "invalid_input", (name, error)


def test_tracker_update_bad_event_shapes():
    doc = tracker_doc()
    for event in (["note"], "text", {"kind": "note"}, {"timestamp": "2026-03-01", "kind": "exploded"},
                  {"timestamp": "2026-03-01", "kind": "note", "file": "/tmp/x"},
                  {"timestamp": "2026-03-01", "kind": "bounty-awarded", "amount": "lots"}):
        error = err("tracker_update", {"tracker": doc, "report_id": "R-1001", "event": event})
        assert error["code"] == "invalid_input", event


def test_tracker_summary_counts_and_single_report_timeline():
    result = ok("tracker_summary", example("tracker_summary"))
    assert result["report_count"] == 1 and result["stats"]["total"] == 1
    assert result["stats"]["by_status"] == {"triaged": 1}
    assert result["stats"]["severity"]["direction"] == "lowered"
    assert result["lessons"]
    timeline = result["report"]["timeline"]
    assert [row["kind"] for row in timeline] == ["submitted", "triaged", "severity-changed"]
    assert timeline[1]["since_previous_seconds"] == 169200
    assert result["report"]["sla"]["time_to_triage_seconds"] == 169200
    assert result["report"]["sla"]["waiting_on"] == "program"
    assert "| 2026-01-07 09:00 | Report triaged |" in result["report"]["timeline_markdown"]
    assert result["saved"] is False and "Nothing was saved" in result["note"]


def test_tracker_summary_needs_a_clock_for_the_attention_list():
    without = ok("tracker_summary", {"tracker": tracker_doc()})
    assert without["needs_attention"] is None and "now" in without["needs_attention_note"]
    assert without["stats"]["now"] is None and "report" not in without
    soon = ok("tracker_summary", {"tracker": tracker_doc(), "now": "2026-01-10"})
    assert soon["needs_attention"] == [] and soon["needs_attention_total"] == 0
    later = ok("tracker_summary", {"tracker": tracker_doc(), "now": "2026-06-01"})
    assert later["needs_attention_total"] == 1
    assert later["needs_attention"][0]["category"] == "unresolved"
    assert "polite" in later["needs_attention"][0]["next_step"].lower()


def test_tracker_summary_prefers_the_context_clock():
    ctx = OpContext(now=1_780_272_000.0)  # 2026-06-01T00:00:00Z
    result = ok("tracker_summary", {"tracker": tracker_doc(), "now": "2020-01-01"}, context=ctx)
    assert result["stats"]["now"] == "2026-06-01T00:00:00Z"
    assert result["needs_attention_total"] == 1
    for unusable in (float("nan"), -5.0, 1e18, True):
        fallback = ok("tracker_summary", {"tracker": tracker_doc(), "now": "2026-01-10"},
                      context=OpContext(now=unusable))
        assert fallback["stats"]["now"] == "2026-01-10T00:00:00Z"


def test_tracker_summary_thresholds_and_amount_visibility():
    doc = tracker_doc()
    relaxed = ok("tracker_summary", {"tracker": doc, "now": "2026-06-01",
                                     "thresholds": {"unresolved_days": 365}})
    assert relaxed["needs_attention"] == []
    paid = ok("tracker_update", {"tracker": doc, "report_id": "R-1001", "force": True,
                                 "event": {"timestamp": "2026-02-01", "kind": "bounty-awarded",
                                           "amount": "750", "currency": "USD"}})["tracker"]
    hidden = ok("tracker_summary", {"tracker": paid, "report_id": "R-1001"})
    shown = ok("tracker_summary", {"tracker": paid, "report_id": "R-1001", "include_amounts": True})
    assert "750" not in hidden["report"]["timeline_markdown"]
    assert "750" in shown["report"]["timeline_markdown"]


def test_tracker_summary_missing_and_invalid_parameters():
    assert err("tracker_summary", {})["code"] == "missing_parameter"
    doc = tracker_doc()
    assert err("tracker_summary", {"tracker": doc, "now": "yesterday"})["code"] == "invalid_input"
    assert err("tracker_summary", {"tracker": doc, "now": "2026-06-01", "thresholds": {"speed": 1}})["code"] == "invalid_input"
    assert err("tracker_summary", {"tracker": doc, "now": "2026-06-01", "thresholds": [14]})["code"] == "invalid_input"
    assert err("tracker_summary", {"tracker": doc, "report_id": "missing"})["code"] == "invalid_input"
    assert err("tracker_summary", {"tracker": doc, "now": "2" * 60})["code"] == "too_large"


def test_tracker_summary_hostile_text_redaction_and_size_cap():
    note = ("note " + SECRET_TEXT + " \x00\u202e<script>|x|")[:1500]
    doc = {"version": 1, "reports": [{
        "id": "H-1", "platform": "example-platform", "program": "Example", "title": "Leak " + FAKE_TOKEN,
        "notes": note, "status": "submitted",
        "events": [{"timestamp": "2026-01-01", "kind": "submitted", "note": note}]}]}
    result = ok("tracker_summary", {"tracker": doc, "report_id": "H-1", "now": "2026-06-01"})
    assert_no_secret(result)
    assert "\u202e" not in json.dumps(result, ensure_ascii=False)
    assert "<script>" not in result["report"]["timeline_markdown"]
    huge = {"version": 1, "reports": [{"id": str(i), "notes": "n" * 3000} for i in range(400)]}
    assert err("tracker_summary", {"tracker": huge})["code"] == "too_large"
    many = {"version": 1, "reports": [{"id": str(i), "title": "t" * 100, "status": "submitted", "events": [
        {"timestamp": "2026-01-01", "kind": "submitted"}]} for i in range(3000)]}
    started = time.perf_counter()
    capped = ok("tracker_summary", {"tracker": many, "now": "2026-06-01"})
    assert time.perf_counter() - started < 4.0
    assert capped["needs_attention_total"] == 3000 and len(capped["needs_attention"]) == 200


def test_tracker_draft_reassessment_keeps_facts_and_drops_pressure():
    params = example("tracker_draft")
    params["points"].append("Fix this within 7 days or I will publish the details")
    text = ok("tracker_draft", params)
    assert isinstance(text, str) and "R-1001" in text
    assert "Invoice ids are sequential" in text
    assert "publish" not in text.split("[Note for you")[0]
    assert "1 point was left out" in text
    assert "Rated medium because an account is required." in text
    assert "[your name]" in text


def test_tracker_draft_status_followup_needs_a_clock():
    params = {"tracker": tracker_doc(), "report_id": "R-1001"}
    assert err("tracker_draft", params)["code"] == "missing_parameter"
    text = ok("tracker_draft", dict(params, now="2026-02-10"))
    assert "status update" in text and "Submitted: 2026-01-05" in text and "(31 days)" in text
    from_ctx = ok("tracker_draft", params, context=OpContext(now=1_770_681_600))  # 2026-02-10
    assert from_ctx == text


def test_tracker_draft_tones_and_severity_request():
    base = {"tracker": tracker_doc(), "report_id": "R-1001", "now": "2026-02-10"}
    assert ok("tracker_draft", dict(base, tone="formal")).startswith("Dear ")
    assert ok("tracker_draft", dict(base, tone="friendly")).startswith("Hi ")
    severity = ok("tracker_draft", dict(base, kind="severity", points="Ids are sequential.\nNo rate limit applies."))
    assert "- Ids are sequential." in severity and "- No rate limit applies." in severity
    assert err("tracker_draft", dict(base, kind="severity"))["code"] == "invalid_input"
    assert err("tracker_draft", dict(base, kind="reassessment"))["code"] == "invalid_input"
    assert err("tracker_draft", dict(base, tone="angry"))["code"] == "invalid_input"
    assert err("tracker_draft", dict(base, kind="ultimatum"))["code"] == "invalid_input"


def test_tracker_draft_missing_unknown_and_hostile_input():
    doc = tracker_doc()
    assert err("tracker_draft", {"tracker": doc})["code"] == "missing_parameter"
    assert err("tracker_draft", {"report_id": "R-1001"})["code"] == "missing_parameter"
    assert err("tracker_draft", {"tracker": doc, "report_id": "ghost", "now": "2026-02-10"})["code"] == "invalid_input"
    assert err("tracker_draft", {"tracker": doc, "report_id": "R-1001", "kind": "reassessment",
                                 "points": [f"point {i}" for i in range(40)]})["code"] == "invalid_input"
    text = ok("tracker_draft", {"tracker": doc, "report_id": "R-1001", "kind": "reassessment",
                                "points": [SECRET_TEXT, "[click](https://www.example.com) <b>bold</b> \u202e"],
                                "assumptions": [SECRET_TEXT]})
    assert_no_secret(text)
    assert "\u202e" not in text and "<b>" not in text and "](https://" not in text
    draft_only = ok("tracker_update", {"report": {"id": "D-1", "title": "Not sent yet"}})["tracker"]
    still_draft = err("tracker_draft", {"tracker": draft_only, "report_id": "D-1", "now": "2026-02-10"})
    assert "still a draft" in still_draft["message"]


def test_tracker_import_csv_builds_tracker_data():
    result = ok("tracker_import_csv", example("tracker_import_csv"))
    assert result["rows"] == 2 and result["skipped"] == 0 and result["report_count"] == 2
    reports = result["tracker"]["reports"]
    assert [r["id"] for r in reports] == ["1001", "1002"]
    assert [r["status"] for r in reports] == ["triaged", "resolved"]
    assert reports[0]["platform"] == "example-platform" and reports[0]["severity_final"] == "high"
    assert result["columns"]["status"] == "state"
    assert result["saved"] is False
    summary = ok("tracker_summary", {"tracker": result["tracker"], "now": "2026-03-01"})
    assert summary["stats"]["total"] == 2


def test_tracker_import_csv_warnings_state_map_and_formula_cells():
    text = ("id,title,state,bounty,currency,created\n"
            "1,=HYPERLINK(\"https://www.example.com\"),Pending triage,100,USD,2026-01-05\n"
            ",no id,New,,,\n"
            "3,Odd state,Teleported,,,2026-01-06\n"
            "4,Bad date,New,,,05/01/2026\n")
    plain = ok("tracker_import_csv", {"text": text, "platform": "example-platform"})
    assert plain["report_count"] == 1 and plain["skipped"] == 3
    mapped = ok("tracker_import_csv", {"text": text, "platform": "example-platform",
                                       "state_map": {"Pending triage": "submitted", "Teleported": "closed"}})
    reports = {r["id"]: r for r in mapped["tracker"]["reports"]}
    assert set(reports) == {"1", "3", "4"} and mapped["skipped"] == 1
    assert reports["1"]["status"] == "submitted" and reports["1"]["title"].startswith("'=")
    assert reports["1"]["bounty_amount"] == "100" and reports["3"]["status"] == "closed"
    assert any("line 3" in warning for warning in mapped["warnings"])
    assert any("line 5" in warning for warning in mapped["warnings"])


def test_tracker_import_csv_missing_invalid_and_hostile_input():
    good = "id,title,state\n1,t,new\n"
    assert err("tracker_import_csv", {"text": good})["code"] == "missing_parameter"
    assert err("tracker_import_csv", {"platform": "p"})["code"] == "missing_parameter"
    assert err("tracker_import_csv", {"text": "title,state\nt,new\n", "platform": "p"})["code"] == "invalid_input"
    assert err("tracker_import_csv", {"text": good, "platform": "p", "state_map": ["new"]})["code"] == "invalid_input"
    assert err("tracker_import_csv", {"text": good, "platform": "p", "state_map": {"new": "hacked"}})["code"] == "invalid_input"
    assert err("tracker_import_csv", {"text": "a" * 1_000_001, "platform": "p"})["code"] == "too_large"
    assert err("tracker_import_csv", {"text": good, "platform": "p" * 100})["code"] == "too_large"
    noisy = (f"id,title,state,severity,{FAKE_TOKEN}\n"
             f"{FAKE_TOKEN},{SECRET_TEXT},new,high,x\n"
             f"2,{SECRET_TEXT},{FAKE_TOKEN},low,x\n"
             "3,\x00\u202e<script>,new,low,x\n")
    result = ok("tracker_import_csv", {"text": noisy, "platform": "example-platform"})
    assert_no_secret(result)
    assert "\u202e" not in json.dumps(result, ensure_ascii=False)
    rows = "id,title,state\n" + "".join(f"{i},Report {i},new\n" for i in range(9000))
    started = time.perf_counter()
    error = err("tracker_import_csv", {"text": rows, "platform": "example-platform"})
    assert error["code"] == "too_large" and time.perf_counter() - started < 4.0
