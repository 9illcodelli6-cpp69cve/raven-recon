"""Tests for ``raven.toolkit.ops_more_formats12`` (five wrappers, three groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction /
non-echo; the graceful-degradation, bad-input and required-parameter paths;
the ImportError_ -> invalid_input funnel for the two scanner importers;
determinism and order-independence; the no-``sent`` convention (no op sets it);
the required-string cap; and the result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
import raven.toolkit.ops_more_formats12 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.access_log_import": "importers",
    "importers.semgrep_import": "importers",
    "importers.gitleaks_import": "importers",
    "reqlab.mime_parse": "reqlab",
    "reportkit.findings_summary": "reportkit",
}

BANNED = ("vulnerable", "exploitable")

# A credential-shaped value used in redaction / non-echo checks (a long opaque
# run that trips the modules' secret-value heuristics; 42 base64 characters).
SECRET = "ABCDEFGHIJ1234567890KLMNOPQRSTUV0123456789"


def run(op_id, params, ctx=None):
    """Validate params through the registry, then run the operation."""
    op = OPS[op_id]
    clean = toolkit.validate_params(op, params)
    return op.run(clean, ctx or toolkit.OpContext())


# --------------------------------------------------------------------------- catalogue

def test_module_exports_only_operations():
    assert m.__all__ == ["operations"]


def test_operations_shape():
    ops = m.operations()
    assert [op.id for op in ops] == list(EXPECTED)        # stable order
    assert len(ops) == 5
    for op in ops:
        assert isinstance(op, toolkit.Operation)
        assert op.group == EXPECTED[op.id]
        assert op.group in toolkit.GROUPS
        assert op.returns == "json"
        assert op.example is not None
        assert op.params                                   # every op takes parameters
        assert op.title and op.summary


def test_no_operation_uses_a_sent_key():
    # Every op in this module follows its group's no-"sent" convention.
    for op in m.operations():
        result = run(op.id, dict(op.example))
        assert "sent" not in result, op.id


def test_every_operation_runs_via_the_registry():
    # Register, run through run_operation (the real front door), then clean up.
    for op in m.operations():
        toolkit.register(op, replace_existing=True)
    try:
        for op in m.operations():
            env = toolkit.run_operation(op.id, dict(op.example))
            assert env["ok"] is True, env
            assert env["operation"] == op.id
            assert env["returns"] == "json"
    finally:
        for op_id in EXPECTED:
            toolkit.unregister(op_id)


def test_module_docstring_states_the_golden_rule():
    assert "never verdicts" in (m.__doc__ or "")


def test_every_example_is_neutral_and_sent_free():
    for op in m.operations():
        hay = json.dumps(run(op.id, dict(op.example))).lower()
        for word in BANNED:
            assert word not in hay, op.id


# --------------------------------------------------------------------------- access_log_import

def test_access_log_import_happy_path():
    result = run("importers.access_log_import",
                 dict(OPS["importers.access_log_import"].example))
    assert result["source"] == m._access_log.SOURCE
    # Two distinct method+path lines -> two request records, host from the referer.
    assert result["page"]["total"] == 2
    methods = {r["method"] for r in result["requests"]}
    assert methods == {"GET"}
    assert result["requests"][0]["url"].startswith("https://app.example.com/")
    assert "sent" not in result


def test_access_log_import_paging_limits_requests():
    lines = "\n".join(
        f'198.51.100.23 - - [10/Oct/2024:13:55:3{i} +0000] "GET /p{i} HTTP/1.1" 200 10 '
        f'"https://app.example.com/" "agent"'
        for i in range(5)
    )
    result = run("importers.access_log_import", {"text": lines + "\n", "limit": 2})
    assert result["page"]["total"] == 5
    assert len(result["requests"]) == 2
    assert result["page"]["omitted"] == 3


def test_access_log_import_masks_secret_query_value():
    # A credential-named query value in a captured request path is masked.
    line = (f'198.51.100.23 - - [10/Oct/2024:13:55:36 +0000] '
            f'"GET /cb?token={SECRET} HTTP/1.1" 200 10 "https://app.example.com/" "agent"\n')
    result = run("importers.access_log_import", {"text": line})
    assert SECRET not in json.dumps(result)


def test_access_log_import_junk_input_does_not_raise():
    # A line that is not log grammar is skipped and counted, never raised.
    result = run("importers.access_log_import", {"text": "this is not an access log line"})
    assert result["page"]["total"] == 0


def test_access_log_import_is_deterministic():
    example = dict(OPS["importers.access_log_import"].example)
    assert (run("importers.access_log_import", example)
            == run("importers.access_log_import", example))


def test_access_log_import_scope_is_only_read_not_widened():
    ctx = toolkit.OpContext(scope=object())
    result = run("importers.access_log_import",
                 dict(OPS["importers.access_log_import"].example), ctx)
    assert result["scope_applied"] is True


def test_access_log_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.access_log_import"], {"limit": 10})
    assert excinfo.value.code == "missing_parameter"


def test_access_log_import_neutral_wording():
    result = run("importers.access_log_import",
                 dict(OPS["importers.access_log_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


# --------------------------------------------------------------------------- semgrep_import

def test_semgrep_import_happy_path():
    result = run("importers.semgrep_import", dict(OPS["importers.semgrep_import"].example))
    assert result["source"] == m._semgrep.TOOL
    # Source-location findings are not web requests; the result counts them in meta.
    assert result["meta"]["results"] == 1
    assert "sent" not in result


def test_semgrep_import_malformed_json_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.semgrep_import", {"text": "not json at all {{"})
    assert excinfo.value.code == "invalid_input"


def test_semgrep_import_non_semgrep_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.semgrep_import", {"text": json.dumps({"no": "results array"})})
    assert excinfo.value.code == "invalid_input"


def test_semgrep_import_is_deterministic():
    example = dict(OPS["importers.semgrep_import"].example)
    assert (run("importers.semgrep_import", example)
            == run("importers.semgrep_import", example))


def test_semgrep_import_scope_is_only_read_not_widened():
    ctx = toolkit.OpContext(scope=object())
    result = run("importers.semgrep_import", dict(OPS["importers.semgrep_import"].example), ctx)
    assert result["scope_applied"] is True


def test_semgrep_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.semgrep_import"], {"limit": 10})
    assert excinfo.value.code == "missing_parameter"


def test_semgrep_import_neutral_wording():
    result = run("importers.semgrep_import", dict(OPS["importers.semgrep_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


# --------------------------------------------------------------------------- gitleaks_import

def test_gitleaks_import_happy_path():
    result = run("importers.gitleaks_import", dict(OPS["importers.gitleaks_import"].example))
    assert result["source"] == m._gitleaks.TOOL
    assert result["meta"]["findings"] == 1
    assert "sent" not in result


def test_gitleaks_import_never_emits_a_captured_secret():
    doc = json.dumps([{
        "RuleID": "generic-api-key",
        "Description": "Detected a generic API key.",
        "File": "config/settings.py",
        "StartLine": 1,
        "EndLine": 1,
        "Secret": SECRET,
        "Match": "api_key = " + SECRET,
        "Author": "Jane Researcher",
        "Email": "jane@example.test",
    }])
    result = run("importers.gitleaks_import", {"text": doc})
    dumped = json.dumps(result)
    assert SECRET not in dumped
    assert "Jane Researcher" not in dumped
    assert "jane@example.test" not in dumped


def test_gitleaks_import_malformed_json_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.gitleaks_import", {"text": "}{ not json"})
    assert excinfo.value.code == "invalid_input"


def test_gitleaks_import_non_array_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.gitleaks_import", {"text": json.dumps({"not": "an array"})})
    assert excinfo.value.code == "invalid_input"


def test_gitleaks_import_is_deterministic():
    example = dict(OPS["importers.gitleaks_import"].example)
    assert (run("importers.gitleaks_import", example)
            == run("importers.gitleaks_import", example))


def test_gitleaks_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.gitleaks_import"], {})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- mime_parse

def test_mime_parse_happy_path():
    result = run("reqlab.mime_parse", dict(OPS["reqlab.mime_parse"].example))
    assert result["valid"] is True
    assert result["full_type"] == "application/json"
    assert result["top_type"] == "application"
    assert result["subtype"] == "json"
    assert "sent" not in result


def test_mime_parse_reads_parameters_and_suffix():
    result = run("reqlab.mime_parse", {"value": "application/vnd.api+json; charset=utf-8"})
    assert result["valid"] is True
    assert result["suffix"] == "+json"
    assert result["has_suffix"] is True
    assert result["parameters"]["charset"] == "utf-8"


def test_mime_parse_malformed_value_does_not_raise():
    # A value that is not type/subtype yields valid=False with a neutral note.
    result = run("reqlab.mime_parse", {"value": "not-a-media-type"})
    assert result["valid"] is False
    assert result["notes"]


def test_mime_parse_is_deterministic():
    example = dict(OPS["reqlab.mime_parse"].example)
    assert run("reqlab.mime_parse", example) == run("reqlab.mime_parse", example)


def test_mime_parse_neutral_wording():
    result = run("reqlab.mime_parse", {"value": "multipart/form-data; boundary=x"})
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_mime_parse_requires_value():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.mime_parse"], {})
    assert excinfo.value.code == "missing_parameter"


def test_mime_parse_rejects_empty_value():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.mime_parse", {"value": "   "})


def test_mime_parse_rejects_oversized_value():
    big = "x" * (m._mime_tool.MAX_INPUT + 1)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.mime_parse", {"value": big})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- findings_summary

def test_findings_summary_happy_path():
    result = run("reportkit.findings_summary", dict(OPS["reportkit.findings_summary"].example))
    assert result["total"] == 1
    assert result["by_severity"]["low"] == 1
    assert result["by_analyzer"]["headers"] == 1
    assert result["by_kind"]["headers.csp"] == 1
    assert "sent" not in result


def test_findings_summary_counts_several_findings():
    findings = [
        {"analyzer": "headers", "kind": "headers.csp", "severity": "low"},
        {"analyzer": "headers", "kind": "headers.csp", "severity": "low"},
        {"analyzer": "ssrf_surface", "kind": "ssrf.surface", "severity": "medium"},
    ]
    result = run("reportkit.findings_summary", {"findings": findings})
    assert result["total"] == 3
    assert result["by_severity"]["low"] == 2
    assert result["by_severity"]["medium"] == 1
    assert result["by_kind"]["headers.csp"] == 2
    assert result["distinct_analyzers"] == 2


def test_findings_summary_honours_top_n():
    findings = [{"analyzer": "a", "kind": f"k{i}", "severity": "info"} for i in range(5)]
    result = run("reportkit.findings_summary", {"findings": findings, "top_n": 2})
    assert len(result["top_kinds"]) == 2


def test_findings_summary_empty_array_is_tolerated():
    result = run("reportkit.findings_summary", {"findings": []})
    assert result["total"] == 0


def test_findings_summary_junk_findings_do_not_raise():
    result = run("reportkit.findings_summary", {"findings": 12345})
    assert "total" in result
    # A non-list is counted as one empty finding under the unknown bucket.
    assert result["by_severity"]["unknown"] >= 1


def test_findings_summary_order_independent_counts():
    a = [{"analyzer": "x", "kind": "k1", "severity": "low"},
         {"analyzer": "y", "kind": "k2", "severity": "high"}]
    b = list(reversed(a))
    ra = run("reportkit.findings_summary", {"findings": a})
    rb = run("reportkit.findings_summary", {"findings": b})
    assert ra["by_severity"] == rb["by_severity"]
    assert ra["by_analyzer"] == rb["by_analyzer"]
    assert ra["by_kind"] == rb["by_kind"]


def test_findings_summary_is_deterministic():
    example = dict(OPS["reportkit.findings_summary"].example)
    assert (run("reportkit.findings_summary", example)
            == run("reportkit.findings_summary", example))


def test_findings_summary_neutral_wording():
    result = run("reportkit.findings_summary", dict(OPS["reportkit.findings_summary"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_findings_summary_requires_findings():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.findings_summary"], {})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- guards

def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    assert m._fit({"ok": True}, "the result") == {"ok": True}


def test_require_rejects_empty_string():
    assert m._require("x", "p") == "x"
    with pytest.raises(toolkit.ToolkitError):
        m._require("   ", "p")
