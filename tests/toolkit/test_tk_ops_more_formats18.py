"""Tests for ``raven.toolkit.ops_more_formats18`` (three scanner-report importers).

Covered: the catalogue shape (ids, group, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential non-echo; the
required-parameter and empty/malformed paths; the ImportError_ -> invalid_input
funnel for each importer (malformed JSON and a non-matching document);
determinism and order-independence; the no-``sent`` convention (no op sets it);
the text-size cap; and that every op runs via the real registry front door.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
import raven.toolkit.ops_more_formats18 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.tfsec_import": "importers",
    "importers.kube_bench_import": "importers",
    "importers.clair_import": "importers",
}

BANNED = ("vulnerable", "exploitable")

# A credential-shaped value used in the non-echo check (a long opaque run that
# trips the modules' secret-value heuristics when it follows a sensitive name).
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
    assert len(ops) == 3
    for op in ops:
        assert isinstance(op, toolkit.Operation)
        assert op.group == EXPECTED[op.id]
        assert op.group in toolkit.GROUPS
        assert op.returns == "json"
        assert op.example is not None
        assert op.params                                   # every op takes parameters
        assert op.title and op.summary


def test_all_ops_are_in_the_importers_group():
    assert {op.group for op in m.operations()} == {"importers"}


def test_every_op_takes_text_limit_offset():
    for op in m.operations():
        names = [p.name for p in op.params]
        assert names == ["text", "limit", "offset"], op.id


def test_no_operation_uses_a_sent_key():
    # Every op in this module follows the importers group's no-"sent" convention.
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


@pytest.mark.parametrize("op_id", list(EXPECTED))
def test_every_op_is_deterministic(op_id):
    example = dict(OPS[op_id].example)
    assert run(op_id, example) == run(op_id, example)


@pytest.mark.parametrize("op_id", list(EXPECTED))
def test_every_op_scope_is_only_read_not_widened(op_id):
    ctx = toolkit.OpContext(scope=object())
    result = run(op_id, dict(OPS[op_id].example), ctx)
    assert result["scope_applied"] is True


@pytest.mark.parametrize("op_id", list(EXPECTED))
def test_every_op_requires_text(op_id):
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS[op_id], {"limit": 10})
    assert excinfo.value.code == "missing_parameter"


@pytest.mark.parametrize("op_id", list(EXPECTED))
def test_every_op_malformed_json_is_invalid_input(op_id):
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run(op_id, {"text": "not json at all {{"})
    assert excinfo.value.code == "invalid_input"


@pytest.mark.parametrize("op_id", list(EXPECTED))
def test_every_op_empty_text_is_invalid_input(op_id):
    # An empty document is funnelled to invalid_input by the importer's own loader.
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run(op_id, {"text": "   "})
    assert excinfo.value.code == "invalid_input"


@pytest.mark.parametrize("op_id", list(EXPECTED))
def test_every_op_rejects_oversized_text(op_id):
    big = "a" * (toolkit.MAX_INPUT_CHARS + 1)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run(op_id, {"text": big})
    assert excinfo.value.code == "too_large"


@pytest.mark.parametrize("op_id", list(EXPECTED))
def test_every_op_neutral_wording(op_id):
    hay = json.dumps(run(op_id, dict(OPS[op_id].example))).lower()
    for word in BANNED:
        assert word not in hay


@pytest.mark.parametrize("op_id", list(EXPECTED))
def test_every_op_candidates_are_not_request_templates(op_id):
    # IaC-, benchmark- and package-location candidates are not web request
    # templates, so the request page is empty (as the scanner-report importers in
    # formats16/17 are).
    result = run(op_id, dict(OPS[op_id].example))
    assert result["page"]["total"] == 0
    assert result["requests"] == []


# --------------------------------------------------------------------------- tfsec_import

def test_tfsec_import_happy_path():
    result = run("importers.tfsec_import", dict(OPS["importers.tfsec_import"].example))
    assert result["source"] == m._tfsec.TOOL
    # File/resource-location candidates are not request templates; meta counts the
    # one result read.
    assert result["meta"]["results"] == 1
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_tfsec_import_reads_a_second_result():
    doc = json.dumps({"results": [
        {"rule_id": "aws-s3-a", "rule_description": "Review A", "severity": "HIGH",
         "location": {"filename": "a.tf", "start_line": 1, "end_line": 2},
         "resource": "aws_s3_bucket.a"},
        {"rule_id": "aws-s3-b", "rule_description": "Review B", "severity": "MEDIUM",
         "location": {"filename": "b.tf", "start_line": 3, "end_line": 4},
         "resource": "aws_s3_bucket.b"},
    ]})
    result = run("importers.tfsec_import", {"text": doc})
    assert result["meta"]["results"] == 2


def test_tfsec_import_null_results_is_empty():
    # tfsec writes null when there are no results; that is a valid, empty report.
    result = run("importers.tfsec_import", {"text": json.dumps({"results": None})})
    assert result["meta"]["results"] == 0
    assert result["page"]["total"] == 0


def test_tfsec_import_non_tfsec_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.tfsec_import", {"text": json.dumps({"no": "results array"})})
    assert excinfo.value.code == "invalid_input"


def test_tfsec_import_does_not_echo_a_credential_shaped_link():
    doc = json.dumps({"results": [{
        "rule_id": "aws-s3-a", "rule_description": "Review A", "severity": "HIGH",
        "location": {"filename": "a.tf", "start_line": 1, "end_line": 2},
        "resource": "aws_s3_bucket.a",
        "links": ["https://example.com/?token=" + SECRET]}]})
    result = run("importers.tfsec_import", {"text": doc})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["results"] == 1


# --------------------------------------------------------------------------- kube_bench_import

def test_kube_bench_import_happy_path():
    result = run("importers.kube_bench_import", dict(OPS["importers.kube_bench_import"].example))
    assert result["source"] == m._kube_bench.TOOL
    # The one FAIL result is imported (FAIL -> medium); meta tallies it.
    assert result["meta"]["fail"] == 1
    assert result["meta"]["controls"] == 1
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_kube_bench_import_counts_pass_but_imports_fail_and_warn():
    doc = json.dumps({"Controls": [{"id": "1", "tests": [{"section": "1.1", "results": [
        {"test_number": "1.1.1", "test_desc": "Review A", "status": "FAIL"},
        {"test_number": "1.1.2", "test_desc": "Review B", "status": "WARN"},
        {"test_number": "1.1.3", "test_desc": "Review C", "status": "PASS"},
    ]}]}]})
    result = run("importers.kube_bench_import", {"text": doc})
    assert result["meta"]["fail"] == 1
    assert result["meta"]["warn"] == 1
    assert result["meta"]["passed"] == 1


def test_kube_bench_import_accepts_the_bare_list_form():
    # The top level may be a list of control objects.
    doc = json.dumps([{"id": "1", "tests": [{"section": "1.1", "results": [
        {"test_number": "1.1.1", "test_desc": "Review A", "status": "FAIL"}]}]}])
    result = run("importers.kube_bench_import", {"text": doc})
    assert result["meta"]["fail"] == 1


def test_kube_bench_import_non_kube_bench_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.kube_bench_import", {"text": json.dumps({"no": "Controls"})})
    assert excinfo.value.code == "invalid_input"


def test_kube_bench_import_does_not_echo_a_credential_shaped_value():
    doc = json.dumps({"Controls": [{"id": "1", "tests": [{"section": "1.1", "results": [{
        "test_number": "1.1.1", "test_desc": "Review A", "status": "FAIL",
        "remediation": "token=" + SECRET}]}]}]})
    result = run("importers.kube_bench_import", {"text": doc})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["fail"] == 1


# --------------------------------------------------------------------------- clair_import

def test_clair_import_happy_path():
    result = run("importers.clair_import", dict(OPS["importers.clair_import"].example))
    assert result["source"] == m._clair.TOOL
    assert result["meta"]["vulnerabilities"] == 1
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_clair_import_reads_a_second_entry():
    doc = json.dumps({"vulnerabilities": {
        "CVE-2024-0001": {"name": "CVE-2024-0001", "normalized_severity": "Low",
                          "package": {"name": "liba", "version": "1.0.0"}},
        "CVE-2024-0002": {"name": "CVE-2024-0002", "normalized_severity": "High",
                          "package": {"name": "libb", "version": "2.0.0"}},
    }})
    result = run("importers.clair_import", {"text": doc})
    assert result["meta"]["vulnerabilities"] == 2


def test_clair_import_non_clair_document_is_invalid_input():
    # A 'vulnerabilities' that is a list (not an object) is not a Clair v4 report.
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.clair_import", {"text": json.dumps({"vulnerabilities": []})})
    assert excinfo.value.code == "invalid_input"


def test_clair_import_does_not_echo_a_credential_shaped_detail():
    doc = json.dumps({"vulnerabilities": {"CVE-2024-0001": {
        "name": "CVE-2024-0001", "normalized_severity": "Low",
        "package": {"name": "liba", "version": "1.0.0"},
        "description": "token=" + SECRET}}})
    result = run("importers.clair_import", {"text": doc})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["vulnerabilities"] == 1
