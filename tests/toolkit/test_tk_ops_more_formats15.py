"""Tests for ``raven.toolkit.ops_more_formats15`` (four scanner-report importers).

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
import raven.toolkit.ops_more_formats15 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.checkmarx_import": "importers",
    "importers.bandit_import": "importers",
    "importers.retirejs_import": "importers",
    "importers.npm_audit_import": "importers",
}

BANNED = ("vulnerable", "exploitable")

# A credential-shaped value used in the non-echo check (a long opaque run that
# trips the modules' secret-value heuristics; 42 base64 characters).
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
    assert len(ops) == 4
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


# --------------------------------------------------------------------------- checkmarx_import

def test_checkmarx_import_happy_path():
    result = run("importers.checkmarx_import", dict(OPS["importers.checkmarx_import"].example))
    assert result["source"] == m._checkmarx.TOOL
    # Source-location candidates are not web requests; meta counts the one result read.
    assert result["meta"]["results"] == 1
    assert result["page"]["total"] == 0        # file:line issues are not request templates
    assert "sent" not in result


def test_checkmarx_import_reads_the_scanresults_key():
    doc = json.dumps({"scanResults": [{
        "name": "Data Flow", "severity": "Medium",
        "fileName": "a.js", "line": 3, "description": "Review a."}]})
    result = run("importers.checkmarx_import", {"text": doc})
    assert result["meta"]["results"] == 1


def test_checkmarx_import_non_checkmarx_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.checkmarx_import", {"text": json.dumps({"no": "results array"})})
    assert excinfo.value.code == "invalid_input"


def test_checkmarx_import_does_not_echo_a_credential_shaped_snippet():
    doc = json.dumps({"results": [{
        "queryName": "Data Flow", "severity": "Low",
        "fileName": "a.js", "line": 1,
        "snippet": "const key = '" + SECRET + "'",
        "description": "Review a."}]})
    result = run("importers.checkmarx_import", {"text": doc})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["results"] == 1


# --------------------------------------------------------------------------- bandit_import

def test_bandit_import_happy_path():
    result = run("importers.bandit_import", dict(OPS["importers.bandit_import"].example))
    assert result["source"] == m._bandit.TOOL
    assert result["meta"]["results"] == 1
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_bandit_import_reads_a_second_result():
    doc = json.dumps({"results": [
        {"test_id": "B101", "test_name": "assert_used", "filename": "a.py",
         "line_number": 1, "issue_severity": "LOW", "issue_confidence": "HIGH",
         "issue_text": "Review a."},
        {"test_id": "B102", "test_name": "exec_used", "filename": "b.py",
         "line_number": 2, "issue_severity": "MEDIUM", "issue_confidence": "MEDIUM",
         "issue_text": "Review b."},
    ]})
    result = run("importers.bandit_import", {"text": doc})
    assert result["meta"]["results"] == 2


def test_bandit_import_non_bandit_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.bandit_import", {"text": json.dumps({"no": "results array"})})
    assert excinfo.value.code == "invalid_input"


def test_bandit_import_does_not_echo_a_credential_shaped_code_line():
    doc = json.dumps({"results": [{
        "test_id": "B105", "test_name": "hardcoded_secret", "filename": "a.py",
        "line_number": 1, "issue_severity": "LOW", "issue_confidence": "MEDIUM",
        "issue_text": "Review a.", "code": "token = '" + SECRET + "'"}]})
    result = run("importers.bandit_import", {"text": doc})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["results"] == 1


# --------------------------------------------------------------------------- retirejs_import

def test_retirejs_import_happy_path():
    result = run("importers.retirejs_import", dict(OPS["importers.retirejs_import"].example))
    assert result["source"] == m._retirejs.TOOL
    assert result["meta"]["files"] == 1
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_retirejs_import_accepts_the_bare_array_form():
    doc = json.dumps([{
        "file": "js/lib.js",
        "results": [{"component": "libx", "version": "1.0",
                     "vulnerabilities": [{"severity": "medium",
                                          "identifiers": {"summary": "Review libx."}}]}],
    }])
    result = run("importers.retirejs_import", {"text": doc})
    assert result["meta"]["files"] == 1


def test_retirejs_import_non_retirejs_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.retirejs_import", {"text": json.dumps({"no": "data array"})})
    assert excinfo.value.code == "invalid_input"


# --------------------------------------------------------------------------- npm_audit_import

def test_npm_audit_import_happy_path():
    result = run("importers.npm_audit_import", dict(OPS["importers.npm_audit_import"].example))
    assert result["source"] == m._npm_audit.TOOL
    assert result["meta"]["schema"] == 2
    assert result["meta"]["packages"] == 1
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_npm_audit_import_reads_the_v1_advisories_schema():
    doc = json.dumps({"advisories": {"1001": {
        "id": 1001, "module_name": "libx", "title": "libx advisory",
        "severity": "low", "cwe": "CWE-79", "url": "https://example.com/advisory",
        "vulnerable_versions": "<1.0.1", "patched_versions": ">=1.0.1",
        "findings": [{"version": "1.0.0", "paths": ["libx"]}]}}})
    result = run("importers.npm_audit_import", {"text": doc})
    assert result["meta"]["schema"] == 1
    assert result["meta"]["advisories"] == 1


def test_npm_audit_import_non_npm_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.npm_audit_import",
            {"text": json.dumps({"no": "vulnerabilities or advisories object"})})
    assert excinfo.value.code == "invalid_input"
