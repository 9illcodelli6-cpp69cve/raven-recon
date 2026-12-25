"""Tests for ``raven.toolkit.ops_more_formats19`` (three scanner-report importers).

Covered: the catalogue shape (ids, group, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential non-echo; the
required-parameter and empty/malformed paths; the ImportError_ -> invalid_input
funnel for each importer (malformed input and a non-matching document);
determinism and order-independence; the no-``sent`` convention (no op sets it);
the text-size cap; and that every op runs via the real registry front door.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
import raven.toolkit.ops_more_formats19 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.govulncheck_import": "importers",
    "importers.cargo_audit_import": "importers",
    "importers.sonarqube_import": "importers",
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


# cargo-audit and sonarqube reject an empty document through their own loader;
# govulncheck deliberately treats an empty stream as valid (it yields no leads),
# so it is covered by its own test below.
@pytest.mark.parametrize("op_id", ["importers.cargo_audit_import", "importers.sonarqube_import"])
def test_cargo_and_sonar_empty_text_is_invalid_input(op_id):
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run(op_id, {"text": "   "})
    assert excinfo.value.code == "invalid_input"


def test_govulncheck_import_empty_stream_is_a_valid_empty_result():
    # govulncheck's streaming loader allows an empty stream: no advisories, no error.
    result = run("importers.govulncheck_import", {"text": "   "})
    assert result["meta"]["messages"] == 0
    assert result["meta"]["advisories"] == 0
    assert result["page"]["total"] == 0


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
    # Dependency- and source-location candidates are not web request templates, so
    # the request page is empty (as the scanner-report importers in formats18 are).
    result = run(op_id, dict(OPS[op_id].example))
    assert result["page"]["total"] == 0
    assert result["requests"] == []


# --------------------------------------------------------------------------- govulncheck_import

def test_govulncheck_import_happy_path():
    result = run("importers.govulncheck_import", dict(OPS["importers.govulncheck_import"].example))
    assert result["source"] == m._govulncheck.TOOL
    # One osv advisory record read and one advisory recovered; no findings message.
    assert result["meta"]["messages"] == 1
    assert result["meta"]["advisories"] == 1
    assert result["meta"]["findings"] == 0
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_govulncheck_import_reads_a_second_advisory():
    # Two concatenated osv messages (govulncheck's streaming protocol).
    doc = (json.dumps({"osv": {"id": "GO-2024-0001", "summary": "Review A",
                               "affected": [{"package": {"name": "example.com/a"}}]}})
           + "\n"
           + json.dumps({"osv": {"id": "GO-2024-0002", "summary": "Review B",
                                 "affected": [{"package": {"name": "example.com/b"}}]}}))
    result = run("importers.govulncheck_import", {"text": doc})
    assert result["meta"]["messages"] == 2
    assert result["meta"]["advisories"] == 2


def test_govulncheck_import_non_govulncheck_document_is_invalid_input():
    # A JSON array of non-object members is not a readable govulncheck stream.
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.govulncheck_import", {"text": "[1, 2, 3"})
    assert excinfo.value.code == "invalid_input"


def test_govulncheck_import_does_not_echo_a_credential_shaped_reference():
    doc = json.dumps({"osv": {
        "id": "GO-2024-0001", "summary": "Review A",
        "affected": [{"package": {"name": "example.com/a"}}],
        "database_specific": {"url": "https://example.com/?token=" + SECRET}}})
    result = run("importers.govulncheck_import", {"text": doc})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["advisories"] == 1


# --------------------------------------------------------------------------- cargo_audit_import

def test_cargo_audit_import_happy_path():
    result = run("importers.cargo_audit_import", dict(OPS["importers.cargo_audit_import"].example))
    assert result["source"] == m._cargo_audit.TOOL
    # The one vulnerabilities.list entry is imported; no warnings in the example.
    assert result["meta"]["vulnerabilities"] == 1
    assert result["meta"]["warnings_imported"] == 0
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_cargo_audit_import_reads_a_second_entry():
    doc = json.dumps({"vulnerabilities": {"count": 2, "list": [
        {"advisory": {"id": "RUSTSEC-2024-0001", "title": "Review A", "cvss": "5.0"},
         "package": {"name": "liba", "version": "1.0.0"}, "versions": {"patched": []}},
        {"advisory": {"id": "RUSTSEC-2024-0002", "title": "Review B", "cvss": "8.0"},
         "package": {"name": "libb", "version": "2.0.0"}, "versions": {"patched": []}},
    ]}, "warnings": {}})
    result = run("importers.cargo_audit_import", {"text": doc})
    assert result["meta"]["vulnerabilities"] == 2


def test_cargo_audit_import_non_cargo_audit_document_is_invalid_input():
    # No vulnerabilities or warnings object: not a cargo-audit report.
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.cargo_audit_import", {"text": json.dumps({"no": "vulns or warnings"})})
    assert excinfo.value.code == "invalid_input"


def test_cargo_audit_import_does_not_echo_a_credential_shaped_detail():
    doc = json.dumps({"vulnerabilities": {"count": 1, "list": [{
        "advisory": {"id": "RUSTSEC-2024-0001", "title": "Review A",
                     "description": "token=" + SECRET, "cvss": "5.0"},
        "package": {"name": "liba", "version": "1.0.0"}, "versions": {"patched": []}}]},
        "warnings": {}})
    result = run("importers.cargo_audit_import", {"text": doc})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["vulnerabilities"] == 1


# --------------------------------------------------------------------------- sonarqube_import

def test_sonarqube_import_happy_path():
    result = run("importers.sonarqube_import", dict(OPS["importers.sonarqube_import"].example))
    assert result["source"] == m._sonarqube.TOOL
    # The one VULNERABILITY issue is read; nothing ignored.
    assert result["meta"]["issues_read"] == 1
    assert result["meta"]["ignored_types"] == {}
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_sonarqube_import_counts_ignored_non_security_types():
    doc = json.dumps({"issues": [
        {"key": "A", "rule": "java:S2076", "severity": "CRITICAL",
         "component": "proj:a.java", "project": "proj", "line": 1,
         "message": "Review A", "type": "VULNERABILITY"},
        {"key": "B", "rule": "java:S1234", "severity": "MINOR",
         "component": "proj:b.java", "project": "proj", "line": 2,
         "message": "Review B", "type": "CODE_SMELL"},
    ]})
    result = run("importers.sonarqube_import", {"text": doc})
    assert result["meta"]["issues_read"] == 2
    assert result["meta"]["ignored_types"] == {"CODE_SMELL": 1}


def test_sonarqube_import_non_sonarqube_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.sonarqube_import", {"text": json.dumps({"no": "issues array"})})
    assert excinfo.value.code == "invalid_input"


def test_sonarqube_import_does_not_echo_a_credential_shaped_message():
    doc = json.dumps({"issues": [{
        "key": "A", "rule": "java:S2076", "severity": "CRITICAL",
        "component": "proj:a.java", "project": "proj", "line": 1,
        "message": "token=" + SECRET, "type": "VULNERABILITY"}]})
    result = run("importers.sonarqube_import", {"text": doc})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["issues_read"] == 1
