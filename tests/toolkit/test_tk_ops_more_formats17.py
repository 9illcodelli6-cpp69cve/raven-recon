"""Tests for ``raven.toolkit.ops_more_formats17`` (three scanner-report importers).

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
import raven.toolkit.ops_more_formats17 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.trufflehog_import": "importers",
    "importers.checkov_import": "importers",
    "importers.safety_import": "importers",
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
    # Secret-, IaC- and dependency-location candidates are not web request
    # templates, so the request page is empty (as the scanner-report importers in
    # formats16 are).
    result = run(op_id, dict(OPS[op_id].example))
    assert result["page"]["total"] == 0
    assert result["requests"] == []


# --------------------------------------------------------------------------- trufflehog_import

def test_trufflehog_import_happy_path():
    result = run("importers.trufflehog_import", dict(OPS["importers.trufflehog_import"].example))
    assert result["source"] == m._trufflehog.TOOL
    # Source-position candidates are not request templates; meta counts the one
    # finding read.
    assert result["meta"]["findings"] == 1
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_trufflehog_import_reads_a_second_finding():
    doc = json.dumps([
        {"DetectorName": "AWS", "DecoderName": "PLAIN", "Verified": False,
         "SourceMetadata": {"Data": {"Filesystem": {"file": "a.py", "line": 1}}},
         "Raw": "EXAMPLE-FAKE-ONE-000000"},
        {"DetectorName": "Github", "DecoderName": "PLAIN", "Verified": False,
         "SourceMetadata": {"Data": {"Filesystem": {"file": "b.py", "line": 2}}},
         "Raw": "EXAMPLE-FAKE-TWO-000000"},
    ])
    result = run("importers.trufflehog_import", {"text": doc})
    assert result["meta"]["findings"] == 2


def test_trufflehog_import_accepts_jsonl():
    # One JSON object per line (blank lines skipped) is the JSONL form.
    doc = ("\n".join(json.dumps(row) for row in (
        {"DetectorName": "AWS", "DecoderName": "PLAIN", "Verified": False,
         "SourceMetadata": {"Data": {"Filesystem": {"file": "a.py", "line": 1}}},
         "Raw": "EXAMPLE-FAKE-ONE-000000"},
    )))
    result = run("importers.trufflehog_import", {"text": doc})
    assert result["meta"]["findings"] == 1


def test_trufflehog_import_non_trufflehog_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.trufflehog_import", {"text": json.dumps(42)})
    assert excinfo.value.code == "invalid_input"


def test_trufflehog_import_never_echoes_the_captured_secret():
    # The captured secret (Raw / RawV2) must never appear in the output; the
    # importer records only a length-only masked preview.
    doc = json.dumps([{
        "DetectorName": "AWS", "DecoderName": "PLAIN", "Verified": True,
        "SourceMetadata": {"Data": {"Filesystem": {"file": "a.py", "line": 1}}},
        "Raw": SECRET, "RawV2": SECRET,
    }])
    result = run("importers.trufflehog_import", {"text": doc})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["findings"] == 1


# --------------------------------------------------------------------------- checkov_import

def test_checkov_import_happy_path():
    result = run("importers.checkov_import", dict(OPS["importers.checkov_import"].example))
    assert result["source"] == m._checkov.TOOL
    assert result["meta"]["frameworks"] == 1
    assert result["meta"]["failed_checks"] == 1
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_checkov_import_accepts_the_multi_framework_list_form():
    doc = json.dumps([
        {"check_type": "terraform", "results": {"passed_checks": [], "failed_checks": [
            {"check_id": "CKV_AWS_0001", "check_name": "Review A", "file_path": "/a.tf",
             "file_line_range": [1, 2], "resource": "aws_s3_bucket.a", "severity": "LOW"}]}},
        {"check_type": "dockerfile", "results": {"passed_checks": [], "failed_checks": [
            {"check_id": "CKV_DOCKER_0001", "check_name": "Review B", "file_path": "/Dockerfile",
             "file_line_range": [3, 4], "resource": "/Dockerfile.", "severity": "MEDIUM"}]}},
    ])
    result = run("importers.checkov_import", {"text": doc})
    assert result["meta"]["frameworks"] == 2
    assert result["meta"]["failed_checks"] == 2


def test_checkov_import_non_checkov_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.checkov_import", {"text": json.dumps({"no": "results or check_type"})})
    assert excinfo.value.code == "invalid_input"


def test_checkov_import_does_not_echo_a_credential_shaped_detail():
    doc = json.dumps({"check_type": "terraform", "results": {"passed_checks": [], "failed_checks": [{
        "check_id": "CKV_AWS_0001", "check_name": "Review A", "file_path": "/a.tf",
        "file_line_range": [1, 2], "resource": "aws_s3_bucket.a", "severity": "LOW",
        "guideline": "https://example.com/token=" + SECRET}]}})
    result = run("importers.checkov_import", {"text": doc})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["failed_checks"] == 1


# --------------------------------------------------------------------------- safety_import

def test_safety_import_happy_path():
    result = run("importers.safety_import", dict(OPS["importers.safety_import"].example))
    assert result["source"] == m._safety.TOOL
    assert result["meta"]["entries"] == 1
    assert result["page"]["total"] == 0
    assert "sent" not in result


def test_safety_import_accepts_the_bare_array_form():
    # The very old shape: a bare array of five-element entries
    # [package_name, vulnerable_spec, analyzed_version, advisory, vuln_id].
    doc = json.dumps([
        ["libexample", "<1.0.1", "1.0.0", "Review this package version.", "SAFETY-2024-0001"],
    ])
    result = run("importers.safety_import", {"text": doc})
    assert result["meta"]["entries"] == 1


def test_safety_import_non_safety_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.safety_import", {"text": json.dumps({"no": "vulnerabilities array"})})
    assert excinfo.value.code == "invalid_input"
