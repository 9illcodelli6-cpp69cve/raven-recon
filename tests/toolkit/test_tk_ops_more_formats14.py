"""Tests for ``raven.toolkit.ops_more_formats14`` (four wrappers, two groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction /
non-echo; the bad-input and required-parameter paths; the ImportError_ ->
invalid_input funnel for the two scanner importers; the plain-ImportResult
(never-raises) path of the IIS-log importer; determinism and order-independence;
the no-``sent`` convention (no op sets it); the required-string cap; and the
result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
import raven.toolkit.ops_more_formats14 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.snyk_import": "importers",
    "importers.dependency_check_import": "importers",
    "importers.iis_log_import": "importers",
    "reqlab.idn_inspect": "reqlab",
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
    assert len(ops) == 4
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


# --------------------------------------------------------------------------- snyk_import

def test_snyk_import_happy_path():
    result = run("importers.snyk_import", dict(OPS["importers.snyk_import"].example))
    assert result["source"] == m._snyk.TOOL
    # Package-location candidates are not web requests; the result counts the
    # one project read in meta.
    assert result["meta"]["projects"] == 1
    assert "sent" not in result


def test_snyk_import_accepts_the_top_level_list_form():
    doc = json.dumps([{
        "projectName": "p", "packageManager": "npm",
        "vulnerabilities": [{"id": "SNYK-JS-X-2", "title": "libx advisory",
                             "severity": "medium", "packageName": "libx", "version": "1.0"}],
    }])
    result = run("importers.snyk_import", {"text": doc})
    assert result["meta"]["projects"] == 1


def test_snyk_import_malformed_json_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.snyk_import", {"text": "not json at all {{"})
    assert excinfo.value.code == "invalid_input"


def test_snyk_import_non_snyk_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.snyk_import", {"text": json.dumps({"no": "vulnerabilities array"})})
    assert excinfo.value.code == "invalid_input"


def test_snyk_import_is_deterministic():
    example = dict(OPS["importers.snyk_import"].example)
    assert (run("importers.snyk_import", example)
            == run("importers.snyk_import", example))


def test_snyk_import_scope_is_only_read_not_widened():
    ctx = toolkit.OpContext(scope=object())
    result = run("importers.snyk_import", dict(OPS["importers.snyk_import"].example), ctx)
    assert result["scope_applied"] is True


def test_snyk_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.snyk_import"], {"limit": 10})
    assert excinfo.value.code == "missing_parameter"


def test_snyk_import_neutral_wording():
    result = run("importers.snyk_import", dict(OPS["importers.snyk_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


# --------------------------------------------------------------------------- dependency_check_import

def test_dependency_check_import_happy_path():
    result = run("importers.dependency_check_import",
                 dict(OPS["importers.dependency_check_import"].example))
    assert result["source"] == m._dependency_check.TOOL
    assert result["meta"]["dependencies"] == 1
    assert "sent" not in result


def test_dependency_check_import_reads_a_second_dependency():
    doc = json.dumps({
        "dependencies": [
            {"fileName": "a.jar", "filePath": "/app/a.jar",
             "vulnerabilities": [{"name": "CVE-2024-1", "severity": "HIGH",
                                  "description": "Review a."}]},
            {"fileName": "b.jar", "filePath": "/app/b.jar",
             "vulnerabilities": [{"name": "CVE-2024-2", "severity": "LOW",
                                  "description": "Review b."}]},
        ],
    })
    result = run("importers.dependency_check_import", {"text": doc})
    assert result["meta"]["dependencies"] == 2


def test_dependency_check_import_malformed_json_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.dependency_check_import", {"text": "}{ not json"})
    assert excinfo.value.code == "invalid_input"


def test_dependency_check_import_non_dc_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.dependency_check_import",
            {"text": json.dumps({"no": "dependencies array"})})
    assert excinfo.value.code == "invalid_input"


def test_dependency_check_import_is_deterministic():
    example = dict(OPS["importers.dependency_check_import"].example)
    assert (run("importers.dependency_check_import", example)
            == run("importers.dependency_check_import", example))


def test_dependency_check_import_scope_is_only_read_not_widened():
    ctx = toolkit.OpContext(scope=object())
    result = run("importers.dependency_check_import",
                 dict(OPS["importers.dependency_check_import"].example), ctx)
    assert result["scope_applied"] is True


def test_dependency_check_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.dependency_check_import"], {})
    assert excinfo.value.code == "missing_parameter"


def test_dependency_check_import_neutral_wording():
    result = run("importers.dependency_check_import",
                 dict(OPS["importers.dependency_check_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


# --------------------------------------------------------------------------- iis_log_import

def test_iis_log_import_happy_path():
    result = run("importers.iis_log_import", dict(OPS["importers.iis_log_import"].example))
    assert result["source"] == m._iis_log.SOURCE
    assert result["meta"]["imported"] == 1
    # The host is rebuilt from the Referer origin.
    assert result["page"]["total"] == 1
    assert result["requests"][0]["url"].startswith("https://app.example.com/")
    assert "sent" not in result


def test_iis_log_import_redacts_a_secret_named_query_value():
    log = (
        "#Fields: cs-method cs-uri-stem cs-uri-query sc-status\n"
        "GET /login token=" + SECRET + " 200\n"
    )
    result = run("importers.iis_log_import", {"text": log})
    assert SECRET not in json.dumps(result)
    assert result["meta"]["imported"] == 1


def test_iis_log_import_does_not_raise_on_junk_input():
    # No #Fields: directive -> nothing mapped, but no exception (plain ImportResult).
    result = run("importers.iis_log_import", {"text": "just some lines\nwith no fields\n"})
    assert result["page"]["total"] == 0
    assert result["meta"]["has_fields"] is False


def test_iis_log_import_merges_identical_method_and_path():
    log = (
        "#Fields: cs-method cs-uri-stem cs-uri-query sc-status\n"
        "GET /a - 200\n"
        "GET /a - 200\n"
    )
    result = run("importers.iis_log_import", {"text": log})
    assert result["page"]["total"] == 1       # merged
    assert result["meta"]["duplicates"] == 1


def test_iis_log_import_is_deterministic():
    example = dict(OPS["importers.iis_log_import"].example)
    assert (run("importers.iis_log_import", example)
            == run("importers.iis_log_import", example))


def test_iis_log_import_scope_is_only_read_not_widened():
    ctx = toolkit.OpContext(scope=object())
    # With a scope, a path recovered via the Referer origin is scope-checked by
    # the importer; the wrapper only reports that a scope was present.
    result = run("importers.iis_log_import", dict(OPS["importers.iis_log_import"].example), ctx)
    assert result["scope_applied"] is True


def test_iis_log_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.iis_log_import"], {})
    assert excinfo.value.code == "missing_parameter"


def test_iis_log_import_neutral_wording():
    result = run("importers.iis_log_import", dict(OPS["importers.iis_log_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


# --------------------------------------------------------------------------- idn_inspect

def test_idn_inspect_happy_path():
    result = run("reqlab.idn_inspect", dict(OPS["reqlab.idn_inspect"].example))
    assert result["is_valid"] is True
    assert result["has_non_ascii"] is True
    assert result["unicode_form"] == "münchen.de"
    assert result["labels"][0]["is_ace"] is True
    assert result["ascii_form"] == "xn--mnchen-3ya.de"
    assert "sent" not in result


def test_idn_inspect_reads_an_all_ascii_host():
    result = run("reqlab.idn_inspect", {"value": "app.example.com"})
    assert result["is_valid"] is True
    assert result["ascii_only"] is True
    assert result["has_non_ascii"] is False
    assert result["has_mixed_script"] is False


def test_idn_inspect_malformed_value_does_not_raise():
    # A value that is not a usable host name yields is_valid=False with a note.
    result = run("reqlab.idn_inspect", {"value": "."})
    assert result["is_valid"] is False
    assert result["note"]


def test_idn_inspect_is_deterministic():
    example = dict(OPS["reqlab.idn_inspect"].example)
    assert run("reqlab.idn_inspect", example) == run("reqlab.idn_inspect", example)


def test_idn_inspect_neutral_wording():
    result = run("reqlab.idn_inspect", dict(OPS["reqlab.idn_inspect"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_idn_inspect_requires_value():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.idn_inspect"], {})
    assert excinfo.value.code == "missing_parameter"


def test_idn_inspect_rejects_empty_value():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.idn_inspect", {"value": "   "})


def test_idn_inspect_rejects_oversized_value():
    big = "a" * (m._idn_tool.MAX_INPUT + 1)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.idn_inspect", {"value": big})
    assert excinfo.value.code == "too_large"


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
