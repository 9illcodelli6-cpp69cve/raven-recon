"""Tests for ``raven.toolkit.ops_more_formats13`` (five wrappers, two groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction /
non-echo; the bad-input and required-parameter paths; the ImportError_ ->
invalid_input funnel for the four scanner importers; determinism and
order-independence; the no-``sent`` convention (no op sets it); the
required-string cap; and the result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
import raven.toolkit.ops_more_formats13 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.trivy_import": "importers",
    "importers.nikto_import": "importers",
    "importers.testssl_import": "importers",
    "importers.wpscan_import": "importers",
    "reqlab.ip_inspect": "reqlab",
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


# --------------------------------------------------------------------------- trivy_import

def test_trivy_import_happy_path():
    result = run("importers.trivy_import", dict(OPS["importers.trivy_import"].example))
    assert result["source"] == m._trivy.TOOL
    # Package-location candidates are not web requests; the result counts the
    # Result read in meta.
    assert result["meta"]["results"] == 1
    assert "sent" not in result


def test_trivy_import_accepts_the_top_level_list_form():
    doc = json.dumps([{
        "Target": "img (debian 12)", "Class": "os-pkgs", "Type": "debian",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-2024-0002", "PkgName": "libx",
                             "InstalledVersion": "1.0", "Severity": "MEDIUM",
                             "Title": "libx advisory"}],
    }])
    result = run("importers.trivy_import", {"text": doc})
    assert result["meta"]["results"] == 1


def test_trivy_import_malformed_json_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.trivy_import", {"text": "not json at all {{"})
    assert excinfo.value.code == "invalid_input"


def test_trivy_import_non_trivy_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.trivy_import", {"text": json.dumps({"no": "results array"})})
    assert excinfo.value.code == "invalid_input"


def test_trivy_import_is_deterministic():
    example = dict(OPS["importers.trivy_import"].example)
    assert (run("importers.trivy_import", example)
            == run("importers.trivy_import", example))


def test_trivy_import_scope_is_only_read_not_widened():
    ctx = toolkit.OpContext(scope=object())
    result = run("importers.trivy_import", dict(OPS["importers.trivy_import"].example), ctx)
    assert result["scope_applied"] is True


def test_trivy_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.trivy_import"], {"limit": 10})
    assert excinfo.value.code == "missing_parameter"


def test_trivy_import_neutral_wording():
    result = run("importers.trivy_import", dict(OPS["importers.trivy_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


# --------------------------------------------------------------------------- nikto_import

def test_nikto_import_happy_path():
    result = run("importers.nikto_import", dict(OPS["importers.nikto_import"].example))
    assert result["source"] == m._nikto.TOOL
    assert result["meta"]["hosts"] == 1
    # A port-443 entry with a method yields one request template, host rebuilt.
    assert result["page"]["total"] == 1
    assert result["requests"][0]["url"].startswith("https://app.example.com/")
    assert "sent" not in result


def test_nikto_import_accepts_the_array_of_hosts_form():
    doc = json.dumps([{"host": "a.example.com", "port": 443,
                       "vulnerabilities": [{"id": "1", "method": "GET", "url": "/",
                                            "msg": "A review note."}]}])
    result = run("importers.nikto_import", {"text": doc})
    assert result["meta"]["hosts"] == 1


def test_nikto_import_malformed_json_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.nikto_import", {"text": "}{ not json"})
    assert excinfo.value.code == "invalid_input"


def test_nikto_import_non_nikto_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.nikto_import", {"text": json.dumps({"no": "vulnerabilities array"})})
    assert excinfo.value.code == "invalid_input"


def test_nikto_import_is_deterministic():
    example = dict(OPS["importers.nikto_import"].example)
    assert (run("importers.nikto_import", example)
            == run("importers.nikto_import", example))


def test_nikto_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.nikto_import"], {})
    assert excinfo.value.code == "missing_parameter"


def test_nikto_import_neutral_wording():
    result = run("importers.nikto_import", dict(OPS["importers.nikto_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


# --------------------------------------------------------------------------- testssl_import

def test_testssl_import_happy_path():
    result = run("importers.testssl_import", dict(OPS["importers.testssl_import"].example))
    assert result["source"] == m._testssl.TOOL
    assert result["meta"]["findings"] == 1
    assert "sent" not in result


def test_testssl_import_counts_not_imported_entries():
    doc = json.dumps([
        {"id": "a", "fqdn": "h.example.com", "port": "443", "severity": "LOW", "finding": "f"},
        {"id": "b", "fqdn": "h.example.com", "port": "443", "severity": "OK", "finding": "fine"},
    ])
    result = run("importers.testssl_import", {"text": doc})
    assert result["meta"]["findings"] == 2
    assert result["meta"]["not_imported"].get("OK") == 1


def test_testssl_import_malformed_json_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.testssl_import", {"text": "nope {{"})
    assert excinfo.value.code == "invalid_input"


def test_testssl_import_non_array_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.testssl_import", {"text": json.dumps({"not": "an array"})})
    assert excinfo.value.code == "invalid_input"


def test_testssl_import_is_deterministic():
    example = dict(OPS["importers.testssl_import"].example)
    assert (run("importers.testssl_import", example)
            == run("importers.testssl_import", example))


def test_testssl_import_scope_is_only_read_not_widened():
    ctx = toolkit.OpContext(scope=object())
    result = run("importers.testssl_import", dict(OPS["importers.testssl_import"].example), ctx)
    assert result["scope_applied"] is True


def test_testssl_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.testssl_import"], {})
    assert excinfo.value.code == "missing_parameter"


def test_testssl_import_neutral_wording():
    result = run("importers.testssl_import", dict(OPS["importers.testssl_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


# --------------------------------------------------------------------------- wpscan_import

def test_wpscan_import_happy_path():
    result = run("importers.wpscan_import", dict(OPS["importers.wpscan_import"].example))
    assert result["source"] == m._wpscan.TOOL
    assert result["meta"]["target"].startswith("https://blog.example.com")
    assert "sent" not in result


def test_wpscan_import_reads_an_advisory():
    doc = json.dumps({
        "target_url": "https://blog.example.com/",
        "plugins": {"example-plugin": {
            "version": {"number": "1.0"},
            "vulnerabilities": [{"title": "example-plugin advisory",
                                 "fixed_in": "1.1",
                                 "references": {"cve": ["2024-1234"]}}],
        }},
    })
    result = run("importers.wpscan_import", {"text": doc})
    assert result["meta"]["target"].startswith("https://blog.example.com")


def test_wpscan_import_never_echoes_a_secret_evidence_entry():
    doc = json.dumps({
        "target_url": "https://blog.example.com/",
        "interesting_findings": [{
            "url": "https://blog.example.com/x", "type": "headers", "to_s": "A header.",
            "interesting_entries": ["token: " + SECRET],
        }],
    })
    result = run("importers.wpscan_import", {"text": doc})
    assert SECRET not in json.dumps(result)


def test_wpscan_import_malformed_json_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.wpscan_import", {"text": "}{ not json"})
    assert excinfo.value.code == "invalid_input"


def test_wpscan_import_non_wpscan_document_is_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.wpscan_import", {"text": json.dumps({"unrelated": True})})
    assert excinfo.value.code == "invalid_input"


def test_wpscan_import_is_deterministic():
    example = dict(OPS["importers.wpscan_import"].example)
    assert (run("importers.wpscan_import", example)
            == run("importers.wpscan_import", example))


def test_wpscan_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.wpscan_import"], {})
    assert excinfo.value.code == "missing_parameter"


def test_wpscan_import_neutral_wording():
    result = run("importers.wpscan_import", dict(OPS["importers.wpscan_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


# --------------------------------------------------------------------------- ip_inspect

def test_ip_inspect_happy_path():
    result = run("reqlab.ip_inspect", dict(OPS["reqlab.ip_inspect"].example))
    assert result["is_valid"] is True
    assert result["kind"] == "address"
    assert result["version"] == 4
    assert result["normalized"] == "127.0.0.1"
    assert result["is_loopback"] is True
    assert result["review_note"]
    assert "sent" not in result


def test_ip_inspect_reads_a_cidr_network():
    result = run("reqlab.ip_inspect", {"value": "10.0.0.0/8"})
    assert result["is_valid"] is True
    assert result["kind"] == "network"
    assert result["prefixlen"] == 8
    assert result["num_addresses"] == 2 ** 24
    assert result["is_private"] is True


def test_ip_inspect_malformed_value_does_not_raise():
    # A value that is not an IP / CIDR yields is_valid=False with a neutral note.
    result = run("reqlab.ip_inspect", {"value": "not-an-ip"})
    assert result["is_valid"] is False
    assert result["note"]


def test_ip_inspect_public_address_has_no_review_note():
    result = run("reqlab.ip_inspect", {"value": "93.184.216.34"})
    assert result["is_valid"] is True
    assert result["review_note"] is None


def test_ip_inspect_is_deterministic():
    example = dict(OPS["reqlab.ip_inspect"].example)
    assert run("reqlab.ip_inspect", example) == run("reqlab.ip_inspect", example)


def test_ip_inspect_neutral_wording():
    result = run("reqlab.ip_inspect", {"value": "169.254.0.1"})
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_ip_inspect_requires_value():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.ip_inspect"], {})
    assert excinfo.value.code == "missing_parameter"


def test_ip_inspect_rejects_empty_value():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.ip_inspect", {"value": "   "})


def test_ip_inspect_rejects_oversized_value():
    big = "1" * (m._ip_tool.MAX_INPUT + 1)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.ip_inspect", {"value": big})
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
