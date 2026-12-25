"""Tests for ``raven.toolkit.ops_more_formats8`` (five wrappers, three groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction; the
graceful-degradation, bad-input and required-parameter paths; determinism;
the no-``sent`` convention (no op sets it); the required-string cap; and the
result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
import raven.toolkit.ops_more_formats8 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.zap_import": "importers",
    "reportkit.cwe_map": "reportkit",
    "reqlab.json_pretty": "reqlab",
    "reqlab.json_flatten": "reqlab",
    "reqlab.json_get": "reqlab",
}

BANNED = ("vulnerable", "exploitable")

# A credential-shaped value used in redaction / non-echo checks (a long mixed
# opaque run that trips the modules' secret-value heuristics).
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


# --------------------------------------------------------------------------- zap_import

def test_zap_import_happy_path():
    result = run("importers.zap_import", dict(OPS["importers.zap_import"].example))
    assert result["source"] == "zap"
    # The example's one alert instance (method + URL) yields one request template.
    assert result["page"]["total"] == 1
    assert result["requests"][0]["url"] == "https://app.example.com/account"
    assert result["requests"][0]["method"] == "GET"
    # importer operations do not use a "sent" key.
    assert "sent" not in result


def test_zap_import_reads_flat_alerts_shape():
    doc = json.dumps({"alerts": [
        {"alert": "First", "pluginid": "1", "riskcode": "0", "confidence": "2",
         "instances": [{"uri": "https://app.example.com/a", "method": "GET"}]},
        {"alert": "Second", "pluginid": "2", "riskcode": "1", "confidence": "2",
         "instances": [{"uri": "https://app.example.com/b", "method": "POST"}]},
    ]})
    result = run("importers.zap_import", {"text": doc})
    assert result["page"]["total"] == 2


def test_zap_import_paging_limits_requests():
    doc = json.dumps({"site": [{"@name": "https://app.example.com", "alerts": [
        {"alert": f"a{i}", "pluginid": str(i), "riskcode": "0", "confidence": "2",
         "instances": [{"uri": f"https://app.example.com/{i}", "method": "GET"}]}
        for i in range(5)
    ]}]})
    result = run("importers.zap_import", {"text": doc, "limit": 2})
    assert result["page"]["total"] == 5
    assert len(result["requests"]) == 2
    assert result["page"]["omitted"] == 3


def test_zap_import_redacts_userinfo_in_url():
    doc = json.dumps({"alerts": [
        {"alert": "n", "pluginid": "1", "riskcode": "0", "confidence": "2",
         "instances": [{"uri": f"https://user:{SECRET}@app.example.com/", "method": "GET"}]}]})
    result = run("importers.zap_import", {"text": doc})
    assert SECRET not in json.dumps(result)


def test_zap_import_neutral_wording():
    result = run("importers.zap_import", dict(OPS["importers.zap_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_zap_import_is_deterministic():
    example = dict(OPS["importers.zap_import"].example)
    assert run("importers.zap_import", example) == run("importers.zap_import", example)


def test_zap_import_scope_is_only_read_not_widened():
    # A bare object with a truthy scope sentinel: the op passes it through unchanged.
    ctx = toolkit.OpContext(scope=object())
    result = run("importers.zap_import", dict(OPS["importers.zap_import"].example), ctx)
    assert result["scope_applied"] is True


def test_zap_import_rejects_non_zap_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("importers.zap_import", {"text": "this is not a zap report"})
    assert excinfo.value.code == "invalid_input"


def test_zap_import_rejects_junk_json():
    with pytest.raises(toolkit.ToolkitError):
        run("importers.zap_import", {"text": "{not valid json"})


def test_zap_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.zap_import"], {"limit": 10})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- cwe_map

def test_cwe_map_happy_path():
    result = run("reportkit.cwe_map", dict(OPS["reportkit.cwe_map"].example))
    assert result["matched"] is True
    assert result["cwe_ids"] == [89]
    assert result["owasp_category"] == "A03:2021"
    assert result["cwe"][0]["url"].startswith("https://cwe.mitre.org/")
    assert result["markdown"].startswith("# CWE / OWASP references")
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_cwe_map_resolves_an_analyzer_kind_prefix():
    result = run("reportkit.cwe_map", {"weakness": "ssrf.surface"})
    assert result["matched"] is True
    assert result["cwe_ids"] == [918]


def test_cwe_map_unmatched_label_does_not_raise():
    result = run("reportkit.cwe_map", {"weakness": "something with no mapping here"})
    assert result["matched"] is False
    assert result["cwe_ids"] == []
    assert result["refs"] == []
    assert result["note"]                                 # a "add references by hand" note


def test_cwe_map_neutral_wording():
    result = run("reportkit.cwe_map", dict(OPS["reportkit.cwe_map"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_cwe_map_masks_oversized_token_in_echo():
    result = run("reportkit.cwe_map", {"weakness": SECRET})
    assert SECRET not in json.dumps(result)


def test_cwe_map_is_deterministic():
    example = dict(OPS["reportkit.cwe_map"].example)
    assert run("reportkit.cwe_map", example) == run("reportkit.cwe_map", example)


def test_cwe_map_requires_weakness():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.cwe_map"], {})
    assert excinfo.value.code == "missing_parameter"


def test_cwe_map_rejects_empty_weakness():
    with pytest.raises(toolkit.ToolkitError):
        run("reportkit.cwe_map", {"weakness": "   "})


def test_cwe_map_rejects_oversized_weakness():
    big = "x" * (m._cwe_map.MAX_INPUT_CHARS + 1)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reportkit.cwe_map", {"weakness": big})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- json_pretty

def test_json_pretty_happy_path():
    result = run("reqlab.json_pretty", dict(OPS["reqlab.json_pretty"].example))
    assert result["valid"] is True
    assert result["output"] == '{\n  "a": {\n    "b": 1\n  }\n}'
    # reqlab ops do not use a "sent" key.
    assert "sent" not in result


def test_json_pretty_sorts_keys_when_asked():
    result = run("reqlab.json_pretty", {"text": '{"b":1,"a":2}', "sort_keys": True})
    assert result["output"] == '{\n  "a": 2,\n  "b": 1\n}'


def test_json_pretty_invalid_json_does_not_raise():
    result = run("reqlab.json_pretty", {"text": "{not valid"})
    assert result["valid"] is False
    assert result["error"]                                # a neutral parse message
    assert "not valid" not in result["error"]             # the body is never echoed


def test_json_pretty_is_deterministic():
    example = dict(OPS["reqlab.json_pretty"].example)
    assert run("reqlab.json_pretty", example) == run("reqlab.json_pretty", example)


def test_json_pretty_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.json_pretty"], {})
    assert excinfo.value.code == "missing_parameter"


def test_json_pretty_rejects_empty_text():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.json_pretty", {"text": "   "})


# --------------------------------------------------------------------------- json_flatten

def test_json_flatten_happy_path():
    result = run("reqlab.json_flatten", dict(OPS["reqlab.json_flatten"].example))
    assert result["valid"] is True
    assert result["paths"] == [{"path": "a.b", "value": "1"}]
    assert "sent" not in result


def test_json_flatten_masks_credential_value():
    result = run("reqlab.json_flatten", {"text": json.dumps({"token": SECRET})})
    assert SECRET not in json.dumps(result)
    assert result["paths"][0]["path"] == "token"


def test_json_flatten_invalid_json_does_not_raise():
    result = run("reqlab.json_flatten", {"text": "nonsense"})
    assert result["valid"] is False
    assert result["paths"] == []


def test_json_flatten_is_deterministic():
    example = dict(OPS["reqlab.json_flatten"].example)
    assert run("reqlab.json_flatten", example) == run("reqlab.json_flatten", example)


def test_json_flatten_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.json_flatten"], {})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- json_get

def test_json_get_happy_path():
    result = run("reqlab.json_get", dict(OPS["reqlab.json_get"].example))
    assert result["valid"] is True
    assert result["found"] is True
    assert result["output"] == "1"
    assert "sent" not in result


def test_json_get_missing_path_reports_not_found():
    result = run("reqlab.json_get", {"text": json.dumps({"a": 1}), "path": "z"})
    assert result["valid"] is True
    assert result["found"] is False


def test_json_get_masks_credential_value():
    result = run("reqlab.json_get", {"text": json.dumps({"token": SECRET}), "path": "token"})
    assert SECRET not in json.dumps(result)


def test_json_get_invalid_json_does_not_raise():
    result = run("reqlab.json_get", {"text": "{bad", "path": "a"})
    assert result["valid"] is False


def test_json_get_is_deterministic():
    example = dict(OPS["reqlab.json_get"].example)
    assert run("reqlab.json_get", example) == run("reqlab.json_get", example)


def test_json_get_requires_text_and_path():
    with pytest.raises(toolkit.ToolkitError) as text_exc:
        toolkit.validate_params(OPS["reqlab.json_get"], {"path": "a.b"})
    assert text_exc.value.code == "missing_parameter"
    with pytest.raises(toolkit.ToolkitError) as path_exc:
        toolkit.validate_params(OPS["reqlab.json_get"], {"text": "{}"})
    assert path_exc.value.code == "missing_parameter"


def test_json_get_rejects_empty_path():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.json_get", {"text": json.dumps({"a": 1}), "path": "   "})


# --------------------------------------------------------------------------- guards

def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    assert m._fit({"ok": True}, "the result") == {"ok": True}
