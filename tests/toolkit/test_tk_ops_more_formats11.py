"""Tests for ``raven.toolkit.ops_more_formats11`` (four wrappers, two groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction /
non-echo; the graceful-degradation, bad-input and required-parameter paths;
determinism and order-independence; the no-``sent`` convention (no op sets it);
the required-string cap; and the result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
import raven.toolkit.ops_more_formats11 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.eml_import": "importers",
    "importers.openid_config_import": "importers",
    "reportkit.vrt_map": "reportkit",
    "reportkit.sarif_export": "reportkit",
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


# --------------------------------------------------------------------------- eml_import

def test_eml_import_happy_path():
    result = run("importers.eml_import", dict(OPS["importers.eml_import"].example))
    assert result["source"] == m._eml.SOURCE
    # The example's single body link yields exactly one request template.
    assert result["page"]["total"] == 1
    assert result["requests"][0]["url"] == "https://app.example.com/account"
    assert result["requests"][0]["method"] == "GET"
    # importer operations do not use a "sent" key.
    assert "sent" not in result


def test_eml_import_reads_several_links():
    doc = ("From: a@example.com\r\n"
           "Subject: links\r\n"
           "\r\n"
           "See https://app.example.com/a and https://app.example.com/b here.\r\n")
    result = run("importers.eml_import", {"text": doc})
    assert result["page"]["total"] == 2


def test_eml_import_paging_limits_requests():
    body = " ".join(f"https://app.example.com/{i}" for i in range(5))
    doc = f"From: a@example.com\r\nSubject: s\r\n\r\n{body}\r\n"
    result = run("importers.eml_import", {"text": doc, "limit": 2})
    assert result["page"]["total"] == 5
    assert len(result["requests"]) == 2
    assert result["page"]["omitted"] == 3


def test_eml_import_strips_url_userinfo():
    # A credential in a captured link's userinfo is stripped by the importer.
    doc = ("From: a@example.com\r\nSubject: s\r\n\r\n"
           "Visit https://user:%s@app.example.com/x now.\r\n" % SECRET)
    result = run("importers.eml_import", {"text": doc})
    assert SECRET not in json.dumps(result)


def test_eml_import_neutral_wording():
    result = run("importers.eml_import", dict(OPS["importers.eml_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_eml_import_junk_input_does_not_raise():
    # Not an email: it parses to a body with no links, an empty import not an error.
    result = run("importers.eml_import", {"text": "this is not an email message"})
    assert result["page"]["total"] == 0


def test_eml_import_is_deterministic():
    example = dict(OPS["importers.eml_import"].example)
    assert run("importers.eml_import", example) == run("importers.eml_import", example)


def test_eml_import_scope_is_only_read_not_widened():
    ctx = toolkit.OpContext(scope=object())
    result = run("importers.eml_import", dict(OPS["importers.eml_import"].example), ctx)
    assert result["scope_applied"] is True


def test_eml_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.eml_import"], {"limit": 10})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- openid_config_import

def test_openid_config_import_happy_path():
    result = run("importers.openid_config_import",
                 dict(OPS["importers.openid_config_import"].example))
    assert result["source"] == m._openid_config.SOURCE
    # authorization, token and jwks_uri endpoints each become one GET template.
    assert result["page"]["total"] == 3
    methods = {r["method"] for r in result["requests"]}
    assert methods == {"GET"}
    assert "sent" not in result


def test_openid_config_import_carries_review_summary():
    result = run("importers.openid_config_import",
                 dict(OPS["importers.openid_config_import"].example))
    review = result["meta"]["review"]
    assert review["pkce_advertised"] is True
    assert "https://auth.example.com" in review["issuer"]


def test_openid_config_import_neutral_wording():
    result = run("importers.openid_config_import",
                 dict(OPS["importers.openid_config_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_openid_config_import_junk_input_does_not_raise():
    # Malformed JSON is recorded, not raised, by the defensive importer.
    result = run("importers.openid_config_import", {"text": "not json at all {{"})
    assert result["page"]["total"] == 0
    assert result["warnings"]


def test_openid_config_import_is_deterministic():
    example = dict(OPS["importers.openid_config_import"].example)
    assert (run("importers.openid_config_import", example)
            == run("importers.openid_config_import", example))


def test_openid_config_import_scope_is_only_read_not_widened():
    ctx = toolkit.OpContext(scope=object())
    result = run("importers.openid_config_import",
                 dict(OPS["importers.openid_config_import"].example), ctx)
    assert result["scope_applied"] is True


def test_openid_config_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.openid_config_import"], {"limit": 10})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- vrt_map

def test_vrt_map_happy_path():
    result = run("reportkit.vrt_map", dict(OPS["reportkit.vrt_map"].example))
    assert result["matched"] is True
    assert result["weakness_class"] == "sqli"
    assert "sql_injection" in result["category"]
    assert result["priority"] in m._vrt_map.VRT_PRIORITIES
    assert result["reference_url"] == m._vrt_map.VRT_REFERENCE_URL
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_vrt_map_unmatched_label_is_not_invented():
    result = run("reportkit.vrt_map", {"weakness": "something the table does not hold xyz"})
    assert result["matched"] is False
    assert result["category"] == ""
    assert result["note"]


def test_vrt_map_normalises_analyzer_kind():
    result = run("reportkit.vrt_map", {"weakness": "ssrf.surface"})
    assert result["matched"] is True
    assert result["weakness_class"] == "ssrf"


def test_vrt_map_priority_is_never_framed_as_money():
    result = run("reportkit.vrt_map", dict(OPS["reportkit.vrt_map"].example))
    hay = json.dumps(result).lower()
    for word in ("bounty", "payout", "reward", "$"):
        assert word not in hay


def test_vrt_map_neutral_wording():
    result = run("reportkit.vrt_map", dict(OPS["reportkit.vrt_map"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_vrt_map_is_deterministic():
    example = dict(OPS["reportkit.vrt_map"].example)
    assert run("reportkit.vrt_map", example) == run("reportkit.vrt_map", example)


def test_vrt_map_requires_weakness():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.vrt_map"], {})
    assert excinfo.value.code == "missing_parameter"


def test_vrt_map_rejects_empty_weakness():
    with pytest.raises(toolkit.ToolkitError):
        run("reportkit.vrt_map", {"weakness": "   "})


def test_vrt_map_rejects_oversized_weakness():
    big = "x" * (m._vrt_map.MAX_INPUT_CHARS + 1)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reportkit.vrt_map", {"weakness": big})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- sarif_export

def test_sarif_export_happy_path():
    result = run("reportkit.sarif_export", dict(OPS["reportkit.sarif_export"].example))
    assert result["version"] == m._sarif_export.SARIF_VERSION
    assert result["result_count"] == 1
    assert result["rule_count"] == 1
    run_block = result["sarif"]["runs"][0]
    assert run_block["results"][0]["ruleId"] == "headers.csp"
    assert run_block["results"][0]["level"] == "note"          # low -> note
    assert run_block["tool"]["driver"]["name"] == m._sarif_export.DEFAULT_TOOL_NAME
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_sarif_export_json_round_trips_to_the_log():
    result = run("reportkit.sarif_export", dict(OPS["reportkit.sarif_export"].example))
    assert json.loads(result["json"]) == result["sarif"]


def test_sarif_export_honours_tool_name():
    params = dict(OPS["reportkit.sarif_export"].example)
    params["tool_name"] = "my-scanner"
    result = run("reportkit.sarif_export", params)
    assert result["tool_name"] == "my-scanner"
    assert result["sarif"]["runs"][0]["tool"]["driver"]["name"] == "my-scanner"


def test_sarif_export_empty_findings_list_is_tolerated():
    result = run("reportkit.sarif_export", {"findings": []})
    assert result["result_count"] == 0
    assert result["sarif"]["runs"][0]["results"] == []


def test_sarif_export_strips_url_userinfo_in_location():
    params = {"findings": [{"kind": "k", "title": "t",
                            "location": "https://user:%s@app.example.com/x" % SECRET}]}
    result = run("reportkit.sarif_export", params)
    assert SECRET not in json.dumps(result)


def test_sarif_export_junk_findings_do_not_raise():
    # A non-list, non-finding input is wrapped/ignored defensively, never raised.
    result = run("reportkit.sarif_export", {"findings": 12345})
    assert "sarif" in result
    assert result["version"] == m._sarif_export.SARIF_VERSION


def test_sarif_export_neutral_wording():
    result = run("reportkit.sarif_export", dict(OPS["reportkit.sarif_export"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_sarif_export_is_deterministic():
    example = dict(OPS["reportkit.sarif_export"].example)
    assert run("reportkit.sarif_export", example) == run("reportkit.sarif_export", example)


def test_sarif_export_requires_findings():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.sarif_export"], {})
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
