"""Tests for ``raven.toolkit.ops_more_formats`` (three wrappers, three groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction; the
graceful-degradation and required-parameter paths; determinism; and the local
budget / result-size guards.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
from raven.importers import mitmproxy_flows
from raven.reportkit import retest_plan as retest_mod
from raven.reqlab import multipart_builder
import raven.toolkit.ops_more_formats as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.mitmproxy_import": "importers",
    "reportkit.retest_plan": "reportkit",
    "reqlab.multipart_build": "reqlab",
}

BANNED = ("vulnerable", "exploitable")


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
    for op in ops:
        assert isinstance(op, toolkit.Operation)
        assert op.group == EXPECTED[op.id]
        assert op.group in toolkit.GROUPS
        assert op.returns == "json"
        assert op.example is not None
        assert op.params                                   # every op takes parameters
        assert op.title and op.summary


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


# --------------------------------------------------------------------------- mitmproxy_import

def test_mitmproxy_import_happy_path():
    result = run("importers.mitmproxy_import", {"text": m._EX_MITMPROXY})
    assert result["source"] == mitmproxy_flows.SOURCE == "mitmproxy"
    assert result["page"]["total"] == 2
    assert len(result["requests"]) == 2
    assert result["scope_applied"] is False
    # Serialized like the other importer ops: it carries no "sent" key.
    assert "sent" not in result
    assert "output_cuts" in result and "note" in result


def test_mitmproxy_import_masks_credential_headers():
    flow = {"request": {"method": "GET", "scheme": "https", "host": "app.example.com",
                        "port": 443, "path": "/dashboard", "http_version": "HTTP/1.1",
                        "headers": [["Authorization", "Bearer S3CRET-TOKEN-ZZZ"],
                                    ["Cookie", "session=S3CRET-COOKIE-ZZZ"],
                                    ["Accept", "text/html"]],
                        "content": None}}
    result = run("importers.mitmproxy_import", {"text": json.dumps([flow])})
    blob = json.dumps(result)
    assert "S3CRET-TOKEN-ZZZ" not in blob
    assert "S3CRET-COOKIE-ZZZ" not in blob
    assert "[redacted]" in blob


def test_mitmproxy_import_tolerates_junk_without_raising():
    result = run("importers.mitmproxy_import", {"text": "this is not a flow export"})
    assert result["requests"] == []
    # A line that is not JSON is recorded, never raised.
    assert result["skipped"] or result["warnings"]


def test_mitmproxy_import_respects_scope_filtering():
    from raven.scope import Scope
    scope = Scope(include=["other.example.net"], exclude=[], ports=[443])
    result = run("importers.mitmproxy_import", {"text": m._EX_MITMPROXY},
                 ctx=toolkit.OpContext(scope=scope))
    assert result["scope_applied"] is True
    assert result["requests"] == []          # both flows are out of scope


def test_mitmproxy_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.mitmproxy_import"], {})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- retest_plan

def test_retest_plan_happy_path():
    result = run("reportkit.retest_plan", m._EX_RETEST)
    assert result["target_kind"] == "api"
    assert result["inputs_complete"] is True
    assert result["retest_steps"]
    assert result["regression_checks"]
    assert result["signoff"]["options"] == list(retest_mod.SIGNOFF_OPTIONS)
    assert result["markdown"].startswith("# Remediation retest plan")
    assert "note" in result
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_retest_plan_neutral_wording():
    result = run("reportkit.retest_plan", m._EX_RETEST)
    hay = " ".join([result["markdown"], result["expected_if_fixed"],
                    result["expected_if_not_fixed"]]).lower()
    for word in BANNED:
        assert word not in hay


def test_retest_plan_degrades_with_missing_inputs():
    result = run("reportkit.retest_plan", {"title": "Some finding"})
    assert result["inputs_complete"] is False
    assert "to be provided" in result["markdown"]
    assert result["notes"]                    # a note records what was not supplied


def test_retest_plan_requires_title():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.retest_plan"], {"weakness": "IDOR"})
    assert excinfo.value.code == "missing_parameter"


def test_retest_plan_rejects_unknown_target_kind():
    with pytest.raises(toolkit.ToolkitError):
        toolkit.validate_params(OPS["reportkit.retest_plan"],
                                {"title": "X", "target_kind": "firmware"})


def test_retest_plan_is_deterministic():
    first = run("reportkit.retest_plan", m._EX_RETEST)
    second = run("reportkit.retest_plan", m._EX_RETEST)
    assert first == second


# --------------------------------------------------------------------------- multipart_build

def test_multipart_build_happy_path():
    result = run("reqlab.multipart_build", m._EX_MULTIPART)
    assert result["sent"] is False
    assert result["boundary"] == "----RavenMultipartBoundaryExample0001"
    assert result["content_type"] == (
        "multipart/form-data; boundary=----RavenMultipartBoundaryExample0001")
    assert len(result["parts"]) == 2
    body = result["body"]
    assert 'name="title"' in body
    assert 'name="file"; filename="data.csv"' in body
    assert "Content-Type: text/csv" in body
    assert "Quarterly report" in body
    assert body.endswith("----RavenMultipartBoundaryExample0001--\r\n")
    assert isinstance(result["notes"], list)


def test_multipart_build_fixed_boundary_is_deterministic():
    first = run("reqlab.multipart_build", m._EX_MULTIPART)
    second = run("reqlab.multipart_build", m._EX_MULTIPART)
    assert first["body"] == second["body"]


def test_multipart_build_random_boundary():
    params = {"parts": [{"name": "q", "value": "recon notes"}]}
    result = run("reqlab.multipart_build", params)
    assert result["sent"] is False
    assert result["boundary"].startswith(multipart_builder.BOUNDARY_PREFIX)
    assert result["body"].endswith(f"--{result['boundary']}--\r\n")


def test_multipart_build_requires_parts():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.multipart_build"], {})
    assert excinfo.value.code == "missing_parameter"


def test_multipart_build_rejects_empty_parts():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.multipart_build", {"parts": []})


def test_multipart_build_rejects_unknown_part_key():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.multipart_build", {"parts": [{"name": "a", "value": "b", "oops": 1}]})


def test_multipart_build_rejects_non_array_parts():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.multipart_build", {"parts": {"name": "a", "value": "b"}})


def test_multipart_build_rejects_non_text_value():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.multipart_build", {"parts": [{"name": "a", "value": 5}]})


# --------------------------------------------------------------------------- guards

def test_cap_serialized_refuses_oversized_json():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._cap_serialized(["x" * (m._INPUT_BUDGET + 10)], "parts")
    assert excinfo.value.code == "too_large"


def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    out = m._fit({"ok": True}, "the result")
    assert out == {"ok": True}
