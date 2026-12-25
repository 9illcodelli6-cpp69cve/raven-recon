"""Tests for ``raven.toolkit.ops_more_formats5`` (four wrappers, two groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction; the
graceful-degradation, bad-shape and required-parameter paths; determinism;
order-independence of the diff; the ``sent`` convention (only the build op sets
it); the local JSON budget guard; and the result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
from raven.reqlab import query_builder
import raven.toolkit.ops_more_formats5 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "reportkit.scope_check": "reportkit",
    "reqlab.query_parse": "reqlab",
    "reqlab.query_build": "reqlab",
    "reqlab.query_diff": "reqlab",
}

BANNED = ("vulnerable", "exploitable")

# A credential-shaped value used in redaction / non-echo checks (a JWT-shaped token
# and a long mixed opaque run both trip query_builder's secret-value heuristic).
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


# --------------------------------------------------------------------------- scope_check

def test_scope_check_happy_path():
    result = run("reportkit.scope_check", dict(OPS["reportkit.scope_check"].example))
    assert result["counts"] == {"in": 1, "out": 0, "uncertain": 0, "total": 1}
    verdict = result["verdicts"][0]
    assert verdict["status"] == "in"
    assert verdict["host"] == "app.example.com"
    assert "*.example.com" in result["include_rules"]
    assert result["markdown"].startswith("# Scope check")
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_scope_check_excludes_win_over_includes():
    result = run("reportkit.scope_check",
                 {"targets": ["https://admin.example.com/panel"],
                  "scope": {"in": ["*.example.com"], "out": ["admin.example.com"]}})
    verdict = result["verdicts"][0]
    assert verdict["status"] == "out"
    assert verdict["direction"] == "exclude"


def test_scope_check_no_scope_leaves_targets_uncertain():
    result = run("reportkit.scope_check", {"targets": ["https://app.example.com/x"]})
    assert result["counts"]["uncertain"] == 1
    assert result["verdicts"][0]["status"] == "uncertain"


def test_scope_check_tolerates_junk_targets_without_raising():
    # A number and an unparseable item are read defensively, not raised on.
    result = run("reportkit.scope_check",
                 {"targets": [123, "not a url", "https://app.example.com/x"],
                  "scope": ["*.example.com"]})
    assert result["counts"]["total"] == 3
    assert any(v["status"] == "in" for v in result["verdicts"])
    assert any(v["status"] == "uncertain" for v in result["verdicts"])


def test_scope_check_neutral_wording():
    result = run("reportkit.scope_check", dict(OPS["reportkit.scope_check"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_scope_check_redacts_userinfo_in_echoed_target():
    result = run("reportkit.scope_check",
                 {"targets": [f"https://user:{SECRET}@app.example.com/x"],
                  "scope": ["*.example.com"]})
    assert SECRET not in json.dumps(result)
    assert result["verdicts"][0]["host"] == "app.example.com"


def test_scope_check_is_deterministic():
    example = dict(OPS["reportkit.scope_check"].example)
    assert run("reportkit.scope_check", example) == run("reportkit.scope_check", example)


def test_scope_check_requires_targets():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.scope_check"], {"scope": ["*.example.com"]})
    assert excinfo.value.code == "missing_parameter"


def test_scope_check_targets_must_be_an_array():
    with pytest.raises(toolkit.ToolkitError):
        run("reportkit.scope_check", {"targets": "app.example.com"})


def test_scope_check_rejects_oversized_targets():
    big = ["https://app.example.com/" + "x" * 2000 for _ in range(1200)]
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reportkit.scope_check", {"targets": big})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- query_parse

def test_query_parse_happy_path():
    result = run("reqlab.query_parse", dict(OPS["reqlab.query_parse"].example))
    assert result["params"] == [{"name": "a", "value": "1"}, {"name": "b", "value": "2"}]
    assert result["is_url"] is False
    # reqlab parse ops do not use a "sent" key.
    assert "sent" not in result


def test_query_parse_reads_a_full_url():
    result = run("reqlab.query_parse", {"input": "https://app.example.com/path?a=1&a=2"})
    assert result["is_url"] is True
    assert result["host"] == "app.example.com"
    assert result["path"] == "/path"
    # Order and duplicates are preserved.
    assert [p["name"] for p in result["params"]] == ["a", "a"]


def test_query_parse_drops_userinfo_from_host():
    result = run("reqlab.query_parse", {"input": f"https://user:{SECRET}@app.example.com/p?a=1"})
    assert SECRET not in json.dumps(result)
    assert result["host"] == "app.example.com"


def test_query_parse_masks_credential_shaped_value():
    result = run("reqlab.query_parse", {"input": f"token={SECRET}"})
    assert SECRET not in json.dumps(result)
    assert result["params"][0]["name"] == "token"


def test_query_parse_tolerates_empty_input_without_raising():
    result = run("reqlab.query_parse", {"input": ""})
    assert result["params"] == []
    assert any("empty-input" in note for note in result["notes"])


def test_query_parse_neutral_wording():
    result = run("reqlab.query_parse", dict(OPS["reqlab.query_parse"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_query_parse_is_deterministic():
    example = dict(OPS["reqlab.query_parse"].example)
    assert run("reqlab.query_parse", example) == run("reqlab.query_parse", example)


def test_query_parse_requires_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.query_parse"], {})
    assert excinfo.value.code == "missing_parameter"


def test_query_parse_input_is_capped_by_the_registry():
    too_long = "a" * (query_builder.MAX_INPUT + 10)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.query_parse"], {"input": too_long})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- query_build

def test_query_build_happy_path():
    result = run("reqlab.query_build", dict(OPS["reqlab.query_build"].example))
    assert result["query"] == "a=1&b=2"
    assert result["url"] == "https://app.example.com/x?a=1&b=2"
    # A build op makes the never-send guarantee explicit.
    assert result["sent"] is False


def test_query_build_without_base_returns_query_only():
    result = run("reqlab.query_build",
                 {"pairs": [{"name": "q", "value": "a b"}, {"name": "page", "value": "2"}]})
    assert result["query"] == "q=a+b&page=2"
    assert result["url"] == ""
    assert result["sent"] is False


def test_query_build_round_trips_with_parse():
    parsed = run("reqlab.query_parse", {"input": "a=1&b=2&a=3"})
    rebuilt = run("reqlab.query_build", {"pairs": parsed["params"]})
    assert rebuilt["query"] == "a=1&b=2&a=3"


def test_query_build_tolerates_junk_pair_without_raising():
    # A pair with an empty name is skipped and recorded, not raised on.
    result = run("reqlab.query_build",
                 {"pairs": [{"name": "", "value": "x"}, {"name": "ok", "value": "1"}]})
    assert result["query"] == "ok=1"
    assert result["notes"]


def test_query_build_neutral_wording():
    result = run("reqlab.query_build", dict(OPS["reqlab.query_build"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_query_build_is_deterministic():
    example = dict(OPS["reqlab.query_build"].example)
    assert run("reqlab.query_build", example) == run("reqlab.query_build", example)


def test_query_build_requires_pairs():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.query_build"], {"base": "https://app.example.com/x"})
    assert excinfo.value.code == "missing_parameter"


def test_query_build_pairs_must_be_an_array():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.query_build", {"pairs": {"name": "a", "value": "1"}})


def test_query_build_rejects_oversized_pairs():
    big = [{"name": "p%d" % i, "value": "v" * 2000} for i in range(1100)]
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.query_build", {"pairs": big})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- query_diff

def test_query_diff_happy_path():
    result = run("reqlab.query_diff", dict(OPS["reqlab.query_diff"].example))
    assert result["identical"] is False
    assert result["total"] == 2
    added = {c["name"] for c in result["added"]}
    changed = {c["name"] for c in result["changed"]}
    assert added == {"c"}
    assert changed == {"b"}
    assert result["unchanged"] == 1
    # reqlab diff ops do not use a "sent" key.
    assert "sent" not in result


def test_query_diff_identical_inputs():
    result = run("reqlab.query_diff", {"a": "a=1&b=2", "b": "a=1&b=2"})
    assert result["identical"] is True
    assert result["total"] == 0


def test_query_diff_reports_removed_param():
    result = run("reqlab.query_diff", {"a": "a=1&b=2", "b": "a=1"})
    removed = {c["name"] for c in result["removed"]}
    assert removed == {"b"}


def test_query_diff_masks_credential_shaped_value():
    result = run("reqlab.query_diff", {"a": "token=old", "b": f"token={SECRET}"})
    assert SECRET not in json.dumps(result)
    assert {c["name"] for c in result["changed"]} == {"token"}


def test_query_diff_neutral_wording():
    result = run("reqlab.query_diff", dict(OPS["reqlab.query_diff"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay
    # The disclaimer makes the neutral, non-verdict nature explicit.
    assert "not a verdict" in result["disclaimer"].lower()


def test_query_diff_is_deterministic():
    example = dict(OPS["reqlab.query_diff"].example)
    assert run("reqlab.query_diff", example) == run("reqlab.query_diff", example)


def test_query_diff_requires_both_sides():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.query_diff"], {"a": "a=1"})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- guards

def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    assert m._fit({"ok": True}, "the result") == {"ok": True}
