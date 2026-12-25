"""Tests for ``raven.toolkit.ops_more_formats7`` (three wrappers, two groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording; the no-``sent`` convention; the
graceful/clean-input and bad-input paths (empty required, missing required,
unparseable timestamp funnelled to ``invalid_input``); the redaction non-echo of
a credential-shaped token; determinism; sign-symmetry of the delta; the local
text-param cap; and the result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
import raven.toolkit.ops_more_formats7 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "reportkit.redaction_check": "reportkit",
    "reqlab.time_parse": "reqlab",
    "reqlab.time_delta": "reqlab",
}

BANNED = ("vulnerable", "exploitable")

# The assembled fake token the redaction-check example carries; it must never
# appear in the operation's output (every preview is redacted).
EXAMPLE_TOKEN = "AKIAEXAMPLE000000000000AB"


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


def test_no_operation_uses_a_sent_key():
    for op_id in EXPECTED:
        result = run(op_id, dict(OPS[op_id].example))
        assert "sent" not in result


# --------------------------------------------------------------------------- redaction_check

def test_redaction_check_happy_path():
    result = run("reportkit.redaction_check", dict(OPS["reportkit.redaction_check"].example))
    assert result["total"] >= 1
    assert "secret-token" in result["categories"]
    assert result["findings"]
    assert result["findings"][0]["review_before_submitting"] is True
    assert result["markdown"].startswith("# Pre-submission redaction check")
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_redaction_check_does_not_echo_the_token():
    result = run("reportkit.redaction_check", dict(OPS["reportkit.redaction_check"].example))
    assert EXAMPLE_TOKEN not in json.dumps(result)


def test_redaction_check_clean_draft_finds_nothing():
    result = run("reportkit.redaction_check",
                 {"text": "## Summary\nThe button on the account page is misaligned.\n"})
    assert result["total"] == 0
    assert result["categories"] == []


def test_redaction_check_neutral_wording():
    result = run("reportkit.redaction_check", dict(OPS["reportkit.redaction_check"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_redaction_check_is_deterministic():
    example = dict(OPS["reportkit.redaction_check"].example)
    assert run("reportkit.redaction_check", example) == run("reportkit.redaction_check", example)


def test_redaction_check_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.redaction_check"], {})
    assert excinfo.value.code == "missing_parameter"


def test_redaction_check_rejects_empty_text():
    with pytest.raises(toolkit.ToolkitError):
        run("reportkit.redaction_check", {"text": "   "})


def test_redaction_check_rejects_oversized_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reportkit.redaction_check",
            {"text": "x" * (m._redaction_check.MAX_INPUT_CHARS + 1)})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- time_parse

def test_time_parse_happy_path():
    result = run("reqlab.time_parse", dict(OPS["reqlab.time_parse"].example))
    assert result["epoch_seconds"] == 1700000000
    assert result["epoch_millis"] == 1700000000000
    assert result["iso"] == "2023-11-14T22:13:20Z"
    # reqlab parse ops do not use a "sent" key.
    assert "sent" not in result


def test_time_parse_reads_iso_8601():
    result = run("reqlab.time_parse", {"value": "2024-01-31T12:00:00Z"})
    assert result["iso"] == "2024-01-31T12:00:00Z"
    assert result["epoch_seconds"] == 1706702400


def test_time_parse_detects_milliseconds():
    result = run("reqlab.time_parse", {"value": "1700000000000"})
    assert result["epoch_seconds"] == 1700000000
    assert result["iso"] == "2023-11-14T22:13:20Z"


def test_time_parse_is_deterministic():
    example = dict(OPS["reqlab.time_parse"].example)
    assert run("reqlab.time_parse", example) == run("reqlab.time_parse", example)


def test_time_parse_neutral_wording():
    result = run("reqlab.time_parse", dict(OPS["reqlab.time_parse"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_time_parse_requires_value():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.time_parse"], {})
    assert excinfo.value.code == "missing_parameter"


def test_time_parse_rejects_empty_value():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.time_parse", {"value": "   "})


def test_time_parse_funnels_bad_value_to_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.time_parse", {"value": "not a timestamp"})
    assert excinfo.value.code == "invalid_input"


def test_time_parse_rejects_oversized_value():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.time_parse", {"value": "1" * (m._time_tool.MAX_INPUT + 1)})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- time_delta

def test_time_delta_happy_path():
    result = run("reqlab.time_delta", dict(OPS["reqlab.time_delta"].example))
    assert result["seconds"] == 3600
    assert result["milliseconds"] == 3600000
    assert "after b" in result["human"]
    assert result["a"] == "2023-11-14T23:13:20Z"
    assert result["b"] == "2023-11-14T22:13:20Z"
    # reqlab diff ops do not use a "sent" key.
    assert "sent" not in result


def test_time_delta_sign_flips_when_arguments_swap():
    forward = run("reqlab.time_delta", {"a": "1700003600", "b": "1700000000"})
    backward = run("reqlab.time_delta", {"a": "1700000000", "b": "1700003600"})
    assert forward["seconds"] == -backward["seconds"]
    assert "before b" in backward["human"]


def test_time_delta_same_instant():
    result = run("reqlab.time_delta", {"a": "1700000000", "b": "1700000000"})
    assert result["seconds"] == 0
    assert "same instant" in result["human"]


def test_time_delta_is_deterministic():
    example = dict(OPS["reqlab.time_delta"].example)
    assert run("reqlab.time_delta", example) == run("reqlab.time_delta", example)


def test_time_delta_neutral_wording():
    result = run("reqlab.time_delta", dict(OPS["reqlab.time_delta"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_time_delta_requires_both_sides():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.time_delta"], {"a": "1700000000"})
    assert excinfo.value.code == "missing_parameter"


def test_time_delta_rejects_empty_side():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.time_delta", {"a": "1700000000", "b": ""})


def test_time_delta_funnels_bad_value_to_invalid_input():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.time_delta", {"a": "1700000000", "b": "nope"})
    assert excinfo.value.code == "invalid_input"


# --------------------------------------------------------------------------- guards

def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    assert m._fit({"ok": True}, "the result") == {"ok": True}
