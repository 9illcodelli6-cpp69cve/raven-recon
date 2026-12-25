"""Tests for ``raven.toolkit.ops_more_formats10`` (three wrappers, two groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction / the
value-never-echoed convention; the graceful-degradation, bad-input and
required-parameter paths; determinism; the no-``sent`` convention (no op sets
it); the required-string cap; and the result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
import raven.toolkit.ops_more_formats10 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "reportkit.wstg_map": "reportkit",
    "reqlab.entropy": "reqlab",
    "reqlab.uuid_inspect": "reqlab",
}

BANNED = ("vulnerable", "exploitable")

# A credential-shaped value used in redaction / non-echo checks (a long mixed
# opaque run that trips the modules' secret-value heuristics / token masking).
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


# --------------------------------------------------------------------------- wstg_map

def test_wstg_map_happy_path():
    result = run("reportkit.wstg_map", dict(OPS["reportkit.wstg_map"].example))
    assert result["matched"] is True
    assert result["weakness_class"] == "sqli"
    assert result["test_ids"] == ["WSTG-INPV-05"]
    assert result["tests"][0]["id"] == "WSTG-INPV-05"
    assert result["refs"][0].startswith("https://owasp.org/")
    assert result["markdown"].startswith("# OWASP WSTG testing references")
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_wstg_map_resolves_an_analyzer_kind_prefix():
    result = run("reportkit.wstg_map", {"weakness": "ssrf.surface"})
    assert result["matched"] is True
    assert result["test_ids"] == ["WSTG-INPV-19"]


def test_wstg_map_unmatched_label_does_not_raise():
    result = run("reportkit.wstg_map", {"weakness": "something with no mapping here"})
    assert result["matched"] is False
    assert result["test_ids"] == []
    assert result["tests"] == []
    assert result["refs"] == []
    assert result["note"]                                 # an "add a test id by hand" note


def test_wstg_map_neutral_wording():
    result = run("reportkit.wstg_map", dict(OPS["reportkit.wstg_map"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_wstg_map_masks_oversized_token_in_echo():
    result = run("reportkit.wstg_map", {"weakness": SECRET})
    assert SECRET not in json.dumps(result)


def test_wstg_map_is_deterministic():
    example = dict(OPS["reportkit.wstg_map"].example)
    assert run("reportkit.wstg_map", example) == run("reportkit.wstg_map", example)


def test_wstg_map_requires_weakness():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.wstg_map"], {})
    assert excinfo.value.code == "missing_parameter"


def test_wstg_map_rejects_empty_weakness():
    with pytest.raises(toolkit.ToolkitError):
        run("reportkit.wstg_map", {"weakness": "   "})


def test_wstg_map_rejects_oversized_weakness():
    big = "x" * (m._wstg_map.MAX_INPUT_CHARS + 1)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reportkit.wstg_map", {"weakness": big})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- entropy

def test_entropy_happy_path():
    result = run("reqlab.entropy", dict(OPS["reqlab.entropy"].example))
    assert result["length"] == 24
    assert result["distinct"] == len(set("a1b2c3d4e5f6a7b8c9d0e1f2"))
    assert result["charset"] == "hex"
    assert "lowercase" in result["classes"] and "digits" in result["classes"]
    assert result["band"] in m._entropy_tool.BANDS
    assert result["bits_per_char"] >= 0.0
    # reqlab ops do not use a "sent" key.
    assert "sent" not in result


def test_entropy_never_echoes_the_value():
    result = run("reqlab.entropy", {"value": SECRET})
    # Only statistics and a redacted preview leave the tool; the raw value never does.
    assert SECRET not in json.dumps(result)
    assert result["length"] == len(SECRET)


def test_entropy_classifies_a_digits_value():
    result = run("reqlab.entropy", {"value": "0123456789012345"})
    assert result["charset"] == "digits"
    assert result["classes"] == ["digits"]


def test_entropy_neutral_wording():
    result = run("reqlab.entropy", dict(OPS["reqlab.entropy"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_entropy_is_deterministic():
    example = dict(OPS["reqlab.entropy"].example)
    assert run("reqlab.entropy", example) == run("reqlab.entropy", example)


def test_entropy_requires_value():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.entropy"], {})
    assert excinfo.value.code == "missing_parameter"


def test_entropy_rejects_empty_value():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.entropy", {"value": "   "})


def test_entropy_rejects_oversized_value():
    big = "x" * (m._entropy_tool.MAX + 1)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.entropy", {"value": big})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- uuid_inspect

def test_uuid_inspect_happy_path():
    result = run("reqlab.uuid_inspect", dict(OPS["reqlab.uuid_inspect"].example))
    assert result["is_uuid"] is True
    assert result["canonical"] == "550e8400-e29b-41d4-a716-446655440000"
    assert result["version"] == 4
    assert result["variant"] == "RFC 4122"
    assert result["timestamp"] is None
    assert result["node_present"] is False
    # reqlab ops do not use a "sent" key.
    assert "sent" not in result


def test_uuid_inspect_non_uuid_does_not_raise():
    result = run("reqlab.uuid_inspect", {"value": "not a uuid here"})
    assert result["is_uuid"] is False
    assert result["version"] is None
    assert result["note"]                                 # a neutral "not a UUID" note


def test_uuid_inspect_reports_node_presence_not_value():
    # A version-1 UUID embeds a timestamp, a clock sequence and a node field; the
    # bench reports the node's presence and bit length only, never a raw node value.
    result = run("reqlab.uuid_inspect", {"value": "550e8400-e29b-11d4-a716-446655440000"})
    assert result["is_uuid"] is True
    assert result["version"] == 1
    assert result["node_present"] is True
    assert result["node_length_bits"] == m._uuid_tool.NODE_BITS
    assert result["timestamp"] is not None
    assert result["clock_seq"] is not None
    assert result["predictability_note"]                  # a review note, not a verdict


def test_uuid_inspect_neutral_wording():
    for value in (OPS["reqlab.uuid_inspect"].example["value"],
                  "550e8400-e29b-11d4-a716-446655440000"):
        result = run("reqlab.uuid_inspect", {"value": value})
        hay = json.dumps(result).lower()
        for word in BANNED:
            assert word not in hay


def test_uuid_inspect_is_deterministic():
    example = dict(OPS["reqlab.uuid_inspect"].example)
    assert run("reqlab.uuid_inspect", example) == run("reqlab.uuid_inspect", example)


def test_uuid_inspect_requires_value():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.uuid_inspect"], {})
    assert excinfo.value.code == "missing_parameter"


def test_uuid_inspect_rejects_empty_value():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.uuid_inspect", {"value": "   "})


def test_uuid_inspect_rejects_oversized_value():
    big = "x" * (m._uuid_tool.MAX_INPUT + 1)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.uuid_inspect", {"value": big})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- guards

def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    assert m._fit({"ok": True}, "the result") == {"ok": True}
