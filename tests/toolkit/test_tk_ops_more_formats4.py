"""Tests for ``raven.toolkit.ops_more_formats4`` (three wrappers, two groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction; the
graceful-degradation and required-parameter paths; determinism; the ``sent``
convention (only the two hash ops set it); and the result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
from raven.reportkit import remediation_guide
from raven.reqlab import hash_tool
import raven.toolkit.ops_more_formats4 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "reportkit.remediation_guide": "reportkit",
    "reqlab.hash_digest": "reqlab",
    "reqlab.hash_compare": "reqlab",
}

BANNED = ("vulnerable", "exploitable")

# A credential-shaped value used in redaction / non-echo checks.
SECRET = "ABCDEFGHIJ1234567890KLMNOPQRSTUV"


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


# --------------------------------------------------------------------------- remediation_guide

def test_remediation_guide_happy_path():
    result = run("reportkit.remediation_guide", dict(OPS["reportkit.remediation_guide"].example))
    assert result["recognized"] is True
    assert result["weakness_class"] == "xss"
    assert 79 in result["cwe_ids"]
    assert result["fix_steps"] and result["avoid"] and result["references"]
    assert result["markdown"].startswith("# Remediation guidance")
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_remediation_guide_cwe_param_steers_the_class():
    # A bare CWE id in the dedicated parameter is enough to pick the class.
    result = run("reportkit.remediation_guide", {"weakness": "unknown thing", "cwe": "CWE-89"})
    assert result["weakness_class"] == "sqli"
    assert 89 in result["cwe_ids"]


def test_remediation_guide_unrecognised_label_falls_back_to_generic():
    result = run("reportkit.remediation_guide", {"weakness": "a label that matches no class"})
    assert result["recognized"] is False
    assert result["weakness_class"] == "generic"
    assert result["fix_steps"]                             # still usable


def test_remediation_guide_neutral_wording():
    result = run("reportkit.remediation_guide", dict(OPS["reportkit.remediation_guide"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_remediation_guide_redacts_echoed_label():
    result = run("reportkit.remediation_guide", {"weakness": f"XSS token={SECRET}"})
    assert SECRET not in json.dumps(result)
    assert result["weakness_class"] == "xss"               # still classified


def test_remediation_guide_is_deterministic():
    example = dict(OPS["reportkit.remediation_guide"].example)
    assert run("reportkit.remediation_guide", example) == \
        run("reportkit.remediation_guide", example)


def test_remediation_guide_requires_weakness():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.remediation_guide"], {})
    assert excinfo.value.code == "missing_parameter"


def test_remediation_guide_weakness_param_is_capped_by_the_registry():
    too_long = "x" * (remediation_guide.MAX_INPUT_CHARS + 10)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.remediation_guide"], {"weakness": too_long})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- hash_digest

def test_hash_digest_happy_path():
    result = run("reqlab.hash_digest", dict(OPS["reqlab.hash_digest"].example))
    assert set(result["digests"]) == {"sha256", "sha1"}
    # sha256 of the example text, computed independently.
    assert result["digests"]["sha256"] == hash_tool.digest(
        "the quick brown fox", algos=["sha256"])["digests"]["sha256"]
    assert result["length"] == len("the quick brown fox")
    assert "sha1" in result["weak"]
    # A hashing op makes the never-sign / never-send guarantee explicit.
    assert result["sent"] is False


def test_hash_digest_defaults_to_the_full_allow_list():
    result = run("reqlab.hash_digest", {"data": "abc"})
    assert set(result["digests"]) == set(hash_tool.ALGOS)


def test_hash_digest_never_echoes_the_input():
    result = run("reqlab.hash_digest", {"data": SECRET})
    assert SECRET not in json.dumps(result)                # output carries digests only
    assert result["sent"] is False


def test_hash_digest_tolerates_unknown_algo_without_raising():
    result = run("reqlab.hash_digest", {"data": "abc", "algos": ["sha256", "nope"]})
    assert "sha256" in result["digests"]
    assert any("unknown-algo" in note for note in result["notes"])


def test_hash_digest_neutral_wording():
    result = run("reqlab.hash_digest", dict(OPS["reqlab.hash_digest"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_hash_digest_is_deterministic():
    example = dict(OPS["reqlab.hash_digest"].example)
    assert run("reqlab.hash_digest", example) == run("reqlab.hash_digest", example)


def test_hash_digest_requires_data():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.hash_digest"], {})
    assert excinfo.value.code == "missing_parameter"


def test_hash_digest_data_param_is_capped_by_the_registry():
    too_long = "a" * (hash_tool.MAX_DATA_BYTES + 10)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.hash_digest"], {"data": too_long})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- hash_compare

def test_hash_compare_equal_inputs_match():
    result = run("reqlab.hash_compare", dict(OPS["reqlab.hash_compare"].example))
    assert result["match"] is True
    assert result["sha256_a"] == result["sha256_b"]
    assert result["length_a"] == result["length_b"]
    assert result["sent"] is False


def test_hash_compare_different_inputs_do_not_match():
    result = run("reqlab.hash_compare", {"a": "one value", "b": "another value entirely"})
    assert result["match"] is False
    assert result["sha256_a"] != result["sha256_b"]
    assert result["sent"] is False


def test_hash_compare_never_echoes_the_inputs():
    result = run("reqlab.hash_compare", {"a": SECRET, "b": SECRET + "x"})
    assert SECRET not in json.dumps(result)


def test_hash_compare_neutral_wording():
    result = run("reqlab.hash_compare", {"a": "x", "b": "y"})
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_hash_compare_is_deterministic():
    example = dict(OPS["reqlab.hash_compare"].example)
    assert run("reqlab.hash_compare", example) == run("reqlab.hash_compare", example)


def test_hash_compare_requires_both_values():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.hash_compare"], {"a": "only one"})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- guards

def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    assert m._fit({"ok": True}, "the result") == {"ok": True}
