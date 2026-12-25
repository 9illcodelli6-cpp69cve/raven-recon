"""Tests for ``raven.toolkit.ops_more_formats6`` (five wrappers, three groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction; the
graceful-degradation, bad-shape and required-parameter paths; determinism;
order-independence of the diff; the ``sent`` convention (only the header build
op sets it); the local JSON budget guard; and the result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
from raven.reqlab import header_editor
import raven.toolkit.ops_more_formats6 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.nuclei_import": "importers",
    "reportkit.cvss_explain": "reportkit",
    "reqlab.header_parse": "reqlab",
    "reqlab.header_build": "reqlab",
    "reqlab.header_diff": "reqlab",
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


# --------------------------------------------------------------------------- nuclei_import

def test_nuclei_import_happy_path():
    result = run("importers.nuclei_import", dict(OPS["importers.nuclei_import"].example))
    assert result["source"] == "nuclei"
    # The example's one http match with a raw request block yields one request template.
    assert result["page"]["total"] == 1
    assert result["requests"][0]["url"] == "https://app.example.com/"
    # importer operations do not use a "sent" key.
    assert "sent" not in result


def test_nuclei_import_reads_a_json_array():
    doc = json.dumps([
        {"template-id": "a", "info": {"name": "First", "severity": "info"},
         "type": "http", "matched-at": "https://app.example.com/a",
         "request": "GET /a HTTP/1.1\r\nHost: app.example.com\r\n\r\n"},
        {"template-id": "b", "info": {"name": "Second", "severity": "low"},
         "type": "http", "matched-at": "https://app.example.com/b",
         "request": "GET /b HTTP/1.1\r\nHost: app.example.com\r\n\r\n"},
    ])
    result = run("importers.nuclei_import", {"text": doc})
    assert result["page"]["total"] == 2


def test_nuclei_import_paging_limits_requests():
    doc = json.dumps([
        {"template-id": f"t{i}", "info": {"name": f"n{i}", "severity": "info"},
         "type": "http", "matched-at": f"https://app.example.com/{i}",
         "request": f"GET /{i} HTTP/1.1\r\nHost: app.example.com\r\n\r\n"}
        for i in range(5)
    ])
    result = run("importers.nuclei_import", {"text": doc, "limit": 2})
    assert result["page"]["total"] == 5
    assert len(result["requests"]) == 2
    assert result["page"]["omitted"] == 3


def test_nuclei_import_redacts_userinfo_in_url():
    line = json.dumps({
        "template-id": "t", "info": {"name": "n", "severity": "info"}, "type": "http",
        "matched-at": f"https://user:{SECRET}@app.example.com/",
        "request": "GET / HTTP/1.1\r\nHost: app.example.com\r\n\r\n"})
    result = run("importers.nuclei_import", {"text": line})
    assert SECRET not in json.dumps(result)


def test_nuclei_import_neutral_wording():
    result = run("importers.nuclei_import", dict(OPS["importers.nuclei_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_nuclei_import_is_deterministic():
    example = dict(OPS["importers.nuclei_import"].example)
    assert run("importers.nuclei_import", example) == run("importers.nuclei_import", example)


def test_nuclei_import_rejects_non_nuclei_input():
    with pytest.raises(toolkit.ToolkitError):
        run("importers.nuclei_import", {"text": "this is not a nuclei report"})


def test_nuclei_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.nuclei_import"], {"limit": 10})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- cvss_explain

def test_cvss_explain_happy_path():
    result = run("reportkit.cvss_explain", dict(OPS["reportkit.cvss_explain"].example))
    assert result["version"] == "3.1"
    assert result["parsed"] is True
    assert result["base_score"] is not None
    assert result["metrics"]                              # at least one explained metric
    assert result["markdown"].startswith("# CVSS vector explanation")
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_cvss_explain_partial_vector_does_not_raise():
    result = run("reportkit.cvss_explain", {"vector": "AV:N/AC:L"})
    assert result["parsed"] is False
    assert result["notes"]                                # a "could not parse" note is present


def test_cvss_explain_neutral_wording():
    # The module's own framing (summary and notes) stays neutral. The per-metric
    # explanations are the upstream CVSS spec paraphrases (which include the spec
    # term "vulnerable component"); those are echoed catalogue text, not a verdict.
    result = run("reportkit.cvss_explain", dict(OPS["reportkit.cvss_explain"].example))
    framing = (result["summary"] + " " + " ".join(result["notes"])).lower()
    for word in BANNED:
        assert word not in framing


def test_cvss_explain_masks_oversized_token_in_echo():
    result = run("reportkit.cvss_explain", {"vector": "CVSS:3.1/" + SECRET})
    assert SECRET not in json.dumps(result)


def test_cvss_explain_is_deterministic():
    example = dict(OPS["reportkit.cvss_explain"].example)
    assert run("reportkit.cvss_explain", example) == run("reportkit.cvss_explain", example)


def test_cvss_explain_requires_vector():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.cvss_explain"], {})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- header_parse

def test_header_parse_happy_path():
    result = run("reqlab.header_parse", dict(OPS["reqlab.header_parse"].example))
    assert result["fields"] == [{"name": "Host", "value": "example.com"},
                                {"name": "Accept", "value": "*/*"}]
    # reqlab parse ops do not use a "sent" key.
    assert "sent" not in result


def test_header_parse_notes_a_duplicate_header():
    result = run("reqlab.header_parse", {"block": "X-Test: a\nX-Test: b"})
    assert any("duplicate-header" in note for note in result["notes"])


def test_header_parse_masks_credential_header_value():
    result = run("reqlab.header_parse",
                 {"block": f"Authorization: Bearer {SECRET}\nHost: example.com"})
    assert SECRET not in json.dumps(result)
    assert result["fields"][0]["name"] == "Authorization"


def test_header_parse_tolerates_empty_input_without_raising():
    result = run("reqlab.header_parse", {"block": ""})
    assert result["fields"] == []
    assert any("empty-input" in note for note in result["notes"])


def test_header_parse_neutral_wording():
    result = run("reqlab.header_parse", dict(OPS["reqlab.header_parse"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_header_parse_is_deterministic():
    example = dict(OPS["reqlab.header_parse"].example)
    assert run("reqlab.header_parse", example) == run("reqlab.header_parse", example)


def test_header_parse_requires_block():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.header_parse"], {})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- header_build

def test_header_build_happy_path():
    result = run("reqlab.header_build", dict(OPS["reqlab.header_build"].example))
    assert result["block"] == "Host: example.com\r\nAccept: */*"
    # A build op makes the never-send guarantee explicit.
    assert result["sent"] is False


def test_header_build_strips_line_breaks():
    result = run("reqlab.header_build",
                 {"pairs": [{"name": "X-Test", "value": "a\r\nInjected: yes"}]})
    assert "\n" not in result["block"]
    assert result["block"] == "X-Test: aInjected: yes"
    assert result["sent"] is False


def test_header_build_round_trips_with_parse():
    parsed = run("reqlab.header_parse", {"block": "Host: example.com\nAccept: */*"})
    rebuilt = run("reqlab.header_build", {"pairs": parsed["fields"]})
    assert rebuilt["block"] == "Host: example.com\r\nAccept: */*"


def test_header_build_skips_empty_name_without_raising():
    result = run("reqlab.header_build",
                 {"pairs": [{"name": "", "value": "x"}, {"name": "Ok", "value": "1"}]})
    assert result["block"] == "Ok: 1"
    assert result["notes"]


def test_header_build_neutral_wording():
    result = run("reqlab.header_build", dict(OPS["reqlab.header_build"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_header_build_is_deterministic():
    example = dict(OPS["reqlab.header_build"].example)
    assert run("reqlab.header_build", example) == run("reqlab.header_build", example)


def test_header_build_requires_pairs():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.header_build"], {})
    assert excinfo.value.code == "missing_parameter"


def test_header_build_pairs_must_be_an_array():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.header_build", {"pairs": {"name": "Host", "value": "example.com"}})


def test_header_build_rejects_oversized_pairs():
    big = [{"name": "p%d" % i, "value": "v" * 2000} for i in range(1100)]
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.header_build", {"pairs": big})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- header_diff

def test_header_diff_happy_path():
    result = run("reqlab.header_diff", dict(OPS["reqlab.header_diff"].example))
    changed = {c["name"] for c in result["changed"]}
    assert changed == {"Accept"}
    assert result["added"] == []
    assert result["removed"] == []
    # reqlab diff ops do not use a "sent" key.
    assert "sent" not in result


def test_header_diff_reports_added_and_removed():
    result = run("reqlab.header_diff",
                 {"a": "Host: example.com\nX-Old: 1", "b": "Host: example.com\nX-New: 2"})
    assert {c["name"] for c in result["added"]} == {"X-New"}
    assert {c["name"] for c in result["removed"]} == {"X-Old"}
    assert result["changed"] == []


def test_header_diff_masks_credential_header_value():
    result = run("reqlab.header_diff",
                 {"a": "Authorization: Bearer old", "b": f"Authorization: Bearer {SECRET}"})
    assert SECRET not in json.dumps(result)
    assert {c["name"] for c in result["changed"]} == {"Authorization"}


def test_header_diff_neutral_wording():
    result = run("reqlab.header_diff", dict(OPS["reqlab.header_diff"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_header_diff_is_deterministic():
    example = dict(OPS["reqlab.header_diff"].example)
    assert run("reqlab.header_diff", example) == run("reqlab.header_diff", example)


def test_header_diff_requires_both_sides():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.header_diff"], {"a": "Host: example.com"})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- guards

def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    assert m._fit({"ok": True}, "the result") == {"ok": True}
