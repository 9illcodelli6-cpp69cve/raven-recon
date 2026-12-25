"""Tests for ``raven.toolkit.ops_more_formats9`` (three wrappers, three groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction; the
graceful-degradation, bad-input and required-parameter paths; determinism;
the no-``sent`` convention (no op sets it); the required-string / object caps;
and the result-size guard.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
import raven.toolkit.ops_more_formats9 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.fetch_import": "importers",
    "reportkit.exchange_render": "reportkit",
    "reqlab.extract": "reqlab",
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


# --------------------------------------------------------------------------- fetch_import

def test_fetch_import_happy_path():
    result = run("importers.fetch_import", dict(OPS["importers.fetch_import"].example))
    assert result["source"] == m._copy_as_fetch.SOURCE
    # The example's single fetch() call yields one request template.
    assert result["page"]["total"] == 1
    assert result["requests"][0]["url"] == "https://app.example.com/api/orders?page=1"
    assert result["requests"][0]["method"] == "GET"
    # importer operations do not use a "sent" key.
    assert "sent" not in result


def test_fetch_import_reads_several_fetch_calls():
    doc = ('fetch("https://app.example.com/a", {"method": "GET"});\n'
           'fetch("https://app.example.com/b", {"method": "POST"});\n')
    result = run("importers.fetch_import", {"text": doc})
    assert result["page"]["total"] == 2


def test_fetch_import_paging_limits_requests():
    doc = "".join(f'fetch("https://app.example.com/{i}", {{"method": "GET"}});\n' for i in range(5))
    result = run("importers.fetch_import", {"text": doc, "limit": 2})
    assert result["page"]["total"] == 5
    assert len(result["requests"]) == 2
    assert result["page"]["omitted"] == 3


def test_fetch_import_redacts_credential_header():
    doc = ('fetch("https://app.example.com/x", '
           '{"headers": {"authorization": "Bearer %s"}, "method": "GET"});' % SECRET)
    result = run("importers.fetch_import", {"text": doc})
    # The shared payload masks credential-bearing headers via SENSITIVE_HEADERS.
    assert SECRET not in json.dumps(result)


def test_fetch_import_masks_url_userinfo_in_request_url():
    # The shared payload replaces URL userinfo in the request's "url" field.
    doc = 'fetch("https://user:%s@app.example.com/", {"method": "GET"});' % SECRET
    result = run("importers.fetch_import", {"text": doc})
    assert SECRET not in result["requests"][0]["url"]


def test_fetch_import_neutral_wording():
    result = run("importers.fetch_import", dict(OPS["importers.fetch_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_fetch_import_junk_input_does_not_raise():
    # No fetch() call at all: an empty import, not an error.
    result = run("importers.fetch_import", {"text": "this is not a fetch snippet"})
    assert result["page"]["total"] == 0


def test_fetch_import_is_deterministic():
    example = dict(OPS["importers.fetch_import"].example)
    assert run("importers.fetch_import", example) == run("importers.fetch_import", example)


def test_fetch_import_scope_is_only_read_not_widened():
    # A bare object with a truthy scope sentinel: the op passes it through unchanged.
    ctx = toolkit.OpContext(scope=object())
    result = run("importers.fetch_import", dict(OPS["importers.fetch_import"].example), ctx)
    assert result["scope_applied"] is True


def test_fetch_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.fetch_import"], {"limit": 10})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- exchange_render

def test_exchange_render_happy_path():
    result = run("reportkit.exchange_render", dict(OPS["reportkit.exchange_render"].example))
    assert result["method"] == "GET"
    assert result["url"] == "https://example.test/"
    assert result["host"] == "example.test"
    assert result["target"] == "/"
    assert result["has_response"] is False
    assert result["markdown"].startswith("# HTTP exchange")
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_exchange_render_includes_response_when_given():
    params = {
        "request": {"method": "GET", "url": "https://example.test/", "headers": {}},
        "response": {"status": 200, "reason": "OK", "headers": {}},
    }
    result = run("reportkit.exchange_render", params)
    assert result["has_response"] is True
    assert result["status"] == 200
    assert "## Response" in result["markdown"]


def test_exchange_render_masks_credential_header():
    params = {"request": {"method": "GET", "url": "https://example.test/",
                          "headers": {"Authorization": "Bearer %s" % SECRET}}}
    result = run("reportkit.exchange_render", params)
    assert SECRET not in json.dumps(result)


def test_exchange_render_masks_url_userinfo():
    params = {"request": {"method": "GET", "url": "https://user:%s@example.test/" % SECRET,
                          "headers": {}}}
    result = run("reportkit.exchange_render", params)
    assert SECRET not in json.dumps(result)


def test_exchange_render_neutral_wording():
    result = run("reportkit.exchange_render", dict(OPS["reportkit.exchange_render"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_exchange_render_tolerates_junk_request_fields():
    # Missing method/url and junk header rows are tolerated; never raises.
    result = run("reportkit.exchange_render", {"request": {"url": "", "headers": "not-a-header"}})
    assert result["method"] == "GET"          # defaulted
    assert isinstance(result["markdown"], str)


def test_exchange_render_is_deterministic():
    example = dict(OPS["reportkit.exchange_render"].example)
    assert run("reportkit.exchange_render", example) == run("reportkit.exchange_render", example)


def test_exchange_render_requires_request():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.exchange_render"], {})
    assert excinfo.value.code == "missing_parameter"


def test_exchange_render_rejects_non_object_request():
    with pytest.raises(toolkit.ToolkitError):
        run("reportkit.exchange_render", {"request": [1, 2, 3]})


def test_exchange_render_rejects_non_object_response():
    with pytest.raises(toolkit.ToolkitError):
        run("reportkit.exchange_render",
            {"request": {"method": "GET", "url": "https://example.test/"}, "response": "oops"})


# --------------------------------------------------------------------------- extract

def test_extract_happy_path():
    result = run("reqlab.extract", dict(OPS["reqlab.extract"].example))
    assert "urls" in result["matches"]
    assert result["total"] >= 1
    assert set(result["kinds"]) == set(m._extract_tool.KINDS)
    # reqlab ops do not use a "sent" key.
    assert "sent" not in result


def test_extract_selects_named_kinds():
    result = run("reqlab.extract", {"text": "https://app.example.com/api/x", "kinds": ["urls"]})
    assert result["kinds"] == ["urls"]
    assert list(result["matches"]) == ["urls"]


def test_extract_masks_credential_shaped_token():
    result = run("reqlab.extract", {"text": "var key = '%s';" % SECRET})
    assert SECRET not in json.dumps(result)
    assert result["counts"]["secrets"] >= 1


def test_extract_neutral_wording():
    result = run("reqlab.extract", dict(OPS["reqlab.extract"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_extract_junk_kinds_do_not_raise():
    # A wrongly typed kinds value is coerced to an empty run with a note, never an error.
    result = run("reqlab.extract", {"text": "https://app.example.com/a", "kinds": 123})
    assert result["matches"] == {}
    assert result["total"] == 0
    assert result["notes"]


def test_extract_is_deterministic():
    example = dict(OPS["reqlab.extract"].example)
    assert run("reqlab.extract", example) == run("reqlab.extract", example)


def test_extract_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.extract"], {"kinds": ["urls"]})
    assert excinfo.value.code == "missing_parameter"


def test_extract_rejects_empty_text():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.extract", {"text": "   "})


def test_extract_rejects_oversized_text():
    big = "x" * (m._extract_tool.MAX_INPUT + 1)
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        run("reqlab.extract", {"text": big})
    assert excinfo.value.code == "too_large"


# --------------------------------------------------------------------------- guards

def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    assert m._fit({"ok": True}, "the result") == {"ok": True}


def test_object_helper_accepts_mapping_and_rejects_other():
    assert m._object({"a": 1}, "request", required=True) == {"a": 1}
    assert m._object(None, "response", required=False) is None
    with pytest.raises(toolkit.ToolkitError):
        m._object(None, "request", required=True)
    with pytest.raises(toolkit.ToolkitError):
        m._object([1, 2], "request", required=True)
