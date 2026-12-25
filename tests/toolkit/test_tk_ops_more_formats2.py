"""Tests for ``raven.toolkit.ops_more_formats2`` (six wrappers, three groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction; the
graceful-degradation and required-parameter paths; determinism; the ``sent``
convention (only the two cookie BUILD ops set it); and the local budget /
result-size guards.
"""
from __future__ import annotations

import json

import pytest

from raven import toolkit
from raven.importers import charles_session
from raven.reqlab import cookie_editor
import raven.toolkit.ops_more_formats2 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.charles_import": "importers",
    "reportkit.disclosure_timeline": "reportkit",
    "reqlab.cookie_parse_set_cookie": "reqlab",
    "reqlab.cookie_parse": "reqlab",
    "reqlab.cookie_build": "reqlab",
    "reqlab.cookie_build_set_cookie": "reqlab",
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


# --------------------------------------------------------------------------- charles_import

def test_charles_import_happy_path():
    result = run("importers.charles_import", {"text": m._EX_CHARLES})
    assert result["source"] == charles_session.SOURCE == "charles"
    assert result["page"]["total"] == 2
    assert len(result["requests"]) == 2
    assert result["scope_applied"] is False
    # Serialized like the other importer ops: it carries no "sent" key.
    assert "sent" not in result
    assert "output_cuts" in result and "note" in result


def test_charles_import_masks_credential_headers():
    txn = {"method": "GET", "scheme": "https", "host": "app.example.com", "port": 443,
           "path": "/dashboard",
           "request": {"header": {"headers": [
               {"name": "Authorization", "value": "Bearer S3CRET-TOKEN-ZZZ"},
               {"name": "Cookie", "value": "session=S3CRET-COOKIE-ZZZ"},
               {"name": "Accept", "value": "text/html"}]}}}
    result = run("importers.charles_import", {"text": json.dumps([txn])})
    blob = json.dumps(result)
    assert "S3CRET-TOKEN-ZZZ" not in blob
    assert "S3CRET-COOKIE-ZZZ" not in blob
    assert "[redacted]" in blob


def test_charles_import_tolerates_junk_without_raising():
    result = run("importers.charles_import", {"text": "this is not a session export"})
    assert result["requests"] == []
    assert result["skipped"] or result["warnings"]


def test_charles_import_respects_scope_filtering():
    from raven.scope import Scope
    scope = Scope(include=["other.example.net"], exclude=[], ports=[443])
    result = run("importers.charles_import", {"text": m._EX_CHARLES},
                 ctx=toolkit.OpContext(scope=scope))
    assert result["scope_applied"] is True
    assert result["requests"] == []          # both transactions are out of scope


def test_charles_import_paging_and_body_cut():
    result = run("importers.charles_import", {"text": m._EX_CHARLES, "limit": 1, "offset": 0})
    assert result["page"]["returned"] == 1
    assert result["page"]["total"] == 2


def test_charles_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.charles_import"], {})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- disclosure_timeline

def test_disclosure_timeline_happy_path():
    result = run("reportkit.disclosure_timeline", m._EX_TIMELINE)
    assert result["counts"]["events"] == 5
    assert result["counts"]["dated"] == 5
    assert result["summary"]["first_report_date"] == "2026-01-05"
    # Events come back in date order.
    dates = [event["date"] for event in result["events"]]
    assert dates == sorted(dates)
    assert result["summary"]["days_to_fix"] == 15
    assert result["markdown"].startswith("# Coordinated disclosure timeline")
    assert "note" in result
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_disclosure_timeline_neutral_wording():
    result = run("reportkit.disclosure_timeline", m._EX_TIMELINE)
    hay = (result["markdown"] + " " + " ".join(result["notes"])).lower()
    for word in BANNED:
        assert word not in hay


def test_disclosure_timeline_redacts_credential_in_note():
    events = [{"date": "2026-01-05", "label": "reported",
               "note": "shared token ABCDEFGHIJ1234567890KLMNOP by mistake"}]
    result = run("reportkit.disclosure_timeline", {"events": events})
    blob = json.dumps(result)
    assert "ABCDEFGHIJ1234567890KLMNOP" not in blob


def test_disclosure_timeline_degrades_on_empty_events():
    result = run("reportkit.disclosure_timeline", {"events": []})
    assert result["counts"]["events"] == 0
    assert result["notes"]                    # a note records that nothing was supplied
    assert "note" in result


def test_disclosure_timeline_rejects_non_array_events():
    with pytest.raises(toolkit.ToolkitError):
        run("reportkit.disclosure_timeline", {"events": {"date": "2026-01-05"}})


def test_disclosure_timeline_requires_events():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.disclosure_timeline"], {"report": "R-1"})
    assert excinfo.value.code == "missing_parameter"


def test_disclosure_timeline_is_deterministic():
    first = run("reportkit.disclosure_timeline", m._EX_TIMELINE)
    second = run("reportkit.disclosure_timeline", m._EX_TIMELINE)
    assert first == second


# --------------------------------------------------------------------------- cookie parse

def test_cookie_parse_set_cookie_happy_path():
    result = run("reqlab.cookie_parse_set_cookie", m._EX_SET_COOKIE)
    assert len(result["cookies"]) == 1
    cookie = result["cookies"][0]
    assert cookie["name"] == "sid"
    assert cookie["domain"] == "example.com"
    assert cookie["secure"] is True
    assert cookie["http_only"] is True
    assert "note" in result
    assert "sent" not in result               # a parse op sets no "sent" key


def test_cookie_parse_set_cookie_masks_value():
    secret = "SUPERSECRETSESSIONVALUE987654321"
    result = run("reqlab.cookie_parse_set_cookie", {"set_cookie": f"sid={secret}; Path=/"})
    blob = json.dumps(result)
    assert secret not in blob
    assert result["cookies"][0]["name"] == "sid"


def test_cookie_parse_set_cookie_neutral_hygiene_notes():
    # A cookie without Secure/HttpOnly draws neutral review notes, never a verdict.
    result = run("reqlab.cookie_parse_set_cookie", {"set_cookie": "sid=abc123"})
    notes = " ".join(result["cookies"][0]["notes"]).lower()
    assert "no-secure" in notes
    for word in BANNED:
        assert word not in notes


def test_cookie_parse_happy_path():
    result = run("reqlab.cookie_parse", m._EX_COOKIE)
    names = [pair["name"] for pair in result["pairs"]]
    assert names == ["sid", "theme", "lang"]
    assert "sent" not in result               # a parse op sets no "sent" key


def test_cookie_parse_masks_value():
    secret = "SUPERSECRETSESSIONVALUE987654321"
    result = run("reqlab.cookie_parse", {"cookie": f"sid={secret}; theme=dark"})
    blob = json.dumps(result)
    assert secret not in blob
    assert result["pairs"][0]["name"] == "sid"


def test_cookie_parse_requires_header():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.cookie_parse"], {})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- cookie build

def test_cookie_build_happy_path():
    result = run("reqlab.cookie_build", m._EX_BUILD_COOKIE)
    assert result["header"] == "sid=abc123; theme=dark"
    assert result["sent"] is False            # a build op sets sent=False, like multipart_build
    assert "note" in result
    assert isinstance(result["notes"], list)


def test_cookie_build_is_deterministic():
    first = run("reqlab.cookie_build", m._EX_BUILD_COOKIE)
    second = run("reqlab.cookie_build", m._EX_BUILD_COOKIE)
    assert first == second


def test_cookie_build_requires_pairs():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.cookie_build"], {})
    assert excinfo.value.code == "missing_parameter"


def test_cookie_build_rejects_empty_pairs():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.cookie_build", {"pairs": []})


def test_cookie_build_rejects_unknown_pair_key():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.cookie_build", {"pairs": [{"name": "a", "value": "b", "oops": 1}]})


def test_cookie_build_rejects_non_array_pairs():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.cookie_build", {"pairs": {"name": "a", "value": "b"}})


def test_cookie_build_rejects_non_text_value():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.cookie_build", {"pairs": [{"name": "a", "value": 5}]})


def test_cookie_build_set_cookie_happy_path():
    result = run("reqlab.cookie_build_set_cookie", m._EX_BUILD_SET_COOKIE)
    assert result["header"] == (
        "sid=abc123; Domain=example.com; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert result["sent"] is False            # a build op sets sent=False, like multipart_build
    assert "note" in result


def test_cookie_build_set_cookie_round_trips_with_parser():
    # build -> parse is an inverse for a canonical line (both wrap cookie_editor).
    built = run("reqlab.cookie_build_set_cookie", m._EX_BUILD_SET_COOKIE)
    parsed = run("reqlab.cookie_parse_set_cookie", {"set_cookie": built["header"]})
    cookie = parsed["cookies"][0]
    assert cookie["name"] == "sid"
    assert cookie["domain"] == "example.com"
    assert cookie["same_site"] == "Lax"


def test_cookie_build_set_cookie_requires_name():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.cookie_build_set_cookie"], {"value": "abc123"})
    assert excinfo.value.code == "missing_parameter"


def test_cookie_build_set_cookie_rejects_non_object_attributes():
    with pytest.raises(toolkit.ToolkitError):
        run("reqlab.cookie_build_set_cookie", {"name": "sid", "attributes": ["Secure"]})


# --------------------------------------------------------------------------- guards

def test_cap_serialized_refuses_oversized_json():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._cap_serialized(["x" * (m._INPUT_BUDGET + 10)], "events")
    assert excinfo.value.code == "too_large"


def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    out = m._fit({"ok": True}, "the result")
    assert out == {"ok": True}
