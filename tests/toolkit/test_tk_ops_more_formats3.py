"""Tests for ``raven.toolkit.ops_more_formats3`` (four wrappers, three groups).

Covered: the catalogue shape (ids, groups, returns, example, ``__all__``); a
happy path for each operation; neutral wording and credential redaction; the
graceful-degradation and required-parameter paths; determinism and order-
independence; the ``sent`` convention (only the two JWT ops set it); and the
local budget / result-size guards.
"""
from __future__ import annotations

import base64
import json

import pytest

from raven import toolkit
from raven.importers import graphql_introspection
from raven.reqlab import jwt_decode
import raven.toolkit.ops_more_formats3 as m

OPS = {op.id: op for op in m.operations()}

EXPECTED = {
    "importers.graphql_introspection_import": "importers",
    "reportkit.finding_dedupe": "reportkit",
    "reqlab.jwt_decode": "reqlab",
    "reqlab.jwt_claims": "reqlab",
}

BANNED = ("vulnerable", "exploitable")

# A credential-shaped run used throughout the redaction checks.
SECRET = "ABCDEFGHIJ1234567890KLMNOPQRSTUV"


def run(op_id, params, ctx=None):
    """Validate params through the registry, then run the operation."""
    op = OPS[op_id]
    clean = toolkit.validate_params(op, params)
    return op.run(clean, ctx or toolkit.OpContext())


def _b64url(obj) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode("utf-8")).rstrip(b"=").decode("ascii")


def _jwt(payload: dict, header=None) -> str:
    header = header or {"alg": "HS256", "typ": "JWT"}
    sig = base64.urlsafe_b64encode(b"demo-signature").rstrip(b"=").decode("ascii")
    return f"{_b64url(header)}.{_b64url(payload)}.{sig}"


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


def test_module_docstring_states_the_golden_rule():
    assert "never verdicts" in (m.__doc__ or "")


# --------------------------------------------------------------------------- graphql_introspection_import

def test_introspection_import_happy_path():
    result = run("importers.graphql_introspection_import", dict(OPS[
        "importers.graphql_introspection_import"].example))
    assert result["source"] == graphql_introspection.SOURCE == "graphql-introspection"
    # One POST draft per root query and mutation field (3 in the example schema).
    assert result["page"]["total"] == 3
    assert len(result["requests"]) == 3
    names = [req.get("name") for req in result["requests"]]
    assert names == ["query me", "query order", "mutation cancelOrder"]
    assert result["scope_applied"] is False
    # Serialized like the other importer ops: it carries no "sent" key.
    assert "sent" not in result
    assert "output_cuts" in result and "note" in result
    # The schema inventory is in meta.
    assert result["meta"]["counts"]["queries"] == 2
    assert result["meta"]["counts"]["mutations"] == 1


def test_introspection_import_request_drafts_are_graphql_posts():
    result = run("importers.graphql_introspection_import", dict(OPS[
        "importers.graphql_introspection_import"].example))
    for req in result["requests"]:
        assert req["headers"].get("Content-Type") == "application/json"
        body = json.loads(req["body"])
        assert "query" in body and "variables" in body     # a ready-to-edit template


def test_introspection_import_inventory_only_without_endpoint():
    result = run("importers.graphql_introspection_import", {"text": m._EX_INTROSPECTION})
    assert result["page"]["total"] == 0                    # no endpoint_url, so no drafts
    assert result["warnings"]                              # a warning says why
    assert result["meta"]["counts"]["queries"] == 2


def test_introspection_import_respects_scope_filtering():
    from raven.scope import Scope
    scope = Scope(include=["other.example.net"], exclude=[], ports=[443])
    result = run("importers.graphql_introspection_import", dict(OPS[
        "importers.graphql_introspection_import"].example),
        ctx=toolkit.OpContext(scope=scope))
    assert result["scope_applied"] is True
    assert result["requests"] == []                        # the endpoint is out of scope
    assert result["skipped"]


def test_introspection_import_tolerates_junk_without_raising():
    result = run("importers.graphql_introspection_import", {"text": "this is not introspection json"})
    assert result["requests"] == []
    assert result["skipped"] or result["warnings"]


def test_introspection_import_paging():
    full = dict(OPS["importers.graphql_introspection_import"].example)
    result = run("importers.graphql_introspection_import", {**full, "limit": 1, "offset": 0})
    assert result["page"]["returned"] == 1
    assert result["page"]["total"] == 3


def test_introspection_import_is_deterministic():
    example = dict(OPS["importers.graphql_introspection_import"].example)
    assert run("importers.graphql_introspection_import", example) == \
        run("importers.graphql_introspection_import", example)


def test_introspection_import_requires_text():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["importers.graphql_introspection_import"], {})
    assert excinfo.value.code == "missing_parameter"


def test_introspection_import_neutral_wording():
    result = run("importers.graphql_introspection_import", dict(OPS[
        "importers.graphql_introspection_import"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


# --------------------------------------------------------------------------- finding_dedupe

def test_finding_dedupe_happy_path():
    result = run("reportkit.finding_dedupe", dict(OPS["reportkit.finding_dedupe"].example))
    assert result["total"] == 3
    assert result["distinct"] == 2                         # two IDOR findings cluster, XSS singleton
    assert len(result["clusters"]) == 1
    cluster = result["clusters"][0]
    assert cluster["members"] == [0, 1]
    assert cluster["confirm_by_hand"] is True
    assert result["singletons"] == [2]
    assert "note" in result
    # reportkit operations do not use a "sent" key.
    assert "sent" not in result


def test_finding_dedupe_neutral_wording():
    result = run("reportkit.finding_dedupe", dict(OPS["reportkit.finding_dedupe"].example))
    hay = (result["markdown"] + " " + " ".join(result["notes"])).lower()
    for word in BANNED:
        assert word not in hay


def test_finding_dedupe_drops_url_credentials():
    # A token in the endpoint query is dropped when the endpoint family is built.
    findings = [{"title": "IDOR", "weakness": "IDOR", "parameter": "id",
                 "endpoint": f"https://api.example.com/x/1?token={SECRET}"}]
    result = run("reportkit.finding_dedupe", {"findings": findings})
    assert SECRET not in json.dumps(result)


def test_finding_dedupe_degrades_on_empty_list():
    result = run("reportkit.finding_dedupe", {"findings": []})
    assert result["total"] == 0
    assert result["clusters"] == []
    assert result["notes"]                                 # a note records that nothing was supplied


def test_finding_dedupe_rejects_non_array():
    with pytest.raises(toolkit.ToolkitError):
        run("reportkit.finding_dedupe", {"findings": {"title": "one finding"}})


def test_finding_dedupe_requires_findings():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reportkit.finding_dedupe"], {})
    assert excinfo.value.code == "missing_parameter"


def test_finding_dedupe_is_order_independent_for_the_cluster():
    base = dict(OPS["reportkit.finding_dedupe"].example)["findings"]
    forward = run("reportkit.finding_dedupe", {"findings": base})
    reversed_in = run("reportkit.finding_dedupe", {"findings": list(reversed(base))})
    # The same set of findings yields the same number of clusters and distinct issues.
    assert forward["distinct"] == reversed_in["distinct"] == 2
    assert len(forward["clusters"]) == len(reversed_in["clusters"]) == 1


# --------------------------------------------------------------------------- jwt_decode

def test_jwt_decode_happy_path():
    result = run("reqlab.jwt_decode", dict(OPS["reqlab.jwt_decode"].example))
    assert result["alg"] == "HS256"
    assert result["typ"] == "JWT"
    assert result["signature_present"] is True
    assert sorted(result["claims"]) == ["aud", "exp", "iat", "iss", "jti", "nbf", "sub"]
    # A decode op makes the never-send guarantee explicit.
    assert result["sent"] is False
    assert "note" in result
    # The raw signature bytes are never emitted.
    assert "signature" not in result


def test_jwt_decode_masks_secret_shaped_values():
    token = _jwt({"sub": "u", "secret": SECRET})
    result = run("reqlab.jwt_decode", {"token": token})
    assert SECRET not in json.dumps(result)
    assert result["payload"]["sub"] == "u"                 # short values stay readable


def test_jwt_decode_tolerates_junk_without_raising():
    result = run("reqlab.jwt_decode", {"token": "this-is-not-a-jwt"})
    assert result["notes"]                                 # a note records why
    assert result["sent"] is False


def test_jwt_decode_strips_bearer_prefix():
    token = "Bearer " + _jwt({"sub": "demo-user"})
    result = run("reqlab.jwt_decode", {"token": token})
    assert result["payload"] == {"sub": "demo-user"}


def test_jwt_decode_is_deterministic():
    example = dict(OPS["reqlab.jwt_decode"].example)
    assert run("reqlab.jwt_decode", example) == run("reqlab.jwt_decode", example)


def test_jwt_decode_neutral_wording():
    result = run("reqlab.jwt_decode", dict(OPS["reqlab.jwt_decode"].example))
    hay = json.dumps(result).lower()
    for word in BANNED:
        assert word not in hay


def test_jwt_decode_requires_token():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.jwt_decode"], {})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- jwt_claims

def test_jwt_claims_happy_path():
    result = run("reqlab.jwt_claims", dict(OPS["reqlab.jwt_claims"].example))
    assert list(result["present"]) == ["iss", "sub", "aud", "exp", "iat", "nbf", "jti"]
    # Temporal claims surface the raw epoch and an ISO rendering of that same value.
    assert result["exp"]["epoch"] == 1700003600
    assert result["exp"]["iso"] == "2023-11-14T23:13:20Z"
    assert result["sent"] is False
    assert "note" in result


def test_jwt_claims_masks_secret_shaped_subject():
    token = _jwt({"sub": SECRET, "iss": "example-issuer"})
    result = run("reqlab.jwt_claims", {"token": token})
    assert SECRET not in json.dumps(result)
    assert result["iss"] == "example-issuer"


def test_jwt_claims_degrades_without_payload_object():
    result = run("reqlab.jwt_claims", {"token": "not-a-real-token"})
    assert result["present"] == []
    assert result["notes"]
    assert result["sent"] is False


def test_jwt_claims_is_deterministic():
    example = dict(OPS["reqlab.jwt_claims"].example)
    assert run("reqlab.jwt_claims", example) == run("reqlab.jwt_claims", example)


def test_jwt_claims_requires_token():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.jwt_claims"], {})
    assert excinfo.value.code == "missing_parameter"


# --------------------------------------------------------------------------- guards

def test_cap_serialized_refuses_oversized_json():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._cap_serialized(["x" * (m._INPUT_BUDGET + 10)], "findings")
    assert excinfo.value.code == "too_large"


def test_findings_refuses_too_many_entries():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._findings([{"title": str(i)} for i in range(m._MAX_ITEMS + 1)])
    assert excinfo.value.code == "too_large"


def test_fit_refuses_oversized_result_whole():
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        m._fit({"blob": "y" * (m._RESULT_BUDGET + 10)}, "the result")
    assert excinfo.value.code == "too_large"


def test_fit_passes_small_result_through():
    assert m._fit({"ok": True}, "the result") == {"ok": True}


def test_token_param_is_capped_by_the_registry():
    too_long = "a." + "b" * (jwt_decode.MAX_INPUT + 10) + ".c"
    with pytest.raises(toolkit.ToolkitError) as excinfo:
        toolkit.validate_params(OPS["reqlab.jwt_decode"], {"token": too_long})
    assert excinfo.value.code == "too_large"
