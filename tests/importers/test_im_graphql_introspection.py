"""GraphQL introspection-result importer: summary, request templates, defensive input."""
import json

import pytest

from raven.analyzers import graphql_intel
from raven.analyzers.graphql_intel import GqlSchema, parse_introspection
from raven.importers import ImportResult
from raven.importers import graphql_introspection as gi
from raven.importers.graphql_introspection import (
    import_graphql_introspection,
    introspection_summary,
)
from raven.scope import Scope

# A credential-shaped value, assembled from pieces so no literal secret exists here.
SECRET = "sk_" "live_" + "a1B2c3D4" * 4

ENDPOINT = "https://api.example.com/graphql"


def _ref(name):
    return {"kind": "OBJECT", "name": name, "ofType": None}


def _scalar(name):
    return {"kind": "SCALAR", "name": name, "ofType": None}


def _nonnull(inner):
    return {"kind": "NON_NULL", "name": None, "ofType": inner}


def _field(name, type_ref, args=(), deprecated=False, description=None):
    return {
        "name": name,
        "description": description,
        "args": list(args),
        "type": type_ref,
        "isDeprecated": deprecated,
        "deprecationReason": "use something else" if deprecated else None,
    }


def _arg(name, type_ref, default=None):
    return {"name": name, "description": None, "type": type_ref,
            "defaultValue": default, "isDeprecated": False, "deprecationReason": None}


def _type(kind, name, **extra):
    base = {"kind": kind, "name": name, "description": None, "fields": None,
            "inputFields": None, "interfaces": None, "enumValues": None, "possibleTypes": None}
    base.update(extra)
    return base


def build_introspection(*, sensitive_description=None, with_subscription=True, wrap=True):
    """A standard __schema introspection response, as a decoded dict."""
    query = _type("OBJECT", "Query", fields=[
        _field("user", _ref("User"), args=[_arg("id", _nonnull(_scalar("ID")))]),
        _field("legacyUser", _ref("User"), args=[_arg("id", _nonnull(_scalar("ID")))],
               deprecated=True),
        _field("status", _scalar("String"), description=sensitive_description),
    ])
    mutation = _type("OBJECT", "Mutation", fields=[
        _field("setRole", _ref("User"), args=[
            _arg("input", _nonnull({"kind": "INPUT_OBJECT", "name": "RoleInput", "ofType": None}))]),
    ])
    user = _type("OBJECT", "User", fields=[
        _field("id", _nonnull(_scalar("ID"))),
        _field("name", _scalar("String")),
        _field("role", {"kind": "ENUM", "name": "Role", "ofType": None}),
    ])
    role_enum = _type("ENUM", "Role", enumValues=[
        {"name": "ADMIN", "isDeprecated": False, "deprecationReason": None},
        {"name": "USER", "isDeprecated": False, "deprecationReason": None},
    ])
    role_input = _type("INPUT_OBJECT", "RoleInput", inputFields=[
        _arg("userId", _nonnull(_scalar("ID"))),
        _arg("role", {"kind": "ENUM", "name": "Role", "ofType": None}),
    ])
    date_scalar = _type("SCALAR", "DateTime")
    types = [query, mutation, user, role_enum, role_input, date_scalar,
             _scalar_type("String"), _scalar_type("ID")]
    schema = {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": {"name": "Subscription"} if with_subscription else None,
        "types": types,
        "directives": [{"name": "include"}, {"name": "auth"}],
    }
    if with_subscription:
        schema["types"].append(_type("OBJECT", "Subscription", fields=[
            _field("userChanged", _ref("User"))]))
    return {"data": {"__schema": schema}} if wrap else {"__schema": schema}


def _scalar_type(name):
    return _type("SCALAR", name)


# --- summary --------------------------------------------------------------
def test_summary_counts_and_names():
    schema = parse_introspection(build_introspection())
    summary = introspection_summary(schema)
    counts = summary["counts"]
    assert counts["queries"] == 3
    assert counts["mutations"] == 1
    assert counts["subscriptions"] == 1
    assert counts["objects"] >= 3          # Query, Mutation, User, Subscription
    assert counts["enums"] == 1
    assert counts["input_objects"] == 1
    assert counts["scalars"] == 1          # DateTime (built-ins excluded)
    assert counts["deprecated"] == 1
    assert summary["query_names"] == ["user", "legacyUser", "status"]
    assert summary["mutation_names"] == ["setRole"]
    assert summary["subscription_names"] == ["userChanged"]
    assert summary["root_types"] == {"query": "Query", "mutation": "Mutation",
                                     "subscription": "Subscription"}
    assert summary["custom_scalars"] == ["DateTime"]
    assert "auth" in summary["directive_names"]
    assert summary["truncated"] is False


def test_summary_rejects_non_schema():
    with pytest.raises(TypeError):
        introspection_summary({"not": "a schema"})


# --- import happy path with templates -------------------------------------
def test_import_builds_templates_for_query_and_mutation():
    result = import_graphql_introspection(build_introspection(), endpoint_url=ENDPOINT)
    assert isinstance(result, ImportResult)
    assert result.source == "graphql-introspection"
    assert result.meta["format"] == "introspection-json"
    assert result.meta["endpoint_url"] == ENDPOINT
    # one template per query field (3) + mutation field (1); no subscription template
    assert len(result.requests) == 4
    names = [r.name for r in result.requests]
    assert "query user" in names and "mutation setRole" in names
    assert all("subscription" not in n for n in names)
    for req in result.requests:
        assert req.method == "POST"
        assert req.headers == {"Content-Type": "application/json"}
        payload = json.loads(req.body)
        assert payload["query"].lstrip().startswith(("query", "mutation"))
        assert "variables" in payload
        assert "graphql" in req.tags
    # the deprecated query field is tagged
    legacy = next(r for r in result.requests if r.name == "query legacyUser")
    assert "deprecated" in legacy.tags


def test_template_variables_use_typed_placeholders():
    result = import_graphql_introspection(build_introspection(), endpoint_url=ENDPOINT)
    user_req = next(r for r in result.requests if r.name == "query user")
    payload = json.loads(user_req.body)
    assert payload["variables"] == {"id": "<ID>"}
    assert payload["operationName"] == "User"
    setrole = next(r for r in result.requests if r.name == "mutation setRole")
    variables = json.loads(setrole.body)["variables"]
    # input object expands to typed placeholders; enum takes its first value
    assert variables["input"] == {"userId": "<ID>", "role": "ADMIN"}


def test_subscription_only_in_meta_with_warning():
    result = import_graphql_introspection(build_introspection(), endpoint_url=ENDPOINT)
    assert result.meta["counts"]["subscriptions"] == 1
    assert any("subscription" in w for w in result.warnings)


# --- import without / with bad endpoint -----------------------------------
def test_no_endpoint_gives_summary_and_no_requests():
    result = import_graphql_introspection(build_introspection())
    assert result.requests == []
    assert result.meta["counts"]["queries"] == 3
    assert result.meta["endpoint_url"] is None
    assert any("no endpoint_url" in w for w in result.warnings)


def test_out_of_scope_endpoint_skips_templates():
    scope = Scope(include=["other.example.org"], exclude=[], ports=[443])
    result = import_graphql_introspection(build_introspection(), endpoint_url=ENDPOINT, scope=scope)
    assert result.requests == []
    assert result.meta["counts"]["queries"] == 3     # inventory still present
    assert any(s["reason"] == "out of scope" for s in result.skipped)


def test_in_scope_endpoint_builds_templates():
    scope = Scope(include=["*.example.com"], exclude=[], ports=[443])
    result = import_graphql_introspection(build_introspection(), endpoint_url=ENDPOINT, scope=scope)
    assert len(result.requests) == 4


def test_bad_endpoint_url_does_not_raise():
    result = import_graphql_introspection(build_introspection(), endpoint_url="not a url")
    assert result.requests == []
    assert result.meta["counts"]["queries"] == 3
    assert result.meta["endpoint_url"] is None
    assert any("endpoint_url" in w for w in result.warnings)


# --- defensive handling of malformed input --------------------------------
@pytest.mark.parametrize("bad", [
    "this is not json",
    "{",
    json.dumps({"data": {}}),               # no __schema
    json.dumps({"__schema": {"types": "oops"}}),
    "",
    "null",
])
def test_malformed_input_never_raises(bad):
    result = import_graphql_introspection(bad, endpoint_url=ENDPOINT)
    assert isinstance(result, ImportResult)
    assert result.requests == []
    assert result.warnings
    assert any(s["item"] == "__schema" for s in result.skipped)


@pytest.mark.parametrize("bad", [None, 123, [1, 2, 3], {"nope": True}])
def test_non_text_junk_never_raises(bad):
    result = import_graphql_introspection(bad)
    assert isinstance(result, ImportResult)
    assert result.requests == []
    assert result.skipped


def test_oversize_input_handled_defensively(monkeypatch):
    monkeypatch.setattr(graphql_intel, "MAX_INTROSPECTION_CHARS", 20)
    big = json.dumps(build_introspection())
    assert len(big) > 20
    result = import_graphql_introspection(big, endpoint_url=ENDPOINT)
    assert result.requests == []
    assert any("could not be parsed" in w for w in result.warnings)


# --- caps -----------------------------------------------------------------
def test_count_cap_marks_schema_truncated():
    # a field with more than MAX_ARGS_PER_FIELD arguments forces truncation in the parser
    many_args = [_arg(f"a{i}", _scalar("String")) for i in range(graphql_intel.MAX_ARGS_PER_FIELD + 5)]
    schema_json = {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": None,
        "subscriptionType": None,
        "types": [
            _type("OBJECT", "Query", fields=[_field("wide", _scalar("String"), args=many_args)]),
            _scalar_type("String"),
        ],
        "directives": [],
    }}
    result = import_graphql_introspection(schema_json, endpoint_url=ENDPOINT)
    assert result.meta["truncated"] is True
    assert any("truncated" in w for w in result.warnings)


def test_body_budget_cap_records_skip(monkeypatch):
    monkeypatch.setattr(gi, "MAX_TOTAL_BODY_CHARS", 1)
    result = import_graphql_introspection(build_introspection(), endpoint_url=ENDPOINT)
    # the first field consumes the tiny budget; the rest are skipped and recorded
    assert any("budget" in s["reason"] for s in result.skipped)


def test_meta_name_list_cap(monkeypatch):
    monkeypatch.setattr(gi, "MAX_META_ITEMS", 2)
    result = import_graphql_introspection(build_introspection())
    assert len(result.meta["query_names"]) == 2


# --- determinism, order-independence, neutral wording, redaction ----------
def test_deterministic_and_order_independent():
    a = import_graphql_introspection(build_introspection(), endpoint_url=ENDPOINT)
    b = import_graphql_introspection(build_introspection(), endpoint_url=ENDPOINT)
    assert [r.to_dict() for r in a.requests] == [r.to_dict() for r in b.requests]
    assert a.meta == b.meta

    # the schema types in a different order produce the same summary (parser sorts)
    base = build_introspection(wrap=False)
    shuffled = {"__schema": dict(base["__schema"])}
    shuffled["__schema"]["types"] = list(reversed(base["__schema"]["types"]))
    s1 = introspection_summary(parse_introspection(base))
    s2 = introspection_summary(parse_introspection(shuffled))
    assert s1 == s2


def test_neutral_wording_no_verdicts():
    result = import_graphql_introspection(build_introspection(), endpoint_url=ENDPOINT)
    blob = json.dumps(result.meta) + " ".join(result.warnings) \
        + " ".join(s["reason"] for s in result.skipped)
    lowered = blob.lower()
    assert "vulnerable" not in lowered
    assert "exploitable" not in lowered


def test_credential_shaped_value_is_redacted():
    data = build_introspection(sensitive_description=f"internal token is {SECRET}")
    result = import_graphql_introspection(data, endpoint_url=ENDPOINT)
    serialized = json.dumps(result.meta) + " ".join(r.body for r in result.requests) \
        + " ".join(result.warnings)
    assert SECRET not in serialized


def test_accepts_already_decoded_dict_and_text_equally():
    as_dict = build_introspection()
    as_text = json.dumps(as_dict)
    r1 = import_graphql_introspection(as_dict, endpoint_url=ENDPOINT)
    r2 = import_graphql_introspection(as_text, endpoint_url=ENDPOINT)
    assert [r.to_dict() for r in r1.requests] == [r.to_dict() for r in r2.requests]
    assert r1.meta == r2.meta
