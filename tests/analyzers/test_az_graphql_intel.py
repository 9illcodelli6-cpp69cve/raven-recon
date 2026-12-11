"""GraphQL intelligence: operation extraction, introspection parsing, schema signals, skeletons, SDL."""
import json
import time

import pytest

from raven.analyzers import graphql_intel as gi
from raven.analyzers.base import Signal, sort_signals
from raven.analyzers.graphql_intel import (
    GraphqlError,
    GqlSchema,
    analyze_schema,
    build_query_skeleton,
    extract_operations,
    parse_introspection,
    parse_operations,
    schema_to_sdl,
)

HASH_A = "a1" * 32
HASH_B = "b2" * 32
SECRET = "hunter2-Sup3rS3cret-pw"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV"


# --- introspection builders ------------------------------------------------
def named(name, kind="OBJECT"):
    return {"kind": kind, "name": name, "ofType": None}


def scalar(name):
    return named(name, "SCALAR")


def nn(inner):
    return {"kind": "NON_NULL", "name": None, "ofType": inner}


def lst(inner):
    return {"kind": "LIST", "name": None, "ofType": inner}


def arg(name, type_, default=None, **extra):
    return {"name": name, "description": None, "type": type_, "defaultValue": default, **extra}


def fld(name, type_, args=(), deprecated=False, reason=None, description=None):
    return {"name": name, "description": description, "args": list(args), "type": type_,
            "isDeprecated": deprecated, "deprecationReason": reason}


def obj(name, fields, kind="OBJECT", interfaces=(), possible=(), description=None):
    return {"kind": kind, "name": name, "description": description, "fields": list(fields),
            "inputFields": None, "interfaces": [named(i, "INTERFACE") for i in interfaces],
            "enumValues": None, "possibleTypes": [named(p) for p in possible] or None}


def sample_types():
    return [
        obj("Query", [
            fld("user", named("User"), [arg("id", nn(scalar("ID")))]),
            fld("users", nn(lst(nn(named("User")))), [arg("first", scalar("Int"), "10")]),
            fld("node", named("Node", "INTERFACE"), [arg("id", nn(scalar("ID")))]),
            fld("search", nn(lst(nn(named("SearchResult", "UNION")))), [arg("q", nn(scalar("String")))]),
            fld("debugInfo", scalar("String")),
            fld("apiKeys", lst(scalar("String"))),
            fld("version", scalar("String")),
            fld("latestPosts", lst(named("Post"))),
            fld("contest", scalar("String")),
        ]),
        obj("Mutation", [
            fld("deleteUser", scalar("Boolean"), [arg("id", nn(scalar("ID")))]),
            fld("updateProfile", named("User"),
                [arg("input", nn(named("UpdateProfileInput", "INPUT_OBJECT")))]),
            fld("impersonateUser", named("AuthPayload"), [arg("userId", nn(scalar("ID")))]),
            fld("setUserRole", named("User"),
                [arg("userId", nn(scalar("ID"))), arg("role", nn(named("Role", "ENUM")))]),
            fld("addComment", named("Post"), [arg("text", nn(scalar("String")))]),
            fld("refreshToken", named("AuthPayload")),
            fld("ping", scalar("String")),
        ]),
        obj("User", [
            fld("id", nn(scalar("ID"))),
            fld("name", scalar("String")),
            fld("email", scalar("String")),
            fld("passwordHash", scalar("String")),
            fld("ssn", scalar("String")),
            fld("internalNotes", scalar("String")),
            fld("posts", nn(lst(nn(named("Post")))), [arg("first", scalar("Int"))]),
            fld("friend", named("User")),
            fld("comment", named("Post"), [arg("slug", nn(scalar("String")))]),
            fld("oldName", scalar("String"), deprecated=True, reason="use name"),
            fld("createdAt", named("DateTime", "SCALAR")),
        ], interfaces=["Node"], description="A person"),
        obj("Post", [
            fld("id", nn(scalar("ID"))),
            fld("title", scalar("String")),
            fld("author", named("User")),
        ], interfaces=["Node"]),
        obj("AuthPayload", [fld("token", scalar("String")), fld("user", named("User"))]),
        obj("Node", [fld("id", nn(scalar("ID")))], kind="INTERFACE", possible=["User", "Post"]),
        {"kind": "UNION", "name": "SearchResult", "description": None, "fields": None,
         "inputFields": None, "interfaces": None, "enumValues": None,
         "possibleTypes": [named("User"), named("Post")]},
        {"kind": "ENUM", "name": "Role", "description": None, "fields": None, "inputFields": None,
         "interfaces": None, "possibleTypes": None,
         "enumValues": [
             {"name": "ADMIN", "isDeprecated": False, "deprecationReason": None},
             {"name": "USER", "isDeprecated": False, "deprecationReason": None},
             {"name": "LEGACY", "isDeprecated": True, "deprecationReason": "gone"},
         ]},
        {"kind": "INPUT_OBJECT", "name": "UpdateProfileInput", "description": None, "fields": None,
         "interfaces": None, "enumValues": None, "possibleTypes": None,
         "inputFields": [
             arg("userId", nn(scalar("ID"))),
             arg("name", scalar("String"), '"anon"'),
             arg("password", scalar("String"), json.dumps(SECRET)),
             arg("tags", lst(nn(scalar("String"))), '["a", "b"]'),
         ]},
        {"kind": "SCALAR", "name": "DateTime", "description": None},
        {"kind": "SCALAR", "name": "ID"}, {"kind": "SCALAR", "name": "String"},
        {"kind": "SCALAR", "name": "Int"}, {"kind": "SCALAR", "name": "Boolean"},
        obj("__Schema", [fld("types", nn(lst(nn(named("__Type")))))]),
        obj("__Type", [fld("name", scalar("String"))]),
    ]


def introspection(types=None, **overrides):
    schema = {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": None,
        "types": sample_types() if types is None else types,
        "directives": [{"name": "skip"}, {"name": "include"}, {"name": "deprecated"}],
    }
    schema.update(overrides)
    return {"data": {"__schema": schema}}


@pytest.fixture(scope="module")
def schema():
    return parse_introspection(introspection())


def by_kind(signals, kind):
    return [s for s in signals if s.kind == kind]


# --- parser ----------------------------------------------------------------
def test_parse_named_query_with_variables_and_types():
    (op,) = parse_operations(
        "query GetUser($id: ID!, $tags: [String!]!, $first: Int = 10) { user(id: $id) { id } }"
    )
    assert (op.type, op.name) == ("query", "GetUser")
    assert [(v.name, v.type, v.default) for v in op.variables] == [
        ("id", "ID!", ""), ("tags", "[String!]!", ""), ("first", "Int", "10"),
    ]
    assert [f.name for f in op.fields] == ["user"]
    assert op.fields[0].arguments[0].to_dict() == {"name": "id", "kind": "variable", "value": "$id"}
    assert op.max_depth == 2


def test_parse_anonymous_shorthand_query():
    (op,) = parse_operations("{ me { id } viewer }")
    assert (op.type, op.name) == ("query", "")
    assert [(f.name, f.has_selection) for f in op.fields] == [("me", True), ("viewer", False)]


def test_parse_argument_literal_kinds():
    (op,) = parse_operations(
        'mutation M { f(a: 1, b: -2.5e3, c: "txt", d: true, e: null, g: ADMIN, h: [1, 2], '
        'i: {k: "v", n: {z: 1}}) }'
    )
    kinds = {a.name: (a.kind, a.value) for a in op.fields[0].arguments}
    assert kinds["a"] == ("int", "1")
    assert kinds["b"] == ("float", "-2.5e3")
    assert kinds["c"] == ("string", '"txt"')
    assert kinds["d"] == ("boolean", "true")
    assert kinds["e"] == ("null", "null")
    assert kinds["g"] == ("enum", "ADMIN")
    assert kinds["h"] == ("list", "[1, 2]")
    assert kinds["i"] == ("object", '{k: "v", n: {z: 1}}')
    assert op.type == "mutation"


def test_parse_alias_and_subscription():
    (op,) = parse_operations("subscription OnMsg { latest: messageAdded(room: 3) { id } }")
    assert op.type == "subscription"
    assert (op.fields[0].alias, op.fields[0].name) == ("latest", "messageAdded")


def test_parse_fragment_definitions_and_spreads():
    ops = parse_operations(
        "query Q { user { ...B ...A } } fragment A on User { id } fragment B on User { name ...A }"
    )
    assert [(o.type, o.name) for o in ops] == [("query", "Q"), ("fragment", "A"), ("fragment", "B")]
    assert ops[0].fragments == ("A", "B")
    assert ops[1].type_condition == "User"
    assert ops[2].fragments == ("A",)


def test_max_depth_resolves_local_fragments_and_ignores_inline_levels():
    ops = parse_operations(
        "query Q { a { ...F } } fragment F on T { b { c { d } } ... on U { e } }"
    )
    assert ops[0].max_depth == 4          # a > b > c > d
    (op,) = parse_operations("{ a { ... on T { ... on U { b } } } }")
    assert op.max_depth == 2


def test_fragment_cycle_does_not_loop():
    ops = parse_operations(
        "query Q { a { ...A } } fragment A on T { x { ...B } } fragment B on T { y { ...A } }"
    )
    assert ops[0].max_depth >= 3
    assert ops[0].fragments == ("A",)


def test_unknown_fragment_spread_is_reported_but_adds_no_depth():
    (op,) = parse_operations("query Q { a { ...Missing } }")
    assert op.fragments == ("Missing",) and op.max_depth == 1


def test_directives_are_accepted():
    (op,) = parse_operations(
        "query Q($x: Boolean!) @live { a @include(if: $x) { b @skip(if: false) } ...F @defer }"
    )
    assert [f.name for f in op.fields] == ["a"]
    assert op.fragments == ("F",)


def test_comments_commas_bom_and_block_strings():
    doc = '﻿# leading comment\nquery Q { a(note: """block "quoted" text"""), b, # trailing\n c }'
    (op,) = parse_operations(doc)
    assert [f.name for f in op.fields] == ["a", "b", "c"]
    assert op.fields[0].arguments[0].kind == "string"


def test_top_level_inline_fragment_fields_are_included():
    (op,) = parse_operations("{ ... on Query { me { id } } version }")
    assert [f.name for f in op.fields] == ["me", "version"]


@pytest.mark.parametrize("doc", [
    "",
    "   \n  ",
    "query {",
    "query Q { a",
    "query Q { a(b: ) }",
    "query Q($a Int) { a }",
    "query Q($a: Int = $b) { a }",
    'query Q { a(b: "unterminated) }',
    'query Q { a(b: """never closed) }',
    "query Q { a } ; drop",
    "query Q { a .. b }",
    "type User { id: ID }",
    "schema { query: Query }",
    "fragment on on User { id }",
    "fragment F User { id }",
    "query Q { a(b: 01x) } }",
    "{ a } }",
    "\x00\x01\x02",
])
def test_malformed_documents_raise_graphql_error(doc):
    with pytest.raises(GraphqlError):
        parse_operations(doc)


def test_deep_nesting_raises_clean_error_not_recursion_error():
    doc = "{ a " * 5000 + "}" * 5000
    with pytest.raises(GraphqlError, match="nested too deeply"):
        parse_operations(doc)
    with pytest.raises(GraphqlError):
        parse_operations("{ a(b: " + "[" * 500 + "]" * 500 + ") }")
    with pytest.raises(GraphqlError):
        parse_operations("query Q($a: " + "[" * 500 + "Int" + "]" * 500 + ") { a }")


def test_oversized_document_and_token_flood_raise():
    with pytest.raises(GraphqlError, match="too large"):
        parse_operations("{ a }" + " " * (gi.MAX_DOC_CHARS + 10))
    with pytest.raises(GraphqlError, match="too many tokens"):
        parse_operations("{ " + "a " * (gi.MAX_TOKENS + 5) + "}")


def test_string_arguments_are_redacted_when_sensitive_or_token_like():
    (op,) = parse_operations(
        'mutation L { login(user: "bob", password: "%s", note: "%s", '
        'input: {apiKey: "short-key", role: "editor"}) { ok } }' % (SECRET, JWT)
    )
    args = {a.name: a.value for a in op.fields[0].arguments}
    assert args["user"] == '"bob"'
    assert SECRET not in args["password"] and "redacted" in args["password"]
    assert JWT not in args["note"]
    assert "short-key" not in args["input"] and '"editor"' in args["input"]
    dumped = json.dumps(op.to_dict())
    assert SECRET not in dumped and JWT not in dumped and "short-key" not in dumped


def test_variable_default_secret_is_redacted():
    (op,) = parse_operations('query Q($token: String = "%s") { me(token: $token) { id } }' % SECRET)
    assert SECRET not in op.variables[0].default
    assert SECRET not in json.dumps(op.to_dict())


def test_operation_to_dict_is_json_serialisable_and_complete():
    (op,) = parse_operations("query Q($id: ID!) { user(id: $id) { id } }")
    data = json.loads(json.dumps(op.to_dict()))
    assert set(data) == {"type", "name", "variables", "fields", "fragments", "max_depth",
                         "source", "offset", "sha256_hash", "type_condition"}
    assert data["source"] == "document"


# --- extraction ------------------------------------------------------------
def test_extract_gql_tagged_template_with_interpolation():
    js = "const Q = gql`\n  query Feed($n: Int) { feed(first: $n) { id ...Bits } }\n  ${BITS}\n`;"
    (op,) = extract_operations(js)
    assert (op.type, op.name, op.source) == ("query", "Feed", "gql-tag")
    assert op.fragments == ("Bits",)
    assert js[op.offset - 1] == "`"


def test_extract_graphql_call_and_comment_tag_forms():
    js = (
        "const a = graphql(`query A { a }`);\n"
        "const b = /* GraphQL */ `mutation B { b }`;\n"
        "const c = gql(/* GraphQL */ `query C { c }`);\n"
    )
    assert [(o.type, o.name) for o in extract_operations(js)] == [
        ("query", "A"), ("mutation", "B"), ("query", "C"),
    ]


def test_extract_interpolation_with_nested_braces():
    js = "gql`query A { a ${cond ? {x: {y: 1}} : null} b }`"
    (op,) = extract_operations(js)
    assert [f.name for f in op.fields] == ["a", "b"]


def test_extract_json_query_string_with_escapes():
    body = json.dumps({"operationName": "Login", "variables": {},
                       "query": 'mutation Login($u: String!) {\n  login(u: $u, tag: "x") { token }\n}'})
    (op,) = extract_operations("fetch(url, {body: '" + body.replace("'", "") + "'})")
    assert (op.type, op.name, op.source) == ("mutation", "Login", "json-query")
    assert op.fields[0].arguments[1].value == '"x"'


def test_extract_unquoted_key_template_and_single_quote():
    js = (
        "post({query: `query One { one }`});\n"
        "post({ query : 'query Two { two }' });\n"
        "post({\"query\":\"{ three }\"});\n"
    )
    ops = extract_operations(js)
    assert [o.name for o in ops] == ["One", "Two", ""]
    assert ops[2].fields[0].name == "three"
    assert {o.source for o in ops} == {"json-query"}


def test_extract_json_nested_one_level_inside_a_string():
    inner = json.dumps({"query": 'query Inner($a: Int) {\n me(tag: "t") { id } }', "operationName": "Inner"})
    outer = json.dumps({"postData": {"text": inner}})
    ops = extract_operations(outer)
    assert [(o.type, o.name) for o in ops] == [("query", "Inner")]
    assert ops[0].fields[0].arguments[0].value == '"t"'


def test_extract_bare_string_literals():
    js = "const s = 'subscription OnMsg { messageAdded { id } }'; const w = \"query\"; const z = 'fragment';"
    (op,) = extract_operations(js)
    assert (op.type, op.name, op.source) == ("subscription", "OnMsg", "string")


def test_extract_persisted_query_hash_paired_with_operation_name():
    js = json.dumps({"operationName": "Feed", "variables": {},
                     "extensions": {"persistedQuery": {"version": 1, "sha256Hash": HASH_A}}})
    (op,) = extract_operations(js)
    assert (op.type, op.name, op.source, op.sha256_hash) == ("unknown", "Feed", "persisted-query", HASH_A)


def test_extract_persisted_hash_without_name_and_url_encoded_form():
    text = (
        "x = {sha256Hash: '%s'};\n" % HASH_A.upper()
        + "/graphql?extensions=%7B%22persistedQuery%22%3A%7B%22sha256Hash%22%3A%22" + HASH_B + "%22%7D%7D"
    )
    ops = extract_operations(text)
    assert [(o.name, o.sha256_hash) for o in ops] == [("", HASH_A), ("", HASH_B)]
    # the same hash seen twice is reported once
    assert len(extract_operations(text + text)) == 2


def test_hash_must_be_exactly_64_hex_characters():
    assert extract_operations('{"sha256Hash":"%s"}' % ("a" * 63)) == []
    assert extract_operations('{"sha256Hash":"%s"}' % ("a" * 65)) == []
    assert extract_operations('{"sha256Hash":"%s"}' % ("g" * 64)) == []


def test_hash_is_attached_to_parsed_operation_with_same_name():
    body = json.dumps({"operationName": "Me", "query": "query Me { me { id } }",
                       "extensions": {"persistedQuery": {"version": 1, "sha256Hash": HASH_A}}})
    (op,) = extract_operations(body)
    assert (op.type, op.name, op.source, op.sha256_hash) == ("query", "Me", "json-query", HASH_A)


def test_standalone_operation_name_hints():
    js = 'a({operationName:"Lonely"}); b({"operationName": "Lonely"}); c("/graphql?operationName=FromUrl&x=1");'
    ops = extract_operations(js)
    assert [(o.name, o.source, o.type) for o in ops] == [
        ("Lonely", "operation-name", "unknown"), ("FromUrl", "operation-name", "unknown"),
    ]
    # an identifier expression is not a name
    assert extract_operations("x = {operationName: e.name}") == []


def test_whole_text_document_input():
    ops = extract_operations("# saved from the Repeater\nquery Q { a }\nmutation M { b }\n")
    assert [(o.type, o.name, o.source, o.offset) for o in ops] == [
        ("query", "Q", "document", 0), ("mutation", "M", "document", 0),
    ]
    assert extract_operations(b"{ me { id } }")[0].fields[0].name == "me"


def test_duplicate_documents_are_reported_once():
    js = "a = gql`query Q { a }`; b = gql`query Q { a }`; c = gql`query Q { a b }`;"
    ops = extract_operations(js)
    assert [[f.name for f in o.fields] for o in ops] == [["a"], ["a", "b"]]


def test_extraction_is_ordered_and_deterministic():
    js = (
        "z = 'query Last { z }';\n"
        + '{"operationName":"Hint"}\n'
        + "y = gql`mutation First { y }`;\n"
    )
    first = extract_operations(js)
    assert [o.name for o in first] == ["Last", "Hint", "First"]
    assert [o.offset for o in first] == sorted(o.offset for o in first)
    assert first == extract_operations(js)


@pytest.mark.parametrize("text", [
    "", "   ", None, 12345, b"\xff\xfe\x00binary", "plain prose with the word query in it",
    "gql`not graphql at all`", "gql`query Broken { `", '{"query": "SELECT * FROM users"}',
    '{"query": 5}', "gql`", '"query":"', "`${${${", "gql`${", "'query", "{", "#",
])
def test_extract_never_raises_and_skips_non_graphql(text):
    assert extract_operations(text) == []


def test_extract_redacts_secrets_in_embedded_documents():
    js = 'gql`mutation L { login(password: "%s", jwt: "%s") { ok } }`' % (SECRET, JWT)
    (op,) = extract_operations(js)
    dumped = json.dumps(op.to_dict())
    assert SECRET not in dumped and JWT not in dumped
    assert "redacted" in dumped


def test_extract_caps_number_of_operations(monkeypatch):
    monkeypatch.setattr(gi, "MAX_OPERATIONS", 5)
    js = "".join("gql`query Q%d { a%d }`;" % (i, i) for i in range(20))
    assert [o.name for o in extract_operations(js)] == ["Q0", "Q1", "Q2", "Q3", "Q4"]


@pytest.mark.parametrize("hostile", [
    "gql`" * 250_000,
    '"query":"' * 110_000,
    "gql`" + "\\" * 1_000_000,
    "gql`" + "${" * 500_000,
    "'query " + "{ a " * 250_000,
    ("'query " + "x" * 9_000 + "{") * 110,
    '"' * 1_000_000,
    "`query { a " * 100_000,
    ('"sha256Hash":"' + "a" * 63 + '",') * 12_000,
    "{ a " * 250_000,
    "operationName" * 80_000,
], ids=["tags", "keys", "backslashes", "interpolations", "deep", "long-strings", "quotes",
        "templates", "near-hashes", "raw-deep", "opnames"])
def test_hostile_megabyte_inputs_finish_quickly(hostile):
    started = time.perf_counter()
    result = extract_operations(hostile)
    elapsed = time.perf_counter() - started
    assert isinstance(result, list)
    assert elapsed < 2.0


# --- introspection ---------------------------------------------------------
def test_parse_introspection_accepts_wrapped_bare_text_and_bytes():
    wrapped = introspection()
    bare = {"__schema": wrapped["data"]["__schema"]}
    schemas = [
        parse_introspection(wrapped),
        parse_introspection(bare),
        parse_introspection(json.dumps(wrapped)),
        parse_introspection(json.dumps(wrapped).encode()),
        parse_introspection([wrapped]),
    ]
    assert all(s == schemas[0] for s in schemas)
    assert (schemas[0].query_type, schemas[0].mutation_type, schemas[0].subscription_type) == (
        "Query", "Mutation", "")


def test_type_references_are_unwrapped_to_printable_strings(schema):
    query = schema.get_type("Query")
    assert query.get_field("users").type == "[User!]!"
    assert query.get_field("users").base_type == "User"
    assert query.get_field("user").type == "User"
    assert query.get_field("user").args[0].type == "ID!"
    deep = parse_introspection(introspection([
        obj("Query", [fld("m", nn(lst(lst(nn(scalar("Int"))))))]),
    ]))
    assert deep.get_type("Query").get_field("m").type == "[[Int!]]!"


def test_arguments_defaults_and_required_flag(schema):
    first = schema.get_type("Query").get_field("users").args[0]
    assert (first.name, first.type, first.default_value, first.has_default, first.required) == (
        "first", "Int", "10", True, False)
    assert schema.get_type("Query").get_field("user").args[0].required is True
    fields = {f.name: f for f in schema.get_type("UpdateProfileInput").input_fields}
    assert fields["name"].default_value == '"anon"'
    assert fields["tags"].default_value == '["a", "b"]'
    assert fields["userId"].has_default is False


def test_enums_inputs_interfaces_unions_and_deprecations(schema):
    role = schema.get_type("Role")
    assert [(v.name, v.is_deprecated, v.deprecation_reason) for v in role.enum_values] == [
        ("ADMIN", False, ""), ("USER", False, ""), ("LEGACY", True, "gone")]
    assert schema.get_type("User").interfaces == ("Node",)
    assert schema.get_type("SearchResult").possible_types == ("User", "Post")
    assert schema.get_type("Node").possible_types == ("User", "Post")
    old = schema.get_type("User").get_field("oldName")
    assert (old.is_deprecated, old.deprecation_reason) == (True, "use name")
    assert schema.get_type("User").description == "A person"
    assert schema.get_type("UpdateProfileInput").kind == "INPUT_OBJECT"


def test_types_are_sorted_and_lookup_helpers_work(schema):
    names = [t.name for t in schema.types]
    assert names == sorted(names)
    assert schema.directives == ("deprecated", "include", "skip")
    assert schema.get_type("Nope") is None and schema.get_type("User").get_field("nope") is None
    assert schema.root_kind("Query") == "query" and schema.root_kind("Mutation") == "mutation"
    assert schema.root_kind("User") == "" and schema.root_kind("") == ""
    assert schema.type_count == len(sample_types())
    assert schema.field_count > 20


def test_schema_to_dict_is_json_serialisable(schema):
    data = json.loads(json.dumps(schema.to_dict()))
    assert data["query_type"] == "Query" and data["truncated"] is False
    user = next(t for t in data["types"] if t["name"] == "User")
    assert user["fields"][0] == {
        "name": "id", "type": "ID!", "base_type": "ID", "args": [], "description": "",
        "is_deprecated": False, "deprecation_reason": "",
    }
    assert "_index" not in data


@pytest.mark.parametrize("bad", [
    "not json at all",
    "{broken",
    "[]",
    "null",
    "42",
    '"string"',
    {},
    {"data": None},
    {"data": {"__schema": None}},
    {"data": {"__schema": []}},
    {"__schema": {"types": None}},
    {"__schema": {"types": {"a": 1}}},
    {"__schema": {"types": ["User"]}},
    {"__schema": {"types": [{"kind": "OBJECT"}]}},
    {"__schema": {"types": [{"kind": "WIDGET", "name": "X"}]}},
    {"__schema": {"types": [{"kind": "OBJECT", "name": "User { id } type Evil"}]}},
    {"__schema": {"types": [{"kind": "OBJECT", "name": 7}]}},
    {"__schema": {"types": [{"kind": ["OBJECT"], "name": "X"}]}},
    {"__schema": {"types": [{"kind": "OBJECT", "name": "A",
                             "fields": [{"name": "f", "type": {"kind": {"x": 1}, "name": "Int"}}]}]}},
    {"__schema": {"types": [{"kind": "OBJECT", "name": "A", "fields": "x"}]}},
    {"__schema": {"types": [{"kind": "OBJECT", "name": "A", "fields": ["x"]}]}},
    {"__schema": {"types": [{"kind": "OBJECT", "name": "A", "fields": [{"name": "f"}]}]}},
    {"__schema": {"types": [{"kind": "OBJECT", "name": "A",
                             "fields": [{"name": "f)\n evil", "type": {"kind": "SCALAR", "name": "Int"}}]}]}},
    {"__schema": {"types": [{"kind": "OBJECT", "name": "A",
                             "fields": [{"name": "f", "type": {"kind": "NON_NULL", "ofType": None}}]}]}},
    {"__schema": {"types": [{"kind": "OBJECT", "name": "A", "fields": [
        {"name": "f", "type": {"kind": "NON_NULL", "ofType": {
            "kind": "NON_NULL", "ofType": {"kind": "SCALAR", "name": "Int"}}}}]}]}},
    {"__schema": {"types": [{"kind": "OBJECT", "name": "A", "fields": [
        {"name": "f", "type": {"kind": "SCALAR", "name": "Int"}, "args": [{"name": "a"}]}]}]}},
    {"__schema": {"types": [{"kind": "ENUM", "name": "E", "enumValues": [{"name": "A B"}]}]}},
    {"__schema": {"types": [{"kind": "ENUM", "name": "E", "enumValues": [3]}]}},
    {"__schema": {"types": [], "queryType": "Query"}},
    {"__schema": {"types": [], "queryType": {"name": "bad name"}}},
    {"__schema": {"types": [], "directives": "x"}},
    12,
    None,
])
def test_malformed_introspection_raises_graphql_error(bad):
    with pytest.raises(GraphqlError):
        parse_introspection(bad)


def test_introspection_error_mentions_response_errors():
    with pytest.raises(GraphqlError, match="carries errors"):
        parse_introspection({"data": None, "errors": [{"message": "introspection is disabled"}]})


def test_deeply_nested_json_text_raises_clean_error():
    with pytest.raises(GraphqlError):
        parse_introspection('{"a":' * 200_000)
    with pytest.raises(GraphqlError):
        parse_introspection("[" * 200_000)


def test_type_wrapper_depth_cap_and_self_referencing_reference():
    ref = scalar("Int")
    for _ in range(gi.MAX_TYPE_WRAPPERS + 3):
        ref = lst(ref)
    with pytest.raises(GraphqlError, match="too deeply"):
        parse_introspection(introspection([obj("Query", [fld("f", ref)])]))
    loop = {"kind": "LIST", "name": None}
    loop["ofType"] = loop
    with pytest.raises(GraphqlError, match="too deeply"):
        parse_introspection(introspection([obj("Query", [fld("f", loop)])]))


def test_oversized_introspection_text_is_rejected(monkeypatch):
    monkeypatch.setattr(gi, "MAX_INTROSPECTION_CHARS", 100)
    with pytest.raises(GraphqlError, match="too large"):
        parse_introspection(json.dumps(introspection()))


def test_size_caps_truncate_and_flag_the_schema(monkeypatch):
    monkeypatch.setattr(gi, "MAX_TYPES", 3)
    monkeypatch.setattr(gi, "MAX_FIELDS_PER_TYPE", 2)
    monkeypatch.setattr(gi, "MAX_ARGS_PER_FIELD", 1)
    small = parse_introspection(introspection())
    assert small.truncated is True
    assert small.type_count == 3
    assert all(len(t.fields) <= 2 for t in small.types)
    assert len(small.get_type("Mutation").get_field("updateProfile").args) == 1
    assert "graphql.schema-truncated" in {s.kind for s in analyze_schema(small)}


def test_total_field_cap_stops_collection(monkeypatch):
    monkeypatch.setattr(gi, "MAX_TOTAL_FIELDS", 4)
    capped = parse_introspection(introspection())
    assert capped.truncated is True
    assert sum(len(t.fields) for t in capped.types) == 4


def test_duplicate_type_and_field_names_keep_the_first():
    data = introspection([
        obj("Query", [fld("a", scalar("Int")), fld("a", scalar("String"))]),
        obj("Query", [fld("b", scalar("Int"))]),
    ])
    parsed = parse_introspection(data)
    assert parsed.type_count == 1
    assert [(f.name, f.type) for f in parsed.get_type("Query").fields] == [("a", "Int")]


def test_secrets_in_reasons_descriptions_and_defaults_are_redacted():
    data = introspection([
        obj("Query", [
            fld("a", scalar("String"), [arg("token", scalar("String"), json.dumps(SECRET))],
                deprecated=True, reason="use header Authorization: Bearer " + JWT,
                description="debug password=" + SECRET),
        ]),
    ])
    parsed = parse_introspection(data)
    text = (json.dumps(parsed.to_dict()) + schema_to_sdl(parsed, include_descriptions=True)
            + json.dumps([s.to_dict() for s in analyze_schema(parsed)]))
    assert SECRET not in text and JWT not in text
    assert "redacted" in text


def test_unparsable_default_value_is_dropped_but_remembered():
    data = introspection([
        obj("Query", [fld("a", scalar("Int"), [arg("n", nn(scalar("Int")), "1) { evil }")])]),
    ])
    value = parse_introspection(data).get_type("Query").get_field("a").args[0]
    assert value.default_value == "" and value.has_default is True and value.required is False


# --- schema signals --------------------------------------------------------
def test_introspection_enabled_signal(schema):
    (signal,) = by_kind(analyze_schema(schema), "graphql.introspection-enabled")
    assert signal.severity == "info" and signal.analyzer == gi.ANALYZER
    assert signal.detail["mutations"] == 7
    assert "query=Query" in signal.evidence


def test_sensitive_mutation_signals(schema):
    found = {s.location: s for s in by_kind(analyze_schema(schema), "graphql.sensitive-mutation")}
    assert set(found) == {"Mutation.deleteUser", "Mutation.impersonateUser", "Mutation.setUserRole",
                          "Mutation.refreshToken"}
    assert found["Mutation.impersonateUser"].severity == "medium"
    assert found["Mutation.setUserRole"].detail["keyword"] == "role"
    assert found["Mutation.deleteUser"].severity == "low"
    assert "deleteUser(id: ID!)" in found["Mutation.deleteUser"].evidence


@pytest.mark.parametrize("name,expected", [
    ("adminCreateUser", "medium"), ("administratorLogin", "medium"), ("resetPassword", "medium"),
    ("transferOwnership", "medium"), ("exportData", "low"), ("revokeApiToken", "low"),
    ("startImpersonation", "medium"), ("delete_account", "low"), ("deleteuser", "low"),
    ("controllerSync", ""), ("createPost", ""), ("enrolement", ""), ("updateProfile", ""),
])
def test_mutation_keyword_matching_is_word_based(name, expected):
    data = introspection([
        obj("Query", [fld("ok", scalar("Int"))]),
        obj("Mutation", [fld(name, scalar("Boolean"))]),
    ])
    signals = by_kind(analyze_schema(parse_introspection(data)), "graphql.sensitive-mutation")
    assert [s.severity for s in signals] == ([expected] if expected else [])


def test_sensitive_field_signals(schema):
    found = {s.location: s for s in by_kind(analyze_schema(schema), "graphql.sensitive-field")}
    assert set(found) == {"User.passwordHash", "User.ssn", "User.internalNotes", "Query.apiKeys",
                          "AuthPayload.token"}
    assert found["User.passwordHash"].severity == "medium"
    assert found["Query.apiKeys"].detail["keyword"] == "apikey"
    assert found["AuthPayload.token"].severity == "low"
    # mutation root fields are covered by the mutation signal instead
    assert not any(location.startswith("Mutation.") for location in found)


def test_id_argument_signals(schema):
    found = {s.location: s for s in by_kind(analyze_schema(schema), "graphql.id-argument")}
    assert set(found) == {"Query.user", "Query.node", "Mutation.deleteUser", "Mutation.updateProfile",
                          "Mutation.impersonateUser", "Mutation.setUserRole"}
    assert found["Query.user"].detail == {"arguments": ["id"], "root": "query", "returns": "User"}
    assert found["Mutation.updateProfile"].detail["arguments"] == ["input.userId"]
    assert found["Mutation.setUserRole"].detail["arguments"] == ["userId"]
    assert all(s.severity == "low" for s in found.values())
    assert any("owasp.org" in ref for ref in found["Query.user"].references)


def test_id_argument_on_nested_object_field_has_lower_confidence():
    data = introspection([
        obj("Query", [fld("me", named("User")), fld("count", scalar("Int"), [arg("orgId", scalar("ID"))])]),
        obj("User", [fld("order", named("Order"), [arg("orderID", nn(scalar("String")))]),
                     fld("paid", scalar("Boolean"), [arg("valid", scalar("Boolean"))])]),
        obj("Order", [fld("id", scalar("ID"))]),
    ])
    signals = by_kind(analyze_schema(parse_introspection(data)), "graphql.id-argument")
    # Query.count returns a scalar, so it is not an object lookup
    assert [(s.location, s.detail["root"], s.confidence) for s in signals] == [("User.order", "nested", 0.3)]


def test_deprecated_signals(schema):
    signals = analyze_schema(schema)
    (field_signal,) = by_kind(signals, "graphql.deprecated-field")
    assert field_signal.location == "User.oldName" and "use name" in field_signal.evidence
    (other,) = by_kind(signals, "graphql.deprecated-other")
    assert other.detail == {"count": 1, "locations": ["Role.LEGACY"]}


def test_deprecated_arguments_and_input_fields_are_counted():
    data = introspection([
        obj("Query", [fld("a", scalar("Int"), [arg("old", scalar("Int"), isDeprecated=True)])]),
        {"kind": "INPUT_OBJECT", "name": "In",
         "inputFields": [arg("gone", scalar("Int"), isDeprecated=True, deprecationReason="x")]},
    ])
    (other,) = by_kind(analyze_schema(parse_introspection(data)), "graphql.deprecated-other")
    assert other.detail["locations"] == ["In.gone", "Query.a(old)"]


def test_debug_field_signals(schema):
    found = [s.location for s in by_kind(analyze_schema(schema), "graphql.debug-field")]
    assert found == ["Query.debugInfo"]      # latestPosts and contest do not match "test"


def test_large_schema_signal(monkeypatch, schema):
    assert not by_kind(analyze_schema(schema), "graphql.large-schema")
    monkeypatch.setattr(gi, "LARGE_SCHEMA_TYPES", 5)
    (signal,) = by_kind(analyze_schema(schema), "graphql.large-schema")
    assert signal.severity == "info" and signal.detail["types"] == schema.type_count - 2


def test_really_large_schema_is_flagged_and_analysed_quickly():
    types = [obj("Query", [fld("t%d" % i, named("T%d" % i), [arg("id", scalar("ID"))]) for i in range(600)])]
    types += [obj("T%d" % i, [fld("f%d" % j, scalar("String")) for j in range(10)]) for i in range(600)]
    started = time.perf_counter()
    parsed = parse_introspection(json.dumps(introspection(types, mutationType=None)))
    signals = analyze_schema(parsed)
    sdl = schema_to_sdl(parsed)
    assert time.perf_counter() - started < 2.0
    assert by_kind(signals, "graphql.large-schema")
    (capped,) = by_kind(signals, "graphql.signals-capped")
    assert capped.detail["omitted"] == {"graphql.id-argument": 600 - gi.MAX_SIGNALS_PER_KIND}
    assert len(by_kind(signals, "graphql.id-argument")) == gi.MAX_SIGNALS_PER_KIND
    assert sdl.count("\ntype T") == 600


def test_signals_are_sorted_factual_and_deterministic(schema):
    signals = analyze_schema(schema)
    assert signals == sort_signals(signals)
    assert all(isinstance(s, Signal) and s.analyzer == gi.ANALYZER for s in signals)
    assert all("vulnerab" not in s.title.lower() for s in signals)
    assert all(s.kind.startswith("graphql.") for s in signals)
    again = analyze_schema(parse_introspection(json.dumps(introspection())))
    assert [s.to_dict() for s in again] == [s.to_dict() for s in signals]
    json.dumps([s.to_dict() for s in signals])


def test_schema_without_mutations_or_roots_is_handled():
    parsed = parse_introspection({"__schema": {"types": [obj("Thing", [fld("password", scalar("String"))])]}})
    assert (parsed.query_type, parsed.mutation_type) == ("", "")
    kinds = [s.kind for s in analyze_schema(parsed)]
    assert kinds.count("graphql.sensitive-field") == 1 and "graphql.sensitive-mutation" not in kinds
    empty = parse_introspection({"__schema": {"types": []}})
    assert [s.kind for s in analyze_schema(empty)] == ["graphql.introspection-enabled"]


@pytest.mark.parametrize("func", [analyze_schema, schema_to_sdl])
def test_functions_reject_non_schema_arguments(func):
    with pytest.raises(GraphqlError):
        func({"__schema": {}})


# --- skeleton --------------------------------------------------------------
def test_query_skeleton_is_valid_and_has_variable_placeholders(schema):
    text = build_query_skeleton(schema, "Query", "user")
    assert text.startswith("query User($id: ID!) {\n  user(id: $id) {\n")
    (op,) = parse_operations(text)
    assert (op.type, op.name) == ("query", "User")
    assert [(v.name, v.type) for v in op.variables] == [("id", "ID!")]
    assert op.fields[0].arguments[0].value == "$id"
    assert op.max_depth == 3
    for expected in ("    id\n", "    passwordHash\n", "    posts {\n", "      title\n", "    createdAt\n"):
        assert expected in text
    # User.comment needs an argument, and User.friend would recurse into User
    assert "comment" not in text and "friend" not in text


def test_mutation_skeleton_with_input_object_and_multiple_arguments(schema):
    text = build_query_skeleton(schema, "Mutation", "updateProfile")
    assert text.startswith("mutation UpdateProfile($input: UpdateProfileInput!) {\n  updateProfile(input: $input) {")
    assert parse_operations(text)[0].type == "mutation"
    multi = build_query_skeleton(schema, "Mutation", "setUserRole", max_depth=1)
    assert "mutation SetUserRole($userId: ID!, $role: Role!) {" in multi
    assert "setUserRole(userId: $userId, role: $role) {" in multi
    parse_operations(multi)


def test_skeleton_depth_is_capped(schema):
    shallow = build_query_skeleton(schema, "Query", "user", max_depth=1)
    assert "posts" not in shallow and "    name\n" in shallow
    assert parse_operations(shallow)[0].max_depth == 2
    zero = build_query_skeleton(schema, "Query", "user", max_depth=0)
    assert zero == "query User($id: ID!) {\n  user(id: $id) {\n    __typename\n  }\n}\n"
    clamped = build_query_skeleton(schema, "Query", "user", max_depth=10**6)
    assert clamped == build_query_skeleton(schema, "Query", "user", max_depth=gi.MAX_SKELETON_DEPTH)
    assert build_query_skeleton(schema, "Query", "user", max_depth=-5) == zero


def test_skeleton_is_cycle_safe(schema):
    text = build_query_skeleton(schema, "Query", "latestPosts", max_depth=6)
    (op,) = parse_operations(text)
    # Post -> author: User -> posts: Post would loop; each type appears once per path
    assert op.max_depth == 3
    assert text.count("author {") == 1 and "posts {" not in text


def test_skeleton_for_scalar_union_and_interface_returns(schema):
    assert build_query_skeleton(schema, "Query", "version") == "query Version {\n  version\n}\n"
    union = build_query_skeleton(schema, "Query", "search")
    assert "query Search($q: String!) {" in union
    assert "    __typename\n" in union and "    ... on User {\n" in union and "    ... on Post {\n" in union
    parse_operations(union)
    interface = build_query_skeleton(schema, "Query", "node", max_depth=1)
    assert interface == "query Node($id: ID!) {\n  node(id: $id) {\n    __typename\n    id\n  }\n}\n"


def test_skeleton_for_non_root_type_is_a_fragment(schema):
    text = build_query_skeleton(schema, "User", "posts", max_depth=1)
    assert "# Variables to declare in the operation: $first: Int" in text
    assert "fragment UserPosts on User {\n  posts(first: $first) {\n    id\n    title\n  }\n}\n" in text
    (op,) = parse_operations(text)
    assert (op.type, op.name, op.type_condition) == ("fragment", "UserPosts", "User")


@pytest.mark.parametrize("type_name,field_name,depth", [
    ("Nope", "user", 2), ("Query", "nope", 2), ("Role", "ADMIN", 2), ("UpdateProfileInput", "name", 2),
    (None, "user", 2), ("Query", None, 2), ("Query", "user", "2"), ("Query", "user", True),
    ("Query", "user", 1.5), ("Query", "user) { evil }", 2),
])
def test_skeleton_rejects_unknown_targets_and_bad_depth(schema, type_name, field_name, depth):
    with pytest.raises(GraphqlError):
        build_query_skeleton(schema, type_name, field_name, max_depth=depth)


def test_skeleton_size_is_bounded_on_a_wide_recursive_schema():
    count = 40
    types = [obj("Query", [fld("root", named("N0"))])]
    for i in range(count):
        types.append(obj("N%d" % i, [fld("s", scalar("Int"))]
                         + [fld("n%d" % j, named("N%d" % j)) for j in range(count)]))
    wide = parse_introspection(introspection(types, mutationType=None))
    started = time.perf_counter()
    text = build_query_skeleton(wide, "Query", "root", max_depth=gi.MAX_SKELETON_DEPTH)
    assert time.perf_counter() - started < 2.0
    assert len(text.splitlines()) < 4 * gi.MAX_SKELETON_NODES
    parse_operations(text)


# --- SDL -------------------------------------------------------------------
def test_sdl_prints_every_kind_of_type(schema):
    sdl = schema_to_sdl(schema)
    assert "type User implements Node {\n  id: ID!\n  name: String\n" in sdl
    assert "  posts(first: Int): [Post!]!\n" in sdl
    assert '  oldName: String @deprecated(reason: "use name")\n' in sdl
    assert "interface Node {\n  id: ID!\n}" in sdl
    assert "union SearchResult = User | Post" in sdl
    assert 'enum Role {\n  ADMIN\n  USER\n  LEGACY @deprecated(reason: "gone")\n}' in sdl
    assert "scalar DateTime" in sdl
    assert "  users(first: Int = 10): [User!]!\n" in sdl
    assert 'input UpdateProfileInput {\n  userId: ID!\n  name: String = "anon"\n' in sdl
    assert '  tags: [String!] = ["a", "b"]\n' in sdl
    assert sdl.endswith("}\n") and "\n\n\n" not in sdl


def test_sdl_omits_builtins_introspection_types_and_default_schema_block(schema):
    sdl = schema_to_sdl(schema)
    assert "__Schema" not in sdl and "__Type" not in sdl
    assert "scalar ID" not in sdl and "scalar String" not in sdl
    assert "schema {" not in sdl
    custom = parse_introspection(introspection(
        [obj("RootQ", [fld("a", scalar("Int"))]), obj("RootM", [fld("b", scalar("Int"))])],
        queryType={"name": "RootQ"}, mutationType={"name": "RootM"}))
    assert schema_to_sdl(custom).startswith("schema {\n  query: RootQ\n  mutation: RootM\n}\n\n")


def test_sdl_never_prints_a_sensitive_default(schema):
    sdl = schema_to_sdl(schema)
    assert SECRET not in sdl
    assert "  password: String = " in sdl and "redacted" in sdl


def test_sdl_escapes_hostile_reasons_and_descriptions():
    hostile = 'x") {\n  evil: Int\n}\ntype Injected { a: Int } #"'
    data = introspection([
        obj("Query", [fld("a", scalar("Int"), deprecated=True, reason=hostile, description='say "hi"\nnow')],
            description="root\ntype Fake { x: Int }"),
    ])
    parsed = parse_introspection(data)
    sdl = schema_to_sdl(parsed, include_descriptions=True)
    lines = sdl.splitlines()
    assert lines[0] == '"root type Fake { x: Int }"'
    assert lines[1] == "type Query {"
    assert lines[2] == '  "say \\"hi\\" now"'
    assert lines[3].startswith('  a: Int @deprecated(reason: "x\\") { evil: Int } type Injected')
    assert lines[4] == "}" and len(lines) == 5
    assert "say" not in schema_to_sdl(parsed)


def test_sdl_handles_empty_types_and_empty_schema():
    data = introspection([
        obj("Query", []),
        {"kind": "ENUM", "name": "E", "enumValues": []},
        {"kind": "INPUT_OBJECT", "name": "I", "inputFields": []},
        {"kind": "UNION", "name": "U", "possibleTypes": []},
        obj("Flagged", [fld("f", scalar("Int"), deprecated=True)]),
    ])
    sdl = schema_to_sdl(parse_introspection(data))
    assert sdl == "enum E\n\ntype Flagged {\n  f: Int @deprecated\n}\n\ninput I\n\ntype Query\n\nunion U\n"
    assert schema_to_sdl(GqlSchema()) == ""


def test_sdl_output_is_size_capped(monkeypatch, schema):
    monkeypatch.setattr(gi, "MAX_SDL_CHARS", 200)
    sdl = schema_to_sdl(schema)
    assert sdl.endswith("# output truncated: schema is larger than the SDL size cap\n")
    assert len(sdl) < 400


def test_module_exports_and_purity():
    assert set(gi.__all__) >= {"extract_operations", "parse_introspection", "analyze_schema",
                               "build_query_skeleton", "schema_to_sdl", "GraphqlError"}
    assert all(hasattr(gi, name) for name in gi.__all__)
    with open(gi.__file__, encoding="utf-8") as handle:
        source = handle.read()
    for banned in ("import socket", "import subprocess", "import os", "urllib", "eval(", "exec(", "pickle"):
        assert banned not in source
