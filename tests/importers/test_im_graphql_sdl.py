"""GraphQL SDL importer: lexer, parser, merging, inventory, request templates, hostile input."""
import json
import time

import pytest

from raven.analyzers.graphql_intel import (
    GqlSchema,
    analyze_schema,
    build_query_skeleton,
    parse_introspection,
    schema_to_sdl,
)
from raven.importers import ImportError_, ImportResult
from raven.importers import graphql_sdl as sdl
from raven.importers.graphql_sdl import (
    SdlDocument,
    SdlSyntaxError,
    detect_schema_format,
    import_graphql_sdl,
    load_schema,
    merge_sdl,
    parse_sdl,
    parse_sdl_document,
    sdl_summary,
)
from raven.scope import Scope

# Built from pieces so no credential-shaped literal exists in this file.
SECRET = "sk_" "live_" + "a1B2c3D4" * 3
JWT = ".".join(["ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiIxIn0", "c2lnbmF0dXJl" + "LXZhbHVl"])
URL_PASSWORD = "hunter2" + "-pass-" + "word"

ENDPOINT = "https://api.example.com/graphql"

SHOP = '''
"""
Root of the public API.
"""
schema {
  query: RootQuery
  mutation: RootMutation
  subscription: RootSubscription
}

"Marks a field that needs a signed-in caller."
directive @auth(requires: Role = USER) repeatable on OBJECT | FIELD_DEFINITION

directive @hasRole(roles: [Role!]!) on FIELD_DEFINITION

scalar DateTime @specifiedBy(url: "https://example.com/specs/date-time")

enum Role {
  ADMIN
  USER
  GUEST @deprecated(reason: "Use USER")
}

interface Node {
  id: ID!
}

interface Named implements Node {
  id: ID!
  name: String
}

"A shop customer."
type User implements Node & Named {
  id: ID!
  name: String
  email: String @auth(requires: ADMIN)
  orders(first: Int = 10, after: String): [Order!]!
  legacyName: String @deprecated(reason: "Use name")
}

type Order implements Node {
  id: ID!
  total: Float!
  placedAt: DateTime
  buyer: User
}

union SearchResult = User | Order

input OrderFilter {
  status: [String!] = ["OPEN", "PAID"]
  minTotal: Float = 1.5
  includeHidden: Boolean = false
  buyer: BuyerFilter
}

input BuyerFilter {
  id: ID
  role: Role = USER
  parent: BuyerFilter
}

type RootQuery {
  me: User @auth
  user(id: ID!): User @hasRole(roles: [ADMIN])
  search(text: String!, filter: OrderFilter, roles: [Role!]): [SearchResult!]!
  health: String
}

type RootMutation {
  deleteUser(id: ID!): Boolean @auth(requires: ADMIN)
  placeOrder(filter: OrderFilter!): Order
}

type RootSubscription {
  orderPlaced: Order
}
'''


def shop() -> SdlDocument:
    return parse_sdl_document(SHOP)


def field(schema, type_name, field_name):
    return schema.get_type(type_name).get_field(field_name)


# --- basic definitions ----------------------------------------------------
def test_minimal_type_uses_default_query_root():
    schema = parse_sdl("type Query { ping: String }")
    assert isinstance(schema, GqlSchema)
    assert (schema.query_type, schema.mutation_type, schema.subscription_type) == ("Query", "", "")
    assert [t.name for t in schema.types] == ["Query"]
    assert field(schema, "Query", "ping").type == "String"
    assert schema.truncated is False


def test_default_root_names_resolved_for_all_three_operations():
    schema = parse_sdl("type Mutation { a: Int } type Subscription { b: Int } type Query { c: Int }")
    assert schema.root_kind("Query") == "query"
    assert schema.root_kind("Mutation") == "mutation"
    assert schema.root_kind("Subscription") == "subscription"


def test_schema_definition_sets_roots_and_suppresses_default_names():
    schema = parse_sdl("schema { query: Q } type Q { a: Int } type Mutation { b: Int }")
    assert schema.query_type == "Q"
    assert schema.mutation_type == ""          # a schema definition lists every root there is
    assert schema.get_type("Mutation") is not None


def test_default_root_name_ignored_when_it_is_not_an_object_type():
    schema = parse_sdl("type Query { a: Int } input Mutation { a: Int }")
    assert schema.mutation_type == ""


def test_extend_schema_adds_a_root_operation():
    schema = parse_sdl("type Query { a: Int } type M { b: Int } extend schema { mutation: M }")
    assert (schema.query_type, schema.mutation_type) == ("Query", "M")


def test_extend_schema_with_directives_only():
    doc = parse_sdl_document('extend schema @link(url: "https://example.com/spec/v1") type Query { a: Int }')
    assert doc.schema.query_type == "Query"
    assert doc.has_schema_definition is False
    assert [(u.name, u.target, u.location) for u in doc.directive_uses] == [("link", "schema", "SCHEMA")]


def test_unknown_root_operation_type_is_skipped_with_a_warning():
    doc = parse_sdl_document("schema { query: Q live: L } type Q { a: Int }")
    assert doc.schema.query_type == "Q"
    assert any("unknown root operation type 'live'" in w for w in doc.warnings)


def test_shop_schema_kinds_and_sorted_types():
    schema = shop().schema
    kinds = {t.name: t.kind for t in schema.types}
    assert kinds == {
        "BuyerFilter": "INPUT_OBJECT", "DateTime": "SCALAR", "Named": "INTERFACE", "Node": "INTERFACE",
        "Order": "OBJECT", "OrderFilter": "INPUT_OBJECT", "Role": "ENUM", "RootMutation": "OBJECT",
        "RootQuery": "OBJECT", "RootSubscription": "OBJECT", "SearchResult": "UNION", "User": "OBJECT",
    }
    assert [t.name for t in schema.types] == sorted(kinds)
    assert (schema.query_type, schema.mutation_type, schema.subscription_type) == (
        "RootQuery", "RootMutation", "RootSubscription")
    assert shop().warnings == ()


def test_builtin_scalar_definitions_are_not_listed_as_custom_scalars():
    schema = parse_sdl("scalar String scalar ID scalar Money type Query { a: Money }")
    assert [t.name for t in schema.types if t.kind == "SCALAR"] == ["Money"]


# --- implements, interfaces, unions, enums, inputs ------------------------
def test_implements_with_ampersands_and_leading_ampersand():
    schema = parse_sdl("interface A { x: Int } interface B { y: Int } "
                       "type T implements & A & B { x: Int y: Int } type U implements A&B { x: Int y: Int }")
    assert schema.get_type("T").interfaces == ("A", "B")
    assert schema.get_type("U").interfaces == ("A", "B")


def test_legacy_implements_with_spaces_and_commas():
    schema = parse_sdl("type T implements A B { x: Int }\ntype U implements A, B, C { x: Int }")
    assert schema.get_type("T").interfaces == ("A", "B")
    assert schema.get_type("U").interfaces == ("A", "B", "C")


def test_legacy_implements_does_not_swallow_the_next_definition():
    schema = parse_sdl("type T implements A\ntype U { x: Int }\ninterface A { x: Int }")
    assert schema.get_type("T").interfaces == ("A",)
    assert schema.get_type("U").kind == "OBJECT"


def test_interface_implementing_interface_and_possible_types():
    schema = shop().schema
    assert schema.get_type("Named").interfaces == ("Node",)
    assert schema.get_type("Node").possible_types == ("Order", "User")    # objects only, sorted
    assert schema.get_type("Named").possible_types == ("User",)


def test_union_members_leading_pipe_and_multiline():
    schema = parse_sdl("union U =\n  | A\n  | B\n  | A\nunion V = A type A { x: Int } type B { x: Int }")
    assert schema.get_type("U").possible_types == ("A", "B")
    assert schema.get_type("V").possible_types == ("A",)


def test_union_without_members_and_type_without_body():
    schema = parse_sdl("union U type T enum E input I type Query { a: Int }")
    assert schema.get_type("U").possible_types == ()
    assert schema.get_type("T").fields == ()
    assert schema.get_type("E").enum_values == ()
    assert schema.get_type("I").input_fields == ()


def test_enum_values_with_deprecation():
    role = shop().schema.get_type("Role")
    assert [(v.name, v.is_deprecated, v.deprecation_reason) for v in role.enum_values] == [
        ("ADMIN", False, ""), ("USER", False, ""), ("GUEST", True, "Use USER")]


@pytest.mark.parametrize("reserved", ["true", "false", "null"])
def test_reserved_words_are_rejected_as_enum_values(reserved):
    with pytest.raises(SdlSyntaxError, match="cannot be used as an enum value"):
        parse_sdl("enum E { OK " + reserved + " }")


def test_input_object_fields_defaults_and_required_flag():
    schema = parse_sdl('input I { a: Int! b: Int! = 3 c: String = "x" d: [ID!] } type Query { q(i: I): Int }')
    values = {v.name: v for v in schema.get_type("I").input_fields}
    assert values["a"].required and not values["b"].required
    assert (values["b"].default_value, values["b"].has_default) == ("3", True)
    assert values["c"].default_value == '"x"'
    assert (values["d"].type, values["d"].base_type, values["d"].has_default) == ("[ID!]", "ID", False)


# --- directives -----------------------------------------------------------
def test_directive_definition_locations_repeatable_arguments_and_description():
    definitions = {d.name: d for d in shop().directive_definitions}
    auth = definitions["auth"]
    assert auth.repeatable is True
    assert auth.locations == ("OBJECT", "FIELD_DEFINITION")
    assert auth.description == "Marks a field that needs a signed-in caller."
    assert [(a.name, a.type, a.default_value) for a in auth.args] == [("requires", "Role", "USER")]
    assert definitions["hasRole"].repeatable is False
    assert definitions["hasRole"].args[0].type == "[Role!]!"
    assert auth.to_dict()["locations"] == ["OBJECT", "FIELD_DEFINITION"]


def test_directive_definition_leading_pipe_and_unknown_location():
    doc = parse_sdl_document("directive @x on\n  | FIELD_DEFINITION\n  | SOMEWHERE_NEW\n  | ENUM_VALUE\n"
                             "type Query { a: Int }")
    assert doc.directive_definitions[0].locations == ("FIELD_DEFINITION", "ENUM_VALUE")
    assert any("unknown directive location 'SOMEWHERE_NEW'" in w for w in doc.warnings)


def test_directive_definition_requires_on():
    with pytest.raises(SdlSyntaxError, match="expected 'on'"):
        parse_sdl("directive @x FIELD_DEFINITION")


def test_applied_directives_are_recorded_with_target_and_location():
    uses = {(u.target, u.location): u.text for u in shop().directive_uses}
    assert uses[("RootQuery.me", "FIELD_DEFINITION")] == "@auth"
    assert uses[("RootQuery.user", "FIELD_DEFINITION")] == "@hasRole(roles: [ADMIN])"
    assert uses[("User.email", "FIELD_DEFINITION")] == "@auth(requires: ADMIN)"
    assert uses[("Role.GUEST", "ENUM_VALUE")] == '@deprecated(reason: "Use USER")'
    assert uses[("DateTime", "SCALAR")] == '@specifiedBy(url: "https://example.com/specs/date-time")'


def test_directives_on_every_definition_location():
    doc = parse_sdl_document(
        "schema @a { query: Q } scalar S @b type Q @c { f(x: Int @d): Int @e } interface I @f { g: Int } "
        "union U @g = Q enum E @h { V @i } input N @j { k: Int @k }")
    assert [(u.name, u.target, u.location) for u in doc.directive_uses] == [
        ("a", "schema", "SCHEMA"), ("b", "S", "SCALAR"), ("c", "Q", "OBJECT"),
        ("d", "Q.f(x)", "ARGUMENT_DEFINITION"), ("e", "Q.f", "FIELD_DEFINITION"),
        ("f", "I", "INTERFACE"), ("g", "U", "UNION"), ("h", "E", "ENUM"), ("i", "E.V", "ENUM_VALUE"),
        ("j", "N", "INPUT_OBJECT"), ("k", "N.k", "INPUT_FIELD_DEFINITION")]
    assert doc.schema.directives == tuple("abcdefghijk")


def test_deprecated_with_reason_without_reason_and_on_arguments():
    schema = parse_sdl('type Query { a: Int @deprecated b: Int @deprecated(reason: "old") '
                       'c(x: Int @deprecated(reason: "arg gone"), y: Int): Int d: Int @deprecated(reason: null) }')
    assert (field(schema, "Query", "a").is_deprecated, field(schema, "Query", "a").deprecation_reason) == (True, "")
    assert field(schema, "Query", "b").deprecation_reason == "old"
    x, y = field(schema, "Query", "c").args
    assert (x.is_deprecated, x.deprecation_reason, y.is_deprecated) == (True, "arg gone", False)
    assert (field(schema, "Query", "d").is_deprecated, field(schema, "Query", "d").deprecation_reason) == (True, "")


# --- descriptions and strings ---------------------------------------------
def test_string_and_block_string_descriptions():
    schema = parse_sdl('"A type." type Query {\n  """\n  A field.\n  """\n  a(\n    "An arg." x: Int\n  ): Int\n}')
    assert schema.get_type("Query").description == "A type."
    assert field(schema, "Query", "a").description == "A field."
    assert field(schema, "Query", "a").args[0].description == "An arg."
    shop_schema = shop().schema
    assert shop_schema.get_type("User").description == "A shop customer."


def test_block_string_indentation_rules():
    raw = "\n    Hello,\n      World!\n\n    Yours,\n      GraphQL.\n  "
    assert sdl._block_string_value(raw) == "Hello,\n  World!\n\nYours,\n  GraphQL."
    assert sdl._block_string_value("first\n    second\n      third") == "first\nsecond\n  third"
    assert sdl._block_string_value("  \n\t\n") == ""
    assert sdl._block_string_value("a\r\n  b\r  c") == "a\nb\nc"


def test_block_string_with_escaped_triple_quote_and_quotes_inside():
    schema = parse_sdl('"""Say \\""" and "hi" here""" type Query { a: Int }')
    assert schema.get_type("Query").description == 'Say """ and "hi" here'


def test_string_escapes_including_unicode_and_surrogate_pairs():
    schema = parse_sdl('"tab\\there \\u00e9 \\u{1F600} \\uD83D\\uDE00 \\"q\\" \\\\ \\/" type Query { a: Int }')
    assert schema.get_type("Query").description == 'tab here é \U0001F600 \U0001F600 "q" \\ /'


def test_invalid_escape_is_a_syntax_error_with_position():
    with pytest.raises(SdlSyntaxError) as info:
        parse_sdl('type Query {\n  a(x: String = "bad \\q escape"): Int\n}')
    assert "line 2, column 22: invalid escape sequence" in str(info.value)
    assert (info.value.line, info.value.column) == (2, 22)


def test_comments_commas_and_bom_are_ignored():
    schema = parse_sdl("﻿# header\ntype Query { # trailing\n  a: Int, b: Int,,, # more\n}\n# end")
    assert [f.name for f in schema.get_type("Query").fields] == ["a", "b"]


def test_bytes_input_is_decoded():
    schema = parse_sdl('"café" type Query { a: Int }'.encode("utf-8"))
    assert schema.get_type("Query").description == "café"


# --- arguments, defaults, type references ---------------------------------
def test_default_values_of_every_literal_kind():
    schema = parse_sdl('''
        type Query {
          f(
            i: Int = -42, fl: Float = 1.5e3, s: String = "hi", b: Boolean = true, n: String = null,
            e: Role = ADMIN, l: [Int] = [1, 2, 3], o: Pt = {x: 1, y: [2.5, false], z: {k: "v"}},
            bs: String = """
              block
            """, empty: [Int] = [], eo: Pt = {}
          ): Int
        }''')
    defaults = {a.name: a.default_value for a in field(schema, "Query", "f").args}
    assert defaults == {
        "i": "-42", "fl": "1.5e3", "s": '"hi"', "b": "true", "n": "null", "e": "ADMIN",
        "l": "[1, 2, 3]", "o": '{x: 1, y: [2.5, false], z: {k: "v"}}', "bs": '"block"',
        "empty": "[]", "eo": "{}",
    }
    assert all(a.has_default for a in field(schema, "Query", "f").args)


def test_variables_are_rejected_in_constant_values():
    with pytest.raises(SdlSyntaxError, match="variables are not allowed"):
        parse_sdl("type Query { f(x: Int = $v): Int }")


@pytest.mark.parametrize("literal", ["0123", "1.", "-", "1e", "12abc", ".5"])
def test_malformed_numbers_are_syntax_errors(literal):
    with pytest.raises(SdlSyntaxError):
        parse_sdl("type Query { f(x: Float = " + literal + "): Int }")


def test_type_references_with_list_and_non_null_wrappers():
    schema = parse_sdl("type Query { a: Int b: Int! c: [Int] d: [Int!]! e: [[Thing!]]! f: [[[ID]!]!]! }")
    types = {f.name: (f.type, f.base_type) for f in schema.get_type("Query").fields}
    assert types == {
        "a": ("Int", "Int"), "b": ("Int!", "Int"), "c": ("[Int]", "Int"), "d": ("[Int!]!", "Int"),
        "e": ("[[Thing!]]!", "Thing"), "f": ("[[[ID]!]!]!", "ID"),
    }


@pytest.mark.parametrize("bad", ["a: [Int", "a: Int!!", "a: []", "a: [Int]]", "a Int", "a: !"])
def test_malformed_type_references_are_syntax_errors(bad):
    with pytest.raises(SdlSyntaxError):
        parse_sdl("type Query { " + bad + " }")


def test_field_arguments_keep_order_types_and_base_types():
    search = field(shop().schema, "RootQuery", "search")
    assert [(a.name, a.type, a.base_type, a.required) for a in search.args] == [
        ("text", "String!", "String", True), ("filter", "OrderFilter", "OrderFilter", False),
        ("roles", "[Role!]", "Role", False)]
    assert (search.type, search.base_type) == ("[SearchResult!]!", "SearchResult")


# --- extensions and merging -----------------------------------------------
def test_extend_type_merges_fields_interfaces_and_directives():
    doc = parse_sdl_document("type T implements A { x: Int } interface A { x: Int } interface B { y: Int } "
                             "extend type T implements B @tagged { y: Int } type Query { t: T }")
    merged = doc.schema.get_type("T")
    assert [f.name for f in merged.fields] == ["x", "y"]
    assert merged.interfaces == ("A", "B")
    assert doc.schema.get_type("B").possible_types == ("T",)
    assert ("tagged", "T", "OBJECT") in [(u.name, u.target, u.location) for u in doc.directive_uses]
    assert doc.extension_only_types == ()


def test_extension_before_the_base_definition_is_merged():
    schema = parse_sdl('extend type T { late: Int }\n"The base." type T { early: Int }\ntype Query { t: T }')
    assert [f.name for f in schema.get_type("T").fields] == ["late", "early"]
    assert schema.get_type("T").description == "The base."


def test_every_other_extend_form_is_merged():
    schema = parse_sdl(
        "interface I { a: Int } extend interface I { b: Int } "
        "union U = A extend union U = | B "
        "enum E { X } extend enum E { Y @deprecated } "
        "input N { a: Int } extend input N { b: Int = 2 } "
        "scalar S extend scalar S @tagged "
        "type A { a: Int } type B { b: Int } type Query { a: Int }")
    assert [f.name for f in schema.get_type("I").fields] == ["a", "b"]
    assert schema.get_type("U").possible_types == ("A", "B")
    assert [(v.name, v.is_deprecated) for v in schema.get_type("E").enum_values] == [("X", False), ("Y", True)]
    assert [(v.name, v.default_value) for v in schema.get_type("N").input_fields] == [("a", ""), ("b", "2")]
    assert schema.get_type("S").kind == "SCALAR"


def test_extension_without_base_definition_becomes_a_type_with_a_warning():
    doc = parse_sdl_document('extend type Query { me: User }\nextend type User @key(fields: "id") { id: ID! }')
    assert doc.schema.query_type == "Query"
    assert doc.extension_only_types == ("Query", "User")
    assert any("extended without a base definition" in w for w in doc.warnings)


def test_duplicate_fields_and_definitions_keep_the_first_and_warn():
    doc = parse_sdl_document("type Query { a: Int a: String b(x: Int, x: ID): Int }\ntype Query { c: Int a: ID }")
    query = doc.schema.get_type("Query")
    assert [(f.name, f.type) for f in query.fields] == [("a", "Int"), ("b", "Int"), ("c", "Int")]
    assert [a.type for a in query.get_field("b").args] == ["Int"]
    text = "\n".join(doc.warnings)
    assert "duplicate field Query.a ignored" in text
    assert "duplicate argument Query.b(x) ignored" in text
    assert "line 2, column 6: duplicate definition of Query" in text


def test_kind_conflict_keeps_the_first_definition():
    doc = parse_sdl_document("type Thing { a: Int } enum Thing { A B } type Query { t: Thing }")
    assert doc.schema.get_type("Thing").kind == "OBJECT"
    assert doc.schema.get_type("Thing").enum_values == ()
    assert any("Thing is already defined as OBJECT" in w for w in doc.warnings)


def test_merge_sdl_combines_files_in_any_order():
    files = [
        "extend type Query { orders: [Order!]! }",
        "type Query { me: User }\ntype User { id: ID! }",
        "type Order { id: ID! buyer: User }\nextend schema { mutation: Mutation }\ntype Mutation { noop: Boolean }",
    ]
    schema = merge_sdl(files)
    assert [f.name for f in schema.get_type("Query").fields] == ["orders", "me"]
    assert (schema.query_type, schema.mutation_type) == ("Query", "Mutation")
    assert merge_sdl(list(reversed(files))).get_type("Order") == schema.get_type("Order")
    assert merge_sdl("type Query { a: Int }") == parse_sdl("type Query { a: Int }")


def test_merge_sdl_errors_name_the_document():
    with pytest.raises(SdlSyntaxError) as info:
        merge_sdl(["type Query { a: Int }", "type Broken {\n  a Int\n}"])
    assert "document 2, line 2, column 5" in str(info.value)
    assert (info.value.document, info.value.line, info.value.column) == (2, 2, 5)


@pytest.mark.parametrize("bad", [[], None, 42, [42], ["type Query { a: Int }", None], {"a": 1}])
def test_merge_sdl_rejects_non_text_input(bad):
    with pytest.raises(ImportError_):
        merge_sdl(bad)


# --- syntax errors and recovery -------------------------------------------
def test_syntax_error_reports_line_and_column():
    with pytest.raises(SdlSyntaxError) as info:
        parse_sdl("type Query {\n  a: Int\n  b Int\n}")
    assert str(info.value) == "line 3, column 5: expected ':', found name 'Int'"
    assert isinstance(info.value, ImportError_)
    assert (info.value.line, info.value.column, info.value.document) == (3, 5, 0)


def test_syntax_error_position_with_crlf_line_endings():
    with pytest.raises(SdlSyntaxError) as info:
        parse_sdl("type Query {\r\n  a: Int\r\n  b: %\r\n}")
    assert (info.value.line, info.value.column) == (3, 6)
    assert "unexpected character '%'" in str(info.value)


@pytest.mark.parametrize("text, message", [
    ('type Query { a(x: String = "open): Int }', "unterminated string"),
    ('"""never closed\ntype Query { a: Int }', "unterminated block string"),
    ("type Query { a: Int", "found end of document"),
    ("type { a: Int }", "expected a type name"),
    ("type Query { a: Int } }", "unexpected '}'"),
    ("schema @x", "expected '{'"),
    ("union U = ", "expected a union member type"),
    ("type Query { a(x: Int = ): Int }", "expected a value"),
    ('"dangling description"', "expected a definition after the description"),
    ("extend", "expected a definition after 'extend'"),
    ("type Query { é: Int }", "unexpected character U+00E9"),
    ("type Query { a: Int \x00 }", "unexpected character U+0000"),
])
def test_malformed_documents_raise_clean_errors(text, message):
    with pytest.raises(SdlSyntaxError) as info:
        parse_sdl(text)
    assert message in str(info.value)
    assert info.value.line >= 1 and info.value.column >= 1


@pytest.mark.parametrize("text", ["", "   \n\t", "# only a comment\n", b""])
def test_empty_documents_are_rejected(text):
    with pytest.raises(ImportError_, match="empty"):
        parse_sdl(text)


@pytest.mark.parametrize("value", [None, 42, 3.5, {"a": 1}, object()])
def test_non_text_input_is_rejected(value):
    with pytest.raises(ImportError_):
        parse_sdl(value)


def test_executable_definitions_are_skipped_with_a_warning():
    doc = parse_sdl_document(
        'query Me($id: ID!) { user(id: $id) { type name ...F } }\n'
        'type Query { user(id: ID!): User }\n'
        'fragment F on User { id }\n'
        'type User { id: ID name: String }\n'
        '{ anonymous }')
    assert [t.name for t in doc.schema.types] == ["Query", "User"]
    assert len([w for w in doc.warnings if "skipped an unrecognised construct" in w]) == 3
    assert doc.warnings[0].startswith("line 1, column 1: skipped an unrecognised construct starting with 'query'")


def test_unknown_keyword_construct_is_skipped_up_to_the_next_definition():
    doc = parse_sdl_document("service Billing @v(n: 1) { endpoint: [x] }\nextend directive @x on FIELD\n"
                             "type Query { a: Int }")
    assert [t.name for t in doc.schema.types] == ["Query"]
    assert len(doc.warnings) == 2


def test_document_with_only_unrecognised_constructs_is_rejected():
    with pytest.raises(ImportError_, match="no GraphQL type-system definitions"):
        parse_sdl("query { me { id } }")
    with pytest.raises(ImportError_, match="no GraphQL type-system definitions"):
        parse_sdl("just some words that describe nothing useful")


def test_description_before_extend_is_ignored_with_a_warning():
    doc = parse_sdl_document('type Query { a: Int }\n"not allowed" extend type Query { b: Int }')
    assert doc.schema.get_type("Query").description == ""
    assert any("description before 'extend'" in w for w in doc.warnings)


def test_empty_bodies_are_accepted_with_a_warning():
    doc = parse_sdl_document("type Query { a(): Int } enum E {} input I {} type T {}")
    assert field(doc.schema, "Query", "a").args == ()
    assert len(doc.warnings) == 4


def test_undefined_type_references_are_listed():
    doc = parse_sdl_document("type Query { a: Missing b(x: Gone): Int c: String } union U = Query | Lost")
    assert doc.undefined_types == ("Gone", "Lost", "Missing")
    assert any("3 referenced type(s) are not defined" in w for w in doc.warnings)


def test_keywords_are_valid_names_inside_definitions():
    schema = parse_sdl("type type implements & interface { type: type input(input: input, on: enum = extend): on } "
                       "interface interface { type: type } input input { schema: Int } enum enum { extend union } "
                       "scalar on type Query { directive: type }")
    owner = schema.get_type("type")
    assert owner.interfaces == ("interface",)
    assert [(f.name, f.type) for f in owner.fields] == [("type", "type"), ("input", "on")]
    assert [(a.name, a.type, a.default_value) for a in owner.get_field("input").args] == [
        ("input", "input", ""), ("on", "enum", "extend")]
    assert [v.name for v in schema.get_type("enum").enum_values] == ["extend", "union"]


def test_every_truncation_of_a_valid_document_fails_cleanly_or_parses():
    for cut in range(0, len(SHOP), 5):
        try:
            schema = parse_sdl(SHOP[:cut])
        except ImportError_ as exc:
            assert str(exc)
        else:
            assert isinstance(schema, GqlSchema)


# --- interplay with graphql_intel -----------------------------------------
def test_output_works_with_graphql_intel_functions():
    schema = shop().schema
    kinds = {s.kind for s in analyze_schema(schema)}
    assert "graphql.id-argument" in kinds and "graphql.deprecated-field" in kinds
    skeleton = build_query_skeleton(schema, "RootQuery", "user")
    assert skeleton.startswith("query User($id: ID!) {\n  user(id: $id) {")
    assert "union SearchResult = User | Order" in schema_to_sdl(schema)


def test_round_trip_through_schema_to_sdl_preserves_the_schema():
    schema = shop().schema
    again = parse_sdl(schema_to_sdl(schema, include_descriptions=True))
    assert again.types == schema.types            # types, fields, arguments, defaults, deprecations
    assert (again.query_type, again.mutation_type, again.subscription_type) == (
        schema.query_type, schema.mutation_type, schema.subscription_type)
    without = parse_sdl(schema_to_sdl(schema))
    assert [(t.name, t.kind, [f.name for f in t.fields]) for t in without.types] == [
        (t.name, t.kind, [f.name for f in t.fields]) for t in schema.types]
    order = field(again, "User", "orders")
    assert [(a.name, a.type, a.default_value) for a in order.args] == [("first", "Int", "10"), ("after", "String", "")]
    assert field(again, "User", "legacyName").deprecation_reason == "Use name"
    assert again.get_type("Role").enum_values == schema.get_type("Role").enum_values


def test_round_trip_is_stable_for_redacted_defaults():
    source = ('type Query { f(sessionTtl: Int = 3600, apiKey: String = "' + SECRET + '", '
              'pinToken: Int = 12345678901234567890): Int }')
    schema = parse_sdl(source)
    printed = schema_to_sdl(schema)
    assert SECRET not in printed and "3600" not in printed
    again = parse_sdl(printed)
    assert again.types == schema.types
    assert parse_sdl(schema_to_sdl(again)).types == schema.types


def _ref(name, kind="OBJECT"):
    return {"kind": kind, "name": name, "ofType": None}


def _wrap(kind, inner):
    return {"kind": kind, "name": None, "ofType": inner}


def _introspection_result():
    def arg(name, type_ref, default=None):
        return {"name": name, "description": None, "type": type_ref, "defaultValue": default}

    def fld(name, type_ref, args=(), description=None, deprecated=False, reason=None):
        return {"name": name, "description": description, "args": list(args), "type": type_ref,
                "isDeprecated": deprecated, "deprecationReason": reason}

    types = [
        {"kind": "OBJECT", "name": "Query", "description": None, "interfaces": [], "fields": [
            fld("user", _ref("User"), [arg("id", _wrap("NON_NULL", _ref("ID", "SCALAR")))]),
            fld("users", _wrap("NON_NULL", _wrap("LIST", _wrap("NON_NULL", _ref("User")))),
                [arg("first", _ref("Int", "SCALAR"), "10"), arg("filter", _ref("Filter", "INPUT_OBJECT"))]),
        ]},
        {"kind": "OBJECT", "name": "User", "description": "A user. token: " + SECRET,
         "interfaces": [_ref("Node", "INTERFACE")], "fields": [
             fld("id", _wrap("NON_NULL", _ref("ID", "SCALAR"))),
             fld("name", _ref("String", "SCALAR"), description="Display name.", deprecated=True,
                 reason="Use fullName"),
         ]},
        {"kind": "INTERFACE", "name": "Node", "description": None, "interfaces": [],
         "possibleTypes": [_ref("User")], "fields": [fld("id", _wrap("NON_NULL", _ref("ID", "SCALAR")))]},
        {"kind": "ENUM", "name": "Role", "description": None, "enumValues": [
            {"name": "ADMIN", "isDeprecated": False, "deprecationReason": None},
            {"name": "GUEST", "isDeprecated": True, "deprecationReason": "old"}]},
        {"kind": "INPUT_OBJECT", "name": "Filter", "description": None, "inputFields": [
            arg("q", _ref("String", "SCALAR"), '"x"'), arg("role", _ref("Role", "ENUM"), "ADMIN"),
            arg("ids", _wrap("LIST", _wrap("NON_NULL", _ref("ID", "SCALAR"))))]},
        {"kind": "UNION", "name": "Result", "description": None, "possibleTypes": [_ref("User")]},
        {"kind": "SCALAR", "name": "DateTime", "description": "ISO timestamp."},
    ]
    return {"data": {"__schema": {"queryType": {"name": "Query"}, "mutationType": None,
                                  "subscriptionType": None, "types": types, "directives": []}}}


EQUIVALENT_SDL = '''
type Query {
  user(id: ID!): User
  users(first: Int = 10, filter: Filter): [User!]!
}
"A user. token: ''' + SECRET + '''"
type User implements Node {
  id: ID!
  "Display name."
  name: String @deprecated(reason: "Use fullName")
}
interface Node { id: ID! }
enum Role { ADMIN GUEST @deprecated(reason: "old") }
input Filter { q: String = "x" role: Role = ADMIN ids: [ID!] }
union Result = User
"ISO timestamp."
scalar DateTime
'''


def test_sdl_and_introspection_readers_build_equal_schemas():
    from_json = parse_introspection(_introspection_result())
    from_sdl = parse_sdl(EQUIVALENT_SDL)
    assert from_sdl.types == from_json.types
    assert (from_sdl.query_type, from_sdl.mutation_type) == (from_json.query_type, from_json.mutation_type)
    assert SECRET not in json.dumps(from_sdl.to_dict())


def test_round_trip_of_an_introspection_schema():
    schema = parse_introspection(_introspection_result())
    again = parse_sdl(schema_to_sdl(schema, include_descriptions=True))
    assert again.types == schema.types
    assert again.query_type == "Query"


# --- summary --------------------------------------------------------------
def test_sdl_summary_counts_and_roots():
    summary = sdl_summary(shop().schema)
    assert summary["counts"] == {
        "types": 12, "objects": 5, "interfaces": 2, "unions": 1, "enums": 1, "input_objects": 2,
        "scalars": 1, "fields": 19, "input_fields": 7, "arguments": 8, "enum_values": 3,
        "deprecated": 2, "queries": 4, "mutations": 2, "subscriptions": 1, "directives": 4,
    }
    assert summary["root_types"] == {
        "query": "RootQuery", "mutation": "RootMutation", "subscription": "RootSubscription"}
    assert [f["name"] for f in summary["root_fields"]["query"]] == ["me", "user", "search", "health"]
    assert summary["root_fields"]["query"][1] == {
        "name": "user", "type": "User", "deprecated": False,
        "args": [{"name": "id", "type": "ID!", "required": True}]}
    assert summary["custom_scalars"] == ["DateTime"]
    assert summary["auth_directive_names"] == ["auth", "hasRole"]
    assert summary["federation"]["detected"] is False
    json.dumps(summary)


def test_sdl_summary_accepts_an_introspection_schema_and_rejects_other_values():
    summary = sdl_summary(parse_introspection(_introspection_result()))
    assert summary["counts"]["queries"] == 2 and summary["counts"]["types"] == 7
    assert summary["custom_scalars"] == ["DateTime"]
    with pytest.raises(TypeError):
        sdl_summary({"types": []})


# --- import: inventory ----------------------------------------------------
def test_import_without_endpoint_returns_inventory_and_a_warning():
    result = import_graphql_sdl(SHOP)
    assert isinstance(result, ImportResult)
    assert result.source == "graphql-sdl" and result.requests == []
    assert any("no endpoint_url was given" in w for w in result.warnings)
    assert result.meta["format"] == "sdl" and result.meta["endpoint_url"] is None
    assert result.meta["counts"]["queries"] == 4
    assert [f["name"] for f in result.meta["root_fields"]["mutation"]] == ["deleteUser", "placeOrder"]
    assert result.meta["custom_scalars"] == ["DateTime"]
    assert result.meta["scalar_specifications"] == {"DateTime": "https://example.com/specs/date-time"}
    json.dumps(result.meta)


def test_import_directive_inventory():
    inventory = import_graphql_sdl(SHOP).meta["directive_inventory"]
    assert [d["name"] for d in inventory["defined"]] == ["auth", "hasRole"]
    assert inventory["applied"] == [
        {"name": "auth", "count": 3, "locations": ["FIELD_DEFINITION"]},
        {"name": "deprecated", "count": 2, "locations": ["ENUM_VALUE", "FIELD_DEFINITION"]},
        {"name": "hasRole", "count": 1, "locations": ["FIELD_DEFINITION"]},
        {"name": "specifiedBy", "count": 1, "locations": ["SCALAR"]},
    ]
    assert inventory["undefined"] == []
    assert import_graphql_sdl("type Query { a: Int @cost(n: 1) }").meta["directive_inventory"]["undefined"] == ["cost"]


def test_import_auth_inventory_makes_fields_without_a_directive_stand_out():
    auth = import_graphql_sdl(SHOP).meta["auth"]
    assert auth["in_use"] is True
    assert auth["directives"] == ["auth", "hasRole"]
    assert auth["fields"] == ["RootMutation.deleteUser", "RootQuery.me", "RootQuery.user", "User.email"]
    assert {"target": "RootQuery.user", "location": "FIELD_DEFINITION",
            "directives": ["@hasRole(roles: [ADMIN])"]} in auth["carriers"]
    assert [c["field"] for c in auth["root_fields_without_auth_directive"]] == [
        "RootQuery.search", "RootQuery.health", "RootMutation.placeOrder", "RootSubscription.orderPlaced"]
    assert auth["root_fields_without_auth_directive"][0] == {
        "field": "RootQuery.search", "root": "query", "returns": "SearchResult",
        "return_type_carries_auth_directive": False}
    assert auth["root_fields_without_auth_directive_total"] == 4
    assert auth["partially_annotated_types"] == [{
        "type": "User", "with_auth_directive": ["email"],
        "without_auth_directive": ["id", "name", "orders", "legacyName"]}]
    assert "review priority" in auth["note"]


def test_type_level_auth_directive_covers_root_fields_and_return_types():
    auth = import_graphql_sdl(
        "type Query { admin: AdminData open: Int } type AdminData @authenticated { a: Int } "
        "type Mutation @requiresScopes(scopes: [[\"write\"]]) { m: Int }").meta["auth"]
    assert auth["types"] == ["AdminData", "Mutation"]
    assert auth["root_fields_without_auth_directive"] == [
        {"field": "Query.admin", "root": "query", "returns": "AdminData",
         "return_type_carries_auth_directive": True},
        {"field": "Query.open", "root": "query", "returns": "Int",
         "return_type_carries_auth_directive": False},
    ]


def test_schema_without_auth_directives_has_no_review_candidates():
    auth = import_graphql_sdl('type Query { a: Int @deprecated b: Int @cacheControl(maxAge: 5) c: Int @inaccessible }'
                              ).meta["auth"]
    assert auth["in_use"] is False
    assert auth["directives"] == [] and auth["root_fields_without_auth_directive"] == []


@pytest.mark.parametrize("name", ["auth", "hasRole", "requiresScopes", "authenticated", "policy",
                                  "aws_cognito_user_pools", "isAdmin", "hasPermission", "acl"])
def test_auth_directive_names_are_recognised(name):
    auth = import_graphql_sdl("type Query { a: Int @" + name + " b: Int }").meta["auth"]
    assert auth["directives"] == [name]
    assert [c["field"] for c in auth["root_fields_without_auth_directive"]] == ["Query.b"]


def test_federation_hints():
    result = import_graphql_sdl(
        'extend schema @link(url: "https://specs.apollo.dev/federation/v2.3", import: ["@key", "@shareable"])\n'
        'type User @key(fields: "id") @key(fields: "email org { id }") { id: ID! email: String org: Org }\n'
        'type Org @shareable { id: ID! }\n'
        'scalar _Any scalar _FieldSet union _Entity = User type _Service { sdl: String }\n'
        'type Query { me: User _entities(representations: [_Any!]!): [_Entity]! _service: _Service! }\n'
        'extend type Product @key(fields: "sku") { sku: ID! @external price: Int @requires(fields: "sku") }')
    federation = result.meta["federation"]
    assert federation["detected"] is True
    assert federation["entities_field"] is True and federation["service_field"] is True
    assert federation["types"] == ["_Any", "_Entity", "_FieldSet", "_Service"]
    assert federation["directives"] == ["external", "key", "link", "requires", "shareable"]
    assert federation["keys"] == [
        {"type": "User", "fields": "id"}, {"type": "User", "fields": "email org { id }"},
        {"type": "Product", "fields": "sku"}]
    assert federation["link_urls"] == ["https://specs.apollo.dev/federation/v2.3"]
    assert federation["extension_only_types"] == ["Product"]
    assert result.meta["auth"]["in_use"] is False      # @requires(fields:) is not access control here


def test_requires_counts_as_auth_outside_federation():
    auth = import_graphql_sdl("type Query { a: Int @requires(role: ADMIN) b: Int }").meta["auth"]
    assert auth["directives"] == ["requires"]


# --- import: request templates --------------------------------------------
def test_import_builds_one_post_template_per_root_query_and_mutation_field():
    result = import_graphql_sdl(SHOP, endpoint_url=ENDPOINT)
    assert [r.name for r in result.requests] == [
        "query me", "query user", "query search", "query health",
        "mutation deleteUser", "mutation placeOrder"]
    schema = parse_sdl(SHOP)
    for request in result.requests:
        assert request.method == "POST" and request.url == ENDPOINT
        assert request.headers == {"Content-Type": "application/json"}
        assert request.source == "graphql-sdl"
        operation, name = request.name.split(" ")
        assert request.tags == ("graphql", operation)
        body = json.loads(request.body)
        root = schema.query_type if operation == "query" else schema.mutation_type
        assert body["query"] == build_query_skeleton(schema, root, name, max_depth=2)
        assert body["operationName"] == name[0].upper() + name[1:]
        assert sorted(body["variables"]) == sorted(a.name for a in field(schema, root, name).args)
    assert result.meta["endpoint_url"] == ENDPOINT
    assert result.summary() == {"source": "graphql-sdl", "imported": 6, "skipped": 0, "warnings": 1}
    assert "subscription field(s) are listed in meta only" in result.warnings[0]


def test_variables_are_typed_placeholders():
    bodies = {r.name: json.loads(r.body) for r in import_graphql_sdl(SHOP, endpoint_url=ENDPOINT).requests}
    assert bodies["query user"]["variables"] == {"id": "<ID>"}
    assert bodies["query me"]["variables"] == {}
    assert bodies["query search"]["variables"] == {
        "text": "<String>",
        "filter": {
            "status": ["<String>"], "minTotal": 0.0, "includeHidden": False,
            "buyer": {"id": "<ID>", "role": "ADMIN", "parent": {}},      # recursion stops at the cycle
        },
        "roles": ["ADMIN"],
    }


def test_placeholders_for_custom_scalars_unknown_types_and_nested_lists():
    result = import_graphql_sdl(
        "scalar DateTime type Query "
        "{ f(at: DateTime!, grid: [[Int!]!]!, mystery: Unknown, n: Int, ok: Boolean!): Int }",
        endpoint_url=ENDPOINT)
    assert json.loads(result.requests[0].body)["variables"] == {
        "at": "<DateTime>", "grid": [[0]], "mystery": "<Unknown>", "n": 0, "ok": False}


def test_max_depth_is_passed_to_the_skeleton_builder():
    shallow = json.loads(import_graphql_sdl(SHOP, endpoint_url=ENDPOINT, max_depth=0).requests[0].body)["query"]
    deep = json.loads(import_graphql_sdl(SHOP, endpoint_url=ENDPOINT, max_depth=3).requests[0].body)["query"]
    assert shallow == "query Me {\n  me {\n    __typename\n  }\n}\n"
    middle = json.loads(import_graphql_sdl(SHOP, endpoint_url=ENDPOINT, max_depth=1).requests[0].body)["query"]
    assert "orders {" in deep and "orders {" not in middle and "email" in middle
    assert len(deep) > len(middle) > len(shallow)


@pytest.mark.parametrize("bad", [True, "2", 1.5, None])
def test_invalid_max_depth_is_a_value_error(bad):
    with pytest.raises(ValueError, match="max_depth"):
        import_graphql_sdl(SHOP, endpoint_url=ENDPOINT, max_depth=bad)


def test_endpoint_in_scope_builds_requests():
    scope = Scope(include=["*.example.com"], exclude=[], ports=[443])
    result = import_graphql_sdl(SHOP, endpoint_url=ENDPOINT, scope=scope)
    assert len(result.requests) == 6 and result.skipped == []


def test_endpoint_out_of_scope_builds_no_requests_but_keeps_the_inventory():
    scope = Scope(include=["other.example.org"], exclude=[], ports=[443])
    result = import_graphql_sdl(SHOP, endpoint_url=ENDPOINT, scope=scope)
    assert result.requests == []
    assert result.skipped == [{"item": "POST " + ENDPOINT, "reason": "out of scope"}]
    assert any("out of scope" in w for w in result.warnings)
    assert result.meta["counts"]["mutations"] == 2
    excluded = Scope(include=["*.example.com"], exclude=["api.example.com"], ports=[443])
    assert import_graphql_sdl(SHOP, endpoint_url=ENDPOINT, scope=excluded).requests == []
    wrong_port = import_graphql_sdl(SHOP, endpoint_url="https://api.example.com:8443/graphql",
                                    scope=Scope(include=["*.example.com"], exclude=[], ports=[443]))
    assert wrong_port.requests == []


@pytest.mark.parametrize("bad", ["", "api.example.com/graphql", "ftp://api.example.com/graphql",
                                 "https://user:pw@api.example.com/graphql", "https://", 42, b"https://a.example/"])
def test_invalid_endpoint_url_is_a_value_error(bad):
    with pytest.raises(ValueError, match="endpoint_url"):
        import_graphql_sdl(SHOP, endpoint_url=bad)


def test_endpoint_url_is_canonicalised():
    result = import_graphql_sdl("type Query { a: Int }", endpoint_url="HTTPS://API.Example.com:443/graphql#frag")
    assert result.requests[0].url == ENDPOINT


def test_endpoint_query_string_stays_on_requests_but_not_in_meta():
    result = import_graphql_sdl("type Query { a: Int }", endpoint_url=ENDPOINT + "?access_token=" + SECRET)
    assert result.requests[0].url == ENDPOINT + "?access_token=" + SECRET
    assert result.meta["endpoint_url"] == ENDPOINT
    assert SECRET not in json.dumps(result.meta)


def test_deprecated_root_fields_are_tagged_and_subscriptions_get_no_template():
    result = import_graphql_sdl(
        "type Query { old: Int @deprecated(reason: \"x\") } type Subscription { tick: Int }",
        endpoint_url=ENDPOINT)
    assert [(r.name, r.tags) for r in result.requests] == [("query old", ("graphql", "query", "deprecated"))]
    assert result.meta["root_fields"]["subscription"][0]["name"] == "tick"


def test_schema_without_root_fields_builds_no_requests():
    result = import_graphql_sdl("type User { id: ID } enum E { A }", endpoint_url=ENDPOINT)
    assert result.requests == []
    assert any("no root query or mutation fields" in w for w in result.warnings)


def test_import_accepts_a_list_of_documents_and_propagates_syntax_errors():
    result = import_graphql_sdl(["type Query { a: Int }", "extend type Query { b: Int }"], endpoint_url=ENDPOINT)
    assert [r.name for r in result.requests] == ["query a", "query b"]
    with pytest.raises(SdlSyntaxError, match="line 1, column 16"):
        import_graphql_sdl("type Query { a Int }", endpoint_url=ENDPOINT)


def test_parser_warnings_are_carried_into_the_import_result():
    result = import_graphql_sdl("type Query { a: Int a: Int }\nquery { a }")
    assert any("duplicate field Query.a" in w for w in result.warnings)
    assert any("skipped an unrecognised construct" in w for w in result.warnings)


# --- format detection -----------------------------------------------------
@pytest.mark.parametrize("text, expected", [
    ("type Query { a: Int }", "sdl"),
    ("﻿  # comment\n\nscalar DateTime\n", "sdl"),
    ('"""Docs"""\nschema {\n  query: Q\n}', "sdl"),
    ("schema\n{ query: Q }", "sdl"),
    ("directive @auth on FIELD_DEFINITION", "sdl"),
    ("extend type Query @key(fields: \"id\") {\n id: ID }", "sdl"),
    ("union U = A | B", "sdl"),
    ("enum Role\n{\n ADMIN\n}", "sdl"),
    (b"interface Node { id: ID! }", "sdl"),
    ('{"data": {"__schema": {"types": []}}}', "introspection-json"),
    ('  \n{"__schema" : {"types": []}}', "introspection-json"),
    ('[{"data": {"__schema": {}}}]', "introspection-json"),
    (b'{"data":{"__schema":{}}}', "introspection-json"),
    ('{"data": {"user": {"id": 1}}}', None),
    ("query { me { id } }", None),
    ("{ me { id } }", None),
    ("const typeName = 1; // not a schema", None),
    ("", None),
    ("   \n", None),
    (None, None),
    (42, None),
])
def test_detect_schema_format(text, expected):
    assert detect_schema_format(text) == expected


def test_load_schema_dispatches_to_both_readers():
    assert load_schema(EQUIVALENT_SDL).types == load_schema(json.dumps(_introspection_result())).types
    assert load_schema(_introspection_result()).query_type == "Query"
    assert load_schema(b"type Query { a: Int }").query_type == "Query"


@pytest.mark.parametrize("bad", [
    "plain text that is not a schema", '{"data": {"user": 1}}', '{"data": {"__schema": 5}}',
    '{"__schema": {"types": "nope"}}', '{"__schema": ', "type Query { a Int }", None, 42, "",
])
def test_load_schema_raises_import_error_for_anything_else(bad):
    with pytest.raises(ImportError_):
        load_schema(bad)


# --- redaction ------------------------------------------------------------
REDACTION_SDL = (
    '"Service account token: ' + SECRET + '"\n'
    'directive @auth(secret: String = "' + SECRET + '") on FIELD_DEFINITION\n'
    'scalar Blob @specifiedBy(url: "https://admin:' + URL_PASSWORD + '@docs.example.com/blob")\n'
    'type Query {\n'
    '  "Send Authorization: Bearer ' + JWT + '"\n'
    '  login(apiKey: String = "' + SECRET + '", note: String = "' + SECRET + '"): String\n'
    '    @auth(secret: "' + SECRET + '") @audit(sample: "' + SECRET + '")\n'
    '  old: Int @deprecated(reason: "leaked password=' + SECRET + '")\n'
    '  cfg(o: Cfg = {token: "' + SECRET + '", list: ["' + SECRET + '"]}): Int\n'
    '}\n'
    'input Cfg { token: String list: [String] }\n'
    'enum E { A @deprecated(reason: "' + JWT + '") }\n'
)


def test_secrets_never_appear_in_any_output():
    document = parse_sdl_document(REDACTION_SDL)
    result = import_graphql_sdl(REDACTION_SDL, endpoint_url=ENDPOINT)
    outputs = [
        json.dumps(document.to_dict(), ensure_ascii=False),
        json.dumps(result.meta, ensure_ascii=False),
        json.dumps([r.to_dict() for r in result.requests], ensure_ascii=False),
        json.dumps(result.warnings + result.skipped, ensure_ascii=False),
        json.dumps(sdl_summary(document.schema), ensure_ascii=False),
        schema_to_sdl(document.schema, include_descriptions=True),
        json.dumps([s.to_dict() for s in analyze_schema(document.schema)], ensure_ascii=False),
    ]
    for output in outputs:
        assert SECRET not in output
        assert JWT not in output
        assert URL_PASSWORD not in output
    assert "[redacted" in outputs[0]
    login = field(document.schema, "Query", "login")
    assert all(a.has_default and SECRET not in a.default_value for a in login.args)
    assert result.meta["scalar_specifications"]["Blob"].endswith("@docs.example.com/blob")


def test_secrets_are_not_echoed_in_syntax_errors():
    with pytest.raises(SdlSyntaxError) as info:
        parse_sdl('type Query { a "' + SECRET + '" }')
    assert SECRET not in str(info.value) and "found a string" in str(info.value)
    with pytest.raises(SdlSyntaxError) as info:
        parse_sdl('type Query { a(k: String = "' + SECRET + '" "' + SECRET + '" ! ): Int }')
    assert SECRET not in str(info.value)


def test_ordinary_values_are_not_redacted():
    document = parse_sdl_document(
        'type Query { a(limit: Int = 25, sort: String = "name asc"): Int @cost(weight: 5, label: "cheap") }')
    assert [a.default_value for a in field(document.schema, "Query", "a").args] == ["25", '"name asc"']
    assert document.directive_uses[0].text == '@cost(weight: 5, label: "cheap")'


# --- determinism, serialisation, purity -----------------------------------
def test_output_is_deterministic():
    first = import_graphql_sdl(SHOP, endpoint_url=ENDPOINT)
    second = import_graphql_sdl(SHOP, endpoint_url=ENDPOINT)
    assert json.dumps(first.meta, sort_keys=True) == json.dumps(second.meta, sort_keys=True)
    assert [r.to_dict() for r in first.requests] == [r.to_dict() for r in second.requests]
    assert first.warnings == second.warnings
    assert parse_sdl_document(SHOP) == parse_sdl_document(SHOP)


def test_document_to_dict_is_json_serialisable():
    data = shop().to_dict()
    assert sorted(data) == ["directive_definitions", "directive_uses", "extension_only_types",
                            "has_schema_definition", "schema", "undefined_types", "warnings"]
    assert data["has_schema_definition"] is True
    assert {"name": "auth", "target": "RootQuery.me", "location": "FIELD_DEFINITION",
            "arguments": []} in data["directive_uses"]
    assert json.loads(json.dumps(data))["schema"]["query_type"] == "RootQuery"


def test_module_is_offline_and_declares_its_api():
    for name in ("socket", "subprocess", "os", "urllib", "http", "requests", "pickle"):
        assert not hasattr(sdl, name)
    for name in sdl.__all__:
        assert hasattr(sdl, name)
    assert {"parse_sdl", "import_graphql_sdl", "merge_sdl", "sdl_summary", "detect_schema_format",
            "load_schema"} <= set(sdl.__all__)


# --- caps and hostile input -----------------------------------------------
def test_too_many_fields_truncate_the_type():
    count = sdl.MAX_FIELDS_PER_TYPE + 25
    document = parse_sdl_document("type Query { " + " ".join(f"f{i}: Int" for i in range(count)) + " }")
    assert document.schema.truncated is True
    assert len(document.schema.get_type("Query").fields) == sdl.MAX_FIELDS_PER_TYPE
    assert any("truncated" in w for w in document.warnings)


def test_too_many_arguments_truncate_the_field():
    count = sdl.MAX_ARGS_PER_FIELD + 5
    schema = parse_sdl("type Query { f(" + " ".join(f"a{i}: Int" for i in range(count)) + "): Int }")
    assert schema.truncated is True
    assert len(field(schema, "Query", "f").args) == sdl.MAX_ARGS_PER_FIELD


def test_warnings_are_capped():
    document = parse_sdl_document("type Query { a: Int }\n" + "extend type Query { a: Int }\n" * 500)
    assert len(document.warnings) <= sdl.MAX_WARNINGS + 8
    assert any("more warning(s) omitted" in w for w in document.warnings)


def test_oversized_document_and_overlong_name_are_rejected(monkeypatch):
    monkeypatch.setattr(sdl, "MAX_SDL_INPUT_CHARS", 1_000)
    with pytest.raises(ImportError_, match="larger than"):
        parse_sdl("type Query { a: Int }" + " " * 1_000)
    with pytest.raises(ImportError_, match="together"):
        merge_sdl(["type Query { a: Int }" + " " * 600, "type T { a: Int }" + " " * 600])
    with pytest.raises(SdlSyntaxError, match="name is longer than"):
        parse_sdl("type " + "A" * 300 + " { a: Int }")


def test_token_cap_is_enforced(monkeypatch):
    monkeypatch.setattr(sdl, "MAX_TOKENS", 50)
    with pytest.raises(SdlSyntaxError, match="too many tokens"):
        parse_sdl("type Query { " + "a: Int " * 40 + "}")


@pytest.mark.parametrize("text, message", [
    ("type Query { f: " + "[" * 100_000 + "Int", "wrapped too deeply"),
    ("type Query { f: " + "[" * 17 + "Int" + "]" * 17 + " }", "wrapped too deeply"),
    ("type Query { f(x: Int = " + "[" * 100_000, "nested too deeply"),
    ("type Query { f(x: Cfg = " + "{a: " * 100_000, "nested too deeply"),
    ("type Query @d(x: " + "[" * 100_000 + ") { a: Int }", "nested too deeply"),
    ("type Query { f(x: [Int] = [" + "1, " * 100_000 + "]): Int }", "too large"),
    ("{" * 200_000, "too large to skip"),
    ("query Q " + "{ a " * 200_000, "too large to skip"),
])
def test_deep_nesting_fails_cleanly_without_recursion_errors(text, message):
    started = time.perf_counter()
    with pytest.raises(SdlSyntaxError) as info:
        parse_sdl(text)
    assert message in str(info.value)
    assert time.perf_counter() - started < 1.0


def test_value_nesting_just_under_the_cap_is_accepted():
    depth = sdl.MAX_VALUE_DEPTH
    schema = parse_sdl("type Query { f(x: [Int] = " + "[" * depth + "1" + "]" * depth + "): Int }")
    assert field(schema, "Query", "f").args[0].has_default is True
    wrapped = parse_sdl("type Query { f: " + "[" * 8 + "Int!" + "]!" * 7 + "] }")
    assert field(wrapped, "Query", "f").base_type == "Int"


def _junk(seed: int, alphabet: str, size: int) -> str:
    # deterministic pseudo-random text without the random module's global state
    out = []
    state = seed
    for _ in range(size // 8):
        state = (state * 6364136223846793005 + 1442695040888963407) % (1 << 64)
        out.append("".join(alphabet[(state >> shift) % len(alphabet)] for shift in range(0, 64, 8)))
    return "".join(out)


HOSTILE_MEGABYTE = [
    _junk(1, "abc{}[]()!:=@|& \n\"#$.,0123-", 1_000_000),
    _junk(2, "\x00\x01ÿ  %^~`;<>?/\\'", 1_000_000),
    "a " * 500_000,
    '"' * 1_000_000,
    '"""\\' * 250_000,
    "type T {" + "a: b, " * 166_000 + "}",
    "type T {" + "".join(f"f{i}: b " for i in range(110_000)) + "}",
    "".join(f"type A{i} {{ a: b }}\n" for i in range(55_000)),
    "type T " + "@a " * 333_000 + "{ a: b }",
    "union U = " + "A | " * 250_000 + "A",
    "enum E { " + "A " * 500_000 + "}",
    "\n" * 1_000_000 + "%",
    'type Query { a: Int } "' + "\\\\" * 500_000,
    "#" * 1_000_000,
    "type " + "A" * 1_000_000,
]


def test_one_megabyte_of_hostile_input_is_handled_quickly():
    for text in HOSTILE_MEGABYTE:
        assert len(text) >= 900_000
        started = time.perf_counter()
        try:
            schema = parse_sdl(text)
        except ImportError_ as exc:
            assert len(str(exc)) < 400
        else:
            assert isinstance(schema, GqlSchema)
        assert time.perf_counter() - started < 2.0
        started = time.perf_counter()
        assert detect_schema_format(text) in ("sdl", "introspection-json", None)
        assert time.perf_counter() - started < 2.0


def test_large_valid_schema_imports_within_budget():
    parts = ["interface Node { id: ID! }\n"]
    for i in range(400):
        fields = "\n".join(
            f'  "Field {j}." f{j}(first: Int = 10, after: String): [T{(i + j) % 400}!]! @deprecated(reason: "old")'
            for j in range(10))
        parts.append(f'"""\nType {i}.\n"""\ntype T{i} implements Node @key(fields: "id") {{\n  id: ID!\n{fields}\n}}\n')
    parts.append("type Query { " + " ".join(f"t{i}(id: ID!): T{i}" for i in range(200)) + " }\n")
    text = "".join(parts)
    started = time.perf_counter()
    result = import_graphql_sdl(text, endpoint_url=ENDPOINT)
    assert time.perf_counter() - started < 5.0
    assert result.meta["counts"]["objects"] == 401 and len(result.requests) == 200
    assert result.meta["counts"]["deprecated"] == 4000
    assert result.meta["truncated"] is False


def test_request_template_budget_stops_runaway_output(monkeypatch):
    monkeypatch.setattr(sdl, "MAX_TOTAL_BODY_CHARS", 400)
    result = import_graphql_sdl("type Query { " + " ".join(f"q{i}: Int" for i in range(50)) + " }",
                                endpoint_url=ENDPOINT)
    assert 0 < len(result.requests) < 50
    assert result.skipped[-1]["reason"] == "request template size budget reached"
    assert len(result.meta["root_fields"]["query"]) == 50
