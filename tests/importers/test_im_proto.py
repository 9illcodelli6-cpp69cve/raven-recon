"""Protocol Buffers importer: .proto parser, service inventory, request templates, wire codec,
gRPC framing, hostile input."""
import ast
import base64
import builtins
import gzip
import inspect
import json
import os
import random
import shlex
import socket
import struct
import subprocess
import time
import zlib

import pytest

from raven.importers import ImportError_, ImportResult, ImportedRequest
from raven.importers import proto as P
from raven.importers.proto import (
    ProtoDecodeError,
    ProtoEncodeError,
    ProtoFile,
    ProtoSet,
    ProtoSyntaxError,
    decode_grpc_frames,
    decode_message,
    encode_message,
    import_proto,
    merge_protos,
    parse_proto,
)
from raven.scope import Scope

# Built from pieces so no credential-shaped literal exists in this file.
SECRET = "sk_" "live_" + "a1B2c3D4" * 3
AWS_ID = "AK" + "IA" + "1234567890ABCDEF"
JWT = ".".join(["ey" + "JhbGciOiJIUzI1NiJ9", "ey" + "JzdWIiOiIxIn0", "c2lnbmF0dXJl" + "LXZhbHVl"])
PASSWORD = "hunter2" + "-pass-" + "word-value"
BEARER = "Bearer " + "abcdefghijklmnop" + "qrstuvwxyz012345"

BASE = "https://api.example.com"

LIBRARY = '''
syntax = "proto3";

package shop.v1;

import "google/api/annotations.proto";
import public "shop/v1/common.proto";

option java_package = "com.example.shop";

// A book on a shelf.
message Book {
  string id = 1;
  string title = 2 [json_name = "bookTitle"];
  repeated string tags = 3;
  map<string, int32> stock = 4;
  Author author = 5;
  Genre genre = 6;
  oneof price {
    int64 cents = 7;
    string free_text = 8;
  }
  bytes cover = 9;
  bool old = 10 [deprecated = true];
  google.protobuf.Timestamp created = 11;
  repeated int32 ratings = 12;

  message Author {
    string name = 1;
    uint64 author_id = 2;
  }
  enum Genre {
    GENRE_UNSPECIFIED = 0;
    FICTION = 1;
  }
  reserved 20, 30 to 40;
  reserved "foo", "bar";
}

message GetBookRequest {
  string book_id = 1;
  string view = 2;
  int32 page_size = 3;
  string page_token = 4;
}

message ListBooksRequest {
  string parent = 1;
  Book.Genre genre = 2;
}

message MoveBookRequest {
  string name = 1;
  Book book = 2;
  string note = 3;
}

service Library {
  rpc GetBook(GetBookRequest) returns (Book) {
    option (google.api.http) = {
      get: "/v1/books/{book_id}"
      additional_bindings { post: "/v1/books:get" body: "*" }
    };
  }
  rpc ListBooks(ListBooksRequest) returns (stream Book) {
    option (google.api.http) = { get: "/v1/{parent=shelves/*}/books" };
  }
  rpc CreateBook(Book) returns (Book) {
    option (google.api.http) = { post: "/v1/books" body: "*" };
    option deprecated = true;
  }
  rpc MoveBook(MoveBookRequest) returns (Book) {
    option (google.api.http) = { patch: "/v1/{name=shelves/*/books/*}:move" body: "book" };
  }
  rpc Plain(Book) returns (google.protobuf.Empty);
  rpc Chat(stream Book) returns (stream Book);
}
'''

LEGACY = '''
syntax = "proto2";
package legacy;

message Old {
  required string name = 1 [default = "bob"];
  optional int32 n = 2 [default = -5, deprecated = true];
  repeated int32 nums = 3;
  repeated int32 pk = 4 [packed = true];
  optional group Result = 5 { optional string url = 1; }
  optional float f = 7 [default = inf];
  optional double d = 8;
  optional bytes b = 9;
  optional Kind k = 10 [default = B];
  enum Kind {
    option allow_alias = true;
    A = 0;
    B = 1;
    BB = 1;
    NEG = -1;
    reserved 5 to max;
    reserved "X";
  }
  extensions 100 to 199, 1000 to max;
  map<bool, Old> m = 11;
  optional sint32 s = 12;
  optional sfixed32 sf = 13;
  optional fixed64 f6 = 14;
  optional uint32 u = 15;
  optional sint64 s6 = 16;
  optional bool flag = 17;
  optional sfixed64 sf6 = 18;
  optional fixed32 f3 = 19;
  optional uint64 u6 = 20;
  optional int64 i6 = 21;
  map<int32, string> by_num = 22;
  map<string, Kind> kinds = 23;
  oneof pick {
    string left = 24;
    string right = 25;
  }
  optional Old child = 26;
  repeated Kind ks = 27;
  repeated string words = 28;
  map<string, Ghost> ghosts = 29;
}

extend Old {
  optional string nick = 100;
}
'''


def vint(value):
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def tag(number, wire_type):
    return vint((number << 3) | wire_type)


def ld(number, payload):
    return tag(number, 2) + vint(len(payload)) + payload


def frame(payload, flags=0):
    return bytes([flags]) + struct.pack(">I", len(payload)) + payload


def reencode(raw):
    """Schema-less entries back to bytes: Empty has no fields, so only "@raw" is written."""
    return encode_message(raw, "google.protobuf.Empty", ProtoSet())


def method(result, name):
    for service in result.meta["services"]:
        for entry in service["methods"]:
            if entry["name"] == name:
                return entry
    raise AssertionError(f"no method {name}")


def request(result, name):
    found = [r for r in result.requests if r.name == name]
    assert len(found) == 1, [r.name for r in result.requests]
    return found[0]


def dumped(value):
    """Everything a caller could display or export, as one JSON text."""
    if isinstance(value, ImportResult):
        value = {"meta": value.meta, "warnings": value.warnings, "skipped": value.skipped,
                 "requests": [r.to_dict() for r in value.requests]}
    elif hasattr(value, "to_dict"):
        value = value.to_dict()
    return json.dumps(value)


@pytest.fixture(scope="module")
def library():
    return parse_proto(LIBRARY, filename="shop/v1/library.proto")


@pytest.fixture(scope="module")
def legacy_set():
    return merge_protos({"legacy.proto": LEGACY})


# --------------------------------------------------------------------------- parsing

def test_file_level_statements(library):
    assert library.filename == "shop/v1/library.proto"
    assert library.syntax == "proto3"
    assert library.package == "shop.v1"
    assert library.imports == [
        {"path": "google/api/annotations.proto", "kind": ""},
        {"path": "shop/v1/common.proto", "kind": "public"},
    ]
    assert library.options == [("java_package", "com.example.shop")]
    assert [m.full_name for m in library.messages] == [
        "shop.v1.Book", "shop.v1.GetBookRequest", "shop.v1.ListBooksRequest",
        "shop.v1.MoveBookRequest"]
    assert library.warnings == []


def test_fields_labels_json_names_and_options(library):
    book = library.messages[0]
    by_name = {f.name: f for f in book.fields}
    assert [f.number for f in book.fields] == list(range(1, 13))
    assert by_name["title"].json_name == "bookTitle"
    assert by_name["free_text"].json_name == "freeText"
    assert by_name["tags"].label == "repeated" and by_name["tags"].kind == "scalar"
    assert by_name["old"].deprecated is True and by_name["id"].deprecated is False
    assert (book.line, by_name["id"].line) == (12, 13)      # 1-based source lines
    assert book.field_by_name("cover").type_name == "bytes"
    assert book.field_by_name("nope") is None


def test_nested_types_resolve_to_full_names(library):
    book = library.messages[0]
    assert [m.full_name for m in book.messages] == ["shop.v1.Book.Author"]
    assert [e.full_name for e in book.enums] == ["shop.v1.Book.Genre"]
    author = book.field_by_name("author")
    assert (author.kind, author.resolved_type) == ("message", "shop.v1.Book.Author")
    genre = book.field_by_name("genre")
    assert (genre.kind, genre.resolved_type) == ("enum", "shop.v1.Book.Genre")
    outer_ref = library.messages[2].field_by_name("genre")
    assert (outer_ref.type_name, outer_ref.resolved_type) == ("Book.Genre", "shop.v1.Book.Genre")


def test_map_oneof_and_reserved(library):
    book = library.messages[0]
    stock = book.field_by_name("stock")
    assert stock.kind == "map" and stock.type_name == "map<string, int32>"
    assert (stock.map_key_type, stock.map_value_type, stock.map_value_kind) == (
        "string", "int32", "scalar")
    assert stock.to_dict()["map"]["key_type"] == "string"
    assert book.oneofs == {"price": ["cents", "free_text"]}
    assert book.field_by_name("cents").oneof == "price"
    assert book.reserved_ranges == [(20, 20), (30, 40)]
    assert book.reserved_names == ["foo", "bar"]


def test_well_known_types_resolve_without_their_files(library):
    created = library.messages[0].field_by_name("created")
    assert (created.kind, created.resolved_type) == ("message", "google.protobuf.Timestamp")
    proto_set = merge_protos({"a.proto": LIBRARY})
    assert proto_set.find_message(".google.protobuf.Timestamp").fields[0].name == "seconds"
    assert proto_set.find_enum("google.protobuf.NullValue").values[0].name == "NULL_VALUE"
    assert proto_set.find_message("google.protobuf.Nope") is None
    assert proto_set.find_message(None) is None and proto_set.find_enum(5) is None
    assert "google.protobuf.Timestamp" not in proto_set.messages
    assert proto_set.unresolved_types == []


def test_services_methods_and_streaming_flags(library):
    service = library.services[0]
    assert service.full_name == "shop.v1.Library"
    flags = {m.name: (m.client_streaming, m.server_streaming, m.streaming)
             for m in service.methods}
    assert flags["GetBook"] == (False, False, False)
    assert flags["ListBooks"] == (False, True, True)
    assert flags["Chat"] == (True, True, True)
    get_book = service.methods[0]
    assert get_book.full_name == "shop.v1.Library.GetBook"
    assert get_book.input_resolved == "shop.v1.GetBookRequest"
    assert get_book.output_resolved == "shop.v1.Book"
    assert service.methods[2].deprecated is True
    assert service.methods[4].output_resolved == "google.protobuf.Empty"


def test_http_annotation_with_additional_binding(library):
    rules = library.services[0].methods[0].http
    assert [r.to_dict() for r in rules] == [
        {"method": "GET", "path": "/v1/books/{book_id}", "body": "", "response_body": "",
         "custom": False},
        {"method": "POST", "path": "/v1/books:get", "body": "*", "response_body": "",
         "custom": False},
    ]
    assert library.services[0].methods[4].http == []


def test_http_annotation_dotted_and_custom_forms():
    parsed = parse_proto('''
        syntax = "proto3";
        message R { string id = 1; }
        service S {
          rpc Dotted(R) returns (R) {
            option (google.api.http).post = "/v1/items";
            option (google.api.http).body = "*";
          }
          rpc Custom(R) returns (R) {
            option (google.api.http) = { custom: { kind: "head" path: "/v1/items/{id}" } };
          }
          rpc Empty(R) returns (R) { option (google.api.http) = { body: "*" }; }
        }
    ''')
    dotted, custom, empty = parsed.services[0].methods
    assert [(r.method, r.path, r.body) for r in dotted.http] == [("POST", "/v1/items", "*")]
    assert [(r.method, r.path, r.custom) for r in custom.http] == [("HEAD", "/v1/items/{id}", True)]
    assert empty.http == []
    assert any("no usable pattern" in w for w in parsed.warnings)


def test_proto2_labels_defaults_groups_and_extensions():
    parsed = parse_proto(LEGACY, filename="legacy.proto")
    old = parsed.messages[0]
    name = old.field_by_name("name")
    assert (name.label, name.has_default, name.default) == ("required", True, "bob")
    n = old.field_by_name("n")
    assert (n.default, n.deprecated) == (-5, True)
    assert old.field_by_name("f").default == "inf"
    assert old.field_by_name("k").default == "B"
    assert old.field_by_name("pk").packed is True and old.field_by_name("nums").packed is None
    group = old.field_by_name("result")
    assert (group.kind, group.type_name, group.resolved_type) == (
        "group", "Result", "legacy.Old.Result")
    assert [m.full_name for m in old.messages if m.is_group] == ["legacy.Old.Result"]
    assert old.extension_ranges == [(100, 199), (1000, P.MAX_FIELD_NUMBER)]
    extension = parsed.extensions[0]
    assert (extension.name, extension.number, extension.extendee) == ("nick", 100, "Old")
    assert old.field_by_name("ghosts").map_value_kind == "unresolved"


def test_enum_aliases_negative_values_and_reserved():
    kind = parse_proto(LEGACY).messages[0].enums[0]
    assert kind.allow_alias is True
    assert [(v.name, v.number) for v in kind.values] == [("A", 0), ("B", 1), ("BB", 1), ("NEG", -1)]
    assert kind.aliases() == {1: ["B", "BB"]}
    assert kind.to_dict()["aliases"] == {"1": ["B", "BB"]}
    assert kind.reserved_ranges == [(5, 2 ** 31 - 1)]
    assert kind.reserved_names == ["X"]


def test_alias_without_allow_alias_is_a_warning_not_an_error():
    parsed = parse_proto('syntax = "proto3"; enum E { A = 0; B = 0; }')
    assert [v.name for v in parsed.enums[0].values] == ["A", "B"]
    assert any("reuses a number without allow_alias" in w for w in parsed.warnings)


def test_string_escapes_and_adjacent_literals():
    parsed = parse_proto(r'''
        option a = "x\n\t\x41\101\u00e9\"q" 'y' "z";
        option b = 'it\'s';
        option c = "\q";
    ''')
    assert dict(parsed.options) == {"a": "x\n\tAA\u00e9\"qyz", "b": "it's", "c": "q"}


def test_numeric_literals_and_constants():
    parsed = parse_proto('''
        option h = 0x1F; option o = 017; option f = 1.5e3; option n = -3;
        option t = true; option i = inf; option m = -inf; option e = SPEED;
        message A { optional int32 a = 0x10; }
    ''')
    options = dict(parsed.options)
    assert (options["h"], options["o"], options["f"], options["n"]) == (31, 15, 1500.0, -3)
    assert (options["t"], options["i"], options["m"], options["e"]) == (True, "inf", "-inf", "SPEED")
    assert parsed.messages[0].fields[0].number == 16


def test_aggregate_option_values_repeat_into_lists():
    parsed = parse_proto('''
        message A {
          string a = 1 [(rules).string = {min_len: 1, in: ["a", "b"], tag: "x" tag: "y",
                                          nested { deep: 1 } [ext.name]: 2}];
        }
    ''')
    value = dict(parsed.messages[0].fields[0].options)["(rules).string"]
    assert value == {"min_len": 1, "in": ["a", "b"], "tag": ["x", "y"], "nested": {"deep": 1},
                     "[ext.name]": 2}


def test_comments_are_dropped_and_do_not_affect_positions():
    parsed = parse_proto(f'''// token {SECRET}
        /* multi
           line {PASSWORD} */
        message A {{ string a = 1; }} // trailing
    ''')
    assert parsed.messages[0].line == 4
    text = dumped(parsed)
    assert SECRET not in text and PASSWORD not in text


def test_editions_file():
    parsed = parse_proto('edition = "2023"; message A { repeated int32 a = 1; }')
    assert (parsed.syntax, parsed.edition) == ("editions", "2023")
    assert parsed.messages[0].syntax == "editions"


def test_missing_syntax_statement_defaults_to_proto2_with_a_warning():
    parsed = parse_proto("message A { optional string a = 1; }")
    assert parsed.syntax == "proto2"
    assert parsed.warnings == ["no syntax statement; parsed as proto2"]


def test_bytes_input_with_a_byte_order_mark():
    source = 'syntax = "proto3"; message A { string a = 1; }'
    from_bytes = parse_proto(b"\xef\xbb\xbf" + source.encode())
    from_text = parse_proto("\ufeff" + source)
    assert from_bytes.to_dict() == from_text.to_dict() == parse_proto(source).to_dict()
    assert parse_proto(bytearray(source.encode())).messages[0].name == "A"


def test_empty_text_parses_to_an_empty_file():
    for text in ("", "   \n\t", "// only a comment", ";;;"):
        parsed = parse_proto(text)
        assert parsed.messages == [] and parsed.services == [] and parsed.warnings == []


def test_to_dict_is_json_serialisable(library):
    as_dict = json.loads(json.dumps(library.to_dict()))
    assert as_dict["messages"][0]["fields"][1]["json_name"] == "bookTitle"
    assert as_dict["services"][0]["methods"][0]["http"][0]["path"] == "/v1/books/{book_id}"
    legacy = json.loads(json.dumps(parse_proto(LEGACY).to_dict()))
    assert legacy["messages"][0]["fields"][0]["default"] == "bob"
    assert legacy["extensions"][0]["extendee"] == "Old"
    assert json.loads(json.dumps(merge_protos({"a.proto": LIBRARY}).to_dict()))["services"] == [
        "shop.v1.Library"]


# --------------------------------------------------------------------------- syntax errors

@pytest.mark.parametrize("text, line, column, fragment", [
    ("message", 1, 8, "expected a message name, found end of file"),
    ("message A {", 1, 12, "found end of file"),
    ("message A {\n  string a = ;\n}", 2, 14, "expected a field number, found ';'"),
    ("message A { int32 a = 1 }", 1, 25, "expected ';', found '}'"),
    ("syntax = 'proto4';", 1, 1, "unsupported syntax"),
    ('syntax = "proto3";\nsyntax = "proto3";', 2, 1, "must be the first statement"),
    ("message A {} package x;", 1, 14, "package must be declared before any definition"),
    ("package a; package b;", 1, 12, "declared more than once"),
    ('import "x', 1, 8, "string literal is not closed on its line"),
    ('option a = "abc\ndef";', 1, 12, "string literal is not closed on its line"),
    ("message A { map<float, string> m = 1; }", 1, 17, "map key type"),
    ("enum E { A = x; }", 1, 14, "expected an enum number"),
    ("service S { rpc A(B) returns; }", 1, 29, "expected '('"),
    ("service S { message A {} }", 1, 13, "expected 'rpc', 'option' or '}'"),
    ("@", 1, 1, "unexpected character '@'"),
    ("\x00", 1, 1, "unexpected character"),
    ("/* never closed", 1, 1, "block comment is not closed"),
    ('option a = "\\xzz";', 1, 13, "invalid \\x escape"),
    ('option a = "\\u12";', 1, 13, "invalid unicode escape"),
    ('option a = "\\UFFFFFFFF";', 1, 13, "invalid unicode escape"),
    ('option a = "\\ud800";', 1, 13, "invalid unicode escape"),
    ("message A { int32 a = 09; }", 1, 23, "invalid numeric literal"),
    ("message A { int32 a = 1.5; }", 1, 23, "expected a field number"),
    ("message A { oneof o { 5 } }", 1, 23, "expected a oneof member"),
    ("42", 1, 1, "expected a top-level statement, found number 42"),
])
def test_syntax_errors_carry_a_position(text, line, column, fragment):
    with pytest.raises(ProtoSyntaxError) as info:
        parse_proto(text, filename="t.proto")
    error = info.value
    assert fragment in error.message
    assert (error.line, error.column, error.filename) == (line, column, "t.proto")
    assert str(error).startswith(f"t.proto:{line}:{column}: ")
    assert isinstance(error, ImportError_) and isinstance(error, ValueError)


@pytest.mark.parametrize("value", [None, 12, 1.5, ["message A {}"], {"a": 1}, object()])
def test_non_text_input_is_a_documented_error(value):
    with pytest.raises(ImportError_) as info:
        parse_proto(value, filename="t.proto")
    assert "expected proto text" in str(info.value)
    assert not isinstance(info.value, ProtoSyntaxError)


def test_bytes_that_are_not_utf8_are_rejected():
    with pytest.raises(ProtoSyntaxError) as info:
        parse_proto(b"message A { string a = 1; }\xff\xfe", filename="bin.proto")
    assert "not valid UTF-8" in str(info.value)
    assert (info.value.line, info.value.column) == (0, 0)


def test_lone_surrogates_do_not_crash():
    parsed = parse_proto('option a = "x\ud800y"; message A { string a = 1; }')
    json.dumps(parsed.to_dict()).encode("utf-8")
    assert parsed.messages[0].name == "A"


# --------------------------------------------------------------------------- caps

def test_file_size_cap_applies_before_parsing(monkeypatch):
    monkeypatch.setattr(P, "MAX_PROTO_CHARS", 64)
    assert parse_proto("message A { string a = 1; }").messages[0].name == "A"
    for oversized in ("message A {}" + " " * 64, b"message A {}" + b" " * 64):
        with pytest.raises(ProtoSyntaxError) as info:
            parse_proto(oversized, filename="big.proto")
        assert "exceeds 64" in str(info.value)


def test_token_cap():
    with pytest.raises(ProtoSyntaxError) as info:
        parse_proto(";" * (P.MAX_TOKENS + 1))
    assert f"more than {P.MAX_TOKENS} tokens" in str(info.value)
    assert parse_proto(";" * 1000).messages == []


def test_message_nesting_cap():
    def nested(depth):
        return "message M { " * depth + "}" * depth

    deepest = parse_proto(nested(P.MAX_NESTING))
    current, levels = deepest.messages[0], 1
    while current.messages:
        current, levels = current.messages[0], levels + 1
    assert levels == P.MAX_NESTING
    with pytest.raises(ProtoSyntaxError) as info:
        parse_proto(nested(P.MAX_NESTING + 1))
    assert "nested deeper" in str(info.value)


@pytest.mark.parametrize("text, fragment", [
    ("option a = " + "{a:" * 200_000, "option value is nested deeper"),
    ("option a = {a:" + "[" * 200_000, "option value is nested deeper"),
    ("option a = {a: [" + "1," * (P.MAX_VALUE_ITEMS + 1) + "]};", "list value has more than"),
    ("option a = {" + "a: 1 " * (P.MAX_VALUE_ITEMS + 1) + "};", "aggregate value has more than"),
    ("message A { string a = 1 [" + ", ".join(f"o{i} = 1" for i in range(P.MAX_OPTIONS + 1))
     + "]; }", "options in one list"),
    ('option a = "' + "x" * (P.MAX_STRING_LITERAL + 5) + '";', "string literal is longer"),
    ("option a = " + '"x" ' * (P.MAX_STRING_LITERAL + 5) + ";", "string literal is longer"),
    ("message " + "A" * (P.MAX_IDENT_CHARS + 1) + " {}", "identifier is longer"),
    ("message A { int32 a = " + "9" * (P.MAX_NUMBER_CHARS + 1) + "; }", "numeric literal is longer"),
    ("message A { " + ".".join(["a"] * (P.MAX_NAME_PARTS + 2)) + " f = 1; }", "components"),
    ("message A { " * 100_000, "nested deeper"),
])
def test_structural_caps_fail_cleanly(text, fragment):
    started = time.perf_counter()
    with pytest.raises(ProtoSyntaxError) as info:
        parse_proto(text)
    assert fragment in str(info.value)
    assert len(str(info.value)) < 400
    assert time.perf_counter() - started < 2.0


def test_import_statements_are_capped_with_a_warning():
    text = "".join(f'import "dep{i}.proto";\n' for i in range(P.MAX_IMPORTS + 25))
    parsed = parse_proto(text + "message A {}")
    assert len(parsed.imports) == P.MAX_IMPORTS
    assert any(f"more than {P.MAX_IMPORTS} import statements; 25 were not recorded" in w
               for w in parsed.warnings)


def test_warnings_are_capped():
    fields = "".join(f"optional int32 f{i} = 0;" for i in range(P.MAX_WARNINGS + 50))
    parsed = parse_proto(f"message A {{ {fields} }}")
    assert len(parsed.warnings) == P.MAX_WARNINGS
    assert "outside 1.." in parsed.warnings[1]


def test_field_number_problems_are_warnings():
    parsed = parse_proto('syntax = "proto3"; message A { string a = 1; string b = 1; string c = 0; '
                         f"string d = {P.MAX_FIELD_NUMBER + 1}; }}")
    assert len(parsed.messages[0].fields) == 4
    assert any("field number 1 is used more than once" in w for w in parsed.warnings)
    assert sum("outside 1.." in w for w in parsed.warnings) == 2


# --------------------------------------------------------------------------- redaction

def test_option_strings_that_look_like_credentials_are_masked():
    parsed = parse_proto(f'''
        syntax = "proto3";
        option (cfg).endpoint_key = "{AWS_ID}";
        option (cfg).note = "see {JWT} for details";
        option (cfg).auth = "{BEARER}";
        option plain = "{SECRET}";
        option bare = {SECRET};
        import "{SECRET}.proto";
        message A {{ reserved "{SECRET}"; string a = 1; }}
    ''')
    text = dumped(parsed)
    for secret in (AWS_ID, JWT, SECRET, BEARER):
        assert secret not in text
    assert dict(parsed.options)["plain"].startswith("sk_l")
    assert "redacted" in dict(parsed.options)["plain"]
    assert "redacted" in parsed.imports[0]["path"]


def test_sensitive_option_and_field_names_mask_their_values():
    parsed = parse_proto(f'''
        syntax = "proto2";
        option (svc).api_key = "short";
        option (svc).settings = {{ client_secret: "{PASSWORD}" retries: 3 page_token: "next" }};
        message Login {{
          optional string password = 1 [default = "{PASSWORD}"];
          optional string greeting = 2 [default = "hello"];
          optional int64 pin = 3 [default = 1234];
        }}
    ''')
    text = dumped(parsed)
    assert PASSWORD not in text and '"short"' not in text and "1234" not in text
    options = dict(parsed.options)
    assert options["(svc).api_key"] == "*****"
    assert options["(svc).settings"]["retries"] == 3
    assert options["(svc).settings"]["page_token"] == "next"
    login = parsed.messages[0]
    assert login.field_by_name("greeting").default == "hello"
    assert login.field_by_name("pin").default == "[redacted]"
    assert "redacted" in login.field_by_name("password").default


def test_syntax_errors_never_echo_string_literals_or_token_shaped_identifiers():
    with pytest.raises(ProtoSyntaxError) as info:
        parse_proto(f'message A {{ string a = "{PASSWORD}"; }}')
    assert PASSWORD not in str(info.value) and "a string literal" in str(info.value)
    with pytest.raises(ProtoSyntaxError) as info:
        parse_proto(f"{SECRET} oops")
    assert SECRET not in str(info.value) and "redacted" in str(info.value)
    with pytest.raises(ProtoSyntaxError) as info:
        parse_proto(f'syntax = "{SECRET}";')
    assert SECRET not in str(info.value)


def test_import_never_leaks_secrets_from_the_schema():
    source = f'''
        syntax = "proto3";
        // deploy key {SECRET}
        option (deploy).token = "{AWS_ID}";
        message R {{ string id = 1; }}
        service S {{
          rpc Get(R) returns (R) {{
            option (google.api.http) = {{ get: "/v1/r/{{id}}?key={SECRET}" }};
            option (audit).signature = "{PASSWORD}";
          }}
        }}
    '''
    result = import_proto(source, base_url=BASE, mode="both")
    text = dumped(result)
    for secret in (SECRET, AWS_ID, PASSWORD):
        assert secret not in text
    assert [r.name for r in result.requests] == ["S/Get"]       # the gRPC template only
    assert result.skipped[0]["reason"] == "invalid HTTP path template"


# --------------------------------------------------------------------------- merging

COMMON = '''
syntax = "proto3";
package shop.common;
message Money { string currency = 1; int64 units = 2; }
enum Region { REGION_UNSPECIFIED = 0; EU = 1; }
'''

ORDERS = '''
syntax = "proto3";
package shop.orders;
import "shop/common.proto";
import "vendor/missing.proto";
message Order {
  string id = 1;
  shop.common.Money total = 2;
  .shop.common.Region region = 3;
  map<string, shop.common.Money> fees = 4;
  Phantom ghost = 5;
}
service Orders { rpc Get(Order) returns (shop.common.Money); }
'''


def test_merge_resolves_types_across_files():
    proto_set = merge_protos({"shop/orders.proto": ORDERS, "shop/common.proto": COMMON})
    order = proto_set.find_message("shop.orders.Order")
    assert order.field_by_name("total").resolved_type == "shop.common.Money"
    assert order.field_by_name("region").kind == "enum"
    fees = order.field_by_name("fees")
    assert (fees.map_value_kind, fees.map_value_resolved) == ("message", "shop.common.Money")
    assert order.field_by_name("ghost").kind == "unresolved"
    assert proto_set.unresolved_types == ["Phantom"]
    assert proto_set.missing_imports == ["vendor/missing.proto"]
    assert proto_set.services["shop.orders.Orders"].methods[0].output_resolved == "shop.common.Money"
    assert list(proto_set.files) == ["shop/common.proto", "shop/orders.proto"]
    assert any("could not be resolved" in w and "Phantom" in w for w in proto_set.warnings)


def test_single_file_keeps_cross_file_references_unresolved():
    parsed = parse_proto(ORDERS)
    assert parsed.messages[0].field_by_name("total").kind == "unresolved"
    assert parsed.services[0].methods[0].output_resolved == ""


def test_import_paths_match_supplied_names_by_suffix():
    main = 'syntax = "proto3"; import "common.proto"; import "deep/shop/other.proto"; import "x.proto";'
    proto_set = merge_protos({"main.proto": main, "src/common.proto": "", "other.proto": ""})
    assert proto_set.missing_imports == ["x.proto"]


def test_merge_is_independent_of_mapping_order():
    forward = merge_protos({"shop/orders.proto": ORDERS, "shop/common.proto": COMMON})
    backward = merge_protos({"shop/common.proto": COMMON, "shop/orders.proto": ORDERS})
    assert json.dumps(forward.to_dict()) == json.dumps(backward.to_dict())


def test_duplicate_definitions_keep_the_first_and_warn():
    proto_set = merge_protos({
        "a.proto": 'syntax = "proto3"; package p; message M { string first = 1; } service S {}',
        "b.proto": 'syntax = "proto3"; package p; message M { string second = 1; } service S {}',
    })
    assert proto_set.messages["p.M"].fields[0].name == "first"
    assert any("p.M is defined more than once" in w for w in proto_set.warnings)
    assert any("service p.S is defined more than once" in w for w in proto_set.warnings)


@pytest.mark.parametrize("files, fragment", [
    (["message A {}"], "expected a mapping"),
    ("message A {}", "expected a mapping"),
    ({1: "message A {}"}, "file names must be strings"),
    ({"a.proto": 5}, "expected text"),
    ({"a.proto": None}, "expected text"),
])
def test_merge_rejects_unusable_mappings(files, fragment):
    with pytest.raises(ImportError_) as info:
        merge_protos(files)
    assert fragment in str(info.value)


def test_merge_caps_files_and_total_size(monkeypatch):
    with pytest.raises(ImportError_) as info:
        merge_protos({f"f{i}.proto": "" for i in range(P.MAX_FILES + 1)})
    assert "more than" in str(info.value)
    monkeypatch.setattr(P, "MAX_TOTAL_PROTO_CHARS", 50)
    with pytest.raises(ImportError_) as info:
        merge_protos({"a.proto": "message A {}" + " " * 20, "b.proto": "message B {}" + " " * 20})
    assert "in total" in str(info.value)


def test_merge_reports_the_file_of_a_syntax_error():
    with pytest.raises(ProtoSyntaxError) as info:
        merge_protos({"good.proto": "message A {}", "bad.proto": "message {"})
    assert info.value.filename == "bad.proto" and str(info.value).startswith("bad.proto:1:9")


# --------------------------------------------------------------------------- inventory

def test_inventory_without_base_url_has_no_requests():
    result = import_proto(LIBRARY)
    assert isinstance(result, ImportResult)
    assert result.source == "proto" and result.requests == [] and result.skipped == []
    assert result.meta["base_url"] == "" and result.meta["format"] == "proto"
    counts = result.meta["counts"]
    assert counts["services"] == 1 and counts["methods"] == 6
    assert counts["unary_methods"] == 4 and counts["streaming_methods"] == 2
    assert counts["http_bindings"] == 5 and counts["deprecated_methods"] == 1
    assert counts["messages"] == 5 and counts["enums"] == 1
    assert counts["deprecated_fields"] == 1 and counts["imported"] == 0
    assert list(counts) == sorted(counts)
    assert all(entry["skip_reason"] == "no base_url" and entry["templates"] == []
               for entry in result.meta["services"][0]["methods"])
    assert method(result, "GetBook")["grpc_path"] == "/shop.v1.Library/GetBook"
    assert result.meta["missing_imports"] == [
        "google/api/annotations.proto", "shop/v1/common.proto"]
    json.dumps(result.meta)


def test_auto_mode_builds_rest_templates_for_annotated_methods():
    result = import_proto(LIBRARY, base_url=BASE + "/")
    names = [r.name for r in result.requests]
    assert names == [
        "shop.v1.Library/GetBook", "shop.v1.Library/GetBook (binding 2)",
        "shop.v1.Library/CreateBook", "shop.v1.Library/MoveBook", "shop.v1.Library/Plain"]
    assert all(isinstance(r, ImportedRequest) and r.source == "proto" for r in result.requests)
    get_book = request(result, "shop.v1.Library/GetBook")
    assert get_book.method == "GET" and get_book.body is None and get_book.headers == {}
    assert get_book.url == BASE + "/v1/books/BOOK_ID?view=string&pageSize=0&pageToken=string"
    assert get_book.tags == ("Library", "rest")
    entry = method(result, "GetBook")
    assert entry["templates"][0]["path_parameters"] == [
        {"field": "book_id", "pattern": "", "placeholder": "BOOK_ID"}]
    assert entry["templates"][0]["query_parameters"] == ["view", "pageSize", "pageToken"]
    assert "grpcurl" not in entry
    counts = result.meta["counts"]
    assert (counts["rest_templates"], counts["grpc_templates"], counts["imported"]) == (4, 1, 5)


def test_body_star_carries_every_unbound_field_as_proto3_json():
    result = import_proto(LIBRARY, base_url=BASE)
    second = request(result, "shop.v1.Library/GetBook (binding 2)")
    assert second.method == "POST" and second.url == BASE + "/v1/books:get"
    assert second.headers == {"Content-Type": "application/json"}
    assert json.loads(second.body) == {
        "bookId": "string", "view": "string", "pageSize": 0, "pageToken": "string"}
    created = json.loads(request(result, "shop.v1.Library/CreateBook").body)
    assert created == {
        "id": "string", "bookTitle": "string", "tags": ["string"], "stock": {"key": 0},
        "author": {"name": "string", "authorId": "0"}, "genre": "GENRE_UNSPECIFIED",
        "cents": "0", "cover": "", "old": False, "created": "1970-01-01T00:00:00Z",
        "ratings": [0]}
    assert "freeText" not in created          # only the first member of a oneof
    assert request(result, "shop.v1.Library/CreateBook").tags == ("Library", "rest", "deprecated")


def test_named_body_field_and_multi_segment_path_variable():
    result = import_proto(LIBRARY, base_url=BASE)
    move = request(result, "shop.v1.Library/MoveBook")
    assert move.method == "PATCH"
    assert move.url == BASE + "/v1/shelves/NAME_1/books/NAME_2:move?note=string"
    assert json.loads(move.body)["bookTitle"] == "string"
    template = method(result, "MoveBook")["templates"][0]
    assert template["path_parameters"] == [
        {"field": "name", "pattern": "shelves/*/books/*", "placeholder": "shelves/NAME_1/books/NAME_2"}]
    assert template["query_parameters"] == ["note"]


def test_unannotated_unary_method_gets_a_grpc_web_json_template():
    result = import_proto({"shop/library.proto": LIBRARY}, base_url=BASE)
    plain = request(result, "shop.v1.Library/Plain")
    assert plain.method == "POST" and plain.url == BASE + "/shop.v1.Library/Plain"
    assert plain.headers == {"Content-Type": "application/json"}
    assert plain.tags == ("Library", "grpc-web")
    assert json.loads(plain.body)["id"] == "string"
    entry = method(result, "Plain")
    assert entry["templates"] == [{"kind": "grpc-web", "method": "POST", "url": plain.url}]
    argv = shlex.split(entry["grpcurl"])
    assert argv[:5] == ["grpcurl", "-import-path", ".", "-proto", "shop/library.proto"]
    assert argv[5] == "-d" and json.loads(argv[6]) == json.loads(plain.body)
    assert argv[7:] == ["api.example.com:443", "shop.v1.Library/Plain"]


def test_streaming_methods_are_listed_without_a_template():
    result = import_proto(LIBRARY, base_url=BASE, mode="both")
    assert all("ListBooks" not in r.name and "Chat" not in r.name for r in result.requests)
    assert {s["item"] for s in result.skipped} == {
        "shop.v1.Library/ListBooks", "shop.v1.Library/Chat"}
    assert all("streaming" in s["reason"] for s in result.skipped)
    entry = method(result, "Chat")
    assert entry["streaming"] is True and entry["skip_reason"] == "streaming method"
    assert entry["templates"] == []


@pytest.mark.parametrize("mode, rest, grpc", [
    ("auto", 4, 1), ("rest", 4, 0), ("grpc", 0, 4), ("both", 4, 4),
])
def test_modes_select_template_kinds(mode, rest, grpc):
    result = import_proto(LIBRARY, base_url=BASE, mode=mode)
    counts = result.meta["counts"]
    assert (counts["rest_templates"], counts["grpc_templates"]) == (rest, grpc)
    assert len(result.requests) == rest + grpc
    assert result.meta["mode"] == mode
    if mode == "rest":
        assert method(result, "Plain")["skip_reason"] == "no HTTP annotation"


def test_invalid_mode_and_input_types():
    with pytest.raises(ValueError):
        import_proto(LIBRARY, mode="everything")
    for value in (None, 5, [LIBRARY]):
        with pytest.raises(ImportError_):
            import_proto(value)
    for empty in ("", "  // nothing here\n", {}, {"a.proto": ""}):
        with pytest.raises(ImportError_) as info:
            import_proto(empty)
        assert "empty" in str(info.value)


@pytest.mark.parametrize("base_url", [
    "ftp://api.example.com", "api.example.com", "", "   ", "https://",
    "https://user:pw@api.example.com", "https://api.example.com/?a=1",
    "https://api.example.com/#frag", "https://api example.com", "https://api.example.com:99999",
    "https://api.example.com:port", "https://exa{mple.com", "https://[::1", "https://a\\b",
    "https://api.example.com/\nx", "https://" + "a" * 9000 + ".example.com", 5, b"https://x",
])
def test_base_url_is_validated(base_url):
    with pytest.raises(ValueError):
        import_proto(LIBRARY, base_url=base_url)


def test_base_url_is_normalised_and_keeps_a_path_prefix():
    result = import_proto(LIBRARY, base_url="  HTTP://localhost:8080/api/\n", mode="grpc")
    assert result.meta["base_url"] == "http://localhost:8080/api"
    assert result.requests[0].url == "http://localhost:8080/api/shop.v1.Library/GetBook"
    argv = shlex.split(method(result, "GetBook")["grpcurl"])
    assert argv[1] == "-plaintext" and argv[-2] == "localhost:8080"
    ipv6 = import_proto(LIBRARY, base_url="https://[::1]:8443", mode="grpc")
    assert shlex.split(method(ipv6, "GetBook")["grpcurl"])[-2] == "[::1]:8443"


def test_scope_filters_templates():
    allowed = Scope(["api.example.com"], [], [443])
    inside = import_proto(LIBRARY, base_url=BASE, scope=allowed)
    assert len(inside.requests) == 5 and inside.meta["counts"]["out_of_scope"] == 0
    outside = import_proto(LIBRARY, base_url="https://other.example.net", scope=allowed)
    assert outside.requests == []
    assert outside.meta["counts"]["out_of_scope"] == 5
    assert sum(s["reason"] == "out of scope" for s in outside.skipped) == 5
    assert method(outside, "GetBook")["skip_reason"] == "out of scope"
    assert "grpcurl" not in method(outside, "Plain")
    wrong_port = import_proto(LIBRARY, base_url="https://api.example.com:8443", scope=allowed)
    assert wrong_port.requests == []


def test_a_broken_scope_object_fails_closed():
    class Broken:
        def allows_url(self, url):
            raise RuntimeError("boom")

    result = import_proto(LIBRARY, base_url=BASE, scope=Broken())
    assert result.requests == [] and result.meta["counts"]["out_of_scope"] == 5


def test_path_placeholders_follow_field_types():
    result = import_proto('''
        syntax = "proto3";
        enum Kind { KIND_UNSPECIFIED = 0; BIG = 1; }
        message Inner { string id = 1; string note = 2; }
        message R { int32 count = 1; Kind kind = 2; bool flag = 3; Inner inner = 4; string id = 5; }
        service S {
          rpc Get(R) returns (R) {
            option (google.api.http) = { get: "/v1/{ghost}/{count}/{kind}/{flag}/{inner.id}/*/x<y" };
          }
        }
    ''', base_url=BASE)
    assert result.requests[0].url == (
        BASE + "/v1/GHOST/1/KIND_UNSPECIFIED/true/INNER_ID/ANY/x%3Cy?inner.note=string&id=string")
    assert any("path variable 'ghost'" in w and "is not a field" in w for w in result.warnings)


@pytest.mark.parametrize("path", [
    "v1/no-leading-slash", "/v1/{unclosed", "/v1/closed}", "/v1/{a{b}}", "/v1/{}", "/v1/a b",
    "/v1/{a..b}", "/v1/{9a}",
])
def test_invalid_path_templates_are_skipped_not_guessed(path):
    source = ('syntax = "proto3"; message R { string a = 1; } service S { rpc Get(R) returns (R) '
              '{ option (google.api.http) = { get: "%s" }; } }' % path)
    result = import_proto(source, base_url=BASE, mode="rest")
    assert result.requests == []
    assert result.skipped == [{"item": f"GET {path}", "reason": "invalid HTTP path template"}]
    assert method(result, "Get")["skip_reason"] == "no usable template"


def test_path_bound_oneof_member_hides_its_siblings():
    result = import_proto('''
        syntax = "proto3";
        message R { oneof target { string user = 1; string team = 2; } string note = 3; }
        service S {
          rpc Get(R) returns (R) { option (google.api.http) = { get: "/v1/teams/{team}" }; }
          rpc Put(R) returns (R) { option (google.api.http) = { put: "/v1/teams/{team}" body: "*" }; }
        }
    ''', base_url=BASE)
    assert request(result, "S/Get").url == BASE + "/v1/teams/TEAM?note=string"
    assert json.loads(request(result, "S/Put").body) == {"note": "string"}


def test_recursive_and_well_known_types_in_skeletons():
    result = import_proto('''
        syntax = "proto3";
        message Node {
          string id = 1; Node parent = 2; repeated Node children = 3; map<string, Node> index = 4;
          google.protobuf.Any any = 5; google.protobuf.Struct meta = 6;
          google.protobuf.FieldMask update_mask = 7; google.protobuf.Int64Value big = 8;
          google.protobuf.Duration ttl = 9; google.protobuf.Value value = 10;
          google.protobuf.BoolValue on = 11; Mystery unknown = 12;
        }
        service Tree { rpc Put(Node) returns (Node); }
    ''', base_url=BASE)
    assert json.loads(result.requests[0].body) == {
        "id": "string", "parent": {}, "children": [{}], "index": {"key": {}},
        "any": {"@type": ""}, "meta": {}, "updateMask": "", "big": "0", "ttl": "0s",
        "value": None, "on": False, "unknown": None}
    assert result.meta["unresolved_types"] == ["Mystery"]


def test_unknown_request_type_gets_an_empty_body_and_a_warning():
    result = import_proto('syntax = "proto3"; service S { rpc Get(Missing) returns (Missing); }',
                          base_url=BASE)
    assert result.requests[0].body == "{}"
    assert any("request type 'Missing'" in w and "not defined" in w for w in result.warnings)
    assert method(result, "Get")["input_resolved"] == ""


def test_file_without_services_is_still_an_inventory():
    result = import_proto('syntax = "proto3"; message A { string a = 1; }', base_url=BASE)
    assert result.requests == [] and result.meta["counts"]["messages"] == 1
    assert "no service definitions found" in result.warnings


def test_checklist_classifies_fields_for_review():
    result = import_proto(LIBRARY)
    checklist = method(result, "CreateBook")["checklist"]
    assert {"field": "id", "type": "string"} in checklist["identifier_fields"]
    assert {"field": "author.author_id", "type": "uint64"} in checklist["identifier_fields"]
    assert {"field": "title", "type": "string"} in checklist["free_text_fields"]
    assert {"field": "tags[]", "type": "string"} in checklist["free_text_fields"]
    assert checklist["bytes_fields"] == [{"field": "cover", "type": "bytes"}]
    assert checklist["deprecated_fields"] == [{"field": "old", "type": "bool"}]
    assert checklist["oneof_groups"] == [{"oneof": "price", "fields": ["cents", "free_text"]}]
    assert checklist["truncated"] is False
    bound = method(result, "GetBook")["checklist"]["identifier_fields"]
    assert bound == [{"field": "book_id", "type": "string"}]
    resource = method(result, "MoveBook")["checklist"]["identifier_fields"]
    assert {"field": "name", "type": "string"} in resource


def test_checklist_and_example_budgets_bound_the_work(monkeypatch):
    fields = "".join(f"string f{i} = {i + 1};" for i in range(300))
    methods = "".join(f"rpc R{i}(Big) returns (Big);" for i in range(40))
    source = f'syntax = "proto3"; message Big {{ {fields} }} service S {{ {methods} }}'
    monkeypatch.setattr(P, "MAX_TOTAL_CHECKLIST_NODES", 1_000)
    monkeypatch.setattr(P, "MAX_TOTAL_SKELETON_NODES", 1_000)
    result = import_proto(source, base_url=BASE)
    entries = result.meta["services"][0]["methods"]
    assert entries[0]["checklist"]["truncated"] is True          # 300 fields, 100 listed
    assert len(entries[0]["checklist"]["free_text_fields"]) == P.MAX_CHECKLIST_ITEMS
    assert entries[-1]["checklist"]["free_text_fields"] == []
    assert entries[-1]["checklist"]["truncated"] is True
    visited = sum(len(json.loads(r.body)) for r in result.requests)
    assert visited == 1_000
    assert json.loads(result.requests[-1].body) == {}
    assert any("checklist budget exhausted" in w for w in result.warnings)
    assert any("example data budget exhausted" in w for w in result.warnings)


def test_template_limit(monkeypatch):
    monkeypatch.setattr(P, "MAX_TEMPLATES", 3)
    methods = "".join(f"rpc R{i}(M) returns (M);" for i in range(6))
    result = import_proto(f'syntax = "proto3"; message M {{}} service S {{ {methods} }}',
                          base_url=BASE)
    assert len(result.requests) == 3
    assert method(result, "R5")["skip_reason"] == "template limit reached"
    assert any("template limit of 3 reached" in w for w in result.warnings)


def test_accepts_an_already_built_proto_set():
    proto_set = merge_protos({"shop/orders.proto": ORDERS, "shop/common.proto": COMMON})
    result = import_proto(proto_set, base_url=BASE)
    assert [r.url for r in result.requests] == [BASE + "/shop.orders.Orders/Get"]
    assert json.loads(result.requests[0].body)["total"] == {"currency": "string", "units": "0"}
    assert [f["name"] for f in result.meta["files"]] == ["shop/common.proto", "shop/orders.proto"]


def test_import_is_deterministic():
    first = import_proto({"b.proto": ORDERS, "shop/common.proto": COMMON, "a.proto": LIBRARY},
                         base_url=BASE, mode="both")
    second = import_proto({"a.proto": LIBRARY, "shop/common.proto": COMMON, "b.proto": ORDERS},
                          base_url=BASE, mode="both")
    assert dumped(first) == dumped(second)
    assert first.summary() == second.summary()


def test_templates_carry_no_credentials_and_only_placeholders():
    result = import_proto(LIBRARY, base_url=BASE, mode="both")
    for item in result.requests:
        assert set(item.headers) <= {"Content-Type"}
        assert item.response_status is None and item.response_body is None
        assert item.url.startswith(BASE + "/")
        json.dumps(item.to_dict())


# --------------------------------------------------------------------------- no side effects

def _forbidden(*args, **kwargs):
    raise AssertionError("the importer must not touch files, processes or the network")


def test_nothing_is_opened_spawned_or_connected(monkeypatch):
    hostile_name = "x.proto; touch /tmp/raven-proto-test $(id) `id`"
    source = ('syntax = "proto3"; import "/etc/passwd"; import "../../secret.proto"; '
              'import "http://127.0.0.1/a.proto"; message R { string id = 1; } '
              "service S { rpc Get(R) returns (R); }")
    wire = ld(1, b"abc") + tag(2, 0) + vint(7)
    packed = zlib.compress(wire)
    with monkeypatch.context() as patch:
        patch.setattr(builtins, "open", _forbidden)
        patch.setattr(os, "system", _forbidden)
        patch.setattr(os, "popen", _forbidden)
        patch.setattr(subprocess, "Popen", _forbidden)
        patch.setattr(subprocess, "run", _forbidden)
        patch.setattr(socket, "socket", _forbidden)
        patch.setattr(socket, "create_connection", _forbidden)
        patch.setattr(socket, "getaddrinfo", _forbidden)
        result = import_proto({hostile_name: source}, base_url=BASE, mode="both")
        proto_set = merge_protos({hostile_name: source})
        decoded = decode_message(wire, "R", proto_set)
        encoded = encode_message(decoded, "R", proto_set)
        frames = decode_grpc_frames(frame(packed, 1) + frame(b"grpc-status: 0\r\n", 0x80))
    assert result.meta["missing_imports"] == [
        "../../secret.proto", "/etc/passwd", "http://127.0.0.1/a.proto"]
    assert decoded["id"] == "abc" and encoded == wire and frames[0]["inflated"] is True
    line = method(result, "Get")["grpcurl"]
    argv = shlex.split(line)
    assert argv[argv.index("-proto") + 1] == hostile_name     # one quoted argument, inert text
    assert shlex.quote(hostile_name) in line


def test_module_source_has_no_forbidden_capability():
    tree = ast.parse(inspect.getsource(P), feature_version=(3, 11))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            imported.add(("." * node.level) + (node.module or ""))
    assert imported == {
        "__future__", "base64", "binascii", "json", "re", "shlex", "struct", "zlib",
        "dataclasses", "typing", "urllib.parse", "..analyzers.base", ".base"}
    called = {node.func.id for node in ast.walk(tree)
              if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
    assert not called & {"eval", "exec", "compile", "open", "__import__", "input", "globals",
                         "locals", "getattr", "setattr", "breakpoint"}
    uses = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            uses.setdefault(node.value.id, set()).add(node.attr)
    assert uses["shlex"] == {"quote"}                 # text for display only
    assert uses["zlib"] == {"decompressobj", "error"}   # no unbounded zlib.decompress
    assert "@@" not in inspect.getsource(P)
    assert sorted(P.__all__) == sorted(set(P.__all__))
    assert all(hasattr(P, name) for name in P.__all__)


# --------------------------------------------------------------------------- wire decoding

def test_schema_less_decode_of_each_wire_type():
    data = (tag(1, 0) + vint(150) + tag(2, 1) + struct.pack("<d", 1.5)
            + tag(3, 5) + struct.pack("<f", 2.5) + ld(4, b"hello") + ld(5, b"\xff\x00")
            + tag(6, 0) + vint(2 ** 64 - 5) + ld(7, b""))
    assert decode_message(data) == {"@raw": [
        {"number": 1, "wire_type": "varint", "value": 150},
        {"number": 2, "wire_type": "i64", "value": 0x3FF8000000000000, "double": 1.5},
        {"number": 3, "wire_type": "i32", "value": 0x40200000, "float": 2.5},
        {"number": 4, "wire_type": "len", "kind": "string", "value": "hello"},
        {"number": 5, "wire_type": "len", "kind": "bytes", "value": "/wA=", "length": 2},
        {"number": 6, "wire_type": "varint", "value": 2 ** 64 - 5, "signed": -5},
        {"number": 7, "wire_type": "len", "kind": "bytes", "value": "", "length": 0},
    ]}
    assert decode_message(b"") == {"@raw": []}
    assert decode_message(bytearray(data)) == decode_message(memoryview(data)) == decode_message(data)


def test_schema_less_decode_guesses_nested_messages():
    inner = ld(1, b"x") + tag(2, 0) + vint(1)
    decoded = decode_message(ld(4, inner))
    assert decoded == {"@raw": [{"number": 4, "wire_type": "len", "kind": "message", "value": {
        "@raw": [{"number": 1, "wire_type": "len", "kind": "string", "value": "x"},
                 {"number": 2, "wire_type": "varint", "value": 1}]}}]}
    json.dumps(decoded)


def test_non_finite_floats_are_json_safe():
    data = (tag(1, 5) + struct.pack("<f", float("inf")) + tag(2, 1) + struct.pack("<d", float("nan"))
            + tag(3, 1) + struct.pack("<d", float("-inf")))
    entries = decode_message(data)["@raw"]
    assert [entries[0]["float"], entries[1]["double"], entries[2]["double"]] == [
        "Infinity", "NaN", "-Infinity"]
    json.dumps(entries, allow_nan=False)


def test_max_depth_leaves_deeper_messages_as_bytes():
    data = tag(1, 0) + vint(1)
    for _ in range(5):
        data = ld(1, data)

    def depth_of(decoded):
        levels, entry = 1, decoded["@raw"][0]
        while entry.get("kind") == "message":
            levels, entry = levels + 1, entry["value"]["@raw"][0]
        return levels, entry

    assert depth_of(decode_message(data))[0] == 6
    levels, last = depth_of(decode_message(data, max_depth=3))
    assert levels == 3 and last["kind"] == "bytes" and "max_depth" in last["note"]
    assert reencode(decode_message(data, max_depth=3)) == data
    assert depth_of(decode_message(data, max_depth=10 ** 6))[0] == 6


@pytest.mark.parametrize("max_depth", [0, -1, True, 1.5, "3", None])
def test_max_depth_must_be_a_positive_integer(max_depth):
    with pytest.raises(ValueError):
        decode_message(b"", max_depth=max_depth)


@pytest.mark.parametrize("data, offset, fragment", [
    (b"\x08", 0, "truncated varint"),
    (b"\x08\x01\x80", 2, "truncated field tag"),
    (b"\x08" + b"\xff" * 10 + b"\x01", 0, "varint is longer than 10 bytes"),
    (b"\xff\xff\xff\xff\xff\x01", 0, "field tag is too long"),
    (b"\x00", 0, "invalid field number 0"),
    (b"\x0a\x05abc", 0, "declared length 5 exceeds the 3 bytes remaining"),
    (b"\x0a\xff\xff\xff\xff\x0f", 0, "declared length 4294967295 exceeds"),
    (b"\x0a", 0, "truncated length"),
    (b"\x09\x01\x02", 0, "truncated 64-bit value"),
    (b"\x08\x01\x0d\x01", 2, "truncated 32-bit value"),
    (b"\x0b", 0, "group wire type"),
    (b"\x0c", 0, "group wire type"),
    (b"\x0e", 0, "invalid wire type 6"),
    (b"\x0f", 0, "invalid wire type 7"),
])
def test_malformed_wire_data_is_a_decode_error_with_an_offset(data, offset, fragment):
    with pytest.raises(ProtoDecodeError) as info:
        decode_message(data)
    assert fragment in str(info.value) and info.value.offset == offset
    assert isinstance(info.value, ImportError_)


@pytest.mark.parametrize("value", ["abc", None, 5, ["a"], {"a": 1}])
def test_decode_rejects_non_bytes(value):
    with pytest.raises(ProtoDecodeError) as info:
        decode_message(value)
    assert "expected bytes" in str(info.value)


def test_decode_caps_size_and_field_count(monkeypatch):
    monkeypatch.setattr(P, "MAX_DECODE_FIELDS", 100)
    assert len(decode_message((tag(1, 0) + b"\x01") * 100)["@raw"]) == 100
    with pytest.raises(ProtoDecodeError) as info:
        decode_message((tag(1, 0) + b"\x01") * 101)
    assert "more than 100 wire fields" in str(info.value)
    with pytest.raises(ProtoDecodeError):
        decode_message(ld(1, (tag(1, 0) + b"\x01") * 60) + ld(2, (tag(1, 0) + b"\x01") * 60))
    monkeypatch.setattr(P, "MAX_WIRE_BYTES", 16)
    with pytest.raises(ProtoDecodeError) as info:
        decode_message(b"\x08\x01" * 9)
    assert "exceeds 16 bytes" in str(info.value)


def test_packed_field_count_is_capped(monkeypatch, legacy_set):
    monkeypatch.setattr(P, "MAX_DECODE_FIELDS", 50)
    with pytest.raises(ProtoDecodeError):
        decode_message(ld(4, b"\x01" * 60), "legacy.Old", legacy_set)
    assert decode_message(ld(4, b"\x01" * 40), "legacy.Old", legacy_set)["pk"] == [1] * 40


def test_typed_decode_of_every_scalar_type(legacy_set):
    data = (ld(1, b"x") + tag(2, 0) + vint(2 ** 64 - 1) + tag(7, 5) + struct.pack("<f", 0.5)
            + tag(8, 1) + struct.pack("<d", -2.25) + ld(9, b"\x01\x02") + tag(10, 0) + vint(1)
            + tag(12, 0) + vint(5) + tag(13, 5) + struct.pack("<i", -4)
            + tag(14, 1) + struct.pack("<Q", 2 ** 63) + tag(15, 0) + vint(7)
            + tag(16, 0) + vint(2 ** 41 - 1) + tag(17, 0) + vint(1)
            + tag(18, 1) + struct.pack("<q", -9) + tag(19, 5) + struct.pack("<I", 9)
            + tag(20, 0) + vint(2 ** 64 - 1) + tag(21, 0) + vint(2 ** 63))
    assert decode_message(data, "legacy.Old", legacy_set) == {
        "name": "x", "n": -1, "f": 0.5, "d": -2.25, "b": "AQI=", "k": "B", "s": -3, "sf": -4,
        "f6": 2 ** 63, "u": 7, "s6": -(2 ** 40), "flag": True, "sf6": -9, "f3": 9,
        "u6": 2 ** 64 - 1, "i6": -(2 ** 63)}


def test_typed_decode_of_repeated_map_enum_and_nested_fields(legacy_set):
    child = ld(1, b"kid")
    data = (tag(3, 0) + vint(1) + tag(3, 0) + vint(2)            # unpacked
            + ld(3, vint(3) + vint(2 ** 64 - 1))                   # packed, same field
            + ld(4, vint(9))
            + ld(11, tag(1, 0) + vint(1) + ld(2, child))           # map<bool, Old>
            + ld(11, b"")                                          # entry with defaults
            + ld(22, tag(1, 0) + vint(5) + ld(2, b"five"))
            + ld(23, ld(1, b"a") + tag(2, 0) + vint(2 ** 64 - 1))  # enum value -1
            + ld(23, ld(1, b"b") + tag(2, 0) + vint(77))           # unknown enum number
            + ld(26, child) + ld(27, vint(0) + vint(1)) + ld(28, b"w1") + ld(28, b"w2"))
    assert decode_message(data, "legacy.Old", legacy_set) == {
        "nums": [1, 2, 3, -1], "pk": [9],
        "m": {"true": {"name": "kid"}, "false": {}},
        "by_num": {"5": "five"}, "kinds": {"a": "NEG", "b": 77},
        "child": {"name": "kid"}, "ks": ["A", "B"], "words": ["w1", "w2"]}


def test_typed_decode_keeps_what_the_schema_cannot_explain(legacy_set):
    data = (tag(1, 0) + vint(5)                      # string field sent as a varint
            + ld(1, b"\xff\xfe")                     # not UTF-8
            + ld(4, b"\x80")                         # broken packed payload
            + ld(11, tag(3, 0) + vint(1))            # not a map entry
            + ld(29, ld(1, b"k"))                    # map of an unresolved type
            + tag(5, 0) + vint(1)                    # group field
            + tag(99, 0) + vint(3)                   # unknown field
            + tag(2, 0) + vint(1) + tag(2, 0) + vint(2))
    decoded = decode_message(data, "legacy.Old", legacy_set)
    assert decoded["n"] == 2                          # a singular field keeps its last value
    raw = decoded["@raw"]
    assert [(e["number"], e.get("name", ""), e.get("note", "")) for e in raw] == [
        (1, "name", "wire type does not match declared type string"),
        (1, "name", "string field does not hold valid UTF-8"),
        (4, "pk", "does not parse as a packed repeated field"),
        (11, "m", "does not parse as an entry of the declared map"),
        (29, "ghosts", "does not parse as an entry of the declared map"),
        (5, "result", "declared type Result is not resolved in the schema"),
        (99, "", ""),
    ]
    assert encode_message({"@raw": raw}, "legacy.Old", legacy_set) == data[:-4]


def test_message_type_lookup(legacy_set):
    assert decode_message(b"", "Old", legacy_set) == {}
    assert decode_message(b"", ".legacy.Old", legacy_set) == {}
    assert decode_message(ld(1, b"x"), "Old", parse_proto(LEGACY)) == {"name": "x"}
    assert decode_message(tag(1, 0) + vint(3), "google.protobuf.Duration", ProtoSet()) == {
        "seconds": 3}
    both = merge_protos({"a.proto": "package a; message M {}", "b.proto": "package b; message M {}"})
    for name, fragment in [("M", "ambiguous"), ("Nope", "not defined"), ("", "non-empty"),
                           (5, "non-empty")]:
        with pytest.raises(ValueError) as info:
            decode_message(b"", name, both)
        assert fragment in str(info.value)
    with pytest.raises(ValueError):
        decode_message(b"", "Old")
    with pytest.raises(ValueError):
        decode_message(b"", "Old", {"legacy.proto": LEGACY})


# --------------------------------------------------------------------------- wire encoding

OLD_VALUES = {
    "name": "x", "n": -1, "nums": [1, 2, -3], "pk": [3, 4], "f": "NaN", "d": 1.5, "b": "AQI=",
    "k": "NEG", "m": {"true": {"name": "y"}}, "s": -3, "sf": -4, "f6": 2 ** 63, "u": 7,
    "s6": -(2 ** 40), "flag": False, "sf6": -9, "f3": 9, "u6": 2 ** 64 - 1, "i6": -(2 ** 63),
    "by_num": {"-5": "minus"}, "kinds": {"a": "B"}, "left": "l", "child": {"words": ["w"]},
    "ks": ["A", "NEG"], "words": ["a", ""],
}


def test_encode_then_decode_returns_the_same_values(legacy_set):
    encoded = encode_message(OLD_VALUES, "legacy.Old", legacy_set)
    assert decode_message(encoded, "legacy.Old", legacy_set) == OLD_VALUES
    assert encode_message(decode_message(encoded, "Old", legacy_set), "Old", legacy_set) == encoded
    assert reencode(decode_message(encoded)) == encoded


def test_encode_matches_hand_built_wire_bytes(library):
    proto_set = merge_protos({"a.proto": LIBRARY})
    encoded = encode_message(
        {"title": "T", "id": "b1", "ratings": [1, 300], "stock": {"x": 1}, "cents": -1,
         "genre": 1, "author": {"author_id": "5"}, "old": True, "cover": b"\x00\x01"},
        "shop.v1.Book", proto_set)
    assert encoded == (
        ld(1, b"b1") + ld(2, b"T") + ld(4, ld(1, b"x") + tag(2, 0) + vint(1))
        + ld(5, tag(2, 0) + vint(5)) + tag(6, 0) + vint(1) + tag(7, 0) + vint(2 ** 64 - 1)
        + ld(9, b"\x00\x01") + tag(10, 0) + vint(1) + ld(12, vint(1) + vint(300)))


def test_packing_follows_syntax_and_the_packed_option(legacy_set):
    proto2 = encode_message({"nums": [1, 2], "pk": [1, 2]}, "legacy.Old", legacy_set)
    assert proto2 == tag(3, 0) + vint(1) + tag(3, 0) + vint(2) + ld(4, vint(1) + vint(2))
    proto3 = merge_protos({"a.proto": 'syntax = "proto3"; message M { repeated int32 a = 1; '
                                      "repeated int32 b = 2 [packed = false]; repeated string c = 3; "
                                      "repeated fixed32 d = 4; }"})
    encoded = encode_message({"a": [1, 2], "b": [1], "c": ["x", "y"], "d": [1]}, "M", proto3)
    assert encoded == (ld(1, vint(1) + vint(2)) + tag(2, 0) + vint(1) + ld(3, b"x") + ld(3, b"y")
                       + ld(4, struct.pack("<I", 1)))
    assert encode_message({"a": []}, "M", proto3) == b""


def test_encode_accepts_json_names_none_and_text_numbers():
    proto_set = merge_protos({"a.proto": LIBRARY})
    by_json = encode_message({"bookTitle": "T", "id": None}, "shop.v1.Book", proto_set)
    assert by_json == encode_message({"title": "T"}, "Book", proto_set) == ld(2, b"T")
    assert encode_message({"cents": "-7"}, "Book", proto_set) == tag(7, 0) + vint(2 ** 64 - 7)
    assert encode_message({"cents": 7.0}, "Book", proto_set) == tag(7, 0) + vint(7)
    assert encode_message({"cover": "_-8"}, "Book", proto_set) == ld(9, b"\xff\xef")
    assert encode_message({"cover": "/+8="}, "Book", proto_set) == ld(9, b"\xff\xef")
    assert encode_message({}, "Book", proto_set) == b""


@pytest.mark.parametrize("obj, fragment", [
    ({"n": "x"}, "n: expected an integer for int32, got str"),
    ({"n": 2 ** 31}, "n: value is out of range for int32"),
    ({"n": True}, "expected an integer for int32, got bool"),
    ({"n": 1.5}, "expected an integer"),
    ({"u": -1}, "out of range for uint32"),
    ({"u6": 2 ** 64}, "out of range for uint64"),
    ({"nums": 5}, "nums: expected a list for a repeated field, got int"),
    ({"nums": [1, None]}, "nums[1]: repeated values cannot be null"),
    ({"pk": [1, "x"]}, "pk[1]: expected an integer"),
    ({"zzz": 1}, "has no field named 'zzz'"),
    ({5: 1}, "has no field named"),
    ({"flag": 1}, "flag: expected true or false, got int"),
    ({"k": "NOPE"}, "'NOPE' is not a value of legacy.Old.Kind"),
    ({"b": "!!"}, "b: bytes value is not valid base64"),
    ({"b": "a b"}, "bytes value is not valid base64"),
    ({"b": 5}, "expected base64 text or bytes"),
    ({"name": 5}, "name: expected a string, got int"),
    ({"name": "\ud800"}, "not valid Unicode"),
    ({"f": "1e"}, "f: expected a number for float"),
    ({"f": 1e39}, "out of range for float"),
    ({"d": "abc"}, "expected a number for double"),
    ({"m": {"maybe": {}}}, 'bool map keys must be "true" or "false"'),
    ({"m": []}, "expected a mapping for a map field"),
    ({"by_num": {"x": "v"}}, "expected an integer for int32"),
    ({"kinds": {"a": None}}, "map values cannot be null"),
    ({"child": [1]}, "expected a mapping for message legacy.Old"),
    ({"left": "a", "right": "b"}, "both members of oneof 'pick'"),
    ({"result": {}}, "groups and missing imports cannot be encoded"),
    ({"ghosts": {"a": {}}}, "is not resolved in the schema"),
    ({"@raw": 5}, "must be a list of raw field entries"),
    ({"@raw": ["x"]}, "expected a mapping"),
    ({"@raw": [{"number": 0, "wire_type": "varint", "value": 1}]}, "'number' must be a field number"),
    ({"@raw": [{"number": True, "wire_type": "varint", "value": 1}]}, "'number' must be"),
    ({"@raw": [{"number": 1, "wire_type": "zip", "value": 1}]}, "'wire_type' must be"),
    ({"@raw": [{"number": 1, "wire_type": "i32", "value": 2 ** 32}]}, "does not fit in 32 bits"),
    ({"@raw": [{"number": 1, "wire_type": "varint", "value": "1"}]}, "'value' must be an integer"),
    ({"@raw": [{"number": 1, "wire_type": "len", "kind": "tree", "value": ""}]}, "'kind' must be"),
    ({"@raw": [{"number": 1, "wire_type": "len", "kind": "message", "value": {"x": 1}}]},
     "a raw message value must be a mapping"),
    ([], "expected a mapping for message legacy.Old, got list"),
    (None, "got NoneType"),
])
def test_encode_errors_name_the_offending_field(legacy_set, obj, fragment):
    with pytest.raises(ProtoEncodeError) as info:
        encode_message(obj, "legacy.Old", legacy_set)
    assert fragment in str(info.value)
    assert isinstance(info.value, ValueError) and len(str(info.value)) < 400


def test_encode_rejects_a_field_given_under_both_of_its_names():
    proto_set = merge_protos({"a.proto": LIBRARY})
    with pytest.raises(ProtoEncodeError) as info:
        encode_message({"title": "a", "bookTitle": "b"}, "Book", proto_set)
    assert "given more than once" in str(info.value)


def test_encode_needs_a_schema_and_a_known_type(legacy_set):
    with pytest.raises(ValueError):
        encode_message({}, "legacy.Old", None)
    with pytest.raises(ValueError):
        encode_message({}, "legacy.Nope", legacy_set)
    with pytest.raises(ValueError):
        encode_message({}, "legacy.Old", "not a schema")


def test_encode_depth_and_value_caps(monkeypatch, legacy_set):
    nested = {}
    for _ in range(P.MAX_ENCODE_DEPTH + 5):
        nested = {"child": nested}
    with pytest.raises(ProtoEncodeError) as info:
        encode_message(nested, "legacy.Old", legacy_set)
    assert "nested deeper" in str(info.value)
    raw = {"@raw": []}
    for _ in range(P.MAX_ENCODE_DEPTH + 5):
        raw = {"@raw": [{"number": 1, "wire_type": "len", "kind": "message", "value": raw}]}
    with pytest.raises(ProtoEncodeError):
        encode_message(raw, "legacy.Old", legacy_set)
    monkeypatch.setattr(P, "MAX_ENCODE_VALUES", 10)
    with pytest.raises(ProtoEncodeError) as info:
        encode_message({"nums": list(range(11))}, "legacy.Old", legacy_set)
    assert "more than 10 values" in str(info.value)


def test_unknown_fields_survive_an_edit(legacy_set):
    original = ld(1, b"x") + tag(99, 0) + vint(3) + ld(98, b"\xff") + tag(2, 0) + vint(1)
    decoded = decode_message(original, "legacy.Old", legacy_set)
    decoded["name"] = "edited"
    assert encode_message(decoded, "legacy.Old", legacy_set) == (
        ld(1, b"edited") + tag(2, 0) + vint(1) + tag(99, 0) + vint(3) + ld(98, b"\xff"))


def test_schema_less_round_trip_is_byte_exact_for_arbitrary_payloads():
    rng = random.Random(20240607)
    guessed_message = 0
    for _ in range(600):
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 13)))
        data = ld(1, blob) + tag(2, 0) + vint(rng.getrandbits(64)) + ld(3, ld(7, blob))
        decoded = decode_message(data)
        json.dumps(decoded, allow_nan=False)
        guessed_message += decoded["@raw"][0].get("kind") == "message"
        assert reencode(decoded) == data
    assert guessed_message > 0


def test_over_long_varints_are_not_presented_as_a_nested_message():
    blob = b"\x08\x80\x00"                       # field 1 = 0, written in two bytes
    entry = decode_message(ld(1, blob))["@raw"][0]
    assert entry["kind"] == "bytes" and base64.b64decode(entry["value"]) == blob
    assert decode_message(ld(1, b"\x88\x00\x01"))["@raw"][0]["kind"] == "bytes"       # long tag
    assert decode_message(ld(1, b"\x0a\x81\x00x"))["@raw"][0]["kind"] == "bytes"      # long length
    # At the top level the same bytes are legal protobuf; re-encoding is canonical.
    top = decode_message(blob)
    assert top == {"@raw": [{"number": 1, "wire_type": "varint", "value": 0}]}
    assert reencode(top) == b"\x08\x00"


# --------------------------------------------------------------------------- gRPC framing

def test_frames_are_split_and_payloads_decode():
    first, second = ld(1, b"abc"), tag(2, 0) + vint(7)
    frames = decode_grpc_frames(frame(first) + frame(second) + frame(b""))
    assert [(f["index"], f["offset"], f["length"], f["kind"]) for f in frames] == [
        (0, 0, 5, "data"), (1, 10, 2, "data"), (2, 17, 0, "data")]
    assert all(f["compressed"] is False and f["encoding"] == "binary" and "error" not in f
               for f in frames)
    assert base64.b64decode(frames[0]["payload_b64"]) == first
    assert decode_message(base64.b64decode(frames[1]["payload_b64"])) == {
        "@raw": [{"number": 2, "wire_type": "varint", "value": 7}]}
    assert decode_grpc_frames(b"") == []
    json.dumps(frames)


def test_trailers_frame_is_parsed_and_credentials_are_masked():
    block = ("grpc-status: 7\r\ngrpc-message: permission%20denied\r\n"
             f"set-cookie: sid={PASSWORD}\r\nAuthorization: {BEARER}\r\n"
             f"x-upstream-token: {PASSWORD}\r\nx-note: see {SECRET}\r\n"
             "x-debug: one\r\nx-debug: two\r\nno separator here\r\n: empty name\r\n").encode()
    frames = decode_grpc_frames(frame(ld(1, b"ok")) + frame(block, 0x80))
    trailers = frames[1]["trailers"]
    assert frames[1]["kind"] == "trailers" and "payload_b64" not in frames[1]
    assert trailers["grpc-status"] == "7"
    assert trailers["grpc-message"] == "permission denied"
    assert trailers["x-debug"] == "one, two"
    assert set(trailers) == {"grpc-status", "grpc-message", "set-cookie", "authorization",
                             "x-upstream-token", "x-note", "x-debug"}
    text = json.dumps(frames)
    for secret in (PASSWORD, BEARER, SECRET):
        assert secret not in text
    assert "redacted" in trailers["authorization"]


# zlib header, then a block of the reserved type 3: corrupt from its first byte.
BAD_DEFLATE = b"\x78\x9c\x07" + b"\x00" * 100


@pytest.mark.parametrize("compress, algorithm", [(gzip.compress, "gzip"), (zlib.compress, "deflate")])
def test_compressed_frames_are_inflated(compress, algorithm):
    message = ld(1, b"hello world " * 50)
    frames = decode_grpc_frames(frame(compress(message), 1))
    assert frames[0]["compressed"] is True and frames[0]["inflated"] is True
    assert frames[0]["compression"] == algorithm and "error" not in frames[0]
    assert base64.b64decode(frames[0]["payload_b64"]) == message


@pytest.mark.parametrize("payload, compression, fragment", [
    (b"\x28\xb5\x2f\xfd\x00\x00", "unknown", "neither gzip nor zlib"),
    (b"", "unknown", "neither gzip nor zlib"),
    (zlib.compress(b"x" * 1000)[:-6], "deflate", "truncated"),
    (BAD_DEFLATE, "deflate", "does not inflate"),
    (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03\x07" + b"\x00" * 8, "gzip", "does not inflate"),
])
def test_frames_that_do_not_inflate_keep_their_bytes(payload, compression, fragment):
    frames = decode_grpc_frames(frame(payload, 1) + frame(b"\x08\x01"))
    assert frames[0]["inflated"] is False and frames[0]["compression"] == compression
    assert fragment in frames[0]["error"]
    assert base64.b64decode(frames[0]["payload_b64"]) == payload
    assert base64.b64decode(frames[1]["payload_b64"]) == b"\x08\x01"   # parsing continues


class _InflateSpy:
    """Stands in for ``zlib.decompressobj`` and records what each call asked for and got."""

    calls = []
    real = zlib.decompressobj

    def __init__(self, *args):
        self._inner = _InflateSpy.real(*args)

    def decompress(self, data, max_length=0):
        out = self._inner.decompress(data, max_length)
        _InflateSpy.calls.append((max_length, len(out)))
        return out

    @property
    def eof(self):
        return self._inner.eof


@pytest.fixture
def inflate_spy(monkeypatch):
    _InflateSpy.calls = []
    monkeypatch.setattr(zlib, "decompressobj", _InflateSpy)
    return _InflateSpy.calls


def test_decompression_bomb_stops_at_the_per_frame_cap(inflate_spy):
    bomb = gzip.compress(b"\x00" * (64 * 1024 * 1024))
    assert len(bomb) < 100_000
    started = time.perf_counter()
    frames = decode_grpc_frames(frame(bomb, 1))
    assert time.perf_counter() - started < 2.0
    assert frames[0]["inflated"] is False
    assert f"exceeds the {P.MAX_INFLATED_BYTES}-byte cap" in frames[0]["error"]
    assert base64.b64decode(frames[0]["payload_b64"]) == bomb          # left compressed
    assert inflate_spy and all(1 <= asked <= P.MAX_INFLATED_BYTES + 1 for asked, _ in inflate_spy)
    assert sum(got for _, got in inflate_spy) == P.MAX_INFLATED_BYTES + 1


def test_output_just_under_and_just_over_the_cap(monkeypatch, inflate_spy):
    monkeypatch.setattr(P, "MAX_INFLATED_BYTES", 5_000)
    exact = decode_grpc_frames(frame(zlib.compress(b"a" * 5_000), 1))
    assert exact[0]["inflated"] is True
    assert len(base64.b64decode(exact[0]["payload_b64"])) == 5_000
    over = decode_grpc_frames(frame(zlib.compress(b"a" * 5_001), 1))
    assert over[0]["inflated"] is False and "exceeds the 5000-byte cap" in over[0]["error"]
    assert all(0 < asked <= 5_001 and got <= asked for asked, got in inflate_spy)


def test_many_small_bombs_cannot_exceed_the_per_body_cap(inflate_spy):
    bomb = zlib.compress(b"\x00" * (16 * 1024 * 1024))
    started = time.perf_counter()
    frames = decode_grpc_frames(frame(bomb, 1) * 40)
    assert time.perf_counter() - started < 2.0
    assert len(frames) == 40 and not any(f["inflated"] for f in frames)
    assert "used up" in frames[-1]["error"] and "compression" not in frames[-1]
    assert sum(got for _, got in inflate_spy) <= P.MAX_TOTAL_INFLATED_BYTES + 1
    assert all(asked >= 1 for asked, _ in inflate_spy)       # 0 would mean "no limit" to zlib


def test_per_body_budget_counts_kept_and_discarded_output(monkeypatch, inflate_spy):
    monkeypatch.setattr(P, "MAX_INFLATED_BYTES", 1_000)
    monkeypatch.setattr(P, "MAX_TOTAL_INFLATED_BYTES", 2_500)
    one = frame(zlib.compress(b"z" * 900), 1)
    frames = decode_grpc_frames(one * 5)
    assert [f["inflated"] for f in frames] == [True, True, False, False, False]
    assert "what was left of the per-body inflation budget" in frames[2]["error"]
    assert "used up" in frames[3]["error"] and "used up" in frames[4]["error"]
    assert sum(got for _, got in inflate_spy) <= 2_501
    assert all(base64.b64decode(f["payload_b64"]) for f in frames)


def test_corrupt_streams_are_charged_so_they_cannot_be_repeated_for_free(monkeypatch, inflate_spy):
    monkeypatch.setattr(P, "MAX_TOTAL_INFLATED_BYTES", 300_000)
    errors = [f["error"] for f in decode_grpc_frames(frame(BAD_DEFLATE, 1) * 30)]
    assert "does not inflate" in errors[0] and "used up" in errors[-1]
    assert 0 < sum("does not inflate" in e for e in errors) < 30
    del inflate_spy[:]
    cut_short = zlib.compress(bytes(range(256)) * 400)[:-9]
    errors = [f["error"] for f in decode_grpc_frames(frame(cut_short, 1) * 30)]
    assert "truncated" in errors[0] and "used up" in errors[-1]
    assert sum(got for _, got in inflate_spy) <= 300_001


def test_incomplete_frames_are_reported_and_stop_parsing():
    assert decode_grpc_frames(b"\x00\x00\x00") == [
        {"index": 0, "offset": 0, "error": "truncated frame prefix: 3 of 5 bytes"}]
    frames = decode_grpc_frames(frame(b"\x08\x01") + b"\x00\x00\x00\x00\x09abc")
    assert "payload_b64" in frames[0]
    assert frames[1]["error"] == "declared length 9 exceeds the 3 bytes remaining"
    assert frames[1]["length"] == 9 and "payload_b64" not in frames[1]
    huge = decode_grpc_frames(b"\x00\xff\xff\xff\xff")
    assert "declared length 4294967295 exceeds the 0 bytes remaining" in huge[0]["error"]
    odd = decode_grpc_frames(frame(b"x", 0x42))
    assert "reserved flag bits" in odd[0]["note"]


def test_frame_count_is_capped(monkeypatch):
    monkeypatch.setattr(P, "MAX_GRPC_FRAMES", 4)
    frames = decode_grpc_frames(frame(b"") * 10)
    assert len(frames) == 5
    assert "frame limit of 4 reached; 30 bytes were not read" in frames[-1]["error"]


def test_grpc_web_text_bodies():
    body = frame(ld(1, b"abc")) + frame(b"grpc-status: 0\r\n", 0x80)
    as_text = base64.b64encode(body).decode()
    for value in (as_text, as_text.encode(), as_text[:8] + "\r\n" + as_text[8:]):
        frames = decode_grpc_frames(value)
        assert [f["encoding"] for f in frames] == ["base64", "base64"]
        assert base64.b64decode(frames[0]["payload_b64"]) == ld(1, b"abc")
        assert frames[1]["trailers"] == {"grpc-status": "0"}
    chunked = base64.b64encode(body[:7]).decode() + base64.b64encode(body[7:]).decode()
    assert "=" in chunked[:-2]                          # padding inside the stream
    assert decode_grpc_frames(chunked) == decode_grpc_frames(as_text)


@pytest.mark.parametrize("value, fragment", [
    ("!!!", "not valid base64"),
    ("AAAAA", "not valid base64"),
    ("AA=A", "not valid base64"),
    ("caf\u00e9", "not valid base64"),
    (None, "expected bytes"),
    (5, "expected bytes"),
    ([b"\x00"], "expected bytes"),
])
def test_unusable_grpc_bodies_are_decode_errors(value, fragment):
    with pytest.raises(ProtoDecodeError) as info:
        decode_grpc_frames(value)
    assert fragment in str(info.value)


def test_grpc_body_size_cap(monkeypatch):
    monkeypatch.setattr(P, "MAX_WIRE_BYTES", 32)
    for oversized in (b"\x00" * 33, "A" * 36):
        with pytest.raises(ProtoDecodeError) as info:
            decode_grpc_frames(oversized)
        assert "exceeds 32 bytes" in str(info.value)


# --------------------------------------------------------------------------- hostile input, speed

def _elapsed(action):
    started = time.perf_counter()
    try:
        action()
    except (ImportError_, ValueError) as exc:
        assert len(str(exc)) < 500
    return time.perf_counter() - started


def _fastest_of_two(action):
    """A slow first run is measured again, so machine noise does not fail the guard."""
    took = _elapsed(action)
    if took >= 2.0:
        took = min(took, _elapsed(action))
    return took


def _megabyte_of_services():
    fields = "".join(f"string f{i} = {i + 1};" for i in range(3000))
    methods = "".join(f"rpc Method{i:05d}WithALongName(BigRequestMessage) returns "
                      "(BigRequestMessage);" for i in range(14_000))
    return (f'syntax = "proto3"; message BigRequestMessage {{ {fields} }} '
            f"service S {{ {methods} }}")


HOSTILE_TEXT = [
    ";" * 1_000_000,
    "a " * 500_000,
    "message A { " * 90_000,
    "option a = " + "{a:" * 350_000,
    "option a = {a:" + "[" * 1_000_000,
    'option a = "' + "\\" * 1_000_000,
    'option a = "' + "x" * 1_000_000,
    "A" * 1_000_000,
    "message A { int32 a = " + "9" * 1_000_000,
    "/" * 1_000_000,
    "/*" * 500_000,
    "/* " + "*" * 1_000_000,
    "message A { " + ".a" * 500_000,
    "\x00" * 1_000_000,
    "\n" * 1_000_000 + "@",
    'syntax = "proto3";\n' + "".join(
        f'option o{i} = "{("ey" + "J") * 2700}";\n' for i in range(125)),
    'syntax = "proto3";\n' + "".join(
        f'option o{i} = "{("ey" + "J" + "a" * 1990 + "." + "b" * 1990 + " ") * 2}";\n'
        for i in range(125)),
    'syntax = "proto3";\n' + "".join(
        f'option o{i} = "{("-----BEGIN " + "A" * 30) * 190}";\n' for i in range(125)),
    "".join(f'import "dep/{i}/x.proto";\n' for i in range(45_000)),
    'syntax = "proto3"; service S { ' + "".join(
        'rpc R%d(M) returns (M) { option (google.api.http) = { get: "/%s" }; } '
        % (i, "{a=" * 600) for i in range(500)) + "} message M { string a = 1; }",
    _megabyte_of_services(),
]

HOSTILE_BYTES = [
    b"\x08\x01" * 500_000,
    b"\xff" * 1_000_000,
    b"\x00" * 1_000_000,
    b"\x0a\x00" * 500_000,
    b"\x0a\x01\x0a" * 333_334,
    b"A" * 1_000_000,
    b"AAAAAA==" * 125_000,
    b"\x00\x00\x00\x00\x00" * 200_000,
    b"\x01\x00\x00\x00\x02\x78\x9c" * 143_000,
    b"\x80\x00\x00\x00\x02a:" * 143_000,
]


def _deeply_nested_megabyte():
    data = b"a" * 1_000_000
    for _ in range(150):
        data = ld(1, data)
    return data


@pytest.mark.parametrize("index", range(len(HOSTILE_TEXT)))
def test_one_megabyte_of_hostile_proto_text_is_handled_quickly(index):
    text = HOSTILE_TEXT[index]
    assert len(text) >= 900_000
    assert _fastest_of_two(lambda: parse_proto(text, filename="hostile.proto")) < 2.0
    assert _fastest_of_two(lambda: import_proto(text, base_url=BASE, mode="both")) < 2.0


@pytest.mark.parametrize("index", range(len(HOSTILE_BYTES) + 1))
def test_one_megabyte_of_hostile_wire_data_is_handled_quickly(index, legacy_set):
    data = HOSTILE_BYTES[index] if index < len(HOSTILE_BYTES) else _deeply_nested_megabyte()
    assert len(data) >= 900_000
    assert _fastest_of_two(lambda: decode_message(data)) < 2.0
    assert _fastest_of_two(lambda: decode_message(data, max_depth=100)) < 2.0
    assert _fastest_of_two(lambda: decode_message(data, "legacy.Old", legacy_set)) < 2.0
    assert _fastest_of_two(lambda: decode_grpc_frames(data)) < 2.0


def test_many_files_with_many_imports_merge_quickly():
    supplied = P.MAX_FILES - 1
    files = {f"vendor/pkg{i}/api.proto": "" for i in range(supplied)}
    files["main.proto"] = "".join(f'import "pkg{i}/api.proto";\n' for i in range(P.MAX_IMPORTS))
    assert _fastest_of_two(lambda: merge_protos(files)) < 2.0
    merged = merge_protos(files)
    assert len(merged.missing_imports) == P.MAX_UNRESOLVED       # the list has its own cap
    assert not any(f"pkg{i}/api.proto" in merged.missing_imports for i in range(supplied))
    files["main.proto"] = "".join(f'import "pkg{i}/api.proto";\n' for i in range(supplied + 7))
    assert merge_protos(files).missing_imports == sorted(
        f"pkg{i}/api.proto" for i in range(supplied, supplied + 7))


def test_large_valid_schema_imports_within_budget():
    parts = ['syntax = "proto3";\npackage big.v1;\n']
    for i in range(400):
        fields = "".join(f"  M{(i + j) % 400} f{j} = {j + 1};\n" for j in range(8))
        parts.append(f"message M{i} {{\n  string id = 100;\n{fields}}}\n")
    parts.append("service Big {\n" + "".join(
        f'  rpc Get{i}(M{i}) returns (M{i}) {{ option (google.api.http) = '
        f'{{ post: "/v1/m{i}/{{id}}" body: "*" }}; }}\n' for i in range(400)) + "}\n")
    text = "".join(parts)
    started = time.perf_counter()
    result = import_proto(text, base_url=BASE, mode="both")
    assert time.perf_counter() - started < 5.0
    assert result.meta["counts"]["methods"] == 400 and len(result.requests) == 800
    assert result.requests[0].url == BASE + "/v1/m0/ID"
