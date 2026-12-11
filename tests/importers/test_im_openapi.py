"""OpenAPI / Swagger importer: loading, request synthesis, scope, redaction, signals."""
import json
import time

import pytest

from raven.analyzers.base import SEVERITIES, Signal
from raven.importers import ImportError_, ImportedRequest
from raven.importers import openapi as oa
from raven.importers.openapi import Operation, analyze_spec, import_openapi, load_spec
from raven.scope import Scope

SECRET = "sk_" "live_51HxSuperSecretValue123456"
PASSWORD = "hunter2-very-secret-pass"


def spec3(paths=None, **extra):
    doc = {
        "openapi": "3.0.3",
        "info": {"title": "Shop API", "version": "1.2.0"},
        "servers": [{"url": "https://api.example.com/v1"}],
        "paths": paths if paths is not None else {"/ping": {"get": {}}},
    }
    doc.update(extra)
    return doc


def spec2(paths=None, **extra):
    doc = {
        "swagger": "2.0",
        "info": {"title": "Legacy", "version": "0.9"},
        "host": "api.example.com",
        "basePath": "/v2",
        "schemes": ["http", "https"],
        "paths": paths if paths is not None else {"/ping": {"get": {}}},
    }
    doc.update(extra)
    return doc


def everything(result, signals=()):
    """All output the importer and analyzer produced, as one JSON text."""
    return json.dumps({
        "requests": [r.to_dict(redact=False) for r in result.requests],
        "skipped": result.skipped,
        "warnings": result.warnings,
        "meta": result.meta,
        "signals": [s.to_dict() for s in signals],
    })


def kinds(signals):
    return [s.kind for s in signals]


def one(result):
    assert len(result.requests) == 1
    return result.requests[0]


# --------------------------------------------------------------------------- load_spec

def test_load_spec_parses_json_text():
    assert load_spec(json.dumps(spec3()))["openapi"] == "3.0.3"


def test_load_spec_accepts_bytes_with_bom():
    data = b"\xef\xbb\xbf" + json.dumps(spec3()).encode()
    assert load_spec(data)["info"]["title"] == "Shop API"


def test_load_spec_returns_parsed_mapping_unchanged():
    doc = spec3()
    assert load_spec(doc) is doc


def test_load_spec_parses_yaml_when_available():
    pytest.importorskip("yaml")
    doc = load_spec("openapi: 3.0.3\ninfo:\n  title: Y\n  version: '1'\npaths: {}\n")
    assert doc["info"]["title"] == "Y"


YAML_SPEC = """\
openapi: 3.0.3
info: {title: YAML Shop, version: 1.0}
servers:
  - url: https://api.example.com
x-common: &paging
  name: page
  in: query
  schema: {type: integer, default: 2}
paths:
  /orders/{id}:
    get:
      parameters:
        - {name: id, in: path, required: true, schema: {type: integer}}
        - *paging
        - {name: since, in: query, example: 2024-05-01}
      responses:
        200: {description: ok}
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                due: {type: string, example: 2024-06-30}
                2: {type: boolean}
                on: {type: string}
"""


def test_yaml_document_imports_end_to_end():
    pytest.importorskip("yaml")
    result = import_openapi(YAML_SPEC)
    get, post = result.requests
    assert get.url == "https://api.example.com/orders/1?page=2&since=2024-05-01"
    assert json.loads(post.body)["due"] == "2024-06-30"       # YAML date scalar kept as text
    assert set(json.loads(post.body)) == {"due", "2", "True"}  # non-string YAML keys are stringified
    assert result.meta["title"] == "YAML Shop" and result.meta["version"] == "1.0"
    json.dumps(result.meta)


def test_yaml_without_pyyaml_gives_clear_error(monkeypatch):
    monkeypatch.setattr(oa, "_yaml", None)
    with pytest.raises(ImportError_, match="PyYAML"):
        load_spec("openapi: 3.0.3\npaths: {}\n")


def test_json_still_loads_without_pyyaml(monkeypatch):
    monkeypatch.setattr(oa, "_yaml", None)
    assert load_spec(json.dumps(spec3()))["openapi"] == "3.0.3"


def test_yaml_falls_back_to_safe_load_without_c_loader(monkeypatch):
    class FakeYaml:
        @staticmethod
        def safe_load(text):
            return {"openapi": "3.0.0", "seen": text}

    monkeypatch.setattr(oa, "_yaml", FakeYaml)
    assert load_spec("openapi: 3.0.0")["seen"] == "openapi: 3.0.0"


@pytest.mark.parametrize("text", ["", "   \n\t ", "\ufeff"])
def test_empty_document_rejected(text):
    with pytest.raises(ImportError_, match="empty"):
        load_spec(text)


@pytest.mark.parametrize("text", ["[1, 2, 3]", '"just a string"', "42", "null"])
def test_non_mapping_root_rejected(text):
    with pytest.raises(ImportError_, match="mapping"):
        load_spec(text)


@pytest.mark.parametrize("value", [42, None, 3.5, ["openapi"], object()])
def test_unsupported_input_type_rejected(value):
    with pytest.raises(ImportError_):
        load_spec(value)


def test_invalid_utf8_bytes_rejected():
    with pytest.raises(ImportError_, match="UTF-8"):
        load_spec(b'{"openapi": "\xff\xfe"}')


def test_oversized_text_rejected(monkeypatch):
    monkeypatch.setattr(oa, "MAX_SPEC_CHARS", 100)
    with pytest.raises(ImportError_, match="exceeds"):
        load_spec(json.dumps(spec3()) + " " * 200)
    with pytest.raises(ImportError_, match="exceeds"):
        load_spec(b" " * 200)


def test_deeply_nested_json_rejected_cleanly():
    with pytest.raises(ImportError_):
        load_spec("[" * 200_000)
    with pytest.raises(ImportError_):
        load_spec('{"a":' * 200_000)


def test_cyclic_mapping_rejected():
    doc = spec3()
    doc["loop"] = doc
    with pytest.raises(ImportError_, match="recursive"):
        load_spec(doc)


def test_nesting_and_node_caps(monkeypatch):
    deep = spec3()
    node = deep
    for _ in range(oa.MAX_DOC_DEPTH + 5):
        node["x"] = {}
        node = node["x"]
    with pytest.raises(ImportError_, match="nested deeper"):
        load_spec(deep)
    monkeypatch.setattr(oa, "MAX_DOC_NODES", 50)
    with pytest.raises(ImportError_, match="expands to more"):
        load_spec(spec3(extra=list(range(100))))


def test_yaml_alias_bomb_rejected_without_expansion():
    pytest.importorskip("yaml")
    lines = ["openapi: 3.0.3", "a0: &a0 [x, x, x, x, x, x, x, x, x, x]"]
    for i in range(1, 12):
        refs = ", ".join([f"*a{i - 1}"] * 10)
        lines.append(f"a{i}: &a{i} [{refs}]")
    started = time.perf_counter()
    with pytest.raises(ImportError_, match="expands to more"):
        load_spec("\n".join(lines))
    assert time.perf_counter() - started < 1.0


def test_yaml_unsafe_tags_and_garbage_rejected():
    pytest.importorskip("yaml")
    with pytest.raises(ImportError_, match="YAML"):
        load_spec("openapi: !!python/object/apply:os.system ['id']\n")
    with pytest.raises(ImportError_):
        load_spec("a: b: c: [unclosed\n\t- x")


def test_deeply_nested_yaml_is_refused_before_composition():
    pytest.importorskip("yaml")
    for text in ("a: " + "[" * 100_000, "a: " + "{b: " * 100_000, "- " * 100_000,
                 "? " * 100_000, "a:\n" + "".join(" " * i + "a:\n" for i in range(1, 600))):
        started = time.perf_counter()
        with pytest.raises(ImportError_):
            load_spec(text)
        assert time.perf_counter() - started < 1.0


def test_yaml_at_moderate_depth_loads():
    pytest.importorskip("yaml")
    text = "openapi: 3.0.3\ndeep: " + "[" * 150 + "1" + "]" * 150 + "\n"
    node = load_spec(text)["deep"]
    for _ in range(150):
        node = node[0]
    assert node == 1


def test_broken_json_is_not_retried_as_yaml(monkeypatch):
    called = []

    class Spy:
        @staticmethod
        def safe_load(text):
            called.append(text)
            return {}

    monkeypatch.setattr(oa, "_yaml", Spy)
    with pytest.raises(ImportError_, match="not valid JSON"):
        load_spec('  {"openapi": "3.0.3", }')
    assert called == []


def test_yaml_error_message_does_not_quote_document():
    pytest.importorskip("yaml")
    with pytest.raises(ImportError_) as caught:
        load_spec(f"token: {SECRET}\n  bad: [indent\n")
    assert SECRET not in str(caught.value)


# --------------------------------------------------------------------------- versions

@pytest.mark.parametrize("doc", [
    {"info": {}, "paths": {}},
    {"swagger": "1.2", "paths": {}},
    {"openapi": "4.0.0", "paths": {}},
    {"openapi": True, "paths": {}},
    {"openapi": {"x": 1}},
])
def test_unsupported_version_rejected(doc):
    with pytest.raises(ImportError_, match="OpenAPI 3.x or Swagger 2.0"):
        import_openapi(doc)


def test_numeric_version_fields_accepted():
    assert import_openapi({"openapi": 3.1, "paths": {}}).meta["spec_version"] == "3.1"
    assert import_openapi({"swagger": 2.0, "paths": {}}).meta["format"] == "swagger"


def test_document_without_paths_is_empty_not_an_error():
    result = import_openapi({"openapi": "3.1.0", "info": {"title": "Hooks"}})
    assert result.requests == [] and result.meta["operations"] == []
    assert any("no paths" in w for w in result.warnings)


# --------------------------------------------------------------------------- OpenAPI 3 requests

def test_basic_operation_becomes_request():
    result = import_openapi(json.dumps(spec3({"/users": {"get": {
        "operationId": "listUsers", "tags": ["users", "public"], "summary": "List users"}}})))
    request = one(result)
    assert isinstance(request, ImportedRequest)
    assert (request.method, request.url) == ("GET", "https://api.example.com/v1/users")
    assert request.source == "openapi" and request.name == "listUsers"
    assert request.tags == ("users", "public") and request.body is None
    assert result.source == "openapi" and result.summary()["imported"] == 1


def test_request_name_falls_back_to_method_and_path():
    assert one(import_openapi(spec3({"/a": {"post": {}}}))).name == "POST /a"


def test_methods_are_emitted_in_fixed_order():
    item = {m: {} for m in ("trace", "delete", "options", "get", "head", "patch", "put", "post")}
    result = import_openapi(spec3({"/x": item}))
    assert [r.method for r in result.requests] == [
        "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"]


def test_server_variables_use_defaults_then_enum():
    doc = spec3(servers=[{
        "url": "https://{tenant}.example.com:{port}/{base}/",
        "variables": {"tenant": {"default": "acme"}, "port": {"enum": ["8443", "443"]},
                      "base": {"default": "api"}}}])
    result = import_openapi(doc)
    assert one(result).url == "https://acme.example.com:8443/api/ping"
    assert result.meta["servers"] == ["https://acme.example.com:8443/api"]


def test_server_variable_without_default_is_not_usable():
    result = import_openapi(spec3(servers=[{"url": "https://{tenant}.example.com"}]))
    assert result.requests == []
    assert result.skipped[0]["reason"].startswith("no absolute server URL")
    assert any("variable without a default" in w for w in result.warnings)
    assert result.meta["operations"][0]["imported"] is False


def test_base_url_override_replaces_document_servers():
    result = import_openapi(spec3(), base_url="https://staging.example.com/api/")
    assert one(result).url == "https://staging.example.com/api/ping"
    assert result.meta["base_url"] == "https://staging.example.com/api"
    assert result.meta["servers"] == ["https://api.example.com/v1"]


@pytest.mark.parametrize("base_url", [
    "", "ftp://example.com", "example.com/api", "https://user:pw@example.com",
    "https://example.com/?x=1", "https://example.com/#frag", "https://exa mple.com",
    "https://example.com:notaport", 42, "javascript:alert(1)",
])
def test_invalid_base_url_raises_value_error(base_url):
    with pytest.raises(ValueError):
        import_openapi(spec3(), base_url=base_url)


def test_relative_server_needs_base_url():
    doc = spec3({"/pets": {"get": {}}}, servers=[{"url": "/api/v3"}])
    result = import_openapi(doc)
    assert result.requests == [] and result.meta["counts"]["operations"] == 1
    assert result.meta["operations"][0]["url"] == "/pets"
    assert any("pass base_url" in w for w in result.warnings)
    fixed = import_openapi(doc, base_url="https://petstore.example.com/api/v3")
    assert one(fixed).url == "https://petstore.example.com/api/v3/pets"
    assert any("relative" in w for w in fixed.warnings)


def test_operation_and_path_servers_override_root():
    doc = spec3({
        "/a": {"servers": [{"url": "https://files.example.com"}], "get": {},
               "post": {"servers": [{"url": "https://upload.example.com/x"}]}},
        "/b": {"get": {}},
    })
    urls = [r.url for r in import_openapi(doc).requests]
    assert urls == ["https://files.example.com/a", "https://upload.example.com/x/a",
                    "https://api.example.com/v1/b"]


def test_path_parameters_get_typed_placeholders():
    params = [
        {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}},
        {"name": "uid", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}},
        {"name": "day", "in": "path", "required": True, "schema": {"type": "string", "format": "date"}},
        {"name": "slug", "in": "path", "required": True, "schema": {"type": "string"}},
        {"name": "flag", "in": "path", "required": True, "schema": {"type": "boolean"}},
        {"name": "kind", "in": "path", "required": True, "schema": {"enum": ["a b/c", "d"]}},
    ]
    result = import_openapi(spec3({"/o/{id}/{uid}/{day}/{slug}/{flag}/{kind}": {
        "get": {"parameters": params}}}))
    assert one(result).url == ("https://api.example.com/v1/o/1/"
                               "00000000-0000-0000-0000-000000000000/2024-01-01/string/true/a%20b%2Fc")


def test_undeclared_path_parameter_gets_placeholder_and_warning():
    result = import_openapi(spec3({"/items/{itemId}": {"get": {}}}))
    assert one(result).url.endswith("/items/string")
    assert any("itemId" in w and "not declared" in w for w in result.warnings)


def test_operation_parameters_override_path_item_parameters():
    doc = spec3({"/r/{id}": {
        "parameters": [
            {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}},
            {"name": "page", "in": "query", "schema": {"type": "integer", "default": 7}},
        ],
        "get": {"parameters": [
            {"name": "id", "in": "path", "required": True, "schema": {"type": "string", "example": "abc"}},
        ]},
    }})
    assert one(import_openapi(doc)).url == "https://api.example.com/v1/r/abc?page=7"


def test_query_parameters_use_examples_defaults_enums_and_types():
    params = [
        {"name": "q", "in": "query", "example": "red shoes"},
        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 25}},
        {"name": "sort", "in": "query", "schema": {"type": "string", "enum": ["asc", "desc"]}},
        {"name": "ids", "in": "query", "schema": {"type": "array", "items": {"type": "integer"}}},
        {"name": "deep", "in": "query", "schema": {"type": "boolean"}},
        {"name": "named", "in": "query", "examples": {"first": {"value": "x&y=z"}}},
        {"name": "viaContent", "in": "query",
         "content": {"application/json": {"schema": {"type": "number"}}}},
    ]
    url = one(import_openapi(spec3({"/s": {"get": {"parameters": params}}}))).url
    assert url == ("https://api.example.com/v1/s?q=red+shoes&limit=25&sort=asc&ids=1"
                   "&deep=true&named=x%26y%3Dz&viaContent=1.5")


def test_only_required_headers_are_templated():
    params = [
        {"name": "X-Tenant", "in": "header", "required": True, "schema": {"type": "string", "example": "acme"}},
        {"name": "X-Optional", "in": "header", "schema": {"type": "string"}},
        {"name": "Authorization", "in": "header", "required": True, "schema": {"type": "string"}},
        {"name": "Content-Type", "in": "header", "required": True},
        {"name": "sid", "in": "cookie", "required": True, "schema": {"type": "string"}},
    ]
    result = import_openapi(spec3({"/h": {"get": {"parameters": params}}}))
    assert one(result).headers == {"X-Tenant": "acme"}
    names = {p["name"]: p["in"] for p in result.meta["operations"][0]["parameters"]}
    assert names["sid"] == "cookie" and names["X-Optional"] == "header"


def test_header_injection_is_neutralised():
    params = [
        {"name": "X-Evil\r\nInjected", "in": "header", "required": True, "example": "v"},
        {"name": "X-Trace", "in": "header", "required": True, "example": "a\r\nSet-Cookie: x=1"},
    ]
    headers = one(import_openapi(spec3({"/h": {"get": {"parameters": params}}}))).headers
    assert list(headers) == ["X-Trace"]
    assert "\r" not in headers["X-Trace"] and "\n" not in headers["X-Trace"]


USER_SCHEMAS = {
    "User": {"type": "object", "properties": {
        "id": {"type": "integer", "readOnly": True},
        "name": {"type": "string", "example": "alice"},
        "email": {"type": "string", "format": "email"},
        "age": {"type": "integer", "minimum": 18},
        "roles": {"type": "array", "items": {"type": "string", "enum": ["user", "admin"]}},
        "address": {"$ref": "#/components/schemas/Address"},
        "active": {"type": "boolean"},
        "score": {"type": "number"},
        "meta": {},
        "labels": {"type": "object", "additionalProperties": {"type": "string"}},
    }},
    "Address": {"type": "object", "properties": {
        "city": {"type": "string", "default": "Haifa"},
        "geo": {"type": "array", "items": {"type": "number"}},
    }},
}


def test_json_body_synthesised_from_schema_with_local_refs():
    doc = spec3({"/users": {"post": {"requestBody": {"required": True, "content": {
        "application/json": {"schema": {"$ref": "#/components/schemas/User"}}}}}}},
        components={"schemas": USER_SCHEMAS})
    result = import_openapi(doc)
    request = one(result)
    assert request.headers == {"Content-Type": "application/json"}
    assert json.loads(request.body) == {
        "name": "alice", "email": "user@example.com", "age": 18, "roles": ["user"],
        "address": {"city": "Haifa", "geo": [1.5]}, "active": True, "score": 1.5,
        "meta": {}, "labels": {"key": "string"},
    }
    body = result.meta["operations"][0]["request_body"]
    assert body == {"content_type": "application/json", "required": True,
                    "has_file": False, "media_types": ["application/json"]}
    assert result.warnings == []


def test_all_of_merges_and_one_of_takes_first_option():
    schemas = {
        "Base": {"type": "object", "properties": {"id": {"type": "integer"}}},
        "Cat": {"allOf": [{"$ref": "#/components/schemas/Base"},
                          {"type": "object", "properties": {"lives": {"type": "integer", "example": 9}}}],
                "properties": {"name": {"type": "string"}}},
        "Pet": {"oneOf": [{"type": "null"}, {"$ref": "#/components/schemas/Cat"},
                          {"type": "object", "properties": {"bark": {"type": "boolean"}}}]},
        "Wrapper": {"type": "object", "properties": {
            "pet": {"$ref": "#/components/schemas/Pet"},
            "choice": {"anyOf": [{"type": "string", "enum": ["x"]}, {"type": "integer"}]},
            "nullableName": {"allOf": [{"type": "string"}]},
        }},
    }
    doc = spec3({"/w": {"put": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/Wrapper"}}}}}}}, components={"schemas": schemas})
    assert json.loads(one(import_openapi(doc)).body) == {
        "pet": {"name": "string", "id": 1, "lives": 9}, "choice": "x", "nullableName": "string"}


def test_media_type_example_wins_over_schema():
    content = {"application/json": {
        "schema": {"type": "object", "properties": {"a": {"type": "string"}}},
        "examples": {"first": {"$ref": "#/components/examples/Sample"}},
    }}
    doc = spec3({"/e": {"post": {"requestBody": {"content": content}}}},
                components={"examples": {"Sample": {"value": {"a": "from-example", "n": [1, 2]}}}})
    assert json.loads(one(import_openapi(doc)).body) == {"a": "from-example", "n": [1, 2]}


def test_json_media_type_preferred_over_others():
    content = {
        "application/xml": {"schema": {"type": "object"}},
        "application/vnd.api+json": {"schema": {"type": "object", "properties": {"v": {"type": "integer"}}}},
    }
    request = one(import_openapi(spec3({"/m": {"post": {"requestBody": {"content": content}}}})))
    assert request.headers["Content-Type"] == "application/vnd.api+json"
    assert json.loads(request.body) == {"v": 1}


def test_xml_body_is_not_synthesised():
    content = {"application/xml": {"schema": {"type": "object", "properties": {"a": {"type": "string"}}}}}
    request = one(import_openapi(spec3({"/x": {"post": {"requestBody": {"content": content}}}})))
    assert request.body is None and request.headers["Content-Type"] == "application/xml"


def test_openapi_31_type_arrays_examples_and_const():
    schema = {"type": ["object", "null"], "properties": {
        "name": {"type": ["null", "string"]},
        "kind": {"const": "widget"},
        "size": {"type": "integer", "examples": [42, 43]},
    }}
    doc = spec3({"/t": {"post": {"requestBody": {"content": {"application/json": {"schema": schema}}}}}},
                openapi="3.1.0")
    result = import_openapi(doc)
    assert json.loads(one(result).body) == {"name": "string", "kind": "widget", "size": 42}
    assert result.meta["spec_version"] == "3.1.0"


def test_form_urlencoded_body():
    schema = {"type": "object", "properties": {
        "username": {"type": "string", "example": "alice smith"},
        "remember": {"type": "boolean"},
        "tags": {"type": "array", "items": {"type": "string"}},
    }}
    request = one(import_openapi(spec3({"/login": {"post": {"requestBody": {"content": {
        "application/x-www-form-urlencoded": {"schema": schema}}}}}})))
    assert request.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert request.body == "username=alice+smith&remember=true&tags=string"


def test_multipart_body_marks_file_parts():
    schema = {"type": "object", "properties": {
        "avatar": {"type": "string", "format": "binary"},
        "caption": {"type": "string", "example": "hello"},
    }}
    result = import_openapi(spec3({"/upload": {"post": {"requestBody": {"content": {
        "multipart/form-data": {"schema": schema}}}}}}))
    request = one(result)
    assert request.headers["Content-Type"] == f"multipart/form-data; boundary={oa._BOUNDARY}"
    assert 'name="avatar"; filename="upload.bin"' in request.body
    assert 'name="caption"\r\n\r\nhello\r\n' in request.body
    assert request.body.endswith(f"--{oa._BOUNDARY}--\r\n")
    record = result.meta["operations"][0]["request_body"]
    assert record["has_file"] is True and record["content_type"] == "multipart/form-data"


def test_recursive_schema_terminates():
    schemas = {"Node": {"type": "object", "properties": {
        "value": {"type": "integer"},
        "children": {"type": "array", "items": {"$ref": "#/components/schemas/Node"}},
        "parent": {"$ref": "#/components/schemas/Node"},
    }}}
    doc = spec3({"/tree": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/Node"}}}}}}}, components={"schemas": schemas})
    assert json.loads(one(import_openapi(doc)).body) == {"value": 1, "children": [{}], "parent": {}}


def test_circular_and_dangling_refs_warn_and_degrade():
    schemas = {"A": {"$ref": "#/components/schemas/B"}, "B": {"$ref": "#/components/schemas/A"}}
    props = {"loop": {"$ref": "#/components/schemas/A"}, "gone": {"$ref": "#/components/schemas/Nope"},
             "odd": {"$ref": "#not-a-pointer"}, "idx": {"$ref": "#/components/list/1"},
             "bad_idx": {"$ref": "#/components/list/99"}}
    doc = spec3({"/c": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"type": "object", "properties": props}}}}}}},
        components={"schemas": schemas, "list": [{"type": "string"}, {"type": "integer"}]})
    result = import_openapi(doc)
    assert json.loads(one(result).body) == {"loop": {}, "gone": {}, "odd": {}, "idx": 1, "bad_idx": {}}
    text = " | ".join(result.warnings)
    assert "circular $ref" in text and "unresolved local $ref" in text and "invalid local $ref" in text


def test_json_pointer_escapes_are_decoded():
    schemas = {"a/b~c d": {"type": "string", "example": "escaped"}}
    doc = spec3({"/p": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/a~1b~0c%20d"}}}}}}}, components={"schemas": schemas})
    assert json.loads(one(import_openapi(doc)).body) == "escaped"


def test_external_refs_are_never_resolved_only_warned():
    doc = spec3({
        "/remote": {"$ref": "https://user:pw@evil.example/paths.yaml?token=abc#/x"},
        "/file": {"post": {"requestBody": {"content": {"application/json": {
            "schema": {"$ref": "../../../etc/passwd#/root"}}}}}},
        "/param": {"get": {"parameters": [{"$ref": "file:///C:/secrets/params.json#/p"}]}},
    })
    result = import_openapi(doc)
    assert [r.url for r in result.requests] == [
        "https://api.example.com/v1/file", "https://api.example.com/v1/param"]
    assert result.requests[0].body == "{}"
    assert result.skipped == [{"item": "/remote", "reason": "path item is an external $ref, which is not resolved"}]
    warnings = " | ".join(result.warnings)
    assert warnings.count("external $ref not resolved") == 3
    assert "https://evil.example/paths.yaml#/x" in warnings
    assert "pw@" not in warnings and "token=abc" not in warnings


def test_unused_external_refs_are_still_reported():
    doc = spec3(components={"schemas": {"Unused": {"$ref": "common.yaml#/Thing"}}})
    assert import_openapi(doc).warnings == ["external $ref not resolved: common.yaml#/Thing"]


def test_deep_schema_is_cut_at_depth_cap():
    schema = {"type": "string"}
    for _ in range(60):
        schema = {"type": "object", "properties": {"n": schema}}
    request = one(import_openapi(spec3({"/d": {"post": {"requestBody": {"content": {
        "application/json": {"schema": schema}}}}}})))
    depth, node = 0, json.loads(request.body)
    while isinstance(node, dict) and "n" in node:
        depth, node = depth + 1, node["n"]
    assert depth <= oa.MAX_SCHEMA_DEPTH + 1 and node == {}


def test_wide_schema_fan_out_is_bounded_by_budget():
    level = {"type": "object", "properties": {f"p{i}": {"$ref": "#/components/schemas/L1"} for i in range(60)}}
    schemas = {"L0": level}
    for i in range(1, 8):
        schemas[f"L{i}"] = {"type": "object", "properties": {
            f"p{j}": {"$ref": f"#/components/schemas/L{i + 1}"} for j in range(60)}}
    schemas["L8"] = {"type": "string"}
    paths = {f"/f{i}": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/L0"}}}}}} for i in range(20)}
    started = time.perf_counter()
    result = import_openapi(spec3(paths, components={"schemas": schemas}))
    assert time.perf_counter() - started < 2.0
    assert len(result.requests) == 20
    assert all(len(r.body) < oa.MAX_BODY_CHARS for r in result.requests)


def test_total_example_budget_degrades_to_shallow_bodies(monkeypatch):
    monkeypatch.setattr(oa, "MAX_TOTAL_EXAMPLE_NODES", 5)
    schema = {"type": "object", "properties": {f"k{i}": {"type": "string"} for i in range(10)}}
    paths = {f"/b{i}": {"post": {"requestBody": {"content": {"application/json": {"schema": schema}}}}}
             for i in range(3)}
    result = import_openapi(spec3(paths))
    assert len(json.loads(result.requests[0].body)) < 10
    assert json.loads(result.requests[2].body) == {}
    assert any("budget exhausted" in w for w in result.warnings)


def test_total_body_size_cap_omits_later_bodies(monkeypatch):
    monkeypatch.setattr(oa, "MAX_TOTAL_BODY_CHARS", 300)
    content = {"application/json": {"example": {"blob": "x" * 200}}}
    paths = {f"/c{i}": {"post": {"requestBody": {"content": content}}} for i in range(3)}
    result = import_openapi(spec3(paths))
    assert [r.body is None for r in result.requests] == [False, True, True]
    assert any("size cap" in w for w in result.warnings)


def test_repeated_bad_refs_warn_once():
    schema = {"type": "object", "properties": {f"p{i}": {"$ref": "#/components/schemas/Missing"}
                                               for i in range(50)}}
    paths = {f"/m{i}": {"post": {"requestBody": {"content": {"application/json": {"schema": schema}}}}}
             for i in range(20)}
    result = import_openapi(spec3(paths))
    assert result.warnings == ["unresolved local $ref: #/components/schemas/Missing"]


# --------------------------------------------------------------------------- inventory and security

def test_security_requirements_per_operation():
    doc = spec3({
        "/me": {"get": {}},
        "/login": {"post": {"security": []}},
        "/feed": {"get": {"security": [{}, {"oauth": ["read"]}]}},
        "/pay": {"post": {"security": [{"oauth": ["write"], "apiKey": []}, {"mtls": []}]}},
    }, security=[{"bearer": []}])
    ops = {op["path"]: op for op in import_openapi(doc).meta["operations"]}
    assert ops["/me"]["security"] == [["bearer"]] and ops["/me"]["security_source"] == "global"
    assert ops["/me"]["authenticated"] is True
    assert ops["/login"]["security"] == [] and ops["/login"]["security_source"] == "operation"
    assert ops["/login"]["authenticated"] is False and ops["/login"]["auth_optional"] is False
    assert ops["/feed"]["authenticated"] is False and ops["/feed"]["auth_optional"] is True
    assert ops["/pay"]["security"] == [["apiKey", "oauth"], ["mtls"]]


def test_meta_carries_title_version_servers_schemes_and_counts():
    doc = spec3(
        {"/a": {"get": {"deprecated": True, "operationId": "getA", "tags": ["t"]}}},
        servers=[{"url": "https://api.example.com/v1"}, {"url": "http://old.example.com"}],
        security=[{"oauth": ["read"]}],
        components={"securitySchemes": {
            "oauth": {"type": "oauth2", "flows": {"authorizationCode": {
                "authorizationUrl": "https://id.example.com/auth?client=1",
                "tokenUrl": "https://id.example.com/token",
                "scopes": {"read": "r", "write": "w"}}}},
            "key": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
        }})
    meta = import_openapi(doc).meta
    assert (meta["format"], meta["title"], meta["version"]) == ("openapi", "Shop API", "1.2.0")
    assert meta["servers"] == ["https://api.example.com/v1", "http://old.example.com"]
    assert meta["security_schemes"]["key"] == {"type": "apiKey", "in": "header", "name": "X-API-Key"}
    assert meta["security_schemes"]["oauth"] == {
        "type": "oauth2", "flows": ["authorizationCode"], "scopes": ["read", "write"]}
    assert meta["global_security"] == [["oauth"]]
    assert meta["counts"] == {"operations": 1, "imported": 1, "out_of_scope": 0}
    op = meta["operations"][0]
    assert op["deprecated"] is True and op["operation_id"] == "getA" and op["tags"] == ["t"]


def test_operation_to_dict_is_json_serialisable():
    op = Operation(method="GET", path="/a", url="https://a.example/a", tags=("x",),
                   parameters=({"name": "id", "in": "path"},), security=(("bearer",),))
    data = op.to_dict()
    assert data["tags"] == ["x"] and data["security"] == [["bearer"]]
    assert json.loads(json.dumps(data)) == data
    result = import_openapi(spec3(components={"schemas": USER_SCHEMAS}))
    assert json.loads(json.dumps(result.meta)) == result.meta


# --------------------------------------------------------------------------- scope

def test_out_of_scope_operations_are_skipped_with_reason():
    scope = Scope(include=["api.example.com"], exclude=[], ports=[443])
    doc = spec3({
        "/in": {"get": {}},
        "/out": {"get": {"servers": [{"url": "https://other.example.net"}]}},
        "/plain": {"get": {"servers": [{"url": "http://api.example.com"}]}},
    })
    result = import_openapi(doc, scope=scope)
    assert [r.url for r in result.requests] == ["https://api.example.com/v1/in"]
    assert result.skipped == [
        {"item": "GET https://other.example.net/out", "reason": "out of scope"},
        {"item": "GET http://api.example.com/plain", "reason": "out of scope"},
    ]
    assert [op["path"] for op in result.meta["operations"]] == ["/in"]
    assert result.meta["counts"] == {"operations": 1, "imported": 1, "out_of_scope": 2}
    assert result.meta["servers_in_scope"] == ["https://api.example.com/v1"]
    assert all("/out" not in s.location and "/plain" not in s.location for s in analyze_spec(result))


def test_scope_applies_to_base_url_override():
    scope = Scope(include=["*.example.com"], exclude=["admin.example.com"], ports=[443])
    allowed = import_openapi(spec3(), base_url="https://stage.example.com", scope=scope)
    denied = import_openapi(spec3(), base_url="https://admin.example.com", scope=scope)
    assert len(allowed.requests) == 1
    assert denied.requests == [] and denied.skipped[0]["reason"] == "out of scope"


def test_broken_scope_object_fails_closed():
    class Broken:
        def allows_url(self, url):
            raise RuntimeError("boom")

    result = import_openapi(spec3(), scope=Broken())
    assert result.requests == [] and result.skipped[0]["reason"] == "out of scope"


# --------------------------------------------------------------------------- Swagger 2

def test_swagger2_url_from_host_basepath_and_schemes():
    result = import_openapi(json.dumps(spec2({"/pets/{petId}": {"get": {"parameters": [
        {"name": "petId", "in": "path", "required": True, "type": "integer", "format": "int64"},
        {"name": "fields", "in": "query", "type": "array", "items": {"type": "string"}},
        {"name": "limit", "in": "query", "type": "integer", "default": 10},
    ]}}})))
    assert one(result).url == "https://api.example.com/v2/pets/1?fields=string&limit=10"
    assert result.meta["format"] == "swagger" and result.meta["spec_version"] == "2.0"
    assert result.meta["servers"] == ["https://api.example.com/v2", "http://api.example.com/v2"]
    assert result.meta["operations"][0]["parameters"][0]["type"] == "integer:int64"


def test_swagger2_operation_schemes_override_and_default():
    doc = spec2({"/a": {"get": {"schemes": ["http"]}}, "/b": {"get": {}}})
    del doc["schemes"]
    result = import_openapi(doc)
    assert [r.url for r in result.requests] == [
        "http://api.example.com/v2/a", "https://api.example.com/v2/b"]
    assert any("https assumed" in w for w in result.warnings)


def test_swagger2_body_parameter_uses_definitions():
    doc = spec2({"/pets": {"post": {"consumes": ["application/xml", "application/json"], "parameters": [
        {"name": "body", "in": "body", "required": True, "schema": {"$ref": "#/definitions/Pet"}}]}}},
        definitions={"Pet": {"type": "object", "properties": {
            "name": {"type": "string", "example": "rex"}, "tag": {"type": "string"}}}})
    request = one(import_openapi(doc))
    assert request.headers == {"Content-Type": "application/json"}
    assert json.loads(request.body) == {"name": "rex", "tag": "string"}
    assert "?" not in request.url


def test_swagger2_form_data_urlencoded_and_file_upload():
    doc = spec2({
        "/form": {"post": {"parameters": [
            {"name": "a", "in": "formData", "type": "string", "default": "x y"},
            {"name": "n", "in": "formData", "type": "integer"}]}},
        "/upload": {"post": {"consumes": ["multipart/form-data"], "parameters": [
            {"name": "file", "in": "formData", "type": "file", "required": True},
            {"name": "note", "in": "formData", "type": "string"}]}},
    })
    result = import_openapi(doc)
    form, upload = result.requests
    assert form.body == "a=x+y&n=1"
    assert form.headers["Content-Type"] == "application/x-www-form-urlencoded"
    assert 'name="file"; filename="upload.bin"' in upload.body
    assert result.meta["operations"][1]["request_body"]["has_file"] is True
    assert result.meta["operations"][0]["request_body"]["has_file"] is False


def test_swagger2_without_host_needs_base_url():
    doc = spec2()
    del doc["host"]
    assert import_openapi(doc).requests == []
    assert one(import_openapi(doc, base_url="https://api.example.com/v2")).url == \
        "https://api.example.com/v2/ping"


def test_swagger2_invalid_host_is_ignored():
    result = import_openapi(spec2(host="evil.example/@api.example.com"))
    assert result.requests == [] and any("invalid Swagger host" in w for w in result.warnings)


def test_swagger2_security_definitions_are_summarised():
    doc = spec2(securityDefinitions={
        "key": {"type": "apiKey", "in": "query", "name": "api_key"},
        "oauth": {"type": "oauth2", "flow": "implicit",
                  "authorizationUrl": "https://id.example.com/auth", "scopes": {"read:pets": "x"}},
    }, security=[{"key": []}])
    result = import_openapi(doc)
    assert result.meta["security_schemes"]["oauth"]["scopes"] == ["read:pets"]
    assert result.meta["security_schemes"]["oauth"]["flow"] == "implicit"
    assert "openapi.security.api-key-in-query" in kinds(analyze_spec(result))


# --------------------------------------------------------------------------- hostile and malformed input

@pytest.mark.parametrize("paths", [
    [], "nope", 7,
    {"/a": None, "/b": "x", "/c": [], 5: {"get": {}}, "x-internal": {"get": {}}},
    {"/a": {"get": "str", "post": [], "put": 3, "parameters": "nope"}},
    {"/a": {"get": {"parameters": [None, 1, "x", {}, {"name": 1, "in": "query"},
                                   {"name": "ok", "in": 5}, {"name": "", "in": "query"}],
                    "requestBody": "body", "security": "none", "tags": "t", "servers": {},
                    "operationId": ["x"], "deprecated": "yes"}}},
    {"/a": {"post": {"requestBody": {"content": {"application/json": None, 3: {}}}}}},
    {"/a": {"post": {"requestBody": {"content": {"application/json": {"schema": True}}}}}},
    {"/a": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"type": 5, "properties": [], "items": 3, "allOf": "x", "oneOf": [None, 1], "enum": []}}}}}}},
])
def test_malformed_structures_produce_clean_results(paths):
    result = import_openapi(spec3(paths))
    assert isinstance(result.requests, list)
    json.dumps(result.meta)
    assert isinstance(analyze_spec(result), list)


def test_malformed_top_level_fields_are_tolerated():
    doc = {"openapi": "3.0.0", "info": "not a dict", "servers": "nope", "security": {"a": 1},
           "components": [], "paths": {"/a": {"get": {}}}}
    result = import_openapi(doc)
    assert result.requests == [] and result.meta["title"] == ""
    assert result.meta["operations"][0]["security_source"] == "none"


def test_invalid_path_templates_are_skipped():
    result = import_openapi(spec3({
        "no-leading-slash": {"get": {}},
        "/ctl\x00\x1f": {"get": {}},
        "/" + "a" * 5000: {"get": {}},
        "/ok path/{id}?x=1#frag": {"get": {}},
    }))
    assert [s["reason"] for s in result.skipped] == ["invalid path template"] * 3
    assert one(result).url == "https://api.example.com/v1/ok%20path/string%3Fx=1%23frag"


def test_lone_surrogates_do_not_break_encoding():
    doc = json.loads(json.dumps(spec3({"/s/\\ud800/{id}": {"post": {
        "parameters": [{"name": "id", "in": "path", "required": True, "example": "\\udc00v"},
                       {"name": "q\\ud800", "in": "query", "example": "\\ud800"}],
        "requestBody": {"content": {"text/plain": {"example": "x\\ud800y"}}},
    }}})).replace("\\\\u", "\\u"))
    assert any("\ud800" in path for path in doc["paths"])    # the input really holds lone surrogates
    request = one(import_openapi(doc))
    request.url.encode("utf-8")
    request.body.encode("utf-8")
    assert request.url.startswith("https://api.example.com/v1/s/")


def test_server_credentials_are_removed_and_redacted():
    doc = spec3(servers=[{"url": f"https://deploy:{PASSWORD}@api.example.com/v1"}])
    result = import_openapi(doc)
    assert one(result).url == "https://api.example.com/v1/ping"
    assert any("credentials removed" in w for w in result.warnings)
    assert PASSWORD not in everything(result, analyze_spec(result))


def test_oversized_query_string_is_dropped_not_fatal():
    params = [{"name": f"p{i}", "in": "query", "example": "v" * 900} for i in range(20)]
    result = import_openapi(spec3({"/big": {"get": {"parameters": params}}}))
    assert one(result).url == "https://api.example.com/v1/big"
    assert any("exceeded the URL cap" in w for w in result.warnings)


def test_operation_cap_is_enforced(monkeypatch):
    monkeypatch.setattr(oa, "MAX_OPERATIONS", 5)
    result = import_openapi(spec3({f"/p{i}": {"get": {}, "post": {}} for i in range(10)}))
    assert len(result.requests) == 5 and result.meta["counts"]["operations"] == 5
    assert result.skipped[-1] == {"item": "15 operations", "reason": "operation limit reached"}


def test_warnings_are_capped_and_deduplicated():
    paths = {f"/w{i}/{{x{i}}}": {"get": {}, "post": {}} for i in range(oa.MAX_WARNINGS + 50)}
    result = import_openapi(spec3(paths))
    assert len(result.warnings) == oa.MAX_WARNINGS == len(set(result.warnings))


def test_input_document_is_not_mutated():
    doc = spec3({"/users": {"post": {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": "#/components/schemas/User"}}}}}}}, components={"schemas": USER_SCHEMAS})
    before = json.dumps(doc, sort_keys=True)
    analyze_spec(import_openapi(doc))
    assert json.dumps(doc, sort_keys=True) == before


# --------------------------------------------------------------------------- redaction

def redaction_spec():
    schema = {"type": "object", "properties": {
        "username": {"type": "string", "example": "alice"},
        "password": {"type": "string", "example": PASSWORD},
        "profile": {"type": "object", "example": {"client_secret": PASSWORD, "nested": {"apiKey": SECRET}}},
        "note": {"type": "string", "example": f"Bearer {SECRET}"},
        "token_type": {"type": "string", "enum": ["bearer"]},
    }}
    return spec3({"/login/{resetToken}": {"post": {
        "parameters": [
            {"name": "resetToken", "in": "path", "required": True, "example": SECRET},
            {"name": "api_key", "in": "query", "schema": {"type": "string", "default": SECRET}},
            {"name": "X-Auth-Token", "in": "header", "required": True, "example": PASSWORD},
            {"name": "callback", "in": "query", "example": SECRET},
            {"name": "nextPageToken", "in": "query", "example": "page-2-cursor"},
        ],
        "requestBody": {"content": {"application/json": {"schema": schema}}},
    }}})


def test_secret_examples_never_reach_any_output():
    result = import_openapi(redaction_spec())
    signals = analyze_spec(result)
    output = everything(result, signals)
    assert SECRET not in output and PASSWORD not in output
    request = one(result)
    assert request.url == ("https://api.example.com/v1/login/REDACTED?api_key=REDACTED"
                           "&callback=REDACTED&nextPageToken=page-2-cursor")
    assert request.headers["X-Auth-Token"] == "REDACTED"
    assert json.loads(request.body) == {
        "username": "alice", "password": "REDACTED",
        "profile": {"client_secret": "REDACTED", "nested": {"apiKey": "REDACTED"}},
        "note": "REDACTED", "token_type": "bearer",
    }


def test_inventory_shows_redacted_form_of_sensitive_examples():
    params = {p["name"]: p for p in import_openapi(redaction_spec()).meta["operations"][0]["parameters"]}
    assert params["api_key"]["sensitive"] is True
    assert params["api_key"]["example"].startswith("sk_l") and "redacted" in params["api_key"]["example"]
    assert params["callback"]["sensitive"] is True          # flagged by value, not by name
    assert params["nextPageToken"] == {
        "name": "nextPageToken", "in": "query", "required": False, "type": "",
        "example": "page-2-cursor", "sensitive": False}


def test_sensitive_parameter_without_example_gets_placeholder():
    result = import_openapi(spec3({"/k": {"get": {"parameters": [
        {"name": "access_token", "in": "query", "required": True, "schema": {"type": "string"}}]}}}))
    assert one(result).url.endswith("/k?access_token=REDACTED")


def test_short_sensitive_example_is_fully_masked():
    result = import_openapi(spec3({"/k": {"get": {"parameters": [
        {"name": "pin", "in": "query", "example": 4821}]}}}))
    assert "4821" not in everything(result, analyze_spec(result))


# --------------------------------------------------------------------------- analyze_spec

def analysis_spec():
    return spec3({
        "/users/{userId}": {
            "parameters": [{"name": "userId", "in": "path", "required": True, "schema": {"type": "string"}}],
            "get": {"operationId": "getUser"},
            "delete": {"operationId": "removeUser", "deprecated": True},
        },
        "/orders/{order_uuid}/items/{position}": {"get": {"parameters": [
            {"name": "order_uuid", "in": "path", "required": True, "schema": {"type": "string", "format": "uuid"}},
            {"name": "position", "in": "path", "required": True, "schema": {"type": "integer"}}]}},
        "/files/{name}": {"get": {"parameters": [
            {"name": "name", "in": "path", "required": True, "schema": {"type": "string"}}]}},
        "/health": {"get": {"security": []}},
        "/internal/debug/dump": {"post": {"security": [], "tags": ["Admin Tools"]}},
        "/reports": {"get": {"operationId": "exportReports"}},
        "/avatar": {"put": {"requestBody": {"content": {"image/png": {
            "schema": {"type": "string", "format": "binary"}}}}}},
        "/search": {"get": {"parameters": [{"name": "access_token", "in": "query", "schema": {"type": "string"}}]}},
    }, security=[{"bearer": []}],
        servers=[{"url": "https://api.example.com/v1"}, {"url": "http://api.example.com/v1"},
                 {"url": "http://localhost:8080"}],
        components={"securitySchemes": {
            "bearer": {"type": "http", "scheme": "bearer"},
            "legacy": {"type": "apiKey", "in": "query", "name": "api_key"},
            "header": {"type": "apiKey", "in": "header", "name": "X-API-Key"}}})


def signals_by_kind(signals, kind):
    return {s.location: s for s in signals if s.kind == kind}


def test_no_security_signal_only_for_operations_that_stand_out():
    found = signals_by_kind(analyze_spec(import_openapi(analysis_spec())), "openapi.operation.no-security")
    assert set(found) == {"GET /health", "POST /internal/debug/dump"}
    assert found["GET /health"].severity == "low" and found["GET /health"].confidence == 0.8
    assert found["POST /internal/debug/dump"].severity == "medium"
    assert found["GET /health"].detail["security_source"] == "operation"


def test_no_security_signal_absent_when_nothing_declares_security():
    result = import_openapi(spec3({"/a": {"get": {}}, "/b": {"post": {}}}))
    assert "openapi.operation.no-security" not in kinds(analyze_spec(result))


def test_optional_authentication_is_reported_with_its_own_wording():
    doc = spec3({"/a": {"get": {}}, "/b": {"get": {"security": [{}, {"bearer": []}]}}},
                security=[{"bearer": []}])
    signal = signals_by_kind(analyze_spec(import_openapi(doc)), "openapi.operation.no-security")["GET /b"]
    assert "anonymous access" in signal.title and signal.detail["auth_optional"] is True


def test_object_id_path_parameters_are_review_candidates():
    found = signals_by_kind(analyze_spec(import_openapi(analysis_spec())), "openapi.path.object-id")
    assert set(found) == {"GET /users/{userId}", "DELETE /users/{userId}",
                          "GET /orders/{order_uuid}/items/{position}"}
    assert found["GET /orders/{order_uuid}/items/{position}"].detail["parameters"] == [
        "order_uuid", "position"]
    assert "authorisation boundary" in found["GET /users/{userId}"].title


def test_deprecated_operations_are_reported():
    found = signals_by_kind(analyze_spec(import_openapi(analysis_spec())), "openapi.operation.deprecated")
    assert list(found) == ["DELETE /users/{userId}"] and found["DELETE /users/{userId}"].severity == "info"


def test_sensitive_looking_operations_are_reported():
    found = signals_by_kind(analyze_spec(import_openapi(analysis_spec())), "openapi.operation.sensitive")
    assert set(found) == {"POST /internal/debug/dump", "GET /reports", "DELETE /users/{userId}"}
    dump = found["POST /internal/debug/dump"]
    assert dump.detail["keywords"] == ["admin", "debug", "internal"] and dump.severity == "medium"
    assert found["GET /reports"].detail["keywords"] == ["export"] and found["GET /reports"].severity == "low"
    assert found["DELETE /users/{userId}"].severity == "info"      # DELETE method only, no keyword


def test_plain_http_servers_are_reported():
    found = [s for s in analyze_spec(import_openapi(analysis_spec())) if s.kind == "openapi.server.plain-http"]
    assert {(s.evidence, s.severity) for s in found} == {
        ("http://api.example.com/v1", "low"), ("http://localhost:8080", "info")}


def test_file_upload_endpoints_are_reported():
    found = signals_by_kind(analyze_spec(import_openapi(analysis_spec())), "openapi.operation.file-upload")
    assert list(found) == ["PUT /avatar"] and found["PUT /avatar"].detail["content_type"] == "image/png"


def test_api_keys_in_query_are_reported():
    signals = analyze_spec(import_openapi(analysis_spec()))
    scheme = signals_by_kind(signals, "openapi.security.api-key-in-query")
    assert list(scheme) == ["securitySchemes.legacy"]
    assert scheme["securitySchemes.legacy"].detail == {"scheme": "legacy", "parameter": "api_key"}
    param = signals_by_kind(signals, "openapi.parameter.secret-in-query")
    assert list(param) == ["GET /search"] and param["GET /search"].detail["parameters"] == ["access_token"]


def test_signals_are_sorted_factual_and_well_formed():
    signals = analyze_spec(import_openapi(analysis_spec()))
    assert signals and all(isinstance(s, Signal) for s in signals)
    ranks = [SEVERITIES.index(s.severity) for s in signals]
    assert ranks == sorted(ranks, reverse=True)
    for signal in signals:
        assert signal.analyzer == "openapi" and signal.kind.startswith("openapi.")
        assert "vulnerab" not in signal.title.lower()
        json.dumps(signal.to_dict())


@pytest.mark.parametrize("value", [
    None, 5, "text", {}, object(),
    type("R", (), {"meta": None})(),
    type("R", (), {"meta": {"operations": "x", "servers": 3, "security_schemes": []}})(),
    type("R", (), {"meta": {"operations": [None, 1, {}, {"method": 5, "path": None, "parameters": [1, {}],
                                                          "tags": [1], "request_body": "x"}],
                            "servers": [None, 1, "http://[bad"],
                            "security_schemes": {"a": 1, 2: {}, "b": {"type": None}}}})(),
])
def test_analyze_spec_tolerates_arbitrary_input(value):
    assert isinstance(analyze_spec(value), list)


def test_signal_flood_is_capped_per_kind(monkeypatch):
    monkeypatch.setattr(oa, "MAX_SIGNALS_PER_KIND", 3)
    result = import_openapi(spec3({f"/old{i}": {"get": {"deprecated": True}} for i in range(10)}))
    signals = analyze_spec(result)
    assert kinds(signals).count("openapi.operation.deprecated") == 3
    truncated = [s for s in signals if s.kind == "openapi.signals.truncated"]
    assert len(truncated) == 1 and truncated[0].detail == {
        "kind": "openapi.operation.deprecated", "omitted": 7}


# --------------------------------------------------------------------------- determinism and performance

def test_output_is_deterministic():
    text = json.dumps(analysis_spec())
    first, second = import_openapi(text), import_openapi(text)
    assert everything(first, analyze_spec(first)) == everything(second, analyze_spec(second))
    assert everything(first) == everything(import_openapi(json.loads(text)))


def test_one_megabyte_hostile_document_is_fast():
    schemas = {f"S{i}": {"type": "object", "properties": {
        "self": {"$ref": f"#/components/schemas/S{i}"},
        "next": {"$ref": f"#/components/schemas/S{(i + 1) % 300}"},
        "list": {"type": "array", "items": {"$ref": f"#/components/schemas/S{(i * 7) % 300}"}},
        "ext": {"$ref": f"http://evil.example/{i}.yaml#/x"},
        "pad": {"type": "string", "example": "A" * 400},
    }} for i in range(300)}
    paths = {}
    for i in range(1500):
        paths[f"/r{i}/{{id}}/{'{' * 20}{i}"] = {"post": {
            "parameters": [{"name": "id", "in": "path", "required": True, "schema": {"$ref": "#/nope"}},
                           {"name": "q" * 50, "in": "query", "example": "(a+)+$" * 20}],
            "requestBody": {"content": {"application/json": {
                "schema": {"$ref": f"#/components/schemas/S{i % 300}"}}}},
            "security": [] if i % 2 else [{"k": []}],
        }}
    text = json.dumps(spec3(paths, components={"schemas": schemas}))
    text += " " * max(0, 1_000_000 - len(text))
    assert len(text) >= 1_000_000
    started = time.perf_counter()
    result = import_openapi(text)
    signals = analyze_spec(result)
    elapsed = time.perf_counter() - started
    assert elapsed < 2.0, elapsed
    assert len(result.requests) == 1500 and signals


def test_one_megabyte_of_garbage_fails_fast():
    for text in ("{" * 1_000_000, "A" * 1_000_000, '{"a": [' + "1," * 500_000, "- " * 500_000):
        started = time.perf_counter()
        with pytest.raises(ImportError_):
            import_openapi(text)
        assert time.perf_counter() - started < 2.0
