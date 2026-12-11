"""Postman / Insomnia importer: walking, URLs, variables, bodies, auth, redaction, export."""
import base64
import builtins
import json
import time

import pytest

from raven.importers import ImportError_, ImportedRequest, ImportResult
from raven.importers import postman as pm
from raven.importers.postman import (
    PostmanRequest,
    SCHEMA_V21,
    collection_summary,
    export_postman,
    import_postman,
    parse_environment,
)
from raven.scope import Scope

# Credential-shaped values are assembled from pieces on purpose.
TOKEN = "sk_" "live_" + "9f8e7d6c5b4a" * 2
API_KEY = "AK" + "IA" + "1234567890ABCDEF"
PASSWORD = "hunter2-" + "very-secret-pass"
SCHEMA_V20 = SCHEMA_V21.replace("v2.1.0", "v2.0.0")


def collection(items=None, **extra):
    doc = {
        "info": {"name": "Shop API", "schema": SCHEMA_V21},
        "item": items if items is not None else [],
    }
    doc.update(extra)
    return doc


def item(name="Ping", url="https://api.example.com/ping", method="GET", **request):
    return {"name": name, "request": {"method": method, "url": url, **request}}


def one(doc, **kwargs):
    result = import_postman(doc, **kwargs)
    assert len(result.requests) == 1, (result.skipped, result.warnings)
    return result.requests[0]


def dumped(value):
    return json.dumps(value, sort_keys=True, default=str)


# --------------------------------------------------------------------------- #
# Loading and validation
# --------------------------------------------------------------------------- #

def test_minimal_collection_from_text_bytes_and_object():
    doc = collection([item()])
    for source in (json.dumps(doc), json.dumps(doc).encode(), "\ufeff" + json.dumps(doc), doc):
        result = import_postman(source)
        assert isinstance(result, ImportResult)
        assert result.source == "postman"
        assert [r.url for r in result.requests] == ["https://api.example.com/ping"]
        assert result.meta["format"] == "postman-v2.1"
        assert result.meta["name"] == "Shop API"


def test_request_is_an_imported_request_with_source_and_defaults():
    request = one(collection([item()]))
    assert isinstance(request, ImportedRequest) and isinstance(request, PostmanRequest)
    assert (request.method, request.source, request.name) == ("GET", "postman", "Ping")
    assert request.tags == () and request.body is None and request.headers == {}


@pytest.mark.parametrize("bad", [
    "", "   ", "not json", "{", "[1, 2, 3]", "42", '"text"', "null",
    '{"info": {"name": "x"}}',                       # no item array
    '{"item": []}',                                  # no info object
    '{"info": [], "item": []}',
    '{"info": {"name": "x"}, "item": {}}',
])
def test_malformed_documents_raise_import_error(bad):
    with pytest.raises(ImportError_):
        import_postman(bad)


@pytest.mark.parametrize("bad", [None, 12, 3.5, object(), ("a",)])
def test_unsupported_input_types_raise_import_error(bad):
    with pytest.raises(ImportError_):
        import_postman(bad)


def test_v1_collection_is_rejected_with_a_clear_message():
    with pytest.raises(ImportError_, match="v1"):
        import_postman({"id": "x", "name": "old", "order": [], "requests": []})


def test_oversized_text_is_rejected_before_parsing(monkeypatch):
    monkeypatch.setattr(pm, "MAX_COLLECTION_CHARS", 100)
    with pytest.raises(ImportError_, match="limit"):
        import_postman(json.dumps(collection([item(name="x" * 200)])))


def test_deeply_nested_json_text_raises_import_error():
    with pytest.raises(ImportError_):
        import_postman("[" * 200_000)


def test_cyclic_and_too_deep_objects_raise_import_error():
    doc = collection([item()])
    doc["item"].append(doc)
    with pytest.raises(ImportError_, match="deep"):
        import_postman(doc)


def test_api_wrapped_collection_is_unwrapped():
    request = one({"collection": collection([item()])})
    assert request.url == "https://api.example.com/ping"


def test_v20_schema_is_detected():
    doc = collection([item()])
    doc["info"]["schema"] = SCHEMA_V20
    assert import_postman(doc).meta["format"] == "postman-v2.0"


# --------------------------------------------------------------------------- #
# Folders
# --------------------------------------------------------------------------- #

def test_nested_folders_build_name_path_and_tags():
    doc = collection([
        {"name": "Users", "item": [
            {"name": "Orders", "item": [item("Get order", "https://api.example.com/o/1")]},
            item("List users", "https://api.example.com/users"),
        ]},
        item("Root ping"),
    ])
    result = import_postman(doc)
    assert [r.name for r in result.requests] == [
        "Users / Orders / Get order", "Users / List users", "Root ping",
    ]
    assert result.requests[0].tags == ("Users", "Orders")
    assert result.requests[1].tags == ("Users",)
    assert result.meta["folders"] == 2 and result.meta["items"] == 3


def test_folder_depth_cap_skips_instead_of_recursing():
    node = item("deep")
    for index in range(pm.MAX_FOLDER_DEPTH + 5):
        node = {"name": f"f{index}", "item": [node]}
    result = import_postman(collection([node, item("kept")]))
    assert [r.name for r in result.requests] == ["kept"]
    assert any("depth cap" in s["reason"] for s in result.skipped)


def test_non_object_and_empty_items_are_skipped_not_fatal():
    result = import_postman(collection([
        7, "text", None, {"name": "nothing"}, {"name": "bad", "request": 5}, item("ok"),
    ]))
    assert [r.name for r in result.requests] == ["ok"]
    assert len(result.skipped) == 5


def test_request_cap_stops_the_walk_and_marks_truncated(monkeypatch):
    monkeypatch.setattr(pm, "MAX_REQUESTS", 3)
    result = import_postman(collection([item(f"r{i}") for i in range(10)]))
    assert len(result.requests) == 3
    assert result.meta["truncated"] is True
    assert any("stopped early" in w for w in result.warnings)


def test_unnamed_items_get_stable_labels():
    result = import_postman(collection([
        {"item": [{"request": "https://api.example.com/a"}]},
    ]))
    assert result.requests[0].name == "(unnamed folder) / Untitled request"


# --------------------------------------------------------------------------- #
# Request and URL shapes
# --------------------------------------------------------------------------- #

def test_request_given_as_plain_url_string():
    request = one(collection([{"name": "s", "request": "https://api.example.com/a?b=1"}]))
    assert (request.method, request.url) == ("GET", "https://api.example.com/a?b=1")


def test_url_object_components_drop_disabled_query_and_headers():
    url = {
        "raw": "https://ignored.example.net/x",
        "protocol": "https",
        "host": ["api", "example", "com"],
        "port": "8443",
        "path": ["v1", "users"],
        "query": [
            {"key": "page", "value": "2"},
            {"key": "debug", "value": "1", "disabled": True},
            {"key": "flag", "value": None},
        ],
    }
    request = one(collection([item(url=url, method="post", header=[
        {"key": "Accept", "value": "application/json"},
        {"key": "X-Debug", "value": "1", "disabled": True},
    ])]))
    assert request.method == "POST"
    assert request.url == "https://api.example.com:8443/v1/users?page=2&flag"
    assert request.headers == {"Accept": "application/json"}


def test_url_object_with_raw_only_and_query_array_is_authoritative():
    url = {"raw": "https://api.example.com/s?a=1&off=1",
           "query": [{"key": "a", "value": "1"}, {"key": "off", "value": "1", "disabled": True}]}
    assert one(collection([item(url=url)])).url == "https://api.example.com/s?a=1"


def test_path_variables_are_filled_and_encoded():
    url = {"raw": "https://api.example.com/users/:id/files/:name",
           "host": ["api", "example", "com"], "protocol": "https",
           "path": ["users", ":id", "files", ":name"],
           "variable": [{"key": "id", "value": "42"}, {"key": "name", "value": "a b/c?d"}]}
    assert one(collection([item(url=url)])).url == (
        "https://api.example.com/users/42/files/a%20b%2Fc%3Fd"
    )


def test_path_variable_without_value_is_left_and_warned():
    url = {"raw": "https://api.example.com/users/:id", "variable": [{"key": "other", "value": "1"}]}
    result = import_postman(collection([item(url=url)]))
    assert result.requests[0].url == "https://api.example.com/users/:id"
    assert any("path variable" in w for w in result.warnings)


def test_bare_host_gets_http_scheme_and_fragment_is_dropped():
    assert one(collection([item(url="localhost:3000/a b#frag")])).url == "http://localhost:3000/a%20b"


@pytest.mark.parametrize("url,reason", [
    ("", "no URL"), (None, "no URL"), ("/relative/only", "no host"),
    ("ftp://files.example.com/x", "scheme"), ("https://bad host.example.com/x", "not valid"),
    ("https://api.example.com/" + "a" * 9000, "length cap"),
])
def test_unusable_urls_are_skipped_with_a_reason(url, reason):
    result = import_postman(collection([item(url=url)]))
    assert result.requests == []
    assert reason in result.skipped[0]["reason"]


def test_invalid_method_is_skipped_and_missing_method_defaults_to_get():
    result = import_postman(collection([
        item("bad", method="GET /x HTTP/1.1\r\nHost: evil"),
        {"name": "default", "request": {"url": "https://api.example.com/"}},
    ]))
    assert [(r.name, r.method) for r in result.requests] == [("default", "GET")]
    assert "method" in result.skipped[0]["reason"]


def test_header_values_cannot_inject_new_lines_and_bad_names_are_dropped():
    request = one(collection([item(header=[
        {"key": "X-One", "value": "a\r\nX-Injected: 1"},
        {"key": "Bad Name", "value": "x"},
        {"key": "X-Dup", "value": "1"}, {"key": "x-dup", "value": "2"},
    ])]))
    assert request.headers == {"X-One": "a  X-Injected: 1", "X-Dup": "1, 2"}


def test_v20_header_string_is_parsed():
    request = one(collection([item(header="Accept: text/plain\nX-Trace: on\nnot-a-header")]))
    assert request.headers == {"Accept": "text/plain", "X-Trace": "on"}


def test_lone_surrogates_do_not_crash_url_or_auth_building():
    doc = json.dumps(collection([item(
        url={"raw": "https://api.example.com/x", "query": [{"key": "q", "value": "a\\ud800b"}]},
        auth={"type": "basic", "basic": [{"key": "username", "value": "u\\ud800"},
                                         {"key": "password", "value": "p"}]},
    )])).replace("\\\\ud800", "\\ud800")
    request = one(doc)
    assert request.url.startswith("https://api.example.com/x?q=a")
    assert request.headers["Authorization"].startswith("Basic ")


# --------------------------------------------------------------------------- #
# Variables
# --------------------------------------------------------------------------- #

def test_variable_precedence_caller_over_environment_over_collection():
    doc = collection(
        [item(url="{{base}}/{{a}}/{{b}}/{{c}}")],
        variable=[{"key": "base", "value": "https://api.example.com"},
                  {"key": "a", "value": "col-a"}, {"key": "b", "value": "col-b"},
                  {"key": "c", "value": "col-c"},
                  {"key": "off", "value": "x", "disabled": True}],
    )
    environment = {"values": [{"key": "b", "value": "env-b", "enabled": True},
                              {"key": "c", "value": "env-c"},
                              {"key": "a", "value": "env-off", "enabled": False}]}
    request = one(doc, environment=environment, variables={"c": "call-c"})
    assert request.url == "https://api.example.com/col-a/env-b/call-c"


def test_environment_may_be_text_or_a_flat_mapping():
    doc = collection([item(url="https://{{host}}/x")])
    env_text = json.dumps({"name": "prod", "values": [{"key": "host", "value": "api.example.com"}]})
    assert one(doc, environment=env_text).url == "https://api.example.com/x"
    assert one(doc, environment={"host": "api.example.org"}).url == "https://api.example.org/x"


def test_bad_environment_and_variables_arguments():
    doc = collection([item()])
    with pytest.raises(ImportError_):
        import_postman(doc, environment={"nested": {"a": 1}})
    with pytest.raises(ImportError_):
        import_postman(doc, environment="not json")
    with pytest.raises(TypeError):
        import_postman(doc, variables=[("a", "b")])


def test_unresolved_variables_are_left_and_reported():
    result = import_postman(collection([
        item("a", url="https://api.example.com/{{missing}}", header=[{"key": "X-T", "value": "{{ other }}"}]),
        item("b", url="https://api.example.com/{{missing}}"),
    ]))
    first = result.requests[0]
    assert first.url == "https://api.example.com/{{missing}}"
    assert first.headers["X-T"] == "{{ other }}"
    assert first.unresolved == ("missing", "other")
    assert result.meta["unresolved_variables"] == ["missing", "other"]
    assert "unresolved variable {{missing}} (2 request(s))" in result.warnings


def test_recursive_variables_resolve_through_several_levels():
    doc = collection([item(url="{{url}}")], variable=[
        {"key": "url", "value": "{{scheme}}://{{host}}/{{path}}"},
        {"key": "scheme", "value": "https"},
        {"key": "host", "value": "{{sub}}.example.com"}, {"key": "sub", "value": "api"},
        {"key": "path", "value": "v{{n}}"}, {"key": "n", "value": 2},
    ])
    assert one(doc).url == "https://api.example.com/v2"


def test_cyclic_variables_terminate_and_are_reported():
    doc = collection([item(url="https://api.example.com/{{a}}")], variable=[
        {"key": "a", "value": "x{{b}}"}, {"key": "b", "value": "y{{a}}"},
    ])
    result = import_postman(doc)
    assert result.requests[0].url == "https://api.example.com/xy{{a}}"
    assert result.requests[0].unresolved == ("a",)
    assert any("cyclic" in w for w in result.warnings)


def test_reference_chain_longer_than_depth_cap_stops():
    chain = [{"key": f"v{i}", "value": "{{v%d}}" % (i + 1)} for i in range(pm.MAX_VAR_DEPTH + 5)]
    chain.append({"key": f"v{pm.MAX_VAR_DEPTH + 5}", "value": "end"})
    result = import_postman(collection([item(url="https://api.example.com/{{v0}}")], variable=chain))
    assert "{{v" in result.requests[0].url and "end" not in result.requests[0].url
    assert any("deeply nested" in w for w in result.warnings)


def test_dynamic_variables_are_untouched_and_noted():
    result = import_postman(
        collection([item(url="https://api.example.com/x?id={{$guid}}&t={{$timestamp}}")]),
        variables={"$guid": "should-not-apply"},
    )
    request = result.requests[0]
    assert request.url == "https://api.example.com/x?id={{$guid}}&t={{$timestamp}}"
    assert request.dynamic == ("$guid", "$timestamp") and request.unresolved == ()
    assert result.meta["dynamic_variables"] == ["$guid", "$timestamp"]
    assert any("dynamic variable" in w and "$guid" in w for w in result.warnings)


def test_json_braces_are_not_mistaken_for_variables():
    body = '{"a":{"b":1}} {{"password": "inline-value"}}'
    result = import_postman(collection([item(method="POST", body={"mode": "raw", "raw": body})]))
    assert result.requests[0].body == body
    assert result.requests[0].unresolved == ()
    assert "inline-value" not in dumped(result.warnings)


def test_expansion_bomb_is_capped():
    variables = [{"key": "v0", "value": "A" * 1000}]
    variables += [{"key": f"v{i}", "value": ("{{v%d}}" % (i - 1)) * 50} for i in range(1, 9)]
    doc = collection(
        [item(method="POST", body={"mode": "raw", "raw": "{{v8}}" * 50})], variable=variables
    )
    started = time.perf_counter()
    result = import_postman(doc)
    assert time.perf_counter() - started < 2.0
    assert len(result.requests[0].body) <= pm.MAX_BODY_CHARS
    assert any("expansion cap" in w for w in result.warnings)


def test_parse_environment_returns_enabled_values_only():
    env = {"id": "e1", "name": "staging", "values": [
        {"key": "host", "value": "api.example.com", "enabled": True},
        {"key": "old", "value": "x", "enabled": False},
        {"key": "port", "value": 8443},
        {"key": "tok", "value": TOKEN, "type": "secret"},
        {"key": "", "value": "nameless"}, "junk",
    ]}
    expected = {"host": "api.example.com", "port": "8443", "tok": TOKEN}
    assert parse_environment(env) == expected
    assert parse_environment(json.dumps(env)) == expected
    assert parse_environment({"environment": env}) == expected


@pytest.mark.parametrize("bad", ["", "[]", "{}", '{"values": {}}', "nope", None, 5])
def test_parse_environment_rejects_other_documents(bad):
    with pytest.raises(ImportError_):
        parse_environment(bad)


# --------------------------------------------------------------------------- #
# Bodies
# --------------------------------------------------------------------------- #

def test_raw_body_with_language_hint_sets_content_type():
    body = {"mode": "raw", "raw": '{"name": "{{who}}"}', "options": {"raw": {"language": "json"}}}
    request = one(collection([item(method="POST", body=body)]), variables={"who": "bob"})
    assert request.body == '{"name": "bob"}'
    assert (request.body_mode, request.body_language) == ("raw", "json")
    assert request.headers["Content-Type"] == "application/json"


def test_raw_body_keeps_an_explicit_content_type():
    body = {"mode": "raw", "raw": "<a/>", "options": {"raw": {"language": "xml"}}}
    request = one(collection([item(method="POST", body=body,
                                   header=[{"key": "content-type", "value": "text/xml"}])]))
    assert request.headers == {"content-type": "text/xml"}


def test_urlencoded_body_drops_disabled_fields_and_encodes():
    body = {"mode": "urlencoded", "urlencoded": [
        {"key": "q", "value": "a b&c"}, {"key": "off", "value": "1", "disabled": True},
        {"key": "tpl", "value": "{{later}}"},
    ]}
    request = one(collection([item(method="POST", body=body)]))
    assert request.body == "q=a+b%26c&tpl={{later}}"
    assert request.headers["Content-Type"] == "application/x-www-form-urlencoded"


def test_formdata_describes_files_without_opening_them(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the importer must not open files")
    monkeypatch.setattr(builtins, "open", refuse)
    body = {"mode": "formdata", "formdata": [
        {"key": "note", "value": "hello", "type": "text"},
        {"key": "upload", "type": "file", "src": "/home/alice/private/id_card.png"},
        {"key": "many", "type": "file", "src": ["C:\\Users\\bob\\a.txt", "../../etc/passwd"]},
        {"key": "gone", "value": "x", "disabled": True},
    ]}
    request = one(collection([item(method="POST", body=body,
                                   header=[{"key": "Content-Type", "value": "multipart/form-data"}])]))
    assert request.headers["Content-Type"] == "multipart/form-data; boundary=raven-form-boundary"
    assert 'name="note"\r\n\r\nhello\r\n' in request.body
    assert 'name="upload"; filename="id_card.png"' in request.body
    assert "[file not read: id_card.png]" in request.body
    assert request.body.endswith("--raven-form-boundary--\r\n")
    assert [f["filename"] for f in request.files] == ["id_card.png", "a.txt", "passwd"]
    assert all(f["read"] is False for f in request.files)
    assert "alice" not in dumped(request.to_dict()) and "gone" not in request.body


def test_formdata_field_names_cannot_break_out_of_the_part_header():
    body = {"mode": "formdata", "formdata": [{"key": 'a"\r\nX-Evil: 1', "value": "v"}]}
    request = one(collection([item(method="POST", body=body)]))
    assert 'name="a%22%0D%0AX-Evil: 1"' in request.body


def test_formdata_boundary_avoids_collision_with_content():
    body = {"mode": "formdata", "formdata": [{"key": "a", "value": "x raven-form-boundary y"}]}
    request = one(collection([item(method="POST", body=body)]))
    assert request.headers["Content-Type"].endswith("boundary=raven-form-boundary-1")


def test_graphql_body_becomes_json():
    body = {"mode": "graphql", "graphql": {
        "query": "query($id: ID!) { user(id: $id) { name } }",
        "variables": '{"id": "{{uid}}"}',
    }}
    request = one(collection([item(method="POST", body=body)]), variables={"uid": "u-7"})
    assert json.loads(request.body) == {
        "query": "query($id: ID!) { user(id: $id) { name } }", "variables": {"id": "u-7"},
    }
    assert request.headers["Content-Type"] == "application/json"
    assert request.body_mode == "graphql"


def test_graphql_invalid_variables_are_kept_as_text_with_a_warning():
    body = {"mode": "graphql", "graphql": {"query": "{ me }", "variables": "{not json"}}
    result = import_postman(collection([item(method="POST", body=body)]))
    assert json.loads(result.requests[0].body) == {"query": "{ me }", "variables": "{not json"}
    assert any("GraphQL variables" in w for w in result.warnings)


def test_file_body_is_described_only(monkeypatch):
    monkeypatch.setattr(builtins, "open", lambda *a, **k: pytest.fail("opened a file"))
    body = {"mode": "file", "file": {"src": "/etc/shadow"}}
    result = import_postman(collection([item(method="PUT", body=body)]))
    request = result.requests[0]
    assert request.body is None and request.body_mode == "file"
    assert request.files == ({"field": "", "filename": "shadow", "content_type": "", "read": False},)
    assert any("not read" in w for w in result.warnings)


def test_disabled_and_unknown_body_modes_produce_no_body():
    result = import_postman(collection([
        item("off", method="POST", body={"mode": "raw", "raw": "x", "disabled": True}),
        item("odd", method="POST", body={"mode": "binary-blob", "binary-blob": "x"}),
        item("junk", method="POST", body="just text"),
    ]))
    assert [r.body for r in result.requests] == [None, None, None]
    assert any("not supported" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Scripts
# --------------------------------------------------------------------------- #

def test_scripts_are_recorded_by_size_and_never_executed(monkeypatch):
    for name in ("eval", "exec", "compile"):
        monkeypatch.setattr(builtins, name, lambda *a, **k: pytest.fail("code was evaluated"))
    marker = "pm.environment.set('stolen', 'MARKER-IN-SCRIPT')"
    doc = collection(
        [dict(item("With scripts"), event=[
            {"listen": "prerequest", "script": {"exec": [marker, "second line"]}},
            {"listen": "test", "script": {"exec": "pm.test('x', () => {})\n"}},
            {"listen": "test", "script": {"exec": [""]}},
        ])],
        event=[{"listen": "prerequest", "script": {"exec": ["collection level"]}}],
    )
    result = import_postman(doc)
    request = result.requests[0]
    assert request.scripts == (
        {"listen": "prerequest", "lines": 2, "chars": len(marker) + 1 + len("second line")},
        {"listen": "test", "lines": 2, "chars": 23},
    )
    assert result.meta["scripts"]["count"] == 3 and result.meta["scripts"]["executed"] is False
    assert [e["level"] for e in result.meta["scripts"]["entries"]] == ["collection", "request", "request"]
    assert "MARKER-IN-SCRIPT" not in dumped([request.to_dict(False), result.meta, result.warnings])
    assert any("never executed" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Auth
# --------------------------------------------------------------------------- #

def test_auth_inherits_collection_to_folder_to_request():
    doc = collection(
        [
            item("uses collection"),
            {"name": "Admin", "auth": {"type": "basic", "basic": [
                {"key": "username", "value": "admin"}, {"key": "password", "value": PASSWORD}]},
             "item": [
                 item("uses folder"),
                 item("own", auth={"type": "apikey", "apikey": [
                     {"key": "key", "value": "X-Service-Id"}, {"key": "value", "value": API_KEY}]}),
                 item("none", auth={"type": "noauth"}),
                 item("null inherits", auth=None),
             ]},
        ],
        auth={"type": "bearer", "bearer": [{"key": "token", "value": "{{token}}", "type": "string"}]},
    )
    result = import_postman(doc, variables={"token": TOKEN})
    by_name = {r.name.split(" / ")[-1]: r for r in result.requests}
    basic = "Basic " + base64.b64encode(f"admin:{PASSWORD}".encode()).decode()
    assert by_name["uses collection"].headers == {"Authorization": "Bearer " + TOKEN}
    assert (by_name["uses collection"].auth_type, by_name["uses collection"].auth_source) == ("bearer", "collection")
    assert by_name["uses folder"].headers == {"Authorization": basic}
    assert (by_name["uses folder"].auth_type, by_name["uses folder"].auth_source) == ("basic", "folder")
    assert by_name["own"].headers == {"X-Service-Id": API_KEY}
    assert (by_name["own"].auth_type, by_name["own"].auth_source) == ("apikey", "request")
    assert by_name["none"].headers == {} and by_name["none"].auth_type == ""
    assert by_name["null inherits"].headers == {"Authorization": basic}
    assert result.meta["auth_types"] == {"apikey": 1, "basic": 2, "bearer": 1, "none": 1}


def test_auth_header_is_sensitive_and_redacted_by_default():
    doc = collection([item(auth={"type": "apikey", "apikey": [
        {"key": "key", "value": "X-Service-Id"}, {"key": "value", "value": API_KEY},
        {"key": "in", "value": "header"}]})])
    request = one(doc)
    assert request.sensitive_headers == ("x-service-id",)
    assert request.to_dict()["headers"] == {"X-Service-Id": "[redacted]"}
    assert request.redacted_headers() == {"X-Service-Id": "[redacted]"}
    assert API_KEY not in dumped(request.to_dict()) and API_KEY not in repr(request)
    assert request.to_dict(redact=False)["headers"] == {"X-Service-Id": API_KEY}
    assert request.credentials[0]["name"] == "X-Service-Id" and API_KEY not in dumped(request.credentials)


def test_apikey_in_query_and_oauth2_query_are_redacted_in_urls():
    doc = collection([
        item("key", url="https://api.example.com/a?x=1", auth={"type": "apikey", "apikey": [
            {"key": "key", "value": "client"}, {"key": "value", "value": API_KEY},
            {"key": "in", "value": "query"}]}),
        item("oauth", auth={"type": "oauth2", "oauth2": [
            {"key": "accessToken", "value": TOKEN}, {"key": "addTokenTo", "value": "queryParams"}]}),
    ])
    result = import_postman(doc)
    key, oauth = result.requests
    assert key.url == f"https://api.example.com/a?x=1&client={API_KEY}"
    assert key.to_dict()["url"] == "https://api.example.com/a?x=1&client=[redacted]"
    assert key.sensitive_query == ("client",)
    assert oauth.url == f"https://api.example.com/ping?access_token={TOKEN}"
    assert oauth.to_dict()["url"] == "https://api.example.com/ping?access_token=[redacted]"
    for secret in (API_KEY, TOKEN):
        assert secret not in dumped([r.to_dict() for r in result.requests])
        assert secret not in dumped([result.meta, result.warnings, result.skipped])


def test_oauth2_header_with_prefix_and_v20_object_style_auth():
    doc = collection([
        item("o", auth={"type": "oauth2", "oauth2": [
            {"key": "accessToken", "value": TOKEN}, {"key": "headerPrefix", "value": "Token"}]}),
        item("b", auth={"type": "bearer", "bearer": {"token": TOKEN}}),
        item("u", auth={"type": "basic", "basic": {"username": "u", "password": "p"}}),
    ])
    o, b, u = import_postman(doc).requests
    assert o.headers["Authorization"] == "Token " + TOKEN
    assert b.headers["Authorization"] == "Bearer " + TOKEN
    assert u.headers["Authorization"] == "Basic " + base64.b64encode(b"u:p").decode()


def test_auth_replaces_an_explicit_authorization_header():
    doc = collection([item(header=[{"key": "authorization", "value": "Bearer stale"}],
                           auth={"type": "bearer", "bearer": [{"key": "token", "value": TOKEN}]})])
    assert one(doc).headers == {"authorization": "Bearer " + TOKEN}


def test_incomplete_or_unsupported_auth_adds_no_credential():
    doc = collection([
        item("empty bearer", auth={"type": "bearer", "bearer": [{"key": "token", "value": ""}]}),
        item("unresolved basic", auth={"type": "basic", "basic": [
            {"key": "username", "value": "{{user}}"}, {"key": "password", "value": "{{pass}}"}]}),
        item("no oauth token", auth={"type": "oauth2", "oauth2": [{"key": "grant_type", "value": "x"}]}),
        item("signed", auth={"type": "awsv4", "awsv4": [{"key": "secretKey", "value": PASSWORD}]}),
        item("bad apikey", auth={"type": "apikey", "apikey": [
            {"key": "key", "value": "Bad Header"}, {"key": "value", "value": API_KEY}]}),
    ])
    result = import_postman(doc)
    assert all(r.headers == {} for r in result.requests)
    assert result.requests[3].auth_type == "awsv4"
    text = dumped([[r.to_dict() for r in result.requests], result.warnings, result.meta])
    assert PASSWORD not in text and API_KEY not in text
    for fragment in ("no token", "unresolved", "no stored access token", "not computed", "invalid header"):
        assert any(fragment in w for w in result.warnings), fragment


def test_secret_variables_are_masked_wherever_they_land():
    environment = {"values": [
        {"key": "session", "value": TOKEN, "type": "secret"},
        {"key": "tenant", "value": "acme"},
    ]}
    doc = collection([item(
        method="POST",
        url="https://api.example.com/{{tenant}}/items?sid={{session}}&note={{session}}",
        header=[{"key": "X-Trace", "value": "id-{{session}}"}, {"key": "X-Auth-Token", "value": "plain"}],
        body={"mode": "raw", "raw": '{"password": "%s", "ref": "{{session}}", "n": 1}' % PASSWORD},
    )])
    request = one(doc, environment=environment)
    assert TOKEN in request.url and TOKEN in request.body      # real values stay usable
    redacted = request.to_dict()
    text = dumped(redacted)
    assert TOKEN not in text and PASSWORD not in text
    assert redacted["headers"] == {"X-Trace": "id-[redacted]", "X-Auth-Token": "[redacted]"}
    assert redacted["url"] == "https://api.example.com/acme/items?sid=[redacted]&note=[redacted]"
    assert json.loads(redacted["body"]) == {"password": "[redacted]", "ref": "[redacted]", "n": 1}


def test_userinfo_and_form_passwords_are_redacted():
    doc = collection([item(
        method="POST", url=f"https://admin:{PASSWORD}@api.example.com/login",
        body={"mode": "urlencoded", "urlencoded": [
            {"key": "user", "value": "bob"}, {"key": "password", "value": PASSWORD},
            {"key": "next_page_token", "value": "cursor-1"}]},
    ), item("multi", method="POST", body={"mode": "formdata", "formdata": [
        {"key": "client_secret", "value": PASSWORD}]})])
    result = import_postman(doc)
    login = result.requests[0].to_dict()
    assert login["url"] == "https://[redacted]@api.example.com/login"
    assert login["body"] == "user=bob&password=[redacted]&next_page_token=cursor-1"
    assert PASSWORD not in dumped([r.to_dict() for r in result.requests])
    assert PASSWORD not in repr(result.requests)


# --------------------------------------------------------------------------- #
# Scope
# --------------------------------------------------------------------------- #

def test_out_of_scope_requests_are_skipped():
    scope = Scope(include=["*.example.com"], exclude=["admin.example.com"], ports=[443])
    result = import_postman(collection([
        item("in", url="https://api.example.com/a"),
        item("other host", url="https://evil.example.net/a"),
        item("excluded", url="https://admin.example.com/a"),
        item("wrong port", url="http://api.example.com/a"),
        item("templated", url="{{baseUrl}}/a"),
    ]), scope=scope)
    assert [r.name for r in result.requests] == ["in"]
    reasons = {s["item"]: s["reason"] for s in result.skipped}
    assert reasons["other host"] == reasons["excluded"] == reasons["wrong port"] == "out of scope"
    assert "unresolved" in reasons["templated"]


def test_scope_is_checked_on_the_resolved_components_not_on_raw():
    scope = Scope(include=["api.example.com"], exclude=[], ports=[443])
    url = {"raw": "https://api.example.com/looks-fine", "protocol": "https",
           "host": ["{{target}}"], "path": ["x"]}
    result = import_postman(collection([item(url=url)]), scope=scope,
                            variables={"target": "evil.example.net"})
    assert result.requests == [] and result.skipped[0]["reason"] == "out of scope"


def test_without_scope_templated_urls_are_kept_as_templates():
    assert one(collection([item(url="{{baseUrl}}/a?x={{y}}")])).url == "{{baseUrl}}/a?x={{y}}"


# --------------------------------------------------------------------------- #
# Saved responses
# --------------------------------------------------------------------------- #

def test_saved_response_status_is_recorded():
    doc = collection([dict(item(), response=[
        {"name": "ok", "code": 201, "body": "{}"}, {"name": "err", "code": 500},
    ]), dict(item("odd"), response=[{"code": "200"}])])
    first, second = import_postman(doc).requests
    assert (first.response_status, first.saved_responses) == (201, 2)
    assert (second.response_status, second.saved_responses) == (None, 1)


# --------------------------------------------------------------------------- #
# Export and summary
# --------------------------------------------------------------------------- #

def sample_collection():
    return collection(
        [
            {"name": "Users", "item": [
                {"name": "Orders", "item": [item("Get order", "https://api.example.com:8443/o/1?full=1")]},
                item("Create", "https://api.example.com/users", "POST",
                     body={"mode": "raw", "raw": '{"a": 1}', "options": {"raw": {"language": "json"}}}),
            ]},
            item("Login", "https://api.example.com/login", "POST", auth={"type": "noauth"},
                 body={"mode": "urlencoded", "urlencoded": [
                     {"key": "user", "value": "bob smith"}, {"key": "password", "value": PASSWORD}]}),
        ],
        auth={"type": "bearer", "bearer": [{"key": "token", "value": TOKEN}]},
    )


def test_export_is_a_valid_v21_collection_and_redacts_by_default():
    result = import_postman(sample_collection())
    exported = export_postman(result.requests)
    assert exported["info"] == {"name": "RAVEN Recon export", "schema": SCHEMA_V21}
    users = exported["item"][0]
    assert users["name"] == "Users" and users["item"][0]["name"] == "Orders"
    order = users["item"][0]["item"][0]
    assert order["name"] == "Get order"
    assert order["request"]["url"] == {
        "raw": "https://api.example.com:8443/o/1?full=1", "protocol": "https",
        "host": ["api", "example", "com"], "port": "8443", "path": ["o", "1"],
        "query": [{"key": "full", "value": "1"}],
    }
    assert {"key": "Authorization", "value": "[redacted]"} in order["request"]["header"]
    text = dumped(exported)
    assert TOKEN not in text and PASSWORD not in text
    json.loads(json.dumps(exported))                      # plain JSON types only


def test_export_round_trips_through_import_when_not_redacted():
    original = import_postman(sample_collection())
    exported = export_postman(original, name="copy", redact=False)
    again = import_postman(json.dumps(exported))
    assert exported["info"]["name"] == "copy"
    assert [(r.name, r.method, r.url, r.headers, r.body, r.tags) for r in again.requests] == [
        (r.name, r.method, r.url, r.headers, r.body, r.tags)
        for r in sorted(original.requests, key=lambda r: [x.name for x in original.requests].index(r.name))
    ]
    assert again.meta["format"] == "postman-v2.1"


def test_export_keeps_trailing_slashes_templates_and_ipv6_hosts():
    urls = ["https://api.example.com/", "https://api.example.com/a/b/", "https://api.example.com",
            "http://[::1]:8080/x?flag", "{{baseUrl}}/a//b?x={{y}}"]
    requests = [ImportedRequest(method="GET", url=url, name=f"r{i}") for i, url in enumerate(urls)]
    exported = export_postman(requests)
    assert exported["item"][3]["request"]["url"] == {
        "raw": "http://[::1]:8080/x?flag", "protocol": "http", "host": ["[::1]"], "port": "8080",
        "path": ["x"], "query": [{"key": "flag", "value": None}],
    }
    assert exported["item"][4]["request"]["url"]["host"] == ["{{baseUrl}}"]
    assert [r.url for r in import_postman(exported).requests] == urls


def test_export_accepts_plain_imported_requests_and_rejects_other_objects():
    plain = ImportedRequest(
        method="post", url=f"https://u:{PASSWORD}@api.example.com/x?api_key={API_KEY}&q=1",
        headers={"Cookie": "sid=abc", "X-Upstream-Secret": TOKEN, "Content-Type": "application/json"},
        body='{"token": "%s", "page": 2}' % TOKEN, name="", source="har", tags=("har",),
    )
    exported = export_postman([plain])
    entry = exported["item"][0]
    assert entry["name"].startswith("post https://[redacted]@api.example.com/x")
    assert entry["request"]["method"] == "POST"
    assert entry["request"]["body"]["options"]["raw"]["language"] == "json"
    text = dumped(exported)
    for secret in (PASSWORD, API_KEY, TOKEN, "sid=abc"):
        assert secret not in text
    assert TOKEN in dumped(export_postman([plain], redact=False))
    with pytest.raises(TypeError):
        export_postman([{"method": "GET", "url": "https://api.example.com/"}])
    assert export_postman([])["item"] == []


def test_collection_summary_counts_without_secrets():
    doc = sample_collection()
    doc["item"].append(item("Templated", "{{baseUrl}}/x?id={{$guid}}"))
    doc["item"].append(item("Broken", "ftp://files.example.com/x"))
    result = import_postman(doc)
    summary = collection_summary(result)
    assert summary["imported"] == 4 and summary["skipped"] == 1
    assert summary["methods"] == {"GET": 2, "POST": 2}
    assert summary["hosts"] == {"api.example.com": 2, "api.example.com:8443": 1, "{{baseUrl}}": 1}
    assert summary["auth"] == {"bearer": 3, "none": 1}
    assert summary["body_modes"] == {"none": 2, "raw": 1, "urlencoded": 1}
    assert summary["folders"] == 2 and summary["with_body"] == 2
    assert summary["sensitive_headers"] == ["authorization"]
    assert summary["unresolved_variables"] == ["baseUrl"]
    assert summary["dynamic_variables"] == ["$guid"]
    assert summary["skip_reasons"] == {"URL scheme is not http or https": 1}
    assert summary["format"] == "postman-v2.1" and summary["name"] == "Shop API"
    assert TOKEN not in dumped(summary) and PASSWORD not in dumped(summary)
    with pytest.raises(TypeError):
        collection_summary({"requests": []})


def test_collection_summary_works_for_other_importers_results():
    other = ImportResult(source="har", requests=[
        ImportedRequest(method="GET", url="https://api.example.com/a", headers={"Cookie": "x"}),
    ])
    summary = collection_summary(other)
    assert summary["source"] == "har" and summary["imported"] == 1
    assert summary["sensitive_headers"] == ["cookie"] and summary["auth"] == {"none": 1}


# --------------------------------------------------------------------------- #
# Insomnia v4
# --------------------------------------------------------------------------- #

def insomnia_export():
    return {"_type": "export", "__export_format": 4, "resources": [
        {"_id": "wrk_1", "_type": "workspace", "name": "Shop workspace", "parentId": None},
        {"_id": "env_base", "_type": "environment", "parentId": "wrk_1",
         "data": {"base_url": "https://api.example.com", "api": {"token": TOKEN}}},
        {"_id": "env_sub", "_type": "environment", "parentId": "env_base",
         "data": {"base_url": "https://staging.example.com"}},
        {"_id": "fld_1", "_type": "request_group", "parentId": "wrk_1", "name": "Users"},
        {"_id": "req_1", "_type": "request", "parentId": "fld_1", "name": "List users",
         "method": "get", "url": "{{ _.base_url }}/users?sort=asc",
         "parameters": [{"name": "page", "value": "1"}, {"name": "off", "value": "1", "disabled": True}],
         "headers": [{"name": "Accept", "value": "application/json"},
                     {"name": "X-Off", "value": "1", "disabled": True}],
         "authentication": {"type": "bearer", "token": "{{ _.api.token }}", "prefix": ""},
         "body": {}},
        {"_id": "req_2", "_type": "request", "parentId": "wrk_1", "name": "Create user",
         "method": "POST", "url": "{{ _.base_url }}/users",
         "headers": [{"name": "Content-Type", "value": "application/json"}],
         "authentication": {"type": "basic", "username": "svc", "password": PASSWORD, "disabled": True},
         "body": {"mimeType": "application/json", "text": "{\"name\": \"{% uuid 'v4' %}\"}"}},
        {"_id": "req_3", "_type": "request", "parentId": "wrk_1", "name": "Form",
         "method": "POST", "url": "https://api.example.com/form",
         "body": {"mimeType": "application/x-www-form-urlencoded",
                  "params": [{"name": "a", "value": "1"}, {"name": "b", "value": "2", "disabled": True}]}},
        {"_id": "fld_loop_a", "_type": "request_group", "parentId": "fld_loop_b", "name": "A"},
        {"_id": "fld_loop_b", "_type": "request_group", "parentId": "fld_loop_a", "name": "B"},
        {"_id": "req_lost", "_type": "request", "parentId": "fld_loop_a", "name": "Lost",
         "method": "GET", "url": "https://api.example.com/lost"},
        "junk",
    ]}


def test_insomnia_v4_export_is_read_through_the_same_pipeline():
    result = import_postman(json.dumps(insomnia_export()))
    assert result.meta["format"] == "insomnia-v4" and result.meta["name"] == "Shop workspace"
    listing, create, form = result.requests
    assert (listing.name, listing.tags, listing.source) == ("Users / List users", ("Users",), "postman")
    assert listing.url == "https://api.example.com/users?sort=asc&page=1"
    assert listing.headers == {"Accept": "application/json", "Authorization": "Bearer " + TOKEN}
    assert create.headers == {"Content-Type": "application/json"} and create.auth_type == ""
    assert create.body == "{\"name\": \"{% uuid 'v4' %}\"}"
    assert form.body == "a=1" and form.body_mode == "urlencoded"
    warnings = " | ".join(result.warnings)
    assert "template tags" in warnings and "sub-environment" in warnings and "unreachable" in warnings
    assert TOKEN not in dumped([r.to_dict() for r in result.requests])
    assert PASSWORD not in dumped([[r.to_dict(False) for r in result.requests], result.warnings])


def test_insomnia_without_resources_is_malformed():
    with pytest.raises(ImportError_):
        import_postman({"_type": "export", "__export_format": 4, "resources": {}})


# --------------------------------------------------------------------------- #
# Hostile input, determinism, performance
# --------------------------------------------------------------------------- #

def test_wrong_types_everywhere_do_not_crash():
    weird = [1, "s", None, [], {}, True, 2.5, [[]], {"a": {"b": []}}]
    items = []
    for index, value in enumerate(weird):
        items.append({"name": value, "request": {
            "method": value, "url": value, "header": value, "body": value, "auth": value}})
        items.append({"name": f"u{index}", "event": value, "response": value, "request": {
            "url": {"raw": value, "host": value, "path": value, "query": value,
                    "variable": value, "protocol": value, "port": value},
            "header": [value, {"key": value, "value": value}],
            "body": {"mode": value, "raw": value, "urlencoded": value, "formdata": value,
                     "graphql": value, "file": value, "options": value},
            "auth": {"type": "bearer", "bearer": value}}})
        for mode in ("raw", "urlencoded", "formdata", "graphql", "file"):
            for kind in ("bearer", "basic", "apikey", "oauth2", "digest", 7):
                items.append({"name": f"{mode}-{kind}-{index}", "request": {
                    "url": "https://api.example.com/x", "body": {"mode": mode, mode: value},
                    "auth": {"type": kind, str(kind): value}}})
    doc = collection(items, variable=weird, auth={"type": 5}, event=weird)
    for source in (doc, json.dumps(doc)):
        result = import_postman(source, environment={"values": weird}, variables={"a": [1], "b": None})
        assert len(result.requests) + len(result.skipped) == len(items)
        json.dumps([r.to_dict() for r in result.requests])
        json.dumps([result.meta, result.warnings, result.skipped, collection_summary(result)])
        json.dumps(export_postman(result))


def test_warnings_are_bounded():
    items = [item(f"r{i}", url="https://api.example.com/{{v%d}}" % i) for i in range(500)]
    result = import_postman(collection(items))
    assert len(result.requests) == 500
    assert len(result.warnings) <= pm.MAX_WARNINGS
    assert len(result.meta["unresolved_variables"]) <= pm.MAX_LISTED_VARIABLES


def test_output_is_deterministic():
    text = json.dumps(sample_collection())
    runs = []
    for _ in range(3):
        result = import_postman(text, variables={"z": "1", "a": "2"})
        runs.append(dumped([
            [r.to_dict() for r in result.requests], result.skipped, result.warnings, result.meta,
            collection_summary(result), export_postman(result),
        ]))
    assert runs[0] == runs[1] == runs[2]


def test_input_objects_are_not_mutated():
    doc = sample_collection()
    before = json.dumps(doc, sort_keys=True)
    environment = {"values": [{"key": "a", "value": "1"}]}
    import_postman(doc, environment=environment, variables={"b": "2"})
    assert json.dumps(doc, sort_keys=True) == before
    assert environment == {"values": [{"key": "a", "value": "1"}]}


def test_one_megabyte_hostile_collection_completes_quickly():
    hostile_header = "{{" * 2000 + "a" * 200 + "}}" * 2000
    hostile_body = ('"k":"' + "\\" * 64 + "x" * 64) * 40 + "{{a}}" * 200
    entry = {"name": "n" * 50, "request": {
        "method": "POST",
        "url": {"raw": "https://api.example.com/" + "/:x" * 50 + "?" + "&a=b" * 50,
                "query": [{"key": "{{a}}", "value": "{{b}}"}] * 20},
        "header": [{"key": "X-H", "value": hostile_header}],
        "body": {"mode": "raw", "raw": hostile_body},
        "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{a}}{{b}}"}]},
    }, "event": [{"listen": "test", "script": {"exec": ["while(true){}"] * 20}}]}
    count = 1_000_000 // len(json.dumps(entry)) + 1
    doc = collection([entry] * count, variable=[
        {"key": "a", "value": "{{b}}" * 200}, {"key": "b", "value": "{{a}}" * 200 + "z" * 500},
    ])
    text = json.dumps(doc)
    assert len(text) >= 1_000_000
    started = time.perf_counter()
    result = import_postman(text)
    for request in result.requests:
        request.to_dict()
    export_postman(result)
    collection_summary(result)
    assert time.perf_counter() - started < 2.0
    # Every item is accounted for; the expansion budget ends substitution early.
    assert len(result.requests) + len(result.skipped) == count
    assert any("expansion cap" in w for w in result.warnings)


@pytest.mark.parametrize("pattern", [
    '"password":"' + "x" * 5000,
    '"password" : "' + "\\" * 4095,
    '"password":',
    '"' + "k" * 64,
    "{{" + "a " * 63 + "}",
    "{{a}}",
    "{{",
    "password=&",
])
def test_megabyte_hostile_bodies_import_and_redact_quickly(pattern):
    body = pattern * (1_000_000 // len(pattern) + 1)
    doc = collection([item(method="POST", url="https://api.example.com/x?" + "a=b&" * 200,
                           header=[{"key": "X-H", "value": body[:20_000]}],
                           body={"mode": "raw", "raw": body})])
    started = time.perf_counter()
    result = import_postman(json.dumps(doc))
    redacted = result.requests[0].to_dict()
    export_postman(result)
    assert time.perf_counter() - started < 2.0
    assert len(result.requests[0].body) <= pm.MAX_BODY_CHARS
    assert len(redacted["headers"]["X-H"]) <= pm.MAX_HEADER_VALUE_CHARS
