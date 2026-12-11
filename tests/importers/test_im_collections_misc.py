"""Insomnia, .http, Bruno, Thunder Client and curl-list importers: parsing, variables,
auth, scope, redaction, dispatch and hostile-input guards."""
import base64
import builtins
import json
import socket
import time

import pytest

from raven.importers import ImportError_, ImportedRequest, ImportResult
from raven.importers import collections_misc as cm
from raven.importers.collections_misc import (
    CollectionRequest,
    detect_collection_format,
    import_bruno,
    import_collection,
    import_http_file,
    import_insomnia,
    import_openapi_like_curl_list,
    import_thunder_client,
    result_to_dict,
)
from raven.scope import Scope

# Credential-shaped values are assembled from pieces on purpose.
TOKEN = "sk_" "live_" + "9f8e7d6c5b4a" * 2
API_KEY = "AK" + "IA" + "1234567890ABCDEF"
PASSWORD = "hunter2-" + "very-secret-pass"
CLIENT_SECRET = "cs-" + "0a1b2c3d4e5f" * 2
SCOPE = Scope(include=["*.example.com"], exclude=["admin.example.com"], ports=[443])


def dumped(result):
    """Everything a caller could serialise or log from a result."""
    return json.dumps(result_to_dict(result), sort_keys=True) + repr(result.requests)


def by_name(result, name):
    return next(r for r in result.requests if r.name == name)


# --------------------------------------------------------------------------- #
# Insomnia
# --------------------------------------------------------------------------- #

def insomnia(*resources, **extra):
    doc = {
        "_type": "export",
        "__export_format": 4,
        "resources": [
            {"_id": "wrk_1", "_type": "workspace", "name": "Shop API", "parentId": None},
            *resources,
        ],
    }
    doc.update(extra)
    return doc


def ins_request(ident="req_1", parent="wrk_1", name="Ping", url="https://api.example.com/ping",
                method="GET", **extra):
    return {"_id": ident, "_type": "request", "parentId": parent, "name": name,
            "url": url, "method": method, **extra}


def ins_group(ident, parent="wrk_1", name="Folder", **extra):
    return {"_id": ident, "_type": "request_group", "parentId": parent, "name": name, **extra}


def ins_env(data, ident="env_base", parent="wrk_1", name="Base Environment"):
    return {"_id": ident, "_type": "environment", "parentId": parent, "name": name, "data": data}


def test_insomnia_walks_folders_into_tags_and_name():
    doc = insomnia(
        ins_group("fld_1", name="Users"),
        ins_group("fld_2", parent="fld_1", name="Admin"),
        ins_request(parent="fld_2", name="List", method="get"),
        ins_request("req_2", name="Root"),
    )
    result = import_insomnia(json.dumps(doc))
    assert isinstance(result, ImportResult) and result.source == "insomnia"
    assert result.meta["format"] == "insomnia-v4" and result.meta["name"] == "Shop API"
    assert result.meta["folders"] == 2
    listed = by_name(result, "Users / Admin / List")
    assert isinstance(listed, CollectionRequest) and isinstance(listed, ImportedRequest)
    assert listed.tags == ("Users", "Admin") and listed.method == "GET"
    assert by_name(result, "Root").tags == ()


def test_insomnia_template_tags_resolve_and_unresolved_are_normalised():
    doc = insomnia(
        ins_env({"base_url": "https://api.example.com", "user": {"id": 7}}),
        ins_request(url="{{ _.base_url }}/users/{{ _.user.id }}?q={{ _.missing }}&r={{plain}}"),
    )
    result = import_insomnia(doc)
    request = result.requests[0]
    assert request.url == "https://api.example.com/users/7?q={{missing}}&r={{plain}}"
    assert request.unresolved == ("missing", "plain")
    assert result.meta["unresolved_variables"] == ["missing", "plain"]
    assert any("unresolved variable {{missing}}" in w for w in result.warnings)


def test_insomnia_headers_parameters_and_path_parameters():
    doc = insomnia(ins_request(
        url="https://api.example.com/items/:id?a=1",
        headers=[
            {"name": "Accept", "value": "application/json"},
            {"name": "X-Off", "value": "1", "disabled": True},
            {"name": "bad name", "value": "x"},
        ],
        parameters=[
            {"name": "page", "value": "2"},
            {"name": "skip", "value": "1", "disabled": True},
            {"name": "q", "value": "a b&c"},
        ],
        pathParameters=[{"name": "id", "value": "42"}],
    ))
    result = import_insomnia(doc)
    request = result.requests[0]
    assert request.url == "https://api.example.com/items/42?a=1&page=2&q=a%20b%26c"
    assert request.headers == {"Accept": "application/json"}
    assert any("invalid name" in w for w in result.warnings)


def test_insomnia_json_and_form_bodies():
    doc = insomnia(
        ins_request(name="Json", method="POST",
                    body={"mimeType": "application/json", "text": '{"a": "{{ _.v }}"}'}),
        ins_request("req_2", name="Form", method="POST", body={
            "mimeType": "application/x-www-form-urlencoded",
            "params": [
                {"name": "user", "value": "bob smith"},
                {"name": "off", "value": "1", "disabled": True},
            ],
        }),
    )
    result = import_insomnia(doc, environment={"v": "1"})
    as_json = by_name(result, "Json")
    assert as_json.body == '{"a": "1"}' and as_json.body_mode == "json"
    assert as_json.headers["Content-Type"] == "application/json"
    form = by_name(result, "Form")
    assert form.body == "user=bob+smith" and form.body_mode == "form"
    assert form.headers["Content-Type"] == "application/x-www-form-urlencoded"


def test_insomnia_multipart_lists_files_without_reading(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the importer must not open files")
    monkeypatch.setattr(builtins, "open", refuse)
    doc = insomnia(ins_request(method="POST", body={
        "mimeType": "multipart/form-data",
        "params": [
            {"name": "note", "value": "hello"},
            {"name": "doc", "type": "file", "fileName": "/home/someone/secret.pdf"},
        ],
    }))
    result = import_insomnia(doc)
    request = result.requests[0]
    assert request.body_mode == "multipart"
    assert request.headers["Content-Type"].startswith("multipart/form-data; boundary=")
    assert 'name="note"' in request.body and "hello" in request.body
    assert "[file not read: secret.pdf]" in request.body
    assert request.files == ({"field": "doc", "path": "/home/someone/secret.pdf", "read": False},)
    assert result.meta["file_references"]["count"] == 1
    assert result.meta["file_references"]["read"] is False


def test_insomnia_graphql_body_becomes_json_with_query_and_variables():
    text = json.dumps({"query": "query Q($id: ID!) { user(id: $id) { name } }",
                       "variables": {"id": 5}, "operationName": "Q"})
    doc = insomnia(ins_request(method="POST", body={"mimeType": "application/graphql", "text": text}))
    request = import_insomnia(doc).requests[0]
    payload = json.loads(request.body)
    assert payload["query"].startswith("query Q") and payload["variables"] == {"id": 5}
    assert payload["operationName"] == "Q"
    assert request.body_mode == "graphql" and request.headers["Content-Type"] == "application/json"


def test_insomnia_bearer_basic_and_apikey_auth_become_headers_or_query():
    doc = insomnia(
        ins_request(name="Bearer", authentication={"type": "bearer", "token": TOKEN}),
        ins_request("req_2", name="Basic",
                    authentication={"type": "basic", "username": "bob", "password": PASSWORD}),
        ins_request("req_3", name="KeyHeader",
                    authentication={"type": "apikey", "key": "X-Service-Key", "value": API_KEY,
                                    "addTo": "header"}),
        ins_request("req_4", name="KeyQuery",
                    authentication={"type": "apikey", "key": "api_key", "value": API_KEY,
                                    "addTo": "queryParams"}),
        ins_request("req_5", name="Off",
                    authentication={"type": "bearer", "token": TOKEN, "disabled": True}),
    )
    result = import_insomnia(doc)
    assert by_name(result, "Bearer").headers["Authorization"] == "Bearer " + TOKEN
    expected = base64.b64encode(f"bob:{PASSWORD}".encode()).decode()
    assert by_name(result, "Basic").headers["Authorization"] == "Basic " + expected
    assert by_name(result, "KeyHeader").headers["X-Service-Key"] == API_KEY
    assert by_name(result, "KeyQuery").url.endswith("?api_key=" + API_KEY)
    assert by_name(result, "Off").headers == {} and by_name(result, "Off").auth_type == ""
    assert result.meta["auth_types"] == {"apikey": 2, "basic": 1, "bearer": 1, "none": 1}
    text = dumped(result)
    for secret in (TOKEN, PASSWORD, API_KEY, expected):
        assert secret not in text
    assert by_name(result, "Bearer").to_dict(redact=False)["headers"]["Authorization"].endswith(TOKEN)


def test_insomnia_oauth2_is_noted_and_never_fabricated():
    doc = insomnia(
        ins_request(name="OAuth", authentication={
            "type": "oauth2", "grantType": "client_credentials",
            "accessTokenUrl": "https://auth.example.com/token", "clientSecret": CLIENT_SECRET}),
        ins_request("req_2", name="Signed", authentication={"type": "hawk", "id": "x", "key": "y"}),
    )
    result = import_insomnia(doc)
    oauth = by_name(result, "OAuth")
    assert "Authorization" not in oauth.headers and oauth.credentials == ()
    assert oauth.auth_type == "oauth2"
    notes = result.meta["auth_notes"]
    assert [n["type"] for n in notes] == ["oauth2", "hawk"]
    assert "no token is invented" in notes[0]["note"]
    assert CLIENT_SECRET not in dumped(result)


def test_insomnia_folder_auth_headers_and_environment_are_inherited():
    doc = insomnia(
        ins_env({"host": "https://api.example.com", "tier": "base"}),
        ins_group("fld_1", name="Secure",
                  authentication={"type": "bearer", "token": "{{ _.folder_token }}"},
                  environment={"tier": "folder", "folder_token": TOKEN},
                  headers=[{"name": "X-Team", "value": "red"}, {"name": "Accept", "value": "text/plain"}]),
        ins_request(parent="fld_1", url="{{ _.host }}/{{ _.tier }}",
                    headers=[{"name": "Accept", "value": "application/json"}],
                    authentication={}),
        ins_request("req_2", name="Outside", url="{{ _.host }}/{{ _.tier }}"),
    )
    result = import_insomnia(doc)
    inside = by_name(result, "Secure / Ping")
    assert inside.url == "https://api.example.com/folder"
    assert inside.headers["Authorization"] == "Bearer " + TOKEN
    assert inside.headers["X-Team"] == "red" and inside.headers["Accept"] == "application/json"
    assert inside.auth_source == "folder"
    assert by_name(result, "Outside").url == "https://api.example.com/base"
    assert TOKEN not in dumped(result)


def test_insomnia_sub_environment_by_name_and_mapping_override():
    doc = insomnia(
        ins_env({"host": "https://api.example.com"}),
        ins_env({"host": "https://staging.example.com"}, ident="env_2", parent="env_base", name="Staging"),
        ins_request(url="{{ _.host }}/v1"),
    )
    assert import_insomnia(doc).requests[0].url == "https://api.example.com/v1"
    assert any("sub-environment" in w for w in import_insomnia(doc).warnings)
    staged = import_insomnia(doc, environment="Staging")
    assert staged.requests[0].url == "https://staging.example.com/v1"
    assert staged.meta["environments"]["selected"] == "Staging"
    overridden = import_insomnia(doc, environment={"host": "https://dev.example.com"})
    assert overridden.requests[0].url == "https://dev.example.com/v1"
    as_text = import_insomnia(doc, environment='{"host": "https://text.example.com"}')
    assert as_text.requests[0].url == "https://text.example.com/v1"
    missing = import_insomnia(doc, environment="Nope")
    assert any("not found" in w for w in missing.warnings)


def test_insomnia_cyclic_parent_links_and_deep_nesting_are_skipped():
    chain = [ins_group(f"g{i}", parent=f"g{i + 1}", name=f"n{i}") for i in range(60)]
    doc = insomnia(
        ins_group("a", parent="b"), ins_group("b", parent="a"),
        ins_request(parent="a", name="Looped"),
        *chain,
        ins_request("req_2", parent="g0", name="Deep"),
        ins_request("req_3", name="Fine"),
    )
    result = import_insomnia(doc)
    assert [r.name for r in result.requests] == ["Fine"]
    reasons = {s["item"]: s["reason"] for s in result.skipped}
    assert reasons["Looped"] == "parent links form a cycle"
    assert reasons["Deep"] == "folder nesting exceeds the depth cap"


def test_insomnia_scripts_are_recorded_and_never_executed(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("scripts must never be evaluated")
    monkeypatch.setattr(builtins, "exec", refuse)
    monkeypatch.setattr(builtins, "eval", refuse)
    doc = insomnia(
        ins_group("fld_1", name="F", preRequestScript="insomnia.environment.set('a', 1);"),
        ins_request(parent="fld_1", preRequestScript="raise SystemExit(1)",
                    afterResponseScript="console.log('x')\nconsole.log('y')"),
    )
    result = import_insomnia(doc)
    request = result.requests[0]
    assert [s["kind"] for s in request.scripts] == ["preRequestScript", "afterResponseScript"]
    assert request.scripts[1]["lines"] == 2
    scripts = result.meta["scripts"]
    assert scripts["count"] == 3 and scripts["executed"] is False
    assert "SystemExit" not in dumped(result)
    assert any("never executed" in w for w in result.warnings)


def test_insomnia_scope_filtering_and_unresolved_hosts():
    doc = insomnia(
        ins_request(name="In", url="https://api.example.com/a"),
        ins_request("req_2", name="Excluded", url="https://admin.example.com/a"),
        ins_request("req_3", name="Elsewhere", url="https://evil.test/a"),
        ins_request("req_4", name="Unknown", url="{{ _.host }}/a"),
    )
    result = import_insomnia(doc, scope=SCOPE)
    assert [r.name for r in result.requests] == ["In"]
    reasons = {s["item"]: s["reason"] for s in result.skipped}
    assert reasons["Excluded"] == reasons["Elsewhere"] == "out of scope"
    assert reasons["Unknown"] == "URL has unresolved variables; scope cannot be checked"
    unscoped = import_insomnia(doc)
    assert by_name(unscoped, "Unknown").url == "{{host}}/a"


def test_insomnia_redacts_secret_fields_userinfo_and_environment_secrets():
    doc = insomnia(
        ins_env({"api_token": TOKEN}),
        ins_request(
            method="POST",
            url="https://bob:" + PASSWORD + "@api.example.com/login?access_token=" + API_KEY + "&page=1",
            headers=[{"name": "X-Trace", "value": "trace-{{ _.api_token }}"},
                     {"name": "Cookie", "value": "sid=" + TOKEN}],
            body={"mimeType": "application/json",
                  "text": json.dumps({"username": "bob", "password": PASSWORD})},
        ),
    )
    result = import_insomnia(doc)
    request = result.requests[0]
    assert request.headers["X-Trace"] == "trace-" + TOKEN        # real value kept for replay
    data = request.to_dict()
    assert data["headers"]["Cookie"] == "[redacted]"
    assert data["headers"]["X-Trace"] == "trace-[redacted]"
    assert "access_token=[redacted]" in data["url"] and "page=1" in data["url"]
    assert "[redacted]@api.example.com" in data["url"]
    assert json.loads(data["body"]) == {"username": "bob", "password": "[redacted]"}
    text = dumped(result)
    for secret in (TOKEN, PASSWORD, API_KEY):
        assert secret not in text


def test_insomnia_rejects_documents_that_are_not_v4_exports():
    for bad in ("", "   ", "not json", "[1, 2]", '{"resources": []}', '{"_type": "export"}',
                {"type": "collection.insomnia.rest/5.0", "collection": []}, 12, None):
        with pytest.raises(ImportError_):
            import_insomnia(bad)


def test_insomnia_template_tags_and_non_http_resources_are_reported():
    doc = insomnia(
        ins_request(url="https://api.example.com/{% uuid 'v4' %}"),
        {"_id": "grpc_1", "_type": "grpc_request", "parentId": "wrk_1", "name": "Stream"},
        {"_id": "jar_1", "_type": "cookie_jar", "parentId": "wrk_1"},
        "not a resource",
        {"_type": "request"},
    )
    result = import_insomnia(doc)
    assert any("template tags" in w for w in result.warnings)
    assert {"item": "Stream", "reason": "not an HTTP request"} in result.skipped
    assert result.meta["ignored_resources"] == {"cookie_jar": 1}
    assert {"item": "Untitled request", "reason": "request has no URL"} in result.skipped


def test_insomnia_file_body_and_multiple_workspaces():
    doc = insomnia(
        {"_id": "wrk_2", "_type": "workspace", "name": "Billing", "parentId": None},
        ins_group("fld_1", parent="wrk_2", name="Invoices"),
        ins_request(parent="fld_1", name="Upload", method="PUT",
                    body={"mimeType": "application/octet-stream", "fileName": "/tmp/invoice.bin"}),
        ins_request("req_2", name="Root"),
    )
    result = import_insomnia(doc)
    upload = by_name(result, "Billing / Invoices / Upload")
    assert upload.tags == ("Billing", "Invoices") and upload.body is None
    assert upload.body_mode == "file" and upload.files[0]["path"] == "/tmp/invoice.bin"
    assert by_name(result, "Shop API / Root").tags == ("Shop API",)
    assert any("file is not read" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# .http / .rest files
# --------------------------------------------------------------------------- #

HTTP_SAMPLE = """\
@host = https://api.example.com
@token = {TOKEN}
@base = {{{{host}}}}/v1

### Sign in
# @name login
// @no-redirect
# plain comment
POST {{{{base}}}}/login HTTP/1.1
Content-Type: application/json
X-Request-Id: {{{{$guid}}}}

{{
  "user": "{{{{user}}}}",
  "password": "{PASSWORD}"
}}

> {{%
  client.global.set("auth", response.body.token);
%}}

### List items
GET {{{{base}}}}/items
    ?page=2
    &size={{{{size}}}}
Authorization: Bearer {{{{token}}}}

###
https://api.example.com/health
""".format(TOKEN=TOKEN, PASSWORD=PASSWORD)


def test_http_file_separators_names_and_annotations_in_tags():
    result = import_http_file(HTTP_SAMPLE, variables={"user": "bob"})
    assert result.source == "http-file" and result.meta["format"] == "http"
    assert [r.name for r in result.requests] == ["login", "List items", "request 3"]
    login = result.requests[0]
    assert login.tags == ("@name login", "@no-redirect") == login.annotations
    assert login.method == "POST" and login.http_version == "1.1"
    assert login.url == "https://api.example.com/v1/login"
    assert result.requests[2].method == "GET"
    assert result.requests[2].url == "https://api.example.com/health"


def test_http_file_variables_substitution_and_unresolved_warning():
    result = import_http_file(HTTP_SAMPLE, variables={"user": "bob"})
    login, listing, _ = result.requests
    assert json.loads(login.body) == {"user": "bob", "password": PASSWORD}
    assert login.body_mode == "json"
    assert listing.headers["Authorization"] == "Bearer " + TOKEN
    assert listing.url == "https://api.example.com/v1/items?page=2&size={{size}}"
    assert listing.unresolved == ("size",)
    assert any("unresolved variable {{size}}" in w for w in result.warnings)
    assert result.meta["variables"] == {"file": 3, "caller": 1}
    overridden = import_http_file(HTTP_SAMPLE, variables={"host": "https://dev.example.com"})
    assert overridden.requests[0].url == "https://dev.example.com/v1/login"


def test_http_file_dynamic_variables_stay_in_place():
    text = (
        "POST https://api.example.com/x?ts={{$timestamp}}\n"
        "X-Id: {{$guid}}\n\n"
        '{"n": {{$randomInt 1 10}}, "at": "{{$datetime iso8601}}"}\n'
    )
    result = import_http_file(text)
    request = result.requests[0]
    assert "{{$timestamp}}" in request.url and request.headers["X-Id"] == "{{$guid}}"
    assert "{{$randomInt 1 10}}" in request.body and "{{$datetime iso8601}}" in request.body
    assert request.dynamic == ("$datetime", "$guid", "$randomInt", "$timestamp")
    assert request.unresolved == ()
    assert any("dynamic variable left untouched {{$guid}}" in w for w in result.warnings)


def test_http_file_response_handler_is_skipped_with_a_note():
    result = import_http_file(HTTP_SAMPLE)
    login = result.requests[0]
    assert "client.global" not in (login.body or "")
    assert login.body.rstrip().endswith("}")
    assert login.scripts == ({"kind": "response-handler", "lines": 3, "chars": login.scripts[0]["chars"]},)
    assert result.meta["scripts"]["count"] == 1 and result.meta["scripts"]["executed"] is False
    assert any("never executed" in w for w in result.warnings)
    assert "client.global" not in dumped(result)


def test_http_file_body_file_reference_is_listed_and_never_read(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the importer must not open files")
    monkeypatch.setattr(builtins, "open", refuse)
    text = (
        "POST https://api.example.com/upload\nContent-Type: application/json\n\n"
        "< ./payloads/big.json\n\n"
        ">> ./out/response.json\n"
        "### multi\nPOST https://api.example.com/form\n"
        "Content-Type: multipart/form-data; boundary=xx\n\n"
        '--xx\nContent-Disposition: form-data; name="f"; filename="a.bin"\n\n'
        "<@latin1 /etc/passwd\n--xx--\n"
    )
    result = import_http_file(text)
    first, second = result.requests
    assert first.files == ({"field": "", "path": "./payloads/big.json", "read": False},)
    assert first.body == "< ./payloads/big.json" and first.body_mode == "file"
    assert second.files[0]["path"] == "/etc/passwd"
    assert "<@latin1 /etc/passwd\r\n" in second.body and second.body_mode == "multipart"
    assert result.meta["file_references"]["count"] == 2
    assert any("files are never read" in w for w in result.warnings)
    assert any("nothing is written" in w for w in result.warnings)


def test_http_file_request_line_variants():
    text = (
        "get https://api.example.com/lower\n"
        "###\nPURGE https://api.example.com/cache HTTP/2\n"
        "###\nhttps://api.example.com/a b?q=x y\n"
        "###\nPOST\n"
        "###\nWEBSOCKET wss://api.example.com/ws\n"
        "###\nGET ftp://files.example.com/x\n"
        "###\ncurl https://api.example.com/x\n"
    )
    result = import_http_file(text)
    assert [(r.method, r.url, r.http_version) for r in result.requests] == [
        ("GET", "https://api.example.com/lower", ""),
        ("PURGE", "https://api.example.com/cache", "2"),
        ("GET", "https://api.example.com/a%20b?q=x%20y", ""),
    ]
    assert [s["reason"] for s in result.skipped] == [
        "URL has no host",
        "not an HTTP request",
        "URL scheme is not http or https",
        "curl command inside an HTTP file is not converted",
    ]


def test_http_file_path_only_request_uses_host_header():
    text = (
        "GET /items?x=1\nHost: api.example.com\n"
        "###\nGET /secure\nHost: api.example.com:8443\n"
        "###\nGET /nohost\nAccept: */*\n"
    )
    result = import_http_file(text)
    assert [r.url for r in result.requests] == [
        "http://api.example.com/items?x=1", "https://api.example.com:8443/secure",
    ]
    assert result.skipped == [{"item": "request 3", "reason": "request has a path but no Host header"}]


def test_http_file_form_lines_are_joined_and_graphql_is_wrapped():
    text = (
        "POST https://api.example.com/token\n"
        "Content-Type: application/x-www-form-urlencoded\n\n"
        "grant_type=password\n&username=bob\n&password=" + PASSWORD + "\n"
        "### gql\nPOST https://api.example.com/graphql\nX-Request-Type: GraphQL\n\n"
        "query ($id: ID!) {\n  user(id: $id) { name }\n}\n\n"
        '{"id": 3}\n'
    )
    result = import_http_file(text)
    form, gql = result.requests
    assert form.body == "grant_type=password&username=bob&password=" + PASSWORD
    assert form.to_dict()["body"] == "grant_type=password&username=bob&password=[redacted]"
    payload = json.loads(gql.body)
    assert payload["variables"] == {"id": 3} and payload["query"].startswith("query ($id")
    assert "X-Request-Type" not in gql.headers and gql.body_mode == "graphql"
    assert PASSWORD not in dumped(result)


def test_http_file_redaction_and_header_injection_guard():
    result = import_http_file(HTTP_SAMPLE, variables={"user": "bob", "evil": "a\r\nX-Injected: 1"})
    text = dumped(result)
    assert TOKEN not in text and PASSWORD not in text
    injected = import_http_file(
        "GET https://api.example.com/\nX-A: {{evil}}\n", variables={"evil": "a\r\nX-Injected: 1"}
    )
    assert injected.requests[0].headers == {"X-A": "a  X-Injected: 1"}


def test_http_file_never_reads_process_environment(monkeypatch):
    monkeypatch.setenv("RAVEN_TEST_SECRET", PASSWORD)
    text = (
        "GET https://api.example.com/?a={{$processEnv RAVEN_TEST_SECRET}}\n"
        "X-B: {{$dotenv RAVEN_TEST_SECRET}}\n"
    )
    result = import_http_file(text)
    request = result.requests[0]
    assert "{{$processEnv RAVEN_TEST_SECRET}}" in request.url
    assert request.headers["X-B"] == "{{$dotenv RAVEN_TEST_SECRET}}"
    assert PASSWORD not in dumped(result)


def test_http_file_dynamic_variable_with_a_space_still_passes_scope():
    text = "GET https://api.example.com/items/{{$randomInt 1 10}}?n={{$randomInt 5 9}}\n"
    result = import_http_file(text, scope=SCOPE)
    assert result.skipped == []
    assert result.requests[0].url == "https://api.example.com/items/{{$randomInt 1 10}}?n={{$randomInt 5 9}}"
    assert import_http_file("GET https://evil.test/{{$guid}}\n", scope=SCOPE).requests == []


def test_http_file_variable_cycles_and_expansion_bombs_are_bounded():
    cyclic = "@a = {{b}}\n@b = {{a}}\nGET https://api.example.com/{{a}}\n"
    result = import_http_file(cyclic)
    assert result.requests[0].url == "https://api.example.com/{{a}}"
    assert result.requests[0].unresolved == ("a",)
    assert any("cyclic" in w for w in result.warnings)
    lines = [f"@v{i} = {{{{v{i + 1}}}}}{{{{v{i + 1}}}}}" for i in range(9)] + ["@v9 = " + "x" * 400]
    bomb = "\n".join(lines) + "\nPOST https://api.example.com/\n\n{{v0}}\n"
    started = time.perf_counter()
    grown = import_http_file(bomb)
    assert time.perf_counter() - started < 2
    assert len(grown.requests[0].body) <= cm.MAX_BODY_CHARS
    assert any("cap reached" in w or "truncated" in w for w in grown.warnings)


def test_http_file_argument_validation_and_bytes_input():
    with pytest.raises(ImportError_):
        import_http_file("")
    with pytest.raises(ImportError_):
        import_http_file(None)
    with pytest.raises(TypeError):
        import_http_file("GET https://api.example.com/", variables=["a"])
    result = import_http_file("\ufeffGET https://api.example.com/x\r\nAccept: */*\r\n\r\nhello\r\n".encode())
    request = result.requests[0]
    assert request.url == "https://api.example.com/x"
    assert request.headers == {"Accept": "*/*"} and request.body == "hello"


def test_http_file_pre_request_script_and_comment_only_sections():
    text = (
        "# just notes\n"
        "### scripted\n"
        "< {%\n  request.variables.set('x', '1')\n%}\n"
        "GET https://api.example.com/x\n"
        "# trailing comment line among headers\n"
        "Accept: */*\n"
        "not a header\n"
    )
    result = import_http_file(text)
    request = result.requests[0]
    assert request.name == "scripted" and request.headers == {"Accept": "*/*"}
    assert request.scripts[0]["kind"] == "pre-request"
    assert any("header line without a name" in w for w in result.warnings)


# --------------------------------------------------------------------------- #
# Bruno
# --------------------------------------------------------------------------- #

def bru(*blocks):
    return "\n\n".join(blocks) + "\n"


def block(name, *lines, close="}"):
    opener = "{" if close == "}" else "["
    return name + " " + opener + "\n" + "\n".join("  " + line for line in lines) + "\n" + close


BRU_GET = bru(
    block("meta", "name: Get user", "type: http", "seq: 2"),
    block("get", "url: {{host}}/users/:id?verbose=1", "body: none", "auth: none"),
    block("params:query", "verbose: 1", "fields: name,email", "~debug: true"),
    block("params:path", "id: 42"),
    block("headers", "Accept: application/json", "~X-Disabled: 1", "X-Colon: a:b"),
)


def test_bruno_parses_meta_method_headers_and_query_with_disabled_entries():
    result = import_bruno({"users/get.bru": BRU_GET}, environment={"host": "https://api.example.com"})
    request = result.requests[0]
    assert result.source == "bruno" and request.name == "users / Get user"
    assert request.tags == ("users",) and request.method == "GET"
    assert request.url == "https://api.example.com/users/42?verbose=1&fields=name,email"
    assert request.headers == {"Accept": "application/json", "X-Colon": "a:b"}
    assert request.body is None and request.auth_type == ""


def test_bruno_json_and_text_bodies_keep_inner_braces():
    post = bru(
        block("post", "url: https://api.example.com/users", "body: json"),
        block("body:json", "{", '  "name": "{{name}}",', '  "tags": {"a": 1}', "}"),
    )
    text = bru(
        block("put", "url: https://api.example.com/note"),
        block("body:text", "line one", "  indented {{name}}"),
    )
    result = import_bruno({"a.bru": post, "b.bru": text}, environment={"name": "bob"})
    as_json, as_text = result.requests
    assert json.loads(as_json.body) == {"name": "bob", "tags": {"a": 1}}
    assert as_json.headers["Content-Type"] == "application/json" and as_json.body_mode == "json"
    assert as_text.body == "line one\n  indented bob" and as_text.method == "PUT"
    assert as_text.headers["Content-Type"] == "text/plain"


def test_bruno_form_multipart_and_graphql_bodies():
    form = bru(
        block("post", "url: https://api.example.com/form", "body: formUrlEncoded"),
        block("body:form-urlencoded", "user: bob smith", "password: " + PASSWORD, "~skip: 1"),
    )
    multi = bru(
        block("post", "url: https://api.example.com/upload", "body: multipartForm"),
        block("body:multipart-form", "note: hi", "doc: @file(/home/u/report.pdf)",
              "meta: {} @contentType(application/json)"),
    )
    gql = bru(
        block("post", "url: https://api.example.com/graphql", "body: graphql"),
        block("body:graphql", "query ($id: ID!) {", "  user(id: $id) { name }", "}"),
        block("body:graphql:vars", "{", '  "id": 9', "}"),
    )
    result = import_bruno({"1.bru": form, "2.bru": multi, "3.bru": gql})
    as_form, as_multi, as_gql = result.requests
    assert as_form.body == "user=bob+smith&password=" + PASSWORD
    assert as_form.to_dict()["body"] == "user=bob+smith&password=[redacted]"
    assert as_multi.files == ({"field": "doc", "path": "/home/u/report.pdf", "read": False},)
    assert "[file not read: report.pdf]" in as_multi.body and 'name="note"' in as_multi.body
    assert "Content-Type: application/json" in as_multi.body
    payload = json.loads(as_gql.body)
    assert payload["variables"] == {"id": 9} and "user(id: $id)" in payload["query"]
    assert PASSWORD not in dumped(result)


def test_bruno_bearer_basic_and_apikey_auth_blocks():
    bearer = bru(block("get", "url: https://api.example.com/a", "auth: bearer"),
                 block("auth:bearer", "token: " + TOKEN))
    basic = bru(block("get", "url: https://api.example.com/b", "auth: basic"),
                block("auth:basic", "username: bob", "password: " + PASSWORD))
    key = bru(block("get", "url: https://api.example.com/c", "auth: apikey"),
              block("auth:apikey", "key: api_key", "value: " + API_KEY, "placement: queryparams"))
    oauth = bru(block("get", "url: https://api.example.com/d", "auth: oauth2"),
                block("auth:oauth2", "grant_type: client_credentials", "client_secret: " + CLIENT_SECRET))
    result = import_bruno({"1.bru": bearer, "2.bru": basic, "3.bru": key, "4.bru": oauth})
    one, two, three, four = result.requests
    assert one.headers["Authorization"] == "Bearer " + TOKEN
    assert two.headers["Authorization"] == "Basic " + base64.b64encode(f"bob:{PASSWORD}".encode()).decode()
    assert three.url == "https://api.example.com/c?api_key=" + API_KEY
    assert four.headers == {} and four.auth_type == "oauth2"
    assert result.meta["auth_notes"][0]["type"] == "oauth2"
    text = dumped(result)
    for secret in (TOKEN, PASSWORD, API_KEY, CLIENT_SECRET):
        assert secret not in text


BRU_TREE = {
    "shop/bruno.json": json.dumps({"version": "1", "name": "Shop", "type": "collection"}),
    "shop/collection.bru": bru(
        block("headers", "X-Collection: 1", "Accept: text/plain"),
        block("auth", "mode: bearer"),
        block("auth:bearer", "token: {{token}}"),
        block("vars:pre-request", "tier: collection", "host: https://col.example.com"),
        block("script:pre-request", "console.log('collection')"),
    ),
    "shop/environments/dev.bru": bru(
        block("vars", "host: https://api.example.com", "~off: 1"),
        block("vars:secret", "token", close="]"),
    ),
    "shop/users/folder.bru": bru(block("meta", "name: Users"), block("vars:pre-request", "tier: folder")),
    "shop/users/b-create.bru": bru(
        block("meta", "name: Create", "seq: 1"),
        block("post", "url: {{host}}/users/{{tier}}/{{local}}", "auth: inherit"),
        block("headers", "Accept: application/json"),
        block("vars:pre-request", "local: mine", "~tier: request"),
    ),
    "shop/users/a-list.bru": bru(
        block("meta", "name: List", "seq: 2"),
        block("get", "url: {{host}}/users", "auth: none"),
    ),
    "shop/readme.md": "# notes",
}


def test_bruno_collection_folder_and_environment_layers():
    result = import_bruno(BRU_TREE, environment="dev")
    assert result.meta["name"] == "Shop" and result.meta["folders"] == 1
    assert [r.name for r in result.requests] == ["Users / Create", "Users / List"]   # seq order
    create, listing = result.requests
    assert create.tags == ("Users",)
    assert create.url == "https://api.example.com/users/folder/mine"
    assert create.headers["X-Collection"] == "1" and create.headers["Accept"] == "application/json"
    assert create.headers["Authorization"] == "Bearer {{token}}"
    assert create.auth_source == "collection" and create.unresolved == ("token",)
    assert "Authorization" not in listing.headers
    assert result.meta["environments"] == {"selected": "dev", "available": ["dev"]}
    assert any("secret environment variables" in w for w in result.warnings)
    assert any("not .bru files ignored" in w for w in result.warnings)


def test_bruno_environment_mapping_supplies_secret_and_is_redacted():
    result = import_bruno(BRU_TREE, environment={"token": TOKEN, "host": "https://dev.example.com"})
    create = result.requests[0]
    assert create.url == "https://dev.example.com/users/folder/mine"
    assert create.headers["Authorization"] == "Bearer " + TOKEN
    assert TOKEN not in dumped(result)
    assert any("environment file(s) not applied" in w for w in result.warnings)
    missing = import_bruno(BRU_TREE, environment="prod")
    assert any("not found" in w for w in missing.warnings)
    assert missing.requests[0].url == "https://col.example.com/users/folder/mine"


def test_bruno_unknown_blocks_scripts_and_assertions_are_reported(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("scripts must never be evaluated")
    monkeypatch.setattr(builtins, "exec", refuse)
    monkeypatch.setattr(builtins, "eval", refuse)
    text = bru(
        block("get", "url: https://api.example.com/x"),
        block("script:post-response", "bru.setVar('t', res.body.token)", "if (x) { y() }"),
        block("tests", 'test("ok", function() {', "  expect(res.status).to.equal(200);", "});"),
        block("assert", "res.status: eq 200"),
        block("vars:post-response", "token: res.body.token"),
        block("mystery:block", "a: 1"),
        block("docs", "# Title", "free text"),
    )
    result = import_bruno({"x.bru": text + "stray text\n"})
    request = result.requests[0]
    assert [s["kind"] for s in request.scripts] == ["script:post-response", "tests"]
    assert result.meta["unknown_blocks"] == {"mystery:block": 1}
    assert any("unknown block 'mystery:block'" in w for w in result.warnings)
    assert any("not evaluated" in w for w in result.warnings)
    assert any("outside any block" in w for w in result.warnings)
    assert result.meta["scripts"]["executed"] is False and "setVar" not in dumped(result)


def test_bruno_malformed_files_are_skipped_cleanly():
    files = {
        "ok.bru": bru(block("get", "url: https://api.example.com/ok")),
        "env-only.bru": bru(block("vars", "a: 1")),
        "open.bru": "get {\n  url: https://api.example.com/open\n",
        "nourl.bru": bru(block("post", "body: none")),
        "custom.bru": bru(block("http", "method: purge", "url: https://api.example.com/cache")),
        "multi.bru": bru(block("get", "url: https://api.example.com/m"),
                         block("headers", "X-Long: '''", "    first", "    second", "'''")),
        "bad\\win\\path.bru": bru(block("get", "url: https://api.example.com/win")),
        "notes.txt": "x",
        "": "y",
        "num.bru": 5,
    }
    result = import_bruno(files)
    names = {r.name: r for r in result.requests}
    assert set(names) == {"ok", "open", "custom", "multi", "bad / win / path"}
    assert names["custom"].method == "PURGE"
    assert names["multi"].headers["X-Long"] == "first second"
    reasons = {s["item"]: s["reason"] for s in result.skipped}
    assert reasons["env-only.bru"] == "no HTTP request block found"
    assert reasons["nourl"] == "request has no URL"
    assert any("is not closed" in w for w in result.warnings)
    for bad in (None, "text", [("a.bru", "x")]):
        with pytest.raises(ImportError_):
            import_bruno(bad)


def test_bruno_scope_and_depth_guard():
    deep = "/".join(["d"] * 60) + "/r.bru"
    files = {
        "in.bru": bru(block("get", "url: https://api.example.com/in")),
        "out.bru": bru(block("get", "url: https://evil.test/out")),
        deep: bru(block("get", "url: https://api.example.com/deep")),
    }
    result = import_bruno(files, scope=SCOPE)
    assert [r.name for r in result.requests] == ["in"]
    reasons = sorted(s["reason"] for s in result.skipped)
    assert reasons == ["folder nesting exceeds the depth cap", "out of scope"]


# --------------------------------------------------------------------------- #
# Thunder Client
# --------------------------------------------------------------------------- #

def thunder(*requests, folders=(), **extra):
    doc = {"client": "Thunder Client", "collectionName": "Shop", "version": "1.1",
           "folders": list(folders), "requests": list(requests)}
    doc.update(extra)
    return doc


def tc_request(name="Ping", url="https://api.example.com/ping", method="GET", container="", **extra):
    return {"_id": name, "colId": "col", "containerId": container, "name": name,
            "url": url, "method": method, "headers": [], "params": [], **extra}


def test_thunder_client_folders_params_and_path_parameters():
    doc = thunder(
        tc_request(
            name="Get", container="f2", url="https://api.example.com/users/{id}?page=1",
            headers=[{"name": "Accept", "value": "*/*"},
                     {"name": "X-Off", "value": "1", "isDisabled": True}],
            params=[{"name": "page", "value": "1", "isPath": False},
                    {"name": "extra", "value": "a b", "isPath": False},
                    {"name": "id", "value": "7", "isPath": True},
                    {"name": "off", "value": "1", "isDisabled": True}],
        ),
        folders=[{"_id": "f1", "name": "Users", "containerId": ""},
                 {"_id": "f2", "name": "Admin", "containerId": "f1"}],
    )
    result = import_thunder_client(json.dumps(doc))
    request = result.requests[0]
    assert result.source == "thunder-client" and result.meta["name"] == "Shop"
    assert request.name == "Users / Admin / Get" and request.tags == ("Users", "Admin")
    assert request.url == "https://api.example.com/users/7?page=1&extra=a%20b"
    assert request.headers == {"Accept": "*/*"}


def test_thunder_client_bodies():
    doc = thunder(
        tc_request(name="Json", method="POST", body={"type": "json", "raw": '{"a": 1}', "form": []}),
        tc_request(name="Form", method="POST", body={
            "type": "formencoded", "form": [{"name": "a", "value": "1 2"},
                                             {"name": "b", "value": "x", "isDisabled": True}]}),
        tc_request(name="Multi", method="POST", body={
            "type": "formdata", "form": [{"name": "note", "value": "hi"}],
            "files": [{"name": "doc", "value": "C:\\Users\\u\\a.png"}]}),
        tc_request(name="Gql", method="POST", body={
            "type": "graphql", "graphql": {"query": "{ me { id } }", "variables": '{"x": 1}'}}),
        tc_request(name="Odd", method="POST", body={"type": "protobuf", "raw": "x"}),
    )
    result = import_thunder_client(doc)
    assert by_name(result, "Json").body == '{"a": 1}'
    assert by_name(result, "Json").headers["Content-Type"] == "application/json"
    assert by_name(result, "Form").body == "a=1+2"
    multi = by_name(result, "Multi")
    assert multi.files[0]["path"] == "C:\\Users\\u\\a.png" and "[file not read: a.png]" in multi.body
    assert json.loads(by_name(result, "Gql").body) == {"query": "{ me { id } }", "variables": {"x": 1}}
    assert by_name(result, "Odd").body is None
    assert any("body type 'protobuf' is not supported" in w for w in result.warnings)


def test_thunder_client_auth_variables_and_tests():
    doc = thunder(
        tc_request(name="Bearer", url="{{baseUrl}}/a", auth={"type": "bearer", "bearer": TOKEN},
                   tests=[{"type": "res-code", "custom": "", "action": "equal", "value": "200"}]),
        tc_request(name="Basic", auth={"type": "basic",
                                       "basic": {"username": "bob", "password": PASSWORD}}),
        tc_request(name="Aws", auth={"type": "aws", "aws": {"secretKey": CLIENT_SECRET}}),
        tc_request(name="Key", auth={"type": "apikey", "apikey": {"anything": API_KEY}}),
        settings={"headers": [{"name": "X", "value": "1"}]},
    )
    result = import_thunder_client(doc)
    bearer = by_name(result, "Bearer")
    assert bearer.url == "{{baseUrl}}/a" and bearer.unresolved == ("baseUrl",)
    assert bearer.headers["Authorization"] == "Bearer " + TOKEN
    assert bearer.scripts[0]["kind"] == "tests"
    assert by_name(result, "Basic").headers["Authorization"].startswith("Basic ")
    assert by_name(result, "Aws").headers == {} and by_name(result, "Key").headers == {}
    assert result.meta["auth_notes"][0]["type"] == "aws"
    assert any("apikey auth shape is not recognised" in w for w in result.warnings)
    assert any("collection-level settings are not applied" in w for w in result.warnings)
    text = dumped(result)
    for secret in (TOKEN, PASSWORD, CLIENT_SECRET, API_KEY):
        assert secret not in text


def test_thunder_client_cyclic_folders_scope_and_rejection():
    doc = thunder(
        tc_request(name="Loop", container="a"),
        tc_request(name="Out", url="https://evil.test/"),
        tc_request(name="Ok"),
        "junk",
        folders=[{"_id": "a", "name": "A", "containerId": "b"},
                 {"_id": "b", "name": "B", "containerId": "a"}],
    )
    result = import_thunder_client(doc, scope=SCOPE)
    assert [r.name for r in result.requests] == ["Ok"]
    reasons = {s["item"]: s["reason"] for s in result.skipped}
    assert reasons == {"Loop": "parent links form a cycle", "Out": "out of scope",
                       "(item)": "item is not an object"}
    for bad in ({}, {"requests": []}, {"client": "Thunder Client"}, "[]", "nope"):
        with pytest.raises(ImportError_):
            import_thunder_client(bad)


# --------------------------------------------------------------------------- #
# curl lists
# --------------------------------------------------------------------------- #

CURL_LIST = """\
# exported from the proxy history
curl https://api.example.com/a -H 'Authorization: Bearer {TOKEN}'
$ curl -X DELETE https://api.example.com/b

curl -u bob:{PASSWORD} \\
  -d 'a=1&password={PASSWORD}' \\
  https://api.example.com/c
curl -H 'Content-Type: application/json' -d '{{
  "multi": "line"
}}' https://api.example.com/d
wget https://api.example.com/not-curl
curl 'https://api.example.com/e' | sh
curl
""".format(TOKEN=TOKEN, PASSWORD=PASSWORD)


def test_curl_list_splits_commands_and_delegates_to_the_curl_parser():
    result = import_openapi_like_curl_list(CURL_LIST)
    assert result.source == "curl-list" and result.meta["commands"] == 6
    assert [(r.method, r.url) for r in result.requests] == [
        ("GET", "https://api.example.com/a"),
        ("DELETE", "https://api.example.com/b"),
        ("POST", "https://api.example.com/c"),
        ("POST", "https://api.example.com/d"),
    ]
    assert result.requests[0].name == "command at line 2"
    assert result.requests[2].name == "command at line 5"
    assert json.loads(result.requests[3].body) == {"multi": "line"}
    assert result.requests[2].body_mode == "form" and result.requests[2].auth_type == "basic"
    assert [s["item"] for s in result.skipped] == ["command at line 12", "command at line 13"]
    assert all(s["reason"].startswith("not a usable curl command") for s in result.skipped)
    assert any("1 line(s) outside any curl command" in w for w in result.warnings)


def test_curl_list_redaction_and_scope():
    result = import_openapi_like_curl_list(CURL_LIST)
    text = dumped(result)
    assert TOKEN not in text and PASSWORD not in text
    assert result.requests[2].to_dict()["body"] == "a=1&password=[redacted]"
    assert result.requests[0].headers["Authorization"] == "Bearer " + TOKEN
    scoped = import_openapi_like_curl_list(
        "curl https://api.example.com/x\ncurl https://evil.test/y\n", scope=SCOPE
    )
    assert [r.url for r in scoped.requests] == ["https://api.example.com/x"]
    assert scoped.skipped == [{"item": "command at line 2", "reason": "out of scope"}]


def test_curl_list_without_the_curl_parser_skips_with_a_warning(monkeypatch):
    monkeypatch.setattr(cm, "_parse_curl", None)
    result = import_openapi_like_curl_list("curl https://api.example.com/x\n\ncurl https://api.example.com/y\n")
    assert result.requests == [] and len(result.skipped) == 2
    assert all(s["reason"] == "curl parser unavailable" for s in result.skipped)
    assert any("unavailable" in w for w in result.warnings)


def test_curl_list_notes_extra_urls_and_file_references(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("the importer must not open files")
    monkeypatch.setattr(builtins, "open", refuse)
    text = (
        "curl https://api.example.com/one https://api.example.com/two\n"
        "curl --data-binary @/tmp/payload.json https://api.example.com/upload\n"
    )
    result = import_openapi_like_curl_list(text)
    assert [r.url for r in result.requests] == [
        "https://api.example.com/one", "https://api.example.com/upload",
    ]
    assert any("more than one URL" in w for w in result.warnings)
    assert result.requests[1].files[0]["path"] == "/tmp/payload.json"
    assert result.requests[1].files[0]["read"] is False


def test_curl_list_windows_continuations_and_input_validation():
    text = (
        'curl.exe "https://api.example.com/cmd" ^\n  -H "Accept: */*"\n\n'
        "curl https://api.example.com/ps `\n  -H 'Accept: */*'\n"
    )
    result = import_openapi_like_curl_list(text)
    assert [r.url for r in result.requests] == ["https://api.example.com/cmd", "https://api.example.com/ps"]
    assert all(r.headers == {"Accept": "*/*"} for r in result.requests)
    for bad in ("", "  \n", None, 7):
        with pytest.raises(ImportError_):
            import_openapi_like_curl_list(bad)
    only_noise = import_openapi_like_curl_list("hello\nworld\n")
    assert only_noise.requests == [] and only_noise.meta["commands"] == 0


# --------------------------------------------------------------------------- #
# Detection and dispatch
# --------------------------------------------------------------------------- #

POSTMAN = {
    "info": {"name": "P", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
    "item": [{"name": "Ping", "request": {"method": "GET", "url": "{{base}}/ping"}}],
}


def test_detect_collection_format_recognises_each_format():
    assert detect_collection_format(insomnia()) == "insomnia"
    assert detect_collection_format(json.dumps(insomnia())) == "insomnia"
    assert detect_collection_format(json.dumps(insomnia()).encode()) == "insomnia"
    assert detect_collection_format(thunder()) == "thunder-client"
    assert detect_collection_format(POSTMAN) == "postman"
    assert detect_collection_format({"collection": POSTMAN}) == "postman"
    assert detect_collection_format(HTTP_SAMPLE) == "http"
    assert detect_collection_format("# note\nGET https://api.example.com/\n") == "http"
    assert detect_collection_format("https://api.example.com/x\n") == "http"
    assert detect_collection_format(BRU_GET) == "bruno"
    assert detect_collection_format({"a/b.bru": BRU_GET}) == "bruno"
    assert detect_collection_format(CURL_LIST) == "curl-list"
    assert detect_collection_format("/usr/bin/curl https://api.example.com/\n") == "curl-list"
    assert set(cm.FORMATS) >= {"insomnia", "thunder-client", "postman", "http", "bruno", "curl-list"}


def test_detect_collection_format_returns_none_for_everything_else():
    for other in (None, 5, "", "hello world", "{not json", "[1, 2, 3]", {"a": 1}, {"a.txt": "x"},
                  [], b"\xff\xfe\x00", "{" * 5000, {"requests": []}, "GET\n", "https://example.com/curl is a page"):
        assert detect_collection_format(other) != "postman"
    assert detect_collection_format(None) is None
    assert detect_collection_format("hello world") is None
    assert detect_collection_format("[1, 2, 3]") is None
    assert detect_collection_format({"a": 1}) is None
    assert detect_collection_format("{" * 5000) is None


def test_import_collection_dispatches_to_each_importer():
    env = {"base": "https://api.example.com", "host": "https://api.example.com"}
    cases = [
        (insomnia(ins_request(url="{{ _.base }}/i")), "insomnia", "https://api.example.com/i"),
        ("GET {{base}}/h\n", "http", "https://api.example.com/h"),
        ({"x.bru": bru(block("get", "url: {{base}}/b"))}, "bruno", "https://api.example.com/b"),
        (bru(block("get", "url: {{base}}/single")), "bruno", "https://api.example.com/single"),
        (json.dumps(POSTMAN), "postman", "https://api.example.com/ping"),
    ]
    for source, fmt, url in cases:
        result = import_collection(source, environment=env)
        assert result.meta["detected_format"] == fmt
        assert [r.url for r in result.requests] == [url]
    by_variables = import_collection("GET {{base}}/h\n", environment={"base": "https://a.example.com"},
                                     variables={"base": "https://b.example.com"})
    assert by_variables.requests[0].url == "https://b.example.com/h"
    scoped = import_collection("GET https://evil.test/\n", scope=SCOPE)
    assert scoped.requests == [] and scoped.skipped[0]["reason"] == "out of scope"


def test_import_collection_reports_arguments_a_format_cannot_use():
    result = import_collection(CURL_LIST, environment={"a": "1"})
    assert result.meta["detected_format"] == "curl-list" and len(result.requests) == 4
    assert any("not used by the curl-list importer" in w for w in result.warnings)
    tc = import_collection(thunder(tc_request()), variables={"a": "1"})
    assert tc.meta["detected_format"] == "thunder-client"
    assert any("not used by the thunder-client importer" in w for w in tc.warnings)
    named = import_collection("GET https://api.example.com/\n", environment="dev")
    assert any("must be a mapping" in w for w in named.warnings)


def test_import_collection_errors_and_missing_postman_importer(monkeypatch):
    with pytest.raises(ImportError_):
        import_collection("hello world")
    with pytest.raises(ImportError_):
        import_collection({"a": 1})
    with pytest.raises(TypeError):
        import_collection("GET https://api.example.com/\n", shell="bash")
    with pytest.raises(TypeError):
        import_collection("GET https://api.example.com/\n", variables=[1])
    monkeypatch.setattr(cm, "_postman_importer", lambda: None)
    with pytest.raises(ImportError_, match="Postman importer is unavailable"):
        import_collection(POSTMAN)


# --------------------------------------------------------------------------- #
# Shared behaviour, hostile input, determinism, performance
# --------------------------------------------------------------------------- #

def test_oversized_inputs_raise_a_documented_error(monkeypatch):
    monkeypatch.setattr(cm, "MAX_TEXT_CHARS", 64)
    monkeypatch.setattr(cm, "MAX_JSON_CHARS", 64)
    big = "GET https://api.example.com/" + "a" * 100
    with pytest.raises(ImportError_, match="limit"):
        import_http_file(big, variables=None)
    with pytest.raises(ImportError_, match="limit"):
        import_openapi_like_curl_list("curl https://api.example.com/" + "a" * 100)
    with pytest.raises(ImportError_, match="limit"):
        import_insomnia(json.dumps(insomnia(ins_request())))
    with pytest.raises(ImportError_, match="limit"):
        import_bruno({"a.bru": bru(block("get", "url: https://api.example.com/" + "a" * 100))})
    assert detect_collection_format(json.dumps(insomnia(ins_request()))) is None


def test_default_text_limit_is_enforced_before_parsing():
    # The real cap, without monkeypatching it down.
    with pytest.raises(ImportError_, match="limit"):
        import_http_file("G" * (cm.MAX_TEXT_CHARS + 1))


def test_deeply_nested_and_cyclic_documents_are_rejected():
    with pytest.raises(ImportError_):
        import_insomnia("[" * 200_000)
    with pytest.raises(ImportError_):
        import_thunder_client('{"a":' * 200_000)
    cyclic = insomnia()
    cyclic["resources"].append(cyclic)
    with pytest.raises(ImportError_, match="nested too deeply or is cyclic"):
        import_insomnia(cyclic)
    loop = {}
    loop["self"] = loop
    with pytest.raises(ImportError_):
        import_insomnia(insomnia(ins_request()), environment=loop)
    assert detect_collection_format("[" * 200_000) is None


def test_request_cap_truncates_with_a_warning(monkeypatch):
    monkeypatch.setattr(cm, "MAX_REQUESTS", 3)
    text = "".join(f"###\nGET https://api.example.com/{i}\n" for i in range(10))
    result = import_http_file(text)
    assert len(result.requests) == 3 and result.meta["truncated"] is True
    assert any("import stopped early" in w for w in result.warnings)
    doc = insomnia(*[ins_request(f"r{i}", name=f"n{i}") for i in range(10)])
    assert len(import_insomnia(doc).requests) == 3
    files = {f"{i}.bru": bru(block("get", "url: https://api.example.com/x")) for i in range(10)}
    assert len(import_bruno(files).requests) == 3
    curls = "curl https://api.example.com/x\n" * 10
    assert len(import_openapi_like_curl_list(curls).requests) == 3


def test_warnings_are_capped_and_never_echo_values(monkeypatch):
    text = "".join(f"###\nGET https://api.example.com/{{{{v{i}}}}}\n" for i in range(400))
    result = import_http_file(text)
    assert len(result.warnings) <= cm.MAX_WARNINGS
    assert result.warnings[-1].endswith("more not listed") or "suppressed" in result.warnings[-1]
    assert len(result.meta["unresolved_variables"]) == cm.MAX_LISTED


def test_importers_touch_neither_network_nor_filesystem(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("no I/O is allowed")
    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(builtins, "open", refuse)
    import_insomnia(insomnia(ins_request(url="https://api.example.com/x")))
    import_http_file(HTTP_SAMPLE)
    import_bruno(BRU_TREE, environment="dev")
    import_thunder_client(thunder(tc_request()))
    import_openapi_like_curl_list(CURL_LIST)
    import_collection(POSTMAN)


def test_output_is_deterministic():
    doc = insomnia(
        ins_env({"host": "https://api.example.com", "api_token": TOKEN}),
        ins_group("fld_1", name="A"),
        ins_request(parent="fld_1", url="{{ _.host }}/x?t={{ _.api_token }}&m={{ _.zz }}&n={{ _.aa }}"),
    )
    runs = [
        (lambda: import_insomnia(doc)),
        (lambda: import_http_file(HTTP_SAMPLE)),
        (lambda: import_bruno(dict(reversed(list(BRU_TREE.items()))), environment="dev")),
        (lambda: import_thunder_client(thunder(tc_request(url="{{b}}/{{a}}")))),
        (lambda: import_openapi_like_curl_list(CURL_LIST)),
    ]
    for run in runs:
        first, second = result_to_dict(run()), result_to_dict(run())
        assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
    assert result_to_dict(import_bruno(BRU_TREE, environment="dev")) == result_to_dict(runs[2]())


def test_result_to_dict_shape_and_unredacted_option():
    result = import_http_file("GET https://api.example.com/?token=" + TOKEN + "\nCookie: a=" + TOKEN + "\n")
    data = result_to_dict(result)
    assert set(data) == {"source", "summary", "requests", "skipped", "warnings", "meta"}
    assert data["summary"] == result.summary()
    assert TOKEN not in json.dumps(data)
    assert data["requests"][0]["url"] == "https://api.example.com/?token=[redacted]"
    raw = result_to_dict(result, redact=False)
    assert raw["requests"][0]["headers"]["Cookie"] == "a=" + TOKEN
    assert TOKEN not in repr(result.requests[0])
    with pytest.raises(TypeError):
        result_to_dict({"requests": []})


def test_invalid_methods_hosts_and_long_urls_are_skipped():
    text = (
        "GET https://api.example.com/" + "a" * (cm.MAX_URL_CHARS + 10) + "\n"
        "###\nGET http://bad host/x\n"
        "###\nGET {{nothing}}\n"
    )
    result = import_http_file(text)
    assert [r.url for r in result.requests] == ["{{nothing}}"]
    assert [s["reason"] for s in result.skipped] == ["URL exceeds the length cap", "URL host is not valid"]
    doc = insomnia(ins_request(method="GE T"), ins_request("r2", name="NoUrl", url=""),
                   ins_request("r3", name="Js", url="javascript:alert(1)//x"))
    reasons = [s["reason"] for s in import_insomnia(doc).skipped]
    assert reasons == ["method is not a valid HTTP token", "request has no URL",
                       "URL scheme is not http or https"]


def test_hostile_one_megabyte_inputs_finish_quickly():
    size = 1_000_000
    resources = [ins_group(f"g{i}", parent=f"g{i + 1}") for i in range(4000)]
    resources += [ins_request(f"r{i}", parent=f"g{i}", url="{{ _.a }}" * 20) for i in range(4000)]
    hostile = [
        lambda: import_http_file("GET https://a.example.com/" + "{{" * (size // 2)),
        lambda: import_http_file("###\n" * (size // 4)),
        lambda: import_http_file("GET " + " " * size + "x"),
        lambda: import_http_file("POST https://a.example.com/\n\n" + "> {%\n" * (size // 5)),
        lambda: import_http_file("@a = {{a}}{{b}}\n@b = {{a}}{{a}}\n" * (size // 32) + "GET https://a.example.com/{{a}}"),
        lambda: import_http_file("GET https://a.example.com/\n" + "A: b\n" * (size // 5)),
        lambda: import_openapi_like_curl_list("curl '" + "\n" * size),
        lambda: import_openapi_like_curl_list(("/" * 300 + "curl\n") * (size // 305)),
        lambda: import_openapi_like_curl_list("curl https://a.example.com/ \\\n" * (size // 30)),
        lambda: import_bruno({"a.bru": "get {\n" * (size // 6)}),
        lambda: import_bruno({"a.bru": "get {\n  url: '''\n" + "x\n" * (size // 2)}),
        lambda: import_bruno({"a.bru": "headers {\n" + "  a: {{b}}\n" * (size // 11) + "}\n"}),
        lambda: import_insomnia(insomnia(*resources)),
        lambda: detect_collection_format("x\n" * (size // 2)),
        lambda: detect_collection_format('{"a":' * (size // 5)),
    ]
    for run in hostile:
        started = time.perf_counter()
        try:
            run()
        except ImportError_:
            pass
        assert time.perf_counter() - started < 2.0
