import base64
import builtins
import copy
import json
import os
import re
import socket
import subprocess
import time

import pytest

from raven import toolkit
from raven.importers import har, scope_import
from raven.scope import Scope
from raven.toolkit import OpContext, ops_importers

OPS = ops_importers.operations()
OP_IDS = [op.id for op in OPS]
BY_ID = {op.id: op for op in OPS}
WRAPPED = ("openapi", "graphql_sdl", "har", "postman", "collections_misc", "burp_xml",
           "tool_output", "scope_import")
REQUEST_OPS = ("importers.openapi_import", "importers.graphql_sdl_import", "importers.har_import",
               "importers.postman_import", "importers.collections_misc_import",
               "importers.collections_misc_bruno", "importers.burp_xml_items")

# Fake credentials, always built from pieces so no literal looks like a real one.
TOKEN = "tok" + "A1b2C3d4" * 3
PASSWORD = "hunter" + "2" + "Pass" + "9" * 6
COOKIE = "sess" + "Cookie" + "7" * 10
API_KEY = "key" + "Z9y8X7w6" * 2
CUSTOM = "plain" + "Custom" + "5" * 10
JWT = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NSJ9", "c2ln" + "bmF0dXJlMTIzNDU2"))
SECRETS = (TOKEN, PASSWORD, COOKIE, API_KEY, CUSTOM, JWT)


@pytest.fixture(autouse=True)
def _only_this_module(monkeypatch):
    # Sibling operations modules may be missing or half written: load only this one.
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_importers",))
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def run(op_id, params=None, scope=None):
    out = toolkit.run_operation(op_id, params, context=OpContext(scope=scope))
    json.dumps(out)
    return out


def ok(op_id, params=None, scope=None):
    out = run(op_id, params, scope)
    assert out["ok"] is True, out
    assert "truncated" not in out
    return out["result"]


def fail(op_id, params=None, scope=None, code="invalid_input"):
    out = run(op_id, params, scope)
    assert out["ok"] is False, out
    assert out["error"]["code"] == code, out
    assert "result" not in out
    return out["error"]["message"]


def assert_no_secret(value):
    text = json.dumps(value, ensure_ascii=False)
    for secret in SECRETS:
        assert secret not in text


def example(op_id, **changes):
    params = copy.deepcopy(dict(BY_ID[op_id].example))
    params.update(changes)
    return params


def b64(text):
    return base64.b64encode(text.encode()).decode()


def scope_for(*hosts, exclude=(), ports=(443,)):
    return Scope(include=list(hosts), exclude=list(exclude), ports=list(ports))


# --------------------------------------------------------------------------- inline documents

def openapi_doc(paths=40, server="https://api.example.com/v1"):
    doc = {"openapi": "3.0.3", "info": {"title": "Big", "version": "2"},
           "servers": [{"url": server}],
           "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
           "paths": {}}
    for index in range(paths):
        doc["paths"][f"/things{index}/{{id}}"] = {"get": {
            "operationId": f"getThing{index}", "security": [{"bearer": []}],
            "parameters": [{"name": "id", "in": "path", "required": True,
                            "schema": {"type": "integer"}}]}}
    return doc


def openapi_secret_doc():
    doc = openapi_doc(1)
    doc["paths"]["/login"] = {"post": {
        "parameters": [{"name": "X-Api-Key", "in": "header", "required": True,
                        "schema": {"type": "string"}, "example": API_KEY}],
        "requestBody": {"content": {"application/json": {"schema": {
            "type": "object",
            "properties": {"username": {"type": "string", "example": "bob"},
                           "password": {"type": "string", "example": PASSWORD},
                           "session": {"type": "string", "example": JWT}}}}}}}}
    return doc


def har_entry(method, url, *, headers=(), body=None, mime="application/json", status=200):
    request = {"method": method, "url": url, "httpVersion": "HTTP/1.1",
               "headers": [{"name": n, "value": v} for n, v in headers],
               "queryString": [], "cookies": [], "headersSize": -1, "bodySize": -1}
    if body is not None:
        request["postData"] = {"mimeType": "application/json", "text": body}
    return {"startedDateTime": "2024-01-01T10:00:00.000Z", "time": 5, "request": request,
            "response": {"status": status, "statusText": "", "httpVersion": "HTTP/1.1",
                         "headers": [{"name": "Set-Cookie", "value": "sid=" + COOKIE}],
                         "cookies": [], "content": {"size": 2, "mimeType": mime, **(
                             {"text": json.dumps({"token": TOKEN})} if "json" in mime else {})},
                         "redirectURL": "", "headersSize": -1, "bodySize": 2},
            "cache": {}, "timings": {"send": 1, "wait": 3, "receive": 1}}


def har_doc(entries):
    return json.dumps({"log": {"version": "1.2", "creator": {"name": "t", "version": "1"},
                               "entries": entries}})


def har_secret_doc():
    return har_doc([
        har_entry("POST", "https://app.example.com/api/login?session_token=" + TOKEN + "&page=2",
                  headers=(("Authorization", "Bearer " + JWT), ("Cookie", "sid=" + COOKIE),
                           ("X-Custom-Secret", CUSTOM), ("Content-Type", "application/json")),
                  body=json.dumps({"username": "bob", "password": PASSWORD})),
        har_entry("GET", "https://cdn.example.net/lib.js", mime="application/javascript"),
        har_entry("GET", "https://app.example.com/logo.png", mime="image/png"),
    ])


def burp_item(url_host, path, raw_request, status="200"):
    return ("<item><time>x</time><url><![CDATA[https://" + url_host + path + "]]></url>"
            "<host ip=\"192.0.2.7\">" + url_host + "</host><port>443</port><protocol>https</protocol>"
            "<method><![CDATA[" + raw_request.split(" ", 1)[0] + "]]></method>"
            "<path><![CDATA[" + path + "]]></path><extension>null</extension>"
            "<request base64=\"true\"><![CDATA[" + b64(raw_request) + "]]></request>"
            "<status>" + status + "</status><responselength>0</responselength><mimetype>JSON</mimetype>"
            "<response base64=\"true\"></response><comment></comment></item>")


def burp_items_doc(*items, prolog="<?xml version=\"1.0\"?>\n"):
    return prolog + "<items burpVersion=\"2024.1\" exportTime=\"x\">" + "".join(items) + "</items>"


def burp_secret_items():
    raw = ("POST /api/login?api_key=" + API_KEY + " HTTP/1.1\r\nHost: app.example.com\r\n"
           "Cookie: sid=" + COOKIE + "\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
           "username=bob&password=" + PASSWORD)
    other = "GET / HTTP/1.1\r\nHost: other.example.net\r\n\r\n"
    return burp_items_doc(burp_item("app.example.com", "/api/login?api_key=" + API_KEY, raw),
                          burp_item("other.example.net", "/", other))


BURP_DTD = ("<?xml version=\"1.0\"?>\n<!DOCTYPE items [\n<!ELEMENT items (item*)>\n"
            "<!ATTLIST items burpVersion CDATA \"\">\n]>\n")


def burp_issues_doc(count=1, host="https://app.example.com", severity="High"):
    raw = ("GET /search?q=x&token=" + TOKEN + " HTTP/1.1\r\nHost: app.example.com\r\n"
           "Cookie: sid=" + COOKIE + "\r\n\r\n")
    issue = ("<issue><serialNumber>{n}</serialNumber><type>2097920</type>"
             "<name><![CDATA[Cross-site scripting (reflected)]]></name>"
             "<host ip=\"192.0.2.7\">" + host + "</host><path><![CDATA[/search]]></path>"
             "<location><![CDATA[/search [q parameter]]]></location>"
             "<severity>" + severity + "</severity><confidence>Certain</confidence>"
             "<issueDetail><![CDATA[The value of <b>q</b> is copied.]]></issueDetail>"
             "<requestresponse><request method=\"GET\" base64=\"true\"><![CDATA[" + b64(raw)
             + "]]></request></requestresponse></issue>")
    return ("<?xml version=\"1.0\"?><issues burpVersion=\"2024.1\" exportTime=\"x\">"
            + "".join(issue.replace("{n}", str(n)) for n in range(count)) + "</issues>")


def postman_doc():
    return json.dumps({
        "info": {"name": "Shop", "schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "variable": [{"key": "base", "value": "https://api.example.com"}],
        "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{tok}}", "type": "string"}]},
        "item": [
            {"name": "Users", "item": [
                {"name": "List", "request": {"method": "GET", "url": "{{base}}/users?page=1&api_key=" + API_KEY}},
                {"name": "Login", "request": {
                    "method": "POST",
                    "auth": {"type": "basic", "basic": [{"key": "username", "value": "bob"},
                                                        {"key": "password", "value": PASSWORD}]},
                    "header": [{"key": "Content-Type", "value": "application/json"}],
                    "body": {"mode": "raw", "raw": json.dumps({"user": "bob", "password": PASSWORD,
                                                               "note": "{{missing}}"})},
                    "url": "{{base}}/login"}}]},
            {"name": "External", "request": {"method": "GET", "url": "https://other.example.net/x"}},
        ]})


HTTP_FILE = ("@base = https://api.example.com\n@tok = " + TOKEN + "\n\n"
             "### list\nGET {{base}}/users?page=1\nAuthorization: Bearer {{tok}}\n\n"
             "### login\nPOST {{base}}/login\nContent-Type: application/json\n\n"
             + json.dumps({"user": "bob", "password": PASSWORD}) + "\n\n"
             "### external\nGET https://other.example.net/x\n")

CURL_LIST = ("curl -X POST https://api.example.com/login -H 'Content-Type: application/json' "
             "-H 'Authorization: Bearer " + TOKEN + "' -d '" + json.dumps({"password": PASSWORD}) + "'\n\n"
             "curl 'https://api.example.com/users?token=" + TOKEN + "'\n")

INSOMNIA = json.dumps({"_type": "export", "__export_format": 4, "resources": [
    {"_id": "wrk_1", "_type": "workspace", "name": "W"},
    {"_id": "env_1", "_type": "environment", "parentId": "wrk_1", "data": {"base": "https://api.example.com"}},
    {"_id": "req_1", "_type": "request", "parentId": "wrk_1", "name": "Me", "method": "GET",
     "url": "{{ base }}/me", "headers": [{"name": "X-Api-Key", "value": API_KEY}],
     "authentication": {"type": "bearer", "token": TOKEN}}]})

THUNDER = json.dumps({"client": "Thunder Client", "collectionName": "C", "requests": [
    {"_id": "1", "colId": "c", "name": "Get", "url": "https://api.example.com/x", "method": "GET",
     "headers": [], "auth": {"type": "bearer", "bearer": TOKEN}}]})

BRUNO_FILES = {
    "shop/users/list.bru": ("meta {\n  name: List users\n  type: http\n  seq: 1\n}\n\n"
                            "get {\n  url: https://api.example.com/users\n  body: none\n  auth: bearer\n}\n\n"
                            "auth:bearer {\n  token: " + TOKEN + "\n}\n"),
    "shop/ext.bru": ("meta {\n  name: Ext\n  type: http\n  seq: 2\n}\n\n"
                     "get {\n  url: https://other.example.net/x\n  body: none\n  auth: none\n}\n"),
}

SDL = ("directive @auth(requires: Role = ADMIN) on FIELD_DEFINITION\n"
       "enum Role { ADMIN USER }\n"
       "type User { id: ID! name: String email: String @auth(requires: ADMIN) }\n"
       "input LoginInput { username: String! password: String! = \"" + PASSWORD + "\" }\n"
       "type Query { me: User user(id: ID!): User users(first: Int = 10): [User!]! }\n"
       "type Mutation { login(input: LoginInput!): String }\n"
       "type Subscription { changed: User }\n")

INTROSPECTION = json.dumps({"data": {"__schema": {
    "queryType": {"name": "Query"}, "mutationType": None, "subscriptionType": None,
    "types": [{"kind": "OBJECT", "name": "Query", "fields": [
        {"name": "ping", "args": [], "type": {"kind": "SCALAR", "name": "String", "ofType": None},
         "isDeprecated": False, "deprecationReason": None}],
        "inputFields": None, "interfaces": [], "enumValues": None, "possibleTypes": None}],
    "directives": []}}})

HTTPX = "\n".join(json.dumps(row) for row in (
    {"url": "https://app.example.com/login?token=" + TOKEN, "input": "app.example.com",
     "status_code": 200, "title": "Login", "tech": ["nginx"]},
    {"url": "https://admin.example.com/", "input": "admin.example.com", "status_code": 403},
    {"url": "https://evil.example.net/", "input": "evil.example.net", "status_code": 200}))

NUCLEI = json.dumps({
    "template-id": "exposed-panel", "info": {"name": "Admin panel", "severity": "critical", "tags": ["panel"]},
    "host": "https://app.example.com", "matched-at": "https://app.example.com/admin?key=" + API_KEY,
    "curl-command": "curl -H 'Authorization: Bearer " + TOKEN + "' https://app.example.com/admin",
    "request": "GET /admin HTTP/1.1\r\nCookie: sid=" + COOKIE, "type": "http"})

SCOPE_TEXT = ("In scope:\n*.example.com\napi.example.org\nhttps://shop.example.com/app/*\n"
              "*.com\nlocalhost\nports: 443, 8443\n\nOut of scope:\nadmin.example.com\n")

H1_CSV = ("identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity\n"
          "*.example.com,WILDCARD,,true,true,critical\n"
          "old.example.com,URL,,false,false,none\n"
          "com.example.app,GOOGLE_PLAY_APP_ID,,true,true,high\n")

HOSTILE = {
    "control": "\x00\x01\x02\x1b[31m\x7f" * 200,
    "braces": "{" * 5000,
    "brackets": "[" * 4000 + "]" * 4000,
    "nested_json": "{\"a\":" * 2500 + "1" + "}" * 2500,
    "entity_xml": "<?xml version=\"1.0\"?><!DOCTYPE items [<!ENTITY a \"b\">]><items>&a;</items>",
    "long_line": "A" * 300_000,
    "surrogate": "\ud800 type Query { a: String } \udfff",
    "curl_flags": "curl " + "-H 'a: b' " * 4000,
    "bidi": "\u202e\u2066 In scope: \u0000 *.example.com \ufeff",
    "json_scalar": "12345",
    "json_null": "null",
}


def hostile_params(op_id, text):
    if op_id == "importers.collections_misc_bruno":
        return {"files": {"../../etc/passwd": text, "a/b.bru": text}}
    return {"text": text}


# --------------------------------------------------------------------------- catalogue

def test_module_exposes_only_operations():
    assert ops_importers.__all__ == ["operations"]
    public = [name for name in vars(ops_importers)
              if not name.startswith("_") and getattr(vars(ops_importers)[name], "__module__", "")
              == ops_importers.__name__]
    assert public == ["operations"]


def test_listed_as_builtin_module_and_loads_cleanly():
    assert "ops_importers" in toolkit.BUILTIN_MODULES
    assert toolkit.load_errors() == {}
    assert [op.id for op in toolkit.list_operations("importers")] == sorted(OP_IDS)


def test_ids_are_unique_and_stable():
    assert len(set(OP_IDS)) == len(OP_IDS) >= len(WRAPPED)
    assert [op.id for op in ops_importers.operations()] == OP_IDS


@pytest.mark.parametrize("module", WRAPPED)
def test_every_wrapped_module_has_an_operation(module):
    assert any(op_id.startswith(f"importers.{module}_") for op_id in OP_IDS)


@pytest.mark.parametrize("op_id", OP_IDS)
def test_id_format_group_and_prefix(op_id):
    op = BY_ID[op_id]
    assert re.fullmatch(r"importers\.[a-z][a-z0-9_]*", op_id)
    assert op.group == "importers"
    assert any(op_id.startswith(f"importers.{module}_") for module in WRAPPED)


@pytest.mark.parametrize("op_id", OP_IDS)
def test_title_summary_tags_and_returns(op_id):
    op = BY_ID[op_id]
    assert op.title and len(op.title) <= 40
    assert op.summary.endswith(".") and "offline" in op.summary.lower()
    assert 2 <= len(op.tags) <= 5
    assert all(re.fullmatch(r"[a-z0-9]+", tag) for tag in op.tags)
    assert op.returns in ("json", "signals")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_summaries_do_not_claim_verdicts(op_id):
    text = (BY_ID[op_id].title + " " + BY_ID[op_id].summary).lower()
    assert "vulnerable" not in text and "vulnerabilit" not in text and "exploit" not in text


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_are_valid_and_bounded(op_id):
    op = BY_ID[op_id]
    assert any(p.required for p in op.params)
    for param in op.params:
        assert param.type in toolkit.PARAM_TYPES
        assert param.description and "\n" not in param.description
        if param.type in ("string", "text"):
            assert 0 < param.max_chars <= toolkit.MAX_INPUT_CHARS
        if param.type == "enum":
            assert param.default in param.choices
    assert not {p.name for p in op.params} & {"scope", "path", "file", "url_to_fetch"}


@pytest.mark.parametrize("op_id", OP_IDS)
def test_describe_is_json_serialisable(op_id):
    info = toolkit.describe(BY_ID[op_id])
    assert json.loads(json.dumps(info))["id"] == op_id
    assert info["example"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_runs_ok_and_is_not_trivial(op_id):
    out = run(op_id, dict(BY_ID[op_id].example))
    assert out["ok"] is True, out
    assert out["returns"] == BY_ID[op_id].returns
    assert "truncated" not in out
    assert len(json.dumps(out["result"])) > 100


@pytest.mark.parametrize("op_id", OP_IDS)
def test_examples_use_only_example_hosts(op_id):
    text = json.dumps(dict(BY_ID[op_id].example))
    hosts = set(re.findall(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|dev|app)\b", text.lower()))
    hosts.discard("schema.getpostman.com")          # the Postman schema id, not a target
    assert all(h in ("example.com", "example.org") or h.endswith((".example.com", ".example.org"))
               for h in hosts), hosts


@pytest.mark.parametrize("op_id", REQUEST_OPS)
def test_request_examples_return_requests(op_id):
    result = ok(op_id, dict(BY_ID[op_id].example))
    assert result["requests"] and result["page"]["returned"] == len(result["requests"])
    assert result["page"]["omitted"] == 0 and result["scope_applied"] is False
    assert "Nothing was sent" in result["note"]
    for request in result["requests"]:
        assert request["method"] and request["url"].startswith("https://")
        assert isinstance(request["headers"], dict)


def test_all_examples_run_fast():
    started = time.perf_counter()
    for op in OPS:
        assert toolkit.run_operation(op.id, dict(op.example))["ok"] is True
    assert time.perf_counter() - started < 2.0


def test_results_are_deterministic():
    for op in OPS:
        first = toolkit.run_operation(op.id, dict(op.example))
        second = toolkit.run_operation(op.id, dict(op.example))
        first.pop("elapsed_ms"), second.pop("elapsed_ms")
        assert first == second


# --------------------------------------------------------------------------- bad input

@pytest.mark.parametrize("op_id", OP_IDS)
def test_missing_required_parameter(op_id):
    fail(op_id, {}, code="missing_parameter")
    fail(op_id, None, code="missing_parameter")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_parameters_are_refused(op_id):
    for name in ("scope", "path", "include"):
        fail(op_id, example(op_id, **{name: ["*.example.net"]}), code="unknown_parameter")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_blank_or_wrongly_typed_document(op_id):
    if op_id == "importers.collections_misc_bruno":
        assert "files" in fail(op_id, {"files": {}})
        assert "files" in fail(op_id, {"files": [1, 2]})
        assert "files" in fail(op_id, {"files": {"a.bru": {"nested": 1}}})
        return
    assert "empty" in fail(op_id, {"text": "  \n\t "})
    fail(op_id, {"text": ["not", "text"]})
    fail(op_id, {"text": {"a": 1}})


@pytest.mark.parametrize("name", sorted(HOSTILE))
@pytest.mark.parametrize("op_id", OP_IDS)
def test_hostile_documents_give_an_envelope(op_id, name):
    out = run(op_id, hostile_params(op_id, HOSTILE[name]))
    assert out["ok"] in (True, False)
    if not out["ok"]:
        assert out["error"]["code"] in ("invalid_input", "too_large")
        assert len(out["error"]["message"]) <= 301
    assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS


def test_hostile_documents_are_fast():
    started = time.perf_counter()
    for op_id in OP_IDS:
        for text in HOSTILE.values():
            toolkit.run_operation(op_id, hostile_params(op_id, text))
    assert time.perf_counter() - started < 5.0


@pytest.mark.parametrize("op_id", [i for i in OP_IDS if "limit" in {p.name for p in BY_ID[i].params}])
def test_limit_range_is_enforced(op_id):
    for bad in (0, -1, 100_000, True):
        assert "limit" in fail(op_id, example(op_id, limit=bad))
    assert run(op_id, example(op_id, limit="3"))["ok"] is True


@pytest.mark.parametrize("op_id", [i for i in OP_IDS if "offset" in {p.name for p in BY_ID[i].params}])
def test_offset_range_is_enforced(op_id):
    for bad in (-1, 10**9, False):
        assert "offset" in fail(op_id, example(op_id, offset=bad))
    assert run(op_id, example(op_id, offset=1))["ok"] is True


@pytest.mark.parametrize("op_id", REQUEST_OPS)
def test_body_limit_range_is_enforced(op_id):
    for bad in (-1, 10**7):
        assert "max_body_chars" in fail(op_id, example(op_id, max_body_chars=bad))
    assert run(op_id, example(op_id, max_body_chars=0))["ok"] is True


def test_oversized_document_is_refused_by_the_registry(monkeypatch):
    monkeypatch.setattr(toolkit, "MAX_INPUT_CHARS", 2000)
    fail("importers.har_import", {"text": "x" * 5000}, code="too_large")


def test_importer_rejections_have_no_class_name_prefix():
    message = fail("importers.har_import", {"text": "{\"not\": \"a har\"}"})
    assert "ImportError_" not in message and "Traceback" not in message


# --------------------------------------------------------------------------- paging and bounds

def test_limit_caps_requests_and_reports_omitted():
    result = ok("importers.openapi_import", {"text": json.dumps(openapi_doc(40)), "limit": 7})
    assert len(result["requests"]) == 7
    assert result["page"] == {"offset": 0, "limit": 7, "returned": 7, "total": 40, "omitted": 33}
    assert result["summary"]["imported"] == 40


def test_default_limit_is_applied():
    result = ok("importers.openapi_import", {"text": json.dumps(openapi_doc(80))})
    assert len(result["requests"]) == 50 and result["page"]["omitted"] == 30


def test_offset_pages_through_requests_without_overlap():
    text = json.dumps(openapi_doc(12))
    seen = []
    for offset in (0, 5, 10, 15):
        result = ok("importers.openapi_import", {"text": text, "limit": 5, "offset": offset})
        seen.extend(r["name"] for r in result["requests"])
        assert result["page"]["total"] == 12
        assert result["page"]["omitted"] == 12 - len(result["requests"])
    assert seen == [f"getThing{i}" for i in range(12)]


def test_maximum_limit_stays_under_the_output_cap():
    out = run("importers.openapi_import", {"text": json.dumps(openapi_doc(700)), "limit": 500})
    assert out["ok"] is True and "truncated" not in out
    assert len(out["result"]["requests"]) == 500 and out["result"]["page"]["omitted"] == 200
    assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS


def test_body_is_cut_and_marked():
    body = json.dumps({"comment": "c" * 5000})
    text = har_doc([har_entry("POST", "https://app.example.com/api/a", body=body)])
    request = ok("importers.har_import", {"text": text, "max_body_chars": 100})["requests"][0]
    assert len(request["body"]) == 100 and request["body_truncated"] is True
    assert request["body_chars"] == len(body)
    full = ok("importers.har_import", {"text": text, "max_body_chars": 100_000})
    assert full["requests"][0]["body"] == body and "body_truncated" not in full["requests"][0]
    assert full["output_cuts"] == {"items": 0, "strings": 0}


def test_skipped_list_is_capped_and_counted():
    entries = [har_entry("GET", f"https://app.example.com/img{i}.png", mime="image/png") for i in range(260)]
    result = ok("importers.har_import", {"text": har_doc(entries)})
    assert result["summary"]["skipped"] == 260
    assert len(result["skipped"]) == 200 and result["skipped_omitted"] == 60


def test_long_header_values_are_cut_and_counted():
    text = har_doc([har_entry("GET", "https://app.example.com/api/a", headers=(("X-Trace", "t" * 9000),))])
    result = ok("importers.har_import", {"text": text})
    assert len(result["requests"][0]["headers"]["X-Trace"]) < 4100
    assert result["output_cuts"]["strings"] == 1


def test_shrink_bounds_strings_lists_mappings_and_depth():
    cuts = ops_importers._Cuts()
    deep = current = {}
    for _ in range(40):
        current["n"] = {}
        current = current["n"]
    value = {"text": "x" * 50, "list": list(range(30)), "map": {str(i): i for i in range(30)},
             "deep": deep, "other": object(), "keep": [None, True, 1, 1.5, "s"]}
    out = ops_importers._shrink(value, cuts, items=10, chars=20)
    assert out["text"].startswith("x" * 20) and out["text"].endswith("[+30 chars]")
    assert out["list"] == list(range(10)) and len(out["map"]) == 10
    assert out["keep"] == [None, True, 1, 1.5, "s"]
    assert "nested too deeply" in json.dumps(out)
    assert cuts.strings == 1 and cuts.items == 20 + 20 + 1
    json.dumps(out)


def test_inventory_is_paged():
    result = ok("importers.openapi_inventory", {"text": json.dumps(openapi_doc(9)), "limit": 4, "offset": 8})
    assert [o["operation_id"] for o in result["operations"]] == ["getThing8"]
    assert result["page"] == {"offset": 8, "limit": 4, "returned": 1, "total": 9, "omitted": 8}
    assert "operations" not in result["document"]


def test_tool_output_lists_are_paged_separately():
    text = "\n".join(f"h{i}.example.com" for i in range(30))
    result = ok("importers.tool_output_import", {"text": text, "limit": 10, "offset": 25})
    assert [h["host"] for h in result["hosts"]] == [f"h{i}.example.com" for i in range(25, 30)]
    assert result["page"]["hosts"] == {"returned": 5, "total": 30, "omitted": 25}
    assert result["page"]["urls"] == {"returned": 0, "total": 0, "omitted": 0}
    assert result["summary"]["hosts"] == 30


def test_burp_issues_are_paged():
    result = ok("importers.burp_xml_issues", {"text": burp_issues_doc(6), "limit": 2, "offset": 3})
    assert [i["serial_number"] for i in result["issues"]] == ["3", "4"]
    assert result["page"] == {"offset": 3, "limit": 2, "returned": 2, "total": 6, "omitted": 4}
    assert result["summary"]["issues"] == 6


# --------------------------------------------------------------------------- redaction

def test_har_import_redacts_headers_url_body_and_tokens():
    result = ok("importers.har_import", {"text": har_secret_doc()})
    request = result["requests"][0]
    assert request["headers"]["Authorization"] == "[redacted]"
    assert request["headers"]["Cookie"] == "[redacted]"
    assert request["headers"]["X-Custom-Secret"] == "[redacted]"
    assert request["headers"]["Content-Type"] == "application/json"
    assert "page=2" in request["url"] and "session_token=" in request["url"]
    assert json.loads(request["body"]) == {"username": "bob", "password": "[redacted]"}
    assert_no_secret(result)


def test_har_import_never_returns_response_content():
    result = ok("importers.har_import", {"text": har_secret_doc(), "skip_static": False})
    text = json.dumps(result)
    assert "response_body" not in text and "response_headers" not in text and "Set-Cookie" not in text
    assert result["requests"][0]["response_status"] == 200
    assert_no_secret(result)


def test_har_summary_lists_parameter_names_only():
    result = ok("importers.har_summary", {"text": har_secret_doc()})
    endpoint = result["summary"]["endpoints"][0]
    assert endpoint["path"] == "/api/login" and "session_token" in endpoint["params"]
    assert result["summary"]["methods"] == {"POST": 1, "GET": 1}
    assert_no_secret(result)


def test_har_sanitize_returns_a_redacted_har():
    result = ok("importers.har_sanitize", {"text": har_secret_doc()})
    assert result["log"]["_redacted"] is True and len(result["log"]["entries"]) == 3
    headers = {h["name"]: h["value"] for h in result["log"]["entries"][0]["request"]["headers"]}
    assert headers["Authorization"] == "[redacted]" and headers["Content-Type"] == "application/json"
    assert_no_secret(result)


def test_burp_items_redact_cookie_query_and_form_body():
    result = ok("importers.burp_xml_items", {"text": burp_secret_items()})
    request = result["requests"][0]
    assert request["headers"]["Cookie"] == "[redacted]"
    assert request["headers"]["Host"] == "app.example.com"
    assert request["url"].startswith("https://app.example.com/api/login?api_key=")
    assert request["body"].startswith("username=bob&password=")
    assert_no_secret(result)


def test_burp_issues_redact_evidence():
    result = ok("importers.burp_xml_issues", {"text": burp_issues_doc(2)})
    issue = result["issues"][0]
    assert issue["status"] == "candidate-imported" and issue["severity"] == "high"
    assert issue["evidence"]["request"]["method"] == "GET"
    assert "review candidates" in result["note"]
    assert_no_secret(result)


def test_burp_summary_has_no_secret_values():
    for text in (burp_secret_items(), burp_issues_doc(2)):
        assert_no_secret(ok("importers.burp_xml_summary", {"text": text}))


def test_postman_import_redacts_credentials():
    result = ok("importers.postman_import", {"text": postman_doc(), "variables": {"tok": TOKEN}})
    listing, login = result["requests"][:2]
    assert listing["headers"]["Authorization"] == "[redacted]"
    assert "page=1" in listing["url"] and "api_key=" in listing["url"]
    assert login["headers"]["Authorization"] == "[redacted]"
    assert json.loads(login["body"])["password"] == "[redacted]"
    assert login["auth_type"] == "basic"
    assert_no_secret(result)


def test_postman_summary_has_no_secret_values():
    result = ok("importers.postman_summary", {"text": postman_doc(), "variables": {"tok": TOKEN}})
    assert result["summary"]["auth"] == {"basic": 1, "bearer": 2}
    assert result["summary"]["unresolved_variables"] == ["missing"]
    assert_no_secret(result)


@pytest.mark.parametrize("text,fmt,count", [
    (HTTP_FILE, "http", 3), (CURL_LIST, "curl-list", 2), (INSOMNIA, "insomnia", 1),
    (THUNDER, "thunder-client", 1), (postman_doc(), "postman", 3)])
def test_collections_import_detects_and_redacts(text, fmt, count):
    result = ok("importers.collections_misc_import", {"text": text})
    assert result["format"] == fmt and result["page"]["total"] == count
    assert_no_secret(result)


def test_bruno_import_redacts_bearer_token():
    result = ok("importers.collections_misc_bruno", {"files": BRUNO_FILES})
    by_name = {r["name"]: r for r in result["requests"]}
    request = by_name["shop / users / List users"]
    assert request["headers"]["Authorization"] == "[redacted]" and request["auth_type"] == "bearer"
    assert_no_secret(result)


def test_openapi_examples_with_secrets_are_not_returned():
    text = json.dumps(openapi_secret_doc())
    for op_id in ("importers.openapi_import", "importers.openapi_inventory", "importers.openapi_signals"):
        assert_no_secret(ok(op_id, {"text": text}))
    login = [r for r in ok("importers.openapi_import", {"text": text})["requests"] if r["method"] == "POST"][0]
    assert login["headers"]["X-Api-Key"] == "[redacted]"
    assert json.loads(login["body"])["username"] == "bob"


def test_graphql_default_values_are_redacted():
    result = ok("importers.graphql_sdl_import", {"text": SDL, "endpoint_url": "https://api.example.com/graphql"})
    assert result["page"]["total"] == 4
    assert_no_secret(result)
    assert_no_secret(ok("importers.graphql_sdl_summary", {"text": SDL}))


def test_tool_output_redacts_url_secrets_and_drops_raw_exchange():
    result = ok("importers.tool_output_import", {"text": HTTPX})
    assert result["urls"][0]["url"].startswith("https://app.example.com/login?token=")
    assert_no_secret(result)
    nuclei = ok("importers.tool_output_import", {"text": NUCLEI, "tool": "nuclei"})
    finding = nuclei["findings"][0]
    assert finding["status"] == "candidate-imported" and finding["severity"] == "high"
    assert finding["extra"]["original_severity"] == "critical"
    assert "curl" not in json.dumps(finding).lower()
    assert_no_secret(nuclei)


def test_second_pass_failure_withholds_values(monkeypatch):
    def boom(*args, **kwargs):
        raise ValueError("no redaction available")

    monkeypatch.setattr(har, "export_har", boom)
    result = ok("importers.burp_xml_items", {"text": burp_secret_items()})
    request = result["requests"][0]
    assert request["url"] == "[withheld]" and request["body"] is None
    assert request["redaction"] == "withheld"
    assert set(request["headers"].values()) == {"[withheld]"}
    assert_no_secret(result)


def test_second_pass_mismatch_withholds_values(monkeypatch):
    monkeypatch.setattr(har, "export_har", lambda *a, **k: {"log": {"entries": []}})
    result = ok("importers.har_import", {"text": har_secret_doc()})
    assert result["requests"][0]["url"] == "[withheld]"
    assert_no_secret(result)
    monkeypatch.setattr(har, "export_har",
                        lambda reqs, **k: {"log": {"entries": [{"request": {"headers": []}} for _ in reqs]}})
    result = ok("importers.har_import", {"text": har_secret_doc()})
    assert result["requests"][0]["redaction"] == "withheld"
    assert_no_secret(result)


SECRET_BODIES = {
    "json": json.dumps({"password": PASSWORD}),
    "form": "user=bob&password=" + PASSWORD,
    "spaced_form": "user = bob & x&password=" + PASSWORD,
    "xml": "<login><password>" + PASSWORD + "</password></login>",
    "multipart": "--XX\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\n" + PASSWORD + "\r\n--XX--\r\n",
}
CONTENT_TYPES = ("application/octet-stream", "image/png", "text/plain", "application/xml", "application/json",
                 "application/x-www-form-urlencoded", "multipart/form-data; boundary=XX")


@pytest.mark.parametrize("shape", sorted(SECRET_BODIES))
@pytest.mark.parametrize("ctype", CONTENT_TYPES)
def test_body_secrets_are_masked_whatever_the_declared_type(ctype, shape):
    body = SECRET_BODIES[shape]
    raw = "POST /api/x HTTP/1.1\r\nHost: app.example.com\r\nContent-Type: " + ctype + "\r\n\r\n" + body
    burp = ok("importers.burp_xml_items",
              {"text": burp_items_doc(burp_item("app.example.com", "/api/x", raw))})["requests"][0]
    entry = har_entry("POST", "https://app.example.com/api/x", headers=(("Content-Type", ctype),), body=body)
    entry["request"]["postData"]["mimeType"] = ctype
    captured = ok("importers.har_import", {"text": har_doc([entry])})["requests"][0]
    for request in (burp, captured):
        assert request["headers"]["Content-Type"] == ctype
        assert request["body"] and PASSWORD not in request["body"]


@pytest.mark.parametrize("body", ["{\"a\": 1, \"note\": \"plain text\"}", "a=1&b=two words",
                                  "<p>hello &amp; goodbye = fine</p>", "{\n  \"indent\": true\n}", "x"])
def test_bodies_without_secret_names_are_returned_unchanged(body):
    for ctype in ("text/plain", "application/json", "application/x-www-form-urlencoded"):
        entry = har_entry("POST", "https://app.example.com/api/x", headers=(("Content-Type", ctype),), body=body)
        entry["request"]["postData"]["mimeType"] = ctype
        assert ok("importers.har_import", {"text": har_doc([entry])})["requests"][0]["body"] == body


def test_markup_scrub_masks_secret_named_elements_and_attributes():
    scrub = ops_importers._scrub_markup
    assert scrub("<a><password>" + PASSWORD + "</password><user>bob</user></a>") == \
        "<a><password>[redacted]</password><user>bob</user></a>"
    soap = scrub("<s:Envelope><n:AuthToken x:type=\"t\">" + TOKEN + "</n:AuthToken></s:Envelope>")
    assert soap == "<s:Envelope><n:AuthToken x:type=\"t\">[redacted]</n:AuthToken></s:Envelope>"
    assert scrub("<login user=\"bob\" password=\"" + PASSWORD + "\"/>") == \
        "<login user=\"bob\" password=\"[redacted]\"/>"
    assert scrub("<input csrf_token='" + TOKEN + "'>") == "<input csrf_token='[redacted]'>"
    for untouched in ("<a href=\"https://app.example.com/\">link</a><title>Hello</title>",
                      "<password>[redacted]</password>", "<password>  </password>",
                      "no markup password=\"x\"", "{\"variables\": {\"id\": \"<ID>\"}}"):
        assert scrub(untouched) == untouched


def test_markup_scrub_is_linear_on_hostile_text():
    hostile = ("<" + "A" * 900_000, "<" + ("a" * 80 + " ") * 11_000, "<a>" * 300_000,
               ("<a>" + "x" * 4096) * 200, ("<a " + "x" * 300) * 3000, "<" + "a=\"" * 300_000,
               ("<ab>" + "y" * 100 + "</ac>") * 8000)
    started = time.perf_counter()
    for text in hostile:
        assert len(ops_importers._scrub_markup(text)) == len(text)
    assert time.perf_counter() - started < 2.0
    oversized = "<password>" + "p" * 1_100_000        # above the scan cap: returned as is
    assert ops_importers._scrub_markup(oversized) is oversized


def test_large_capture_is_imported_quickly():
    body = json.dumps({"data": "d" * 20_000, "password": PASSWORD})
    entries = [har_entry("POST", f"https://app.example.com/api/{i}", body=body) for i in range(120)]
    started = time.perf_counter()
    result = ok("importers.har_import", {"text": har_doc(entries), "limit": 500})
    assert time.perf_counter() - started < 2.0
    assert result["page"]["returned"] == 120
    assert_no_secret(result)


def test_scrub_requests_keeps_plain_values_unchanged():
    plain = [{"method": "GET", "url": "https://api.example.com/a?page=2", "body": "{\n  \"a\": 1\n}",
              "headers": {"Accept": "text/html", "X-Api-Key": API_KEY, "cookie": "a=b"}}]
    scrubbed = ops_importers._scrub_requests(plain)[0]
    assert scrubbed["url"] == plain[0]["url"] and scrubbed["body"] == plain[0]["body"]
    assert scrubbed["headers"] == {"Accept": "text/html", "X-Api-Key": "[redacted]", "cookie": "[redacted]"}


# --------------------------------------------------------------------------- scope handling

def test_har_import_reports_out_of_scope_entries():
    scope = scope_for("app.example.com")
    result = ok("importers.har_import", {"text": har_secret_doc()}, scope)
    assert result["scope_applied"] is True and result["page"]["total"] == 1
    assert {"out of scope"} <= {s["reason"] for s in result["skipped"]}
    assert all("cdn.example.net" not in r["url"] for r in result["requests"])
    assert ok("importers.har_import", {"text": har_secret_doc()})["page"]["total"] == 2


def test_openapi_import_and_signals_respect_scope():
    text = json.dumps(openapi_doc(3))
    outside = scope_for("other.example.com")
    result = ok("importers.openapi_import", {"text": text}, outside)
    assert result["requests"] == [] and result["summary"]["skipped"] == 3
    assert all(s["reason"] == "out of scope" for s in result["skipped"])
    assert ok("importers.openapi_inventory", {"text": text}, outside)["operations"] == []
    assert ok("importers.openapi_signals", {"text": text}, outside) == []
    assert len(ok("importers.openapi_import", {"text": text}, scope_for("api.example.com"))["requests"]) == 3


def test_postman_and_collections_respect_scope():
    scope = scope_for("api.example.com")
    result = ok("importers.postman_import", {"text": postman_doc(), "variables": {"tok": TOKEN}}, scope)
    assert result["page"]["total"] == 2 and result["skipped"] == [{"item": "External", "reason": "out of scope"}]
    result = ok("importers.collections_misc_import", {"text": HTTP_FILE}, scope)
    assert result["page"]["total"] == 2 and result["summary"]["skipped"] == 1
    result = ok("importers.collections_misc_bruno", {"files": BRUNO_FILES}, scope)
    assert [r["name"] for r in result["requests"]] == ["shop / users / List users"]


def test_burp_operations_respect_scope():
    scope = scope_for("app.example.com")
    result = ok("importers.burp_xml_items", {"text": burp_secret_items()}, scope)
    assert result["page"]["total"] == 1 and result["skipped"][0]["reason"] == "out of scope"
    assert ok("importers.burp_xml_issues", {"text": burp_issues_doc(2)}, scope)["page"]["total"] == 2
    outside = scope_for("other.example.com")
    assert ok("importers.burp_xml_issues", {"text": burp_issues_doc(2)}, outside)["issues"] == []
    summary = ok("importers.burp_xml_summary", {"text": burp_secret_items()}, outside)["summary"]
    assert summary["imported"] == 0 and summary["skip_reasons"] == {"out of scope": 2}


def test_tool_output_respects_scope():
    scope = scope_for("*.example.com", exclude=("admin.example.com",))
    result = ok("importers.tool_output_import", {"text": HTTPX}, scope)
    assert [h["host"] for h in result["hosts"]] == ["app.example.com"]
    assert result["summary"]["out_of_scope"] == 2 and result["skip_counts"] == {"out of scope": 2}
    assert result["scope_applied"] is True


def test_graphql_endpoint_outside_scope_builds_no_templates():
    params = {"text": SDL, "endpoint_url": "https://api.example.com/graphql"}
    result = ok("importers.graphql_sdl_import", params, scope_for("other.example.com"))
    assert result["requests"] == [] and result["skipped"][0]["reason"] == "out of scope"
    assert result["meta"]["counts"]["queries"] == 3


def test_operations_never_modify_the_scope():
    scope = scope_for("*.example.com", "api.example.org", exclude=("admin.example.com",), ports=(80, 443))
    before = (list(scope.include), list(scope.exclude), list(scope.ports))
    for op in OPS:
        assert run(op.id, dict(op.example), scope)["ok"] is True
    for op_id in ("importers.scope_import_parse", "importers.scope_import_diff"):
        run(op_id, {"text": SCOPE_TEXT}, scope)
    assert (scope.include, scope.exclude, scope.ports) == before


# --------------------------------------------------------------------------- scope proposals

def test_scope_parse_returns_a_proposal_as_data_only():
    result = ok("importers.scope_import_parse", {"text": SCOPE_TEXT})
    proposal = result["proposal"]
    assert proposal["include"] == ["*.example.com", "api.example.org", "shop.example.com"]
    assert proposal["exclude"] == ["admin.example.com"] and proposal["ports"] == [443, 8443]
    assert {r["entry"] for r in proposal["rejected"]} >= {"*.com"}
    assert "localhost" not in proposal["include"]
    assert proposal["needs_review"] is True and proposal["warnings"]
    assert result["applied"] is False and "Nothing was saved" in result["note"]
    assert set(result) == {"proposal", "applied", "output_cuts", "note"}


def test_scope_parse_reads_a_hackerone_csv():
    for platform in ("auto", "hackerone", "hackerone-csv"):
        proposal = ok("importers.scope_import_parse", {"text": H1_CSV, "platform": platform})["proposal"]
        assert proposal["source"] == "hackerone-csv"
        assert proposal["include"] == ["*.example.com"] and proposal["exclude"] == ["old.example.com"]
        assert proposal["non_web_assets"][0]["identifier"] == "com.example.app"


def test_scope_parse_rejects_wrong_platform_and_unknown_choice():
    fail("importers.scope_import_parse", {"text": H1_CSV, "platform": "bugcrowd"})
    assert "must be one of" in fail("importers.scope_import_parse", {"text": H1_CSV, "platform": "nope"})
    fail("importers.scope_import_diff", {"text": "{not json", "platform": "intigriti"})


def test_scope_parse_of_unusable_text_proposes_nothing():
    proposal = ok("importers.scope_import_parse", {"text": "see the policy page for details"})["proposal"]
    assert proposal["include"] == [] and proposal["can_build_scope"] is False


def test_scope_diff_against_the_active_scope():
    active = scope_for("*.example.com", "example.com", exclude=("admin.example.com",), ports=(80, 443))
    result = ok("importers.scope_import_diff", {"text": SCOPE_TEXT}, active)
    assert result["active_scope"] is True and result["applied"] is False
    assert result["diff"]["added_include"] == ["api.example.org", "shop.example.com"]
    assert result["diff"]["removed_include"] == ["example.com"]
    assert result["diff"]["added_ports"] == [8443] and result["diff"]["removed_ports"] == [80]
    assert result["diff"]["widens"] is True and result["diff"]["unchanged"] is False
    assert result["proposal"]["include"] == 3 and result["proposal"]["rejected"] >= 1


def test_scope_diff_without_an_active_scope_lists_everything_as_added():
    result = ok("importers.scope_import_diff", {"text": SCOPE_TEXT})
    assert result["active_scope"] is False
    assert result["diff"]["added_include"] == ["*.example.com", "api.example.org", "shop.example.com"]
    assert result["diff"]["removed_include"] == []


def test_scope_diff_reports_unchanged_for_the_same_rules():
    active = scope_for("*.example.com", "api.example.org", exclude=("blog.example.com",), ports=(80, 443))
    result = ok("importers.scope_import_diff", example("importers.scope_import_diff"), active)
    assert result["diff"]["unchanged"] is True and result["diff"]["widens"] is False


def test_scope_operations_never_build_a_scope(monkeypatch):
    def forbidden(self):
        raise AssertionError("a scope must not be built from a proposal")

    monkeypatch.setattr(scope_import.ScopeProposal, "to_scope", forbidden)
    active = scope_for("example.com")
    assert run("importers.scope_import_parse", {"text": SCOPE_TEXT}, active)["ok"] is True
    assert run("importers.scope_import_diff", {"text": SCOPE_TEXT}, active)["ok"] is True


def test_large_scope_proposal_is_bounded_and_counted():
    text = "In scope:\n" + "\n".join(f"h{i}.example.com" for i in range(2500))
    result = ok("importers.scope_import_parse", {"text": text})
    assert len(result["proposal"]["include"]) == 2000
    assert result["output_cuts"]["items"] >= 500


# --------------------------------------------------------------------------- no side effects

def test_no_network_file_process_or_environment_access(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("an import operation must stay offline and pure")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    monkeypatch.setattr(builtins, "open", forbidden)
    results = [toolkit.run_operation(op.id, dict(op.example)) for op in OPS]
    results.append(toolkit.run_operation("importers.collections_misc_bruno",
                                         {"files": {"/etc/hostname": BRUNO_FILES["shop/ext.bru"]}}))
    results.append(toolkit.run_operation("importers.collections_misc_import",
                                         {"text": "GET https://api.example.com/a\n\n< ./body.json\n"}))
    monkeypatch.undo()
    assert all(out["ok"] is True for out in results), [o for o in results if not o["ok"]]


def test_file_references_are_labels_only():
    result = ok("importers.collections_misc_import",
                {"text": "POST https://api.example.com/upload\nContent-Type: application/json\n\n< /etc/passwd\n"})
    request = result["requests"][0]
    assert "root:" not in json.dumps(result)
    assert request["files"] and result["meta"]["file_references"]["read"] is False


def test_inputs_are_not_mutated():
    files = copy.deepcopy(BRUNO_FILES)
    variables = {"tok": TOKEN}
    ok("importers.collections_misc_bruno", {"files": files, "variables": variables})
    ok("importers.postman_import", {"text": postman_doc(), "variables": variables})
    assert files == BRUNO_FILES and variables == {"tok": TOKEN}


# --------------------------------------------------------------------------- per-module behaviour

def test_openapi_import_builds_templates_and_honours_base_url():
    text = json.dumps(openapi_doc(2))
    result = ok("importers.openapi_import", {"text": text})
    assert [r["url"] for r in result["requests"]] == ["https://api.example.com/v1/things0/1",
                                                     "https://api.example.com/v1/things1/1"]
    assert result["meta"]["title"] == "Big" and "operations" not in result["meta"]
    moved = ok("importers.openapi_import", {"text": text, "base_url": "https://staging.example.com/api"})
    assert moved["requests"][0]["url"] == "https://staging.example.com/api/things0/1"
    fail("importers.openapi_import", {"text": text, "base_url": "ftp://staging.example.com"})


def test_openapi_inventory_lists_declared_security():
    result = ok("importers.openapi_inventory", example("importers.openapi_inventory"))
    by_id = {o["operation_id"]: o for o in result["operations"]}
    assert by_id["getOrder"]["authenticated"] is True and by_id["deleteOrder"]["authenticated"] is False
    assert result["document"]["counts"]["operations"] == 3
    assert "requests" not in result


def test_openapi_signals_are_review_priorities():
    out = run("importers.openapi_signals", example("importers.openapi_signals"))
    assert out["returns"] == "signals" and isinstance(out["result"], list)
    kinds = [s["kind"] for s in out["result"]]
    assert "openapi.operation.no-security" in kinds
    assert all(s["severity"] in ("info", "low", "medium", "high") for s in out["result"])
    assert all("vulnerab" not in s["title"].lower() for s in out["result"])
    assert len(ok("importers.openapi_signals", example("importers.openapi_signals", limit=1))) == 1
    assert "limit" in fail("importers.openapi_signals", example("importers.openapi_signals", limit=5000))


def test_openapi_rejects_documents_that_are_not_specifications():
    for text in ("[1, 2, 3]", "{\"hello\": \"world\"}", "just words"):
        out = run("importers.openapi_import", {"text": text})
        assert out["ok"] is False or out["result"]["requests"] == []


def test_graphql_import_without_endpoint_gives_inventory_only():
    result = ok("importers.graphql_sdl_import", {"text": SDL})
    assert result["requests"] == [] and result["meta"]["counts"]["mutations"] == 1
    assert any("endpoint_url" in w for w in result["warnings"])
    assert result["meta"]["auth"]["in_use"] is True


def test_graphql_import_builds_post_templates():
    result = ok("importers.graphql_sdl_import",
                {"text": SDL, "endpoint_url": "https://api.example.com/graphql", "max_depth": 1})
    assert {r["method"] for r in result["requests"]} == {"POST"}
    names = [r["name"] for r in result["requests"]]
    assert names == ["query me", "query user", "query users", "mutation login"]
    assert json.loads(result["requests"][1]["body"])["operationName"] == "User"


def test_graphql_import_reports_syntax_errors_and_bad_arguments():
    assert "line 1" in fail("importers.graphql_sdl_import", {"text": "type {"})
    assert "max_depth" in fail("importers.graphql_sdl_import", {"text": SDL, "max_depth": 99})
    fail("importers.graphql_sdl_import", {"text": SDL, "endpoint_url": "ftp://api.example.com/graphql"})
    fail("importers.graphql_sdl_import", {"text": SDL, "endpoint_url": "x" * 5000}, code="too_large")


def test_graphql_summary_reads_sdl_and_introspection_json():
    sdl = ok("importers.graphql_sdl_summary", {"text": SDL})
    assert sdl["format"] == "sdl" and sdl["summary"]["counts"]["queries"] == 3
    assert sdl["summary"]["auth_directive_names"] == ["auth"]
    intro = ok("importers.graphql_sdl_summary", {"text": INTROSPECTION})
    assert intro["format"] == "introspection-json" and intro["summary"]["counts"]["queries"] == 1
    fail("importers.graphql_sdl_summary", {"text": "hello world"})


def test_har_import_static_assets_duplicates_and_capture_data():
    entries = [har_entry("GET", "https://app.example.com/api/a"), har_entry("GET", "https://app.example.com/api/a"),
               har_entry("GET", "https://app.example.com/logo.png", mime="image/png")]
    result = ok("importers.har_import", {"text": har_doc(entries)})
    assert result["page"]["total"] == 1 and result["meta"]["duplicates"] == 1
    assert "count:2" in result["requests"][0]["tags"]
    assert result["requests"][0]["capture"]["count"] == 2 and "requests" not in result["meta"]
    assert result["skipped"][0]["reason"].startswith("static asset")
    everything = ok("importers.har_import", {"text": har_doc(entries), "skip_static": False})
    assert everything["page"]["total"] == 2 and everything["skipped"] == []


def test_har_operations_reject_documents_that_are_not_har():
    for op_id in ("importers.har_import", "importers.har_summary", "importers.har_sanitize"):
        fail(op_id, {"text": "{\"log\": 5}"})
        fail(op_id, {"text": "<html></html>"})
    fail("importers.har_import", {"text": har_secret_doc(), "skip_static": "maybe"})


def test_postman_import_substitutes_variables_and_reports_unresolved():
    result = ok("importers.postman_import", {"text": postman_doc(), "variables": {"tok": TOKEN}})
    assert [r["name"] for r in result["requests"]] == ["Users / List", "Users / Login", "External"]
    assert result["requests"][1]["url"] == "https://api.example.com/login"
    assert result["requests"][1]["unresolved"] == ["missing"]
    assert any("missing" in w for w in result["warnings"])
    assert result["meta"]["format"] == "postman-v2.1"


def test_postman_environment_and_variables_precedence():
    schema = "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"
    text = json.dumps({"info": {"name": "E", "schema": schema},
                       "item": [{"name": "A", "request": {"method": "GET", "url": "{{host}}/a/{{id}}"}}]})
    env = {"name": "dev", "values": [{"key": "host", "value": "https://dev.example.com", "enabled": True},
                                     {"key": "id", "value": "1", "enabled": True}]}
    result = ok("importers.postman_import", {"text": text, "environment": env})
    assert result["requests"][0]["url"] == "https://dev.example.com/a/1"
    result = ok("importers.postman_import", {"text": text, "environment": json.dumps(env), "variables": {"id": 7}})
    assert result["requests"][0]["url"] == "https://dev.example.com/a/7"


def test_postman_rejects_bad_variable_shapes():
    assert "variables" in fail("importers.postman_import", {"text": postman_doc(), "variables": ["a"]})
    assert "variables" in fail("importers.postman_import", {"text": postman_doc(), "variables": {"a": {"b": 1}}})
    assert "environment" in fail("importers.postman_import", {"text": postman_doc(), "environment": "5"})
    fail("importers.postman_import", {"text": postman_doc(), "variables": "{not json"})
    fail("importers.postman_summary", {"text": "{\"info\": 1}"})


def test_collections_import_forced_format_and_variable_handling():
    forced = ok("importers.collections_misc_import", {"text": CURL_LIST, "format": "curl-list"})
    assert forced["format"] == "curl-list" and forced["requests"][0]["method"] == "POST"
    warned = ok("importers.collections_misc_import",
                {"text": THUNDER, "format": "thunder-client", "variables": {"a": "b"}})
    assert any("variables are not used" in w for w in warned["warnings"])
    http = ok("importers.collections_misc_import",
              {"text": "GET {{base}}/v/{{id}}\n", "format": "http",
               "variables": {"base": "https://api.example.com", "id": 5}})
    assert http["requests"][0]["url"] == "https://api.example.com/v/5"
    single = ok("importers.collections_misc_import",
                {"text": BRUNO_FILES["shop/ext.bru"], "format": "bruno"})
    assert single["requests"][0]["url"] == "https://other.example.net/x"


def test_collections_import_rejects_unknown_documents_and_formats():
    assert "unrecognised" in fail("importers.collections_misc_import", {"text": "hello world"})
    fail("importers.collections_misc_import", {"text": HTTP_FILE, "format": "insomnia"})
    assert "must be one of" in fail("importers.collections_misc_import", {"text": HTTP_FILE, "format": "postman"})
    assert "variables" in fail("importers.collections_misc_import", {"text": HTTP_FILE, "variables": 5})


def test_bruno_import_uses_paths_as_folder_labels():
    result = ok("importers.collections_misc_bruno", {"files": BRUNO_FILES})
    assert result["format"] == "bruno" and result["page"]["total"] == 2
    assert result["requests"][0]["tags"][0] == "shop"
    variables = ok("importers.collections_misc_bruno",
                   {"files": {"a.bru": "meta {\n  name: A\n  type: http\n}\n\nget {\n  url: {{base}}/a\n}\n"},
                    "variables": {"base": "https://api.example.com"}})
    assert variables["requests"][0]["url"] == "https://api.example.com/a"


@pytest.mark.parametrize("text,expected", [
    (HTTP_FILE, "http"), (CURL_LIST, "curl-list"), (INSOMNIA, "insomnia"), (THUNDER, "thunder-client"),
    (postman_doc(), "postman"), (BRUNO_FILES["shop/ext.bru"], "bruno"), ("hello world", None)])
def test_collections_detect(text, expected):
    result = ok("importers.collections_misc_detect", {"text": text})
    assert result["format"] == expected and result["recognised"] is (expected is not None)
    assert "bruno" in result["known_formats"]
    assert_no_secret(result)


def test_burp_items_dtd_handling():
    with_dtd = burp_items_doc(burp_item("app.example.com", "/a", "GET /a HTTP/1.1\r\nHost: app.example.com\r\n\r\n"),
                              prolog=BURP_DTD)
    assert "allow_burp_dtd" in fail("importers.burp_xml_items", {"text": with_dtd})
    result = ok("importers.burp_xml_items", {"text": with_dtd, "allow_burp_dtd": True})
    assert result["requests"][0]["url"] == "https://app.example.com/a"
    assert result["meta"]["burp_version"] == "2024.1"
    assert ok("importers.burp_xml_summary", {"text": with_dtd, "allow_burp_dtd": True})["format"] == "items"


@pytest.mark.parametrize("op_id", ["importers.burp_xml_items", "importers.burp_xml_issues",
                                  "importers.burp_xml_summary"])
def test_burp_entities_are_always_refused(op_id):
    root = "issues" if op_id.endswith("issues") else "items"
    text = ("<?xml version=\"1.0\"?><!DOCTYPE " + root + " [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>"
            "<" + root + " burpVersion=\"1\">&xxe;</" + root + ">")
    for allow in (False, True):
        message = fail(op_id, {"text": text, "allow_burp_dtd": allow})
        assert "root:" not in message


def test_burp_operations_reject_the_wrong_root_element():
    fail("importers.burp_xml_items", {"text": burp_issues_doc(1)})
    fail("importers.burp_xml_issues", {"text": burp_secret_items()})
    assert "Burp" in fail("importers.burp_xml_summary", {"text": "<?xml version=\"1.0\"?><nmaprun></nmaprun>"})
    fail("importers.burp_xml_items", {"text": "<items><item>"})


def test_burp_issue_severity_is_a_review_priority():
    result = ok("importers.burp_xml_issues", {"text": burp_issues_doc(1, severity="Information")})
    issue = result["issues"][0]
    assert issue["severity"] == "info" and issue["burp_severity"] == "Information"
    assert issue["title"].startswith("Burp reported:")
    assert result["summary"]["by_severity"]["info"] == 1


def test_burp_summary_for_items_and_issues():
    items = ok("importers.burp_xml_summary", {"text": burp_secret_items()})
    assert items["format"] == "items" and items["summary"]["methods"] == {"POST": 1, "GET": 1}
    issues = ok("importers.burp_xml_summary", {"text": burp_issues_doc(3)})
    assert issues["format"] == "issues" and issues["summary"]["by_severity"]["high"] == 3


def test_tool_output_auto_detection_and_forced_tool():
    auto = ok("importers.tool_output_import", {"text": "a.example.com\nb.example.com\n"})
    assert auto["tool"] == "hostlist" and auto["summary"]["hosts"] == 2
    forced = ok("importers.tool_output_import", {"text": "a.example.com\nb.example.com\n", "tool": "subfinder"})
    assert forced["tool"] == "subfinder" and forced["hosts"][0]["source"] == "subfinder"
    naabu = ok("importers.tool_output_import", {"text": "a.example.com:8443\na.example.com:22\n", "tool": "naabu"})
    assert [p["port"] for p in naabu["hosts"][0]["extra"]["ports"]] == [22, 8443] and naabu["urls"] == []


def test_tool_output_unrecognised_text_gives_a_warning_not_an_error():
    result = ok("importers.tool_output_import", {"text": "some words\nthat are not tool output"})
    assert result["tool"] == "unknown" and result["hosts"] == [] and result["warnings"]
    assert "must be one of" in fail("importers.tool_output_import", {"text": "a.example.com", "tool": "metasploit"})


def test_tool_output_refuses_nmap_xml_with_entities():
    text = ("<?xml version=\"1.0\"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>"
            "<nmaprun>&x;</nmaprun>")
    message = fail("importers.tool_output_import", {"text": text, "tool": "nmap"})
    assert "root:" not in message


@pytest.mark.parametrize("text,expected", [
    (HTTPX, "httpx"), (NUCLEI, "nuclei"), ("a.example.com\nb.example.com\n", "hostlist"),
    ("https://a.example.com/x\nhttps://a.example.com/y\n", "urls"), ("?? !! ??", None)])
def test_tool_output_detect(text, expected):
    result = ok("importers.tool_output_detect", {"text": text})
    assert result["tool"] == expected and result["recognised"] is (expected is not None)
    assert "nuclei" in result["known_tools"]
    assert_no_secret(result)
