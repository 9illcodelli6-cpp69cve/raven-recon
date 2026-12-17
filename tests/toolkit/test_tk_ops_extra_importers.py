"""Tests for raven.toolkit.ops_extra_importers (scanner reports, proto, WSDL/WADL, evidence pack)."""
from __future__ import annotations

import base64
import builtins
import copy
import hashlib
import io
import json
import os
import re
import socket
import subprocess
import time
import zipfile

import pytest

from raven import toolkit
from raven.scope import Scope
from raven.toolkit import OpContext, ops_extra_importers

OPS = ops_extra_importers.operations()
OP_IDS = [op.id for op in OPS]
BY_ID = {op.id: op for op in OPS}
WRAPPED = {"scanner_reports": "importers", "proto": "importers", "wsdl": "importers",
           "evidence_pack": "reportkit"}
PACK_OPS = ("reportkit.evidence_pack_build", "reportkit.evidence_pack_preflight",
            "reportkit.evidence_pack_index")
PAGED_OPS = ("importers.scanner_reports_import", "importers.proto_import",
             "importers.wsdl_import", "importers.wsdl_inventory")

# Fake credentials, always built from pieces so no literal looks like a real one.
TOKEN = "tok" + "A1b2C3d4" * 3
PASSWORD = "hunter" + "2" + "Pass" + "9" * 6
COOKIE = "sess" + "Cookie" + "7" * 10
JWT = ".".join(("eyJ" + "hbGciOiJIUzI1NiJ9", "eyJ" + "zdWIiOiIxMjM0NSJ9", "c2ln" + "bmF0dXJlMTIzNDU2"))
SECRETS = (TOKEN, PASSWORD, COOKIE, JWT)
BEARER = "Authorization: " + "Bearer " + TOKEN


@pytest.fixture(autouse=True)
def _only_this_module(monkeypatch):
    # Sibling operations modules may be missing or half written: load only this one.
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_extra_importers",))
    toolkit.reset_registry()
    yield
    toolkit.reset_registry()


def run(op_id, params=None, scope=None, now=None):
    out = toolkit.run_operation(op_id, params, context=OpContext(scope=scope, now=now))
    json.dumps(out)
    return out


def ok(op_id, params=None, scope=None, now=None):
    out = run(op_id, params, scope, now)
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


def b64(data):
    if isinstance(data, str):
        data = data.encode()
    return base64.b64encode(data).decode("ascii")


def scope_for(*hosts):
    return Scope(include=list(hosts), exclude=[], ports=[443])


# --------------------------------------------------------------------------- inline documents

def zap_doc(count=3, host="app.example.com", desc="A header is missing.", secrets=False):
    alerts = []
    for index in range(count):
        uri = "https://%s/p/%d?x=1" % (host, index)
        evidence = ""
        text = desc
        if secrets:
            uri = "https://%s/p/%d?session_token=%s&x=1" % (host, index, TOKEN)
            evidence = BEARER + " and " + JWT
            text = desc + " password=" + PASSWORD
        alerts.append({
            "pluginid": str(1000 + index), "alert": "Alert %d" % index, "riskcode": str(index % 4),
            "confidence": "2", "desc": "<p>" + text + "</p>",
            "instances": [{"uri": uri, "method": "GET", "param": "q", "evidence": evidence}],
            "solution": "<p>" + desc + "</p>", "reference": "", "cweid": "79",
        })
    return json.dumps({"@version": "2.14.0", "site": [{
        "@name": "https://" + host, "@host": host, "@port": "443", "@ssl": "true",
        "alerts": alerts}]})


SEMGREP = json.dumps({"results": [{
    "check_id": "python.lang.security.audit.eval", "path": "app/views.py",
    "start": {"line": 10, "col": 5}, "end": {"line": 10, "col": 20},
    "extra": {"message": "eval used", "severity": "ERROR", "metadata": {"cwe": ["CWE-95"]},
              "lines": "eval(x) # token=" + TOKEN}}], "errors": [], "version": "1.0"})

SARIF = json.dumps({"version": "2.1.0", "runs": [{
    "tool": {"driver": {"name": "CodeScan",
                        "rules": [{"id": "R1", "shortDescription": {"text": "Hardcoded value"}}]}},
    "results": [{"ruleId": "R1", "level": "error",
                 "message": {"text": "Hardcoded value found, token=" + TOKEN},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/app.py"},
                                                     "region": {"startLine": 3}}}]}]}]})

CSV = ("Vuln Name,Risk,Where,Notes\n"
       "Open redirect,High,https://app.example.com/r?next=x,=cmd|' /C calc'!A0\n"
       "Weak TLS,low,app.example.com,password=" + PASSWORD + "\n")
CSV_MAPPING = {"title": "Vuln Name", "severity": "Risk", "url": "Where", "description": 3}

PROTO = (
    'syntax = "proto3";\n'
    "package auth.v1;\n"
    "message Device { string label = 1; bytes fingerprint = 2; }\n"
    "message Login {\n"
    "  string user = 1;\n"
    "  string password = 2;\n"
    "  string api_token = 3;\n"
    "  bytes session_key = 4;\n"
    "  Device device = 5;\n"
    "  repeated string notes = 6;\n"
    "  int64 attempt = 7;\n"
    "}\n"
    "message LoginReply { string status = 1; }\n"
    "service AuthService {\n"
    "  rpc SignIn(Login) returns (LoginReply);\n"
    "  rpc Watch(Login) returns (stream LoginReply);\n"
    "}\n"
)

PROTO_WITH_SECRETS = (
    'syntax = "proto3";\n'
    "package a.v1;\n"
    'option (a.api_key) = "%s";\n'
    "// %s\n"
    'message Req { string q = 1 [(a.default_token) = "%s"]; string password = 2; }\n'
    "message Res { string r = 1; }\n"
    'service S { rpc Do(Req) returns (Res) { option (a.note) = "password=%s"; } }\n'
) % (TOKEN, BEARER, TOKEN, PASSWORD)

PROTO_FILES = {
    "/etc/passwd": 'syntax = "proto3"; package a; import "b.proto"; '
                   "service S { rpc Get(b.Req) returns (b.Res); }",
    "b.proto": 'syntax = "proto3"; package b; message Req { string id = 1; } '
               "message Res { string v = 1; }",
}


def varint(number):
    out = bytearray()
    while True:
        low = number & 0x7F
        number >>= 7
        if number:
            out.append(low | 0x80)
        else:
            out.append(low)
            return bytes(out)


def f_len(number, payload):
    if isinstance(payload, str):
        payload = payload.encode()
    return varint(number << 3 | 2) + varint(len(payload)) + payload


def f_int(number, value):
    return varint(number << 3) + varint(value)


SESSION_KEY = bytes(range(200, 240))
FINGERPRINT = bytes(range(128, 168))
LOGIN = (f_len(1, "alice") + f_len(2, PASSWORD) + f_len(3, TOKEN) + f_len(4, SESSION_KEY)
         + f_len(5, f_len(1, "laptop") + f_len(2, FINGERPRINT))
         + f_len(6, "hello") + f_len(6, BEARER) + f_len(6, JWT) + f_int(7, 3))


def grpc_frame(payload, flags=0):
    return bytes([flags]) + len(payload).to_bytes(4, "big") + payload


TRAILERS = ("grpc-status: 0\r\nauthorization: Bearer %s\r\nset-cookie: sid=%s\r\n"
            % (TOKEN, COOKIE)).encode()
FRAMES = grpc_frame(LOGIN) + grpc_frame(TRAILERS, 0x80)

WSDL = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<definitions name="AccountService" targetNamespace="http://example.com/accounts"\n'
    '    xmlns="http://schemas.xmlsoap.org/wsdl/"\n'
    '    xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"\n'
    '    xmlns:tns="http://example.com/accounts"\n'
    '    xmlns:xsd="http://www.w3.org/2001/XMLSchema">\n'
    "  <documentation>Call with %(bearer)s</documentation>\n"
    "  <types>\n"
    '    <xsd:schema targetNamespace="http://example.com/accounts" elementFormDefault="qualified">\n'
    '      <xsd:element name="GetAccount"><xsd:complexType><xsd:sequence>\n'
    '        <xsd:element name="accountId" type="xsd:int"/>\n'
    '        <xsd:element name="comment" type="xsd:string" default="%(jwt)s"/>\n'
    '        <xsd:element name="password" type="xsd:string" default="%(password)s"/>\n'
    '        <xsd:element name="sessionToken" type="xsd:string" fixed="%(token)s"/>\n'
    "      </xsd:sequence></xsd:complexType></xsd:element>\n"
    '      <xsd:element name="GetAccountResponse"><xsd:complexType><xsd:sequence>\n'
    '        <xsd:element name="balance" type="xsd:decimal"/>\n'
    "      </xsd:sequence></xsd:complexType></xsd:element>\n"
    "    </xsd:schema>\n"
    "  </types>\n"
    '  <message name="GetAccountIn"><part name="parameters" element="tns:GetAccount"/></message>\n'
    '  <message name="GetAccountOut"><part name="parameters" element="tns:GetAccountResponse"/></message>\n'
    '  <portType name="AccountPort">\n'
    '    <operation name="GetAccount">\n'
    '      <input message="tns:GetAccountIn"/><output message="tns:GetAccountOut"/>\n'
    "    </operation>\n"
    "  </portType>\n"
    '  <binding name="AccountBinding" type="tns:AccountPort">\n'
    '    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>\n'
    '    <operation name="GetAccount">\n'
    '      <soap:operation soapAction="http://example.com/accounts/GetAccount"/>\n'
    '      <input><soap:body use="literal"/></input><output><soap:body use="literal"/></output>\n'
    "    </operation>\n"
    "  </binding>\n"
    '  <service name="AccountService">\n'
    '    <port name="AccountPort" binding="tns:AccountBinding">\n'
    '      <soap:address location="http://user:%(password)s@api.example.com/soap/accounts?token=%(token)s"/>\n'
    "    </port>\n"
    "  </service>\n"
    "</definitions>\n"
) % {"bearer": BEARER, "jwt": JWT, "password": PASSWORD, "token": TOKEN}


def wadl_doc(count=3, base="https://api.example.com/v1/"):
    resources = "".join(
        '    <resource path="items%d/{itemId}">\n'
        '      <param name="itemId" style="template" type="xsd:int" required="true"/>\n'
        '      <method name="GET" id="getItem%d">\n'
        '        <request><param name="filter" style="query" type="xsd:string"/></request>\n'
        "      </method>\n"
        "    </resource>\n" % (index, index)
        for index in range(count))
    return ('<?xml version="1.0"?>\n'
            '<application xmlns="http://wadl.dev.java.net/2009/02"\n'
            '    xmlns:xsd="http://www.w3.org/2001/XMLSchema">\n'
            '  <resources base="%s">\n%s  </resources>\n</application>\n' % (base, resources))


ENTITY_BOMB = (
    '<?xml version="1.0"?>\n'
    "<!DOCTYPE definitions [\n"
    '  <!ENTITY a "expandedentityvalue">\n'
    '  <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">\n'
    '  <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">\n'
    "]>\n"
    '<definitions xmlns="http://schemas.xmlsoap.org/wsdl/" name="&c;"/>\n'
)

SECRET_ITEMS = [
    {"name": "02-login",
     "request": "POST /login HTTP/1.1\r\nHost: app.example.com\r\n" + BEARER
                + "\r\nCookie: sid=" + COOKIE + "\r\n\r\nuser=alice&password=" + PASSWORD,
     "response": "HTTP/1.1 200 OK\r\nSet-Cookie: sid=" + COOKIE + "; HttpOnly\r\n\r\n"
                 '{"id_token": "' + JWT + '"}',
     "description": "Login exchange, token=" + TOKEN},
    {"kind": "note", "name": "../../etc/passwd",
     "text": "Steps\npassword=" + PASSWORD + "\n" + BEARER + "\n"},
    {"kind": "log", "name": "proxy.log", "text": "GET /a?access_token=" + TOKEN + " 200\n"},
]
BINARY_ITEMS = [
    {"kind": "file", "name": "blob.bin", "content_base64": b64(bytes(range(256))),
     "media_type": "application/octet-stream"},
    {"kind": "screenshot", "name": "shot.png",
     "content_base64": b64(b"\x89PNG\r\n\x1a\n" + bytes(40)), "description": "Order page"},
]

HOSTILE = {
    "nul": "\x00" * 64,
    "control": "\x1b[31m\x07\r\n" * 500,
    "brackets": "[" * 100000,
    "braces": "{" * 100000,
    "angles": "<" * 100000,
    "nested-json": '{"a":' * 5000,
    "nested-xml": "<a>" * 30000,
    "padding": "=" * 50000,
    "letters": "A" * 600001,
    "bidi": "\u202e\ufeff\uffff" * 2000,
}
TEXT_OPS = [(op.id, param.name) for op in OPS for param in op.params
            if param.required and param.type == "text"]


# --------------------------------------------------------------------------- catalogue

def test_registry_loads_only_this_module_without_errors():
    assert toolkit.load_errors() == {}
    assert sorted(op.id for op in toolkit.list_operations()) == sorted(OP_IDS)


def test_ids_are_unique_and_in_a_stable_order():
    assert len(OP_IDS) == len(set(OP_IDS)) == 13
    assert [op.id for op in ops_extra_importers.operations()] == OP_IDS


def test_every_wrapped_module_has_one_to_four_operations():
    for module, group in WRAPPED.items():
        mine = [op_id for op_id in OP_IDS if op_id.startswith("%s.%s_" % (group, module))]
        assert 1 <= len(mine) <= 4, (module, mine)
    assert sum(1 for op_id in OP_IDS
               if any(op_id.startswith("%s.%s_" % (group, module))
                      for module, group in WRAPPED.items())) == len(OP_IDS)


def test_module_exports_only_operations():
    assert ops_extra_importers.__all__ == ["operations"]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_id_format_group_and_prefix(op_id):
    assert re.fullmatch(r"[a-z]+\.[a-z0-9_]+", op_id)
    group, name = op_id.split(".", 1)
    assert group in toolkit.GROUPS
    module = next(module for module in WRAPPED if name.startswith(module + "_"))
    assert WRAPPED[module] == group


@pytest.mark.parametrize("op_id", OP_IDS)
def test_title_summary_tags_and_returns(op_id):
    op = BY_ID[op_id]
    assert op.title and len(op.title) <= 40
    assert op.summary.endswith(".") and "offline" in op.summary.lower()
    assert 2 <= len(op.tags) <= 5
    assert all(re.fullmatch(r"[a-z0-9]+", tag) for tag in op.tags)
    assert op.returns in ("signals", "text", "json")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_summaries_do_not_claim_verdicts(op_id):
    text = (BY_ID[op_id].title + " " + BY_ID[op_id].summary).lower()
    for word in ("vulnerable", "vulnerabilit", "exploit", "confirmed finding"):
        assert word not in text


@pytest.mark.parametrize("op_id", OP_IDS)
def test_params_are_valid_and_bounded(op_id):
    names = []
    for param in BY_ID[op_id].params:
        names.append(param.name)
        assert param.type in toolkit.PARAM_TYPES
        assert param.description and "\n" not in param.description
        if param.type in ("string", "text"):
            assert 0 < param.max_chars <= toolkit.MAX_INPUT_CHARS
        if param.type == "enum":
            assert param.choices and param.default in param.choices
    assert len(names) == len(set(names))
    assert "scope" not in names and "path" not in names and "file" not in names


@pytest.mark.parametrize("op_id", OP_IDS)
def test_describe_is_json_serialisable(op_id):
    described = toolkit.describe(BY_ID[op_id])
    assert json.loads(json.dumps(described))["id"] == op_id
    assert described["example"] and described["group"] == op_id.split(".", 1)[0]


@pytest.mark.parametrize("op_id", OP_IDS)
def test_example_runs_ok_and_is_not_trivial(op_id):
    op = BY_ID[op_id]
    result = ok(op_id, dict(op.example))
    assert result
    if op.returns == "signals":
        assert isinstance(result, list) and all("kind" in signal for signal in result)
    elif op.returns == "text":
        assert isinstance(result, str) and len(result) > 100
    else:
        assert isinstance(result, dict) and len(json.dumps(result)) > 100


@pytest.mark.parametrize("op_id", OP_IDS)
def test_examples_use_only_example_hosts(op_id):
    text = json.dumps(dict(BY_ID[op_id].example))
    hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", text))
    allowed = ("example.com", "schemas.xmlsoap.org", "www.w3.org", "wadl.dev.java.net",
               "developer.mozilla.org")
    for host in hosts:
        assert any(host == name or host.endswith("." + name) for name in allowed), host


@pytest.mark.parametrize("op_id", OP_IDS)
def test_results_are_deterministic(op_id):
    first = run(op_id, example(op_id))
    second = run(op_id, example(op_id))
    first.pop("elapsed_ms", None)
    second.pop("elapsed_ms", None)
    assert first == second


@pytest.mark.parametrize("op_id", OP_IDS)
def test_missing_required_parameter_is_an_error_envelope(op_id):
    out = run(op_id, {})
    assert out["ok"] is False and out["error"]["code"] == "missing_parameter"


@pytest.mark.parametrize("op_id", OP_IDS)
def test_unknown_and_scope_parameters_are_rejected(op_id):
    # A scope can never be supplied, widened or edited through request parameters.
    for extra in ({"scope": {"include": ["*"]}}, {"path": "/etc/passwd"}, {"redact": False}):
        fail(op_id, example(op_id, **extra), code="unknown_parameter")


@pytest.mark.parametrize("op_id", OP_IDS)
def test_wrong_parameter_type_is_an_error_envelope(op_id):
    params = BY_ID[op_id].params
    target = next((param for param in params if param.required), params[0])
    for value in (None, ["x"], {"a": 1}, True):
        out = run(op_id, example(op_id, **{target.name: value}))
        assert out["ok"] is False
        assert out["error"]["code"] in ("invalid_input", "missing_parameter"), out


def test_all_examples_run_fast():
    started = time.perf_counter()
    for op in OPS:
        ok(op.id, dict(op.example))
    assert time.perf_counter() - started < 2.0


def test_no_network_file_process_or_environment_access(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("an operation must stay offline and pure")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    monkeypatch.setattr(os, "getenv", forbidden)
    monkeypatch.setattr(builtins, "open", forbidden)
    results = [toolkit.run_operation(op.id, dict(op.example)) for op in OPS]
    results.append(toolkit.run_operation("importers.proto_import", {"files": PROTO_FILES}))
    results.append(toolkit.run_operation(
        "reportkit.evidence_pack_build", {"items": SECRET_ITEMS, "include_archive": True}))
    monkeypatch.undo()
    assert all(out["ok"] is True for out in results), [o for o in results if not o["ok"]]


def test_inputs_are_not_mutated():
    items = copy.deepcopy(SECRET_ITEMS + BINARY_ITEMS)
    files = copy.deepcopy(PROTO_FILES)
    mapping = copy.deepcopy(CSV_MAPPING)
    ok("reportkit.evidence_pack_build", {"items": items})
    ok("importers.proto_import", {"files": files})
    ok("importers.scanner_reports_import", {"text": CSV, "tool": "csv", "mapping": mapping})
    assert items == SECRET_ITEMS + BINARY_ITEMS
    assert files == PROTO_FILES and mapping == CSV_MAPPING


@pytest.mark.parametrize("op_id,name", TEXT_OPS)
@pytest.mark.parametrize("label", sorted(HOSTILE))
def test_hostile_text_never_raises_and_stays_bounded(op_id, name, label):
    started = time.perf_counter()
    out = run(op_id, example(op_id, **{name: HOSTILE[label]}))
    assert time.perf_counter() - started < 3.0
    assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS
    if not out["ok"]:
        assert out["error"]["code"] in ("invalid_input", "too_large"), out
        assert len(out["error"]["message"]) < 1000


@pytest.mark.parametrize("op_id", PAGED_OPS)
def test_limit_and_offset_ranges_are_enforced(op_id):
    for changes in ({"limit": 0}, {"limit": 501}, {"limit": -1}, {"offset": -1},
                    {"offset": 10 ** 9}, {"limit": "ten"}, {"limit": 1.5}):
        fail(op_id, example(op_id, **changes))


# --------------------------------------------------------------------------- scanner_reports

def test_scanner_import_lists_unverified_candidates():
    result = ok("importers.scanner_reports_import", {"text": zap_doc(3)})
    assert result["tool"] == "zap" and result["summary"]["issues"] == 3
    assert [issue["title"] for issue in result["issues"]] == [
        "ZAP reported: Alert 0", "ZAP reported: Alert 1", "ZAP reported: Alert 2"]
    for issue in result["issues"]:
        assert issue["status"] == "unverified"
        assert "verify" in issue["note"] and issue["scope"] == "no-scope"
    assert [issue["severity"] for issue in result["issues"]] == ["info", "low", "medium"]
    assert result["scope_applied"] is False and "Nothing was sent" in result["note"]


def test_scanner_import_returns_request_stubs_without_sending():
    result = ok("importers.scanner_reports_import", {"text": zap_doc(2)})
    assert [(r["method"], r["url"]) for r in result["requests"]] == [
        ("GET", "https://app.example.com/p/0?x=1"), ("GET", "https://app.example.com/p/1?x=1")]
    assert result["page"]["requests"] == {"returned": 2, "total": 2, "omitted": 0}


def test_scanner_import_dedupe_merges_instances():
    text = BY_ID["importers.scanner_reports_import"].example["text"]
    plain = ok("importers.scanner_reports_import", {"text": text})
    merged = ok("importers.scanner_reports_import", {"text": text, "dedupe": True})
    assert plain["deduplicated"] is False and len(plain["issues"]) == 3
    assert merged["deduplicated"] is True and len(merged["issues"]) == 2
    assert sorted(issue["instances"] for issue in merged["issues"]) == [1, 2]


def test_scanner_import_pages_issues_and_requests():
    result = ok("importers.scanner_reports_import", {"text": zap_doc(7), "limit": 2, "offset": 4})
    assert [issue["title"] for issue in result["issues"]] == [
        "ZAP reported: Alert 4", "ZAP reported: Alert 5"]
    assert result["page"]["issues"] == {"returned": 2, "total": 7, "omitted": 5}
    past = ok("importers.scanner_reports_import", {"text": zap_doc(2), "offset": 10})
    assert past["issues"] == [] and past["page"]["issues"]["total"] == 2


def test_scanner_import_reads_semgrep_and_sarif_code_locations():
    semgrep = ok("importers.scanner_reports_import", {"text": SEMGREP})
    sarif = ok("importers.scanner_reports_import", {"text": SARIF})
    assert semgrep["tool"] == "semgrep" and len(semgrep["issues"]) == 1
    assert sarif["tool"] == "sarif" and sarif["issues"][0]["location"] == "src/app.py:3"
    assert sarif["issues"][0]["severity"] == "high"
    assert_no_secret([semgrep, sarif])


def test_scanner_import_csv_uses_the_column_mapping():
    result = ok("importers.scanner_reports_import",
                {"text": CSV, "tool": "csv", "mapping": CSV_MAPPING})
    first, second = result["issues"]
    assert first["title"] == "CSV reported: Open redirect" and first["severity"] == "high"
    assert first["url"] == "https://app.example.com/r?next=x"
    assert not first["description"].startswith("=")      # spreadsheet formula neutralised
    assert second["host"] == "app.example.com"
    assert_no_secret(result)


@pytest.mark.parametrize("params,needle", [
    ({"text": CSV, "mapping": {"title": "Vuln Name"}}, "only used with tool 'csv'"),
    ({"text": CSV, "tool": "csv", "mapping": []}, "JSON object"),
    ({"text": CSV, "tool": "csv", "mapping": {"title": {"a": 1}}}, "header name or a column"),
    ({"text": CSV, "tool": "csv", "mapping": {"title": "Nope"}}, "no column"),
    ({"text": "hello world"}, "unrecognised report format"),
    ({"text": CSV, "tool": "nmap"}, "must be one of"),
    ({"text": "{", "tool": "zap"}, "malformed JSON"),
    ({"text": SEMGREP, "tool": "zap"}, "not a ZAP"),
    ({"text": zap_doc(1), "dedupe": "maybe"}, "dedupe"),
])
def test_scanner_import_rejects_bad_input(params, needle):
    assert needle in fail("importers.scanner_reports_import", params)


def test_scanner_import_masks_secrets_in_urls_evidence_and_text():
    result = ok("importers.scanner_reports_import", {"text": zap_doc(3, secrets=True)})
    assert_no_secret(result)
    assert "session_token=" in result["issues"][0]["url"]
    assert "x=1" in result["requests"][0]["url"]
    signals = ok("importers.scanner_reports_signals", {"text": zap_doc(3, secrets=True)})
    assert_no_secret(signals)


def test_scanner_import_labels_scope_from_context_only():
    inside = ok("importers.scanner_reports_import", {"text": zap_doc(2)},
                scope=scope_for("app.example.com"))
    assert inside["scope_applied"] is True
    assert [issue["scope"] for issue in inside["issues"]] == ["in-scope", "in-scope"]
    outside = ok("importers.scanner_reports_import", {"text": zap_doc(2, host="other.example.net")},
                 scope=scope_for("app.example.com"))
    assert outside["issues"] == [] and outside["requests"] == []
    assert outside["skip_reasons"] == {"out of scope": 2}
    assert outside["skipped"][0]["reason"] == "out of scope"


def test_scanner_import_marks_code_locations_as_not_scope_checked():
    result = ok("importers.scanner_reports_import", {"text": SEMGREP},
                scope=scope_for("app.example.com"))
    assert [issue["scope"] for issue in result["issues"]] == ["not-checked"]
    assert any("scope was not applied" in warning for warning in result["warnings"])


def test_scanner_import_large_report_stays_under_the_output_budget():
    text = zap_doc(400, desc="lorem ipsum " * 250)
    out = run("importers.scanner_reports_import", {"text": text, "limit": 500})
    assert out["ok"] is True and "truncated" not in out
    assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS
    result = out["result"]
    page = result["page"]["issues"]
    assert page["total"] == 400 and 0 < page["returned"] < 400
    assert page["returned"] + page["omitted"] == 400
    assert result["output_cuts"]["items"] > 0
    assert all(issue.get("title") for issue in result["issues"])     # no half-rendered entries


def test_scanner_import_rejects_oversized_input():
    out = run("importers.scanner_reports_import", {"text": "a" * (toolkit.MAX_INPUT_CHARS + 1)})
    assert out["ok"] is False and out["error"]["code"] in ("too_large", "invalid_input")


def test_scanner_signals_are_review_priorities():
    signals = ok("importers.scanner_reports_signals", {"text": zap_doc(4)})
    assert len(signals) == 4
    first = signals[0]
    assert first["analyzer"] == "scanner_reports" and first["kind"].startswith("scanner.zap.")
    assert first["severity"] in ("info", "low", "medium", "high")
    assert first["detail"]["status"] == "unverified" and "verify" in first["detail"]["note"]
    assert 0 <= first["confidence"] <= 1


def test_scanner_signals_limit_and_scope():
    assert len(ok("importers.scanner_reports_signals", {"text": zap_doc(5), "limit": 2})) == 2
    outside = ok("importers.scanner_reports_signals", {"text": zap_doc(3, host="other.example.net")},
                 scope=scope_for("app.example.com"))
    assert outside == []
    for limit in (0, 1001, "x"):
        fail("importers.scanner_reports_signals", {"text": zap_doc(1), "limit": limit})


def test_scanner_signals_reject_unknown_reports():
    assert "unrecognised" in fail("importers.scanner_reports_signals", {"text": "not a report"})
    assert "empty" in fail("importers.scanner_reports_signals", {"text": ""})


def test_scanner_detect_names_the_tool_without_parsing_leads():
    assert ok("importers.scanner_reports_detect", {"text": zap_doc(1)})["tool"] == "zap"
    assert ok("importers.scanner_reports_detect", {"text": SEMGREP})["tool"] == "semgrep"
    assert ok("importers.scanner_reports_detect", {"text": SARIF})["tool"] == "sarif"
    unknown = ok("importers.scanner_reports_detect", {"text": "just some words"})
    assert unknown["recognised"] is False and unknown["tool"] is None
    assert "zap" in unknown["known_tools"] and "csv" in unknown["known_tools"]


def test_scanner_detect_does_not_echo_the_report():
    result = ok("importers.scanner_reports_detect", {"text": zap_doc(2, secrets=True)})
    assert set(result) == {"tool", "recognised", "known_tools"}
    assert_no_secret(result)


# --------------------------------------------------------------------------- proto

def test_proto_import_builds_drafts_and_inventory():
    result = ok("importers.proto_import", {"text": PROTO, "base_url": "https://api.example.com"})
    assert result["summary"]["imported"] == 1
    request = result["requests"][0]
    assert request["method"] == "POST"
    assert request["url"] == "https://api.example.com/auth.v1.AuthService/SignIn"
    assert json.loads(request["body"])["user"] == "string"
    assert result["skipped"][0]["item"] == "auth.v1.AuthService/Watch"
    assert "auth.v1.Login" in result["meta"]["messages"]
    assert result["meta"]["services"][0]["full_name"] == "auth.v1.AuthService"


def test_proto_import_without_base_url_returns_inventory_only():
    result = ok("importers.proto_import", {"text": PROTO})
    assert result["requests"] == [] and result["summary"]["imported"] == 0
    assert result["meta"]["services"][0]["name"] == "AuthService"


def test_proto_import_modes_and_rest_annotations():
    text = BY_ID["importers.proto_import"].example["text"]
    auto = ok("importers.proto_import", {"text": text, "base_url": "https://api.example.com"})
    grpc = ok("importers.proto_import",
              {"text": text, "base_url": "https://api.example.com", "mode": "grpc"})
    assert auto["requests"][0]["url"] == "https://api.example.com/v1/orders/ORDER_ID"
    assert [request["url"] for request in grpc["requests"]] == [
        "https://api.example.com/shop.v1.OrderService/GetOrder",
        "https://api.example.com/shop.v1.OrderService/CreateOrder"]
    assert "must be one of" in fail("importers.proto_import", {"text": text, "mode": "soap"})


def test_proto_import_file_names_are_labels_never_paths():
    result = ok("importers.proto_import",
                {"files": PROTO_FILES, "base_url": "https://api.example.com"})
    assert result["summary"]["imported"] == 1
    assert [entry["name"] for entry in result["meta"]["files"]] == ["/etc/passwd", "b.proto"]
    assert "root:" not in json.dumps(result)


@pytest.mark.parametrize("params,code,needle", [
    ({}, "missing_parameter", "'text' or several files"),
    ({"text": PROTO, "files": PROTO_FILES}, "invalid_input", "not both"),
    ({"files": []}, "invalid_input", "non-empty JSON object"),
    ({"files": {"a.proto": 1}}, "invalid_input", "proto text"),
    ({"text": PROTO, "base_url": "ftp://api.example.com"}, "invalid_input", "http"),
    ({"text": PROTO, "base_url": "https://u:p@api.example.com"}, "invalid_input", "base_url"),
    ({"text": "message {{{"}, "invalid_input", ""),
    ({"text": PROTO, "max_body_chars": -1}, "invalid_input", "max_body_chars"),
])
def test_proto_import_rejects_bad_input(params, code, needle):
    assert needle in fail("importers.proto_import", params, code=code)


def test_proto_import_masks_secrets_in_options_and_comments():
    result = ok("importers.proto_import",
                {"text": PROTO_WITH_SECRETS, "base_url": "https://api.example.com"})
    assert_no_secret(result)
    assert result["summary"]["imported"] == 1 and result["masked_values"] >= 1


def test_proto_import_honours_scope_and_paging():
    text = BY_ID["importers.proto_import"].example["text"]
    outside = ok("importers.proto_import", {"text": text, "base_url": "https://api.example.com"},
                 scope=scope_for("other.example.com"))
    assert outside["scope_applied"] is True and outside["requests"] == []
    assert any(entry["reason"] == "out of scope" for entry in outside["skipped"])
    inside = ok("importers.proto_import",
                {"text": text, "base_url": "https://api.example.com", "limit": 1, "offset": 1},
                scope=scope_for("api.example.com"))
    assert inside["page"] == {"offset": 1, "limit": 1, "returned": 1, "total": 2, "omitted": 1}
    assert inside["requests"][0]["name"] == "shop.v1.OrderService/CreateOrder"


def test_proto_import_caps_body_text():
    text = BY_ID["importers.proto_import"].example["text"]
    result = ok("importers.proto_import",
                {"text": text, "base_url": "https://api.example.com", "max_body_chars": 5})
    request = result["requests"][1]
    assert len(request["body"]) == 5 and request["body_truncated"] is True
    assert request["body_chars"] > 5


def test_proto_import_survives_hostile_definitions():
    for text in ("message A {" * 20000, "{" * 200000, "\x00" * 1000, "service S { rpc " * 20000,
                 "/*" * 100000, '"' * 100000):
        started = time.perf_counter()
        out = run("importers.proto_import", {"text": text, "base_url": "https://api.example.com"})
        assert time.perf_counter() - started < 3.0
        assert out["ok"] or out["error"]["code"] in ("invalid_input", "too_large"), out
    many = "".join("message M%d { string f = 1; }\n" % index for index in range(3000))
    out = run("importers.proto_import", {"text": 'syntax = "proto3";\n' + many})
    assert out["ok"] is True and len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS


def test_proto_decode_message_with_schema_names_fields():
    result = ok("importers.proto_decode_message",
                {"data": b64(LOGIN), "schema": PROTO, "message_type": "auth.v1.Login"})
    message = result["message"]
    assert result["schema_used"] is True and result["bytes"] == len(LOGIN)
    assert message["user"] == "alice" and message["attempt"] == 3
    assert message["device"]["label"] == "laptop"
    assert message["notes"][0] == "hello"


def test_proto_decode_message_masks_secret_fields_and_bytes_with_schema():
    result = ok("importers.proto_decode_message",
                {"data": b64(LOGIN), "schema": PROTO, "message_type": "Login"})
    text = json.dumps(result)
    assert_no_secret(result)
    assert b64(SESSION_KEY) not in text and b64(FINGERPRINT) not in text
    assert result["message"]["password"] == "[redacted]"
    assert result["masked_values"] >= 5


def test_proto_decode_message_without_schema_masks_credential_shapes():
    result = ok("importers.proto_decode_message", {"data": LOGIN.hex(), "encoding": "hex"})
    raw = result["message"]["@raw"]
    assert result["schema_used"] is False and result["encoding"] == "hex"
    assert raw[0] == {"number": 1, "wire_type": "len", "kind": "string", "value": "alice"}
    assert raw[-1]["number"] == 7 and raw[-1]["value"] == 3
    text = json.dumps(result)
    for secret in (TOKEN, JWT):
        assert secret not in text
    assert b64(SESSION_KEY) not in text and b64(FINGERPRINT) not in text
    assert result["masked_values"] >= 4


def test_proto_decode_note_says_masking_is_best_effort():
    result = ok("importers.proto_decode_message", {"data": b64(f_len(1, "hi"))})
    assert "best-effort" in result["note"] and "not detected" in result["note"]
    assert "best-effort" in BY_ID["importers.proto_decode_message"].summary
    assert "best-effort" in BY_ID["importers.proto_decode_frames"].summary


def test_proto_decode_message_detects_encoding_and_accepts_urlsafe_base64():
    payload = f_len(1, "ord-17") + f_int(2, 1999)
    auto_hex = ok("importers.proto_decode_message", {"data": payload.hex()})
    auto_b64 = ok("importers.proto_decode_message", {"data": b64(payload)})
    urlsafe = ok("importers.proto_decode_message",
                 {"data": base64.urlsafe_b64encode(f_len(1, b"\xfb\xff\xfe")).decode()})
    assert auto_hex["encoding"] == "hex" and auto_b64["encoding"] == "base64"
    assert auto_hex["message"] == auto_b64["message"]
    assert urlsafe["bytes"] == 5


@pytest.mark.parametrize("params,code,needle", [
    ({}, "missing_parameter", "data"),
    ({"data": "zz", "encoding": "hex"}, "invalid_input", "hex"),
    ({"data": "@@@@", "encoding": "base64"}, "invalid_input", "base64"),
    ({"data": "AA==", "encoding": "nope"}, "invalid_input", "must be one of"),
    ({"data": "0aff", "encoding": "hex"}, "invalid_input", "truncated"),
    ({"data": "Q" * 1400004}, "too_large", "larger than"),
    ({"data": "AA==", "max_depth": 0}, "invalid_input", "max_depth"),
    ({"data": "AA==", "max_depth": 11}, "invalid_input", "max_depth"),
    ({"data": "AA==", "message_type": "auth.v1.Login"}, "invalid_input", "schema"),
    ({"data": "AA==", "schema": PROTO}, "invalid_input", "message_type"),
    ({"data": "AA==", "schema": PROTO, "message_type": "auth.v1.Nope"}, "invalid_input", ""),
    ({"data": "AA==", "schema": "message {{{", "message_type": "X"}, "invalid_input", ""),
])
def test_proto_decode_message_rejects_bad_input(params, code, needle):
    assert needle in fail("importers.proto_decode_message", params, code=code)


def test_proto_decode_message_survives_deep_and_wide_payloads():
    deep = b""
    for _ in range(300):
        deep = f_len(1, deep)
    started = time.perf_counter()
    nested = run("importers.proto_decode_message", {"data": b64(deep), "max_depth": 10})
    wide = run("importers.proto_decode_message", {"data": b64(f_int(1, 1) * 100000)})
    assert time.perf_counter() - started < 5.0
    for out in (nested, wide):
        assert out["ok"] or out["error"]["code"] in ("invalid_input", "too_large"), out
        assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS
    assert wide["ok"] is True and wide["result"]["output_cuts"]["items"] > 0


def test_proto_decode_message_handles_control_characters_in_strings():
    payload = f_len(1, "line\x1b[31m\x00\x07end")
    result = ok("importers.proto_decode_message", {"data": b64(payload)})
    assert json.loads(json.dumps(result))["bytes"] == len(payload)


def test_proto_decode_frames_splits_data_and_trailers():
    result = ok("importers.proto_decode_frames", {"data": b64(FRAMES)})
    data, trailers = result["frames"]
    assert result["frames_total"] == 2 and result["frames_omitted"] == 0
    assert data["kind"] == "data" and data["payload_bytes"] == len(LOGIN)
    assert data["message"]["@raw"][0]["value"] == "alice"
    assert trailers["kind"] == "trailers" and trailers["trailers"]["grpc-status"] == "0"


def test_proto_decode_frames_masks_trailers_and_never_returns_raw_payloads():
    result = ok("importers.proto_decode_frames",
                {"data": b64(FRAMES), "schema": PROTO, "message_type": "auth.v1.Login"})
    text = json.dumps(result)
    assert_no_secret(result)
    assert "payload_b64" not in text and b64(LOGIN) not in text
    assert result["frames"][1]["trailers"]["authorization"] == "[redacted]"
    assert result["frames"][0]["message"]["user"] == "alice"
    assert "Raw frame payloads are not returned" in result["note"]


def test_proto_decode_frames_accepts_hex_and_grpc_web_text():
    as_hex = ok("importers.proto_decode_frames", {"data": FRAMES.hex(), "encoding": "hex"})
    chunks = b64(grpc_frame(LOGIN)) + b64(grpc_frame(TRAILERS, 0x80))
    as_text = ok("importers.proto_decode_frames", {"data": chunks})
    assert as_hex["frames_total"] == 2 and as_text["frames_total"] == 2
    assert [frame["kind"] for frame in as_text["frames"]] == ["data", "trailers"]
    text = json.dumps([as_hex, as_text])
    for secret in (TOKEN, JWT, COOKIE):
        assert secret not in text


def test_proto_decode_frames_limit_and_decode_switch():
    many = b"".join(grpc_frame(f_int(1, index)) for index in range(30))
    limited = ok("importers.proto_decode_frames", {"data": b64(many), "limit": 4})
    assert limited["frames_total"] == 30 and limited["frames_returned"] == 4
    assert limited["frames_omitted"] == 26
    plain = ok("importers.proto_decode_frames", {"data": b64(many), "decode": False, "limit": 2})
    assert all("message" not in frame for frame in plain["frames"])
    assert plain["frames"][0]["payload_bytes"] == 2


def test_proto_decode_frames_reports_undecodable_payloads_per_frame():
    frames = grpc_frame(b"\x0a\xff") + grpc_frame(f_len(1, "fine"))
    result = ok("importers.proto_decode_frames", {"data": b64(frames)})
    assert "decode_error" in result["frames"][0] and "message" not in result["frames"][0]
    assert result["frames"][1]["message"]["@raw"][0]["value"] == "fine"


@pytest.mark.parametrize("params,code", [
    ({}, "missing_parameter"),
    ({"data": "zz", "encoding": "hex"}, "invalid_input"),
    ({"data": "Q" * 1400004}, "too_large"),
    ({"data": b64(FRAMES), "limit": 0}, "invalid_input"),
    ({"data": b64(FRAMES), "limit": 201}, "invalid_input"),
    ({"data": b64(FRAMES), "decode": "maybe"}, "invalid_input"),
    ({"data": b64(FRAMES), "schema": PROTO}, "invalid_input"),
    ({"data": b64(FRAMES), "message_type": "auth.v1.Login"}, "invalid_input"),
])
def test_proto_decode_frames_rejects_bad_input(params, code):
    fail("importers.proto_decode_frames", params, code=code)


def test_proto_decode_frames_survives_a_lying_length_prefix():
    lying = bytes([0]) + (2 ** 31).to_bytes(4, "big") + b"abc"
    result = ok("importers.proto_decode_frames", {"data": b64(lying)})
    assert "exceeds" in result["frames"][0]["error"] and "message" not in result["frames"][0]
    short = ok("importers.proto_decode_frames", {"data": b64(bytes(4))})
    assert "truncated" in short["frames"][0]["error"]
    tiny = b"".join(grpc_frame(b"") for _ in range(20000))
    started = time.perf_counter()
    out = run("importers.proto_decode_frames", {"data": b64(tiny), "limit": 200})
    assert time.perf_counter() - started < 3.0
    assert out["ok"] is True and out["result"]["frames_returned"] <= 200


# --------------------------------------------------------------------------- wsdl

def test_wsdl_import_builds_a_soap_draft():
    op = BY_ID["importers.wsdl_import"]
    result = ok(op.id, dict(op.example))
    request = result["requests"][0]
    assert result["format"] == "wsdl" and result["summary"]["imported"] == 1
    assert request["method"] == "POST" and request["url"] == "http://api.example.com/soap/orders"
    assert "<ns1:GetOrder>" in request["body"] and "Envelope" in request["body"]
    assert any(name.lower() == "soapaction" for name in request["headers"])


def test_wsdl_import_reads_wadl_resources():
    result = ok("importers.wsdl_import", {"text": wadl_doc(3)})
    assert result["format"] == "wadl" and result["summary"]["imported"] == 3
    assert [request["method"] for request in result["requests"]] == ["GET", "GET", "GET"]
    assert result["requests"][0]["url"].startswith("https://api.example.com/v1/items0/")


def test_wsdl_import_masks_secrets_everywhere():
    for op_id in ("importers.wsdl_import", "importers.wsdl_inventory", "importers.wsdl_signals"):
        assert_no_secret(ok(op_id, {"text": WSDL}))
    request = ok("importers.wsdl_import", {"text": WSDL})["requests"][0]
    assert "user:" not in request["url"] and "token=" in request["url"]
    assert "<ns1:password>" in request["body"] and "<ns1:accountId>" in request["body"]


def test_wsdl_import_honours_scope_and_base_url():
    text = BY_ID["importers.wsdl_import"].example["text"]
    scope = scope_for("app.example.com")
    outside = ok("importers.wsdl_import", {"text": text}, scope=scope)
    assert outside["scope_applied"] is True and outside["requests"] == []
    assert outside["skipped"][0]["reason"] == "out of scope"
    inside = ok("importers.wsdl_import", {"text": text, "base_url": "https://app.example.com"},
                scope=scope)
    assert inside["requests"][0]["url"] == "https://app.example.com/soap/orders"


def test_wsdl_import_pages_and_caps_bodies():
    paged = ok("importers.wsdl_import", {"text": wadl_doc(120), "limit": 50, "offset": 100})
    assert paged["page"] == {"offset": 100, "limit": 50, "returned": 20, "total": 120, "omitted": 100}
    text = BY_ID["importers.wsdl_import"].example["text"]
    capped = ok("importers.wsdl_import", {"text": text, "max_body_chars": 40})["requests"][0]
    assert len(capped["body"]) == 40 and capped["body_truncated"] is True


@pytest.mark.parametrize("params,needle", [
    ({"text": "<html/>"}, "not a WSDL or WADL"),
    ({"text": "plain words, no markup"}, ""),
    ({"text": WSDL, "format": "wadl"}, "not a WADL"),
    ({"text": wadl_doc(1), "format": "wsdl"}, "WADL"),
    ({"text": WSDL, "format": "soap"}, "must be one of"),
    ({"text": WSDL, "base_url": "ftp://api.example.com"}, "base_url"),
    ({"text": WSDL, "base_url": "https://u:p@api.example.com"}, "base_url"),
    ({"text": WSDL, "max_body_chars": 10 ** 7}, "max_body_chars"),
])
def test_wsdl_import_rejects_bad_input(params, needle):
    assert needle in fail("importers.wsdl_import", params)


def test_wsdl_operations_never_expand_entities():
    for op_id in ("importers.wsdl_import", "importers.wsdl_inventory", "importers.wsdl_signals"):
        started = time.perf_counter()
        out = run(op_id, {"text": ENTITY_BOMB})
        assert time.perf_counter() - started < 2.0
        assert "expandedentityvalue" * 2 not in json.dumps(out)
        assert out["ok"] is False and out["error"]["code"] == "invalid_input"


def test_wsdl_import_survives_hostile_markup():
    cases = ("<a>" * 50000, "<definitions " + 'x="y" ' * 50000 + "/>",
             WSDL.replace("AccountService", "A\x00\x1b[31m" * 50), "<" * 300000,
             "<definitions xmlns='http://schemas.xmlsoap.org/wsdl/'>" + "<service>" * 20000)
    for text in cases:
        started = time.perf_counter()
        out = run("importers.wsdl_import", {"text": text})
        assert time.perf_counter() - started < 3.0
        assert out["ok"] or out["error"]["code"] in ("invalid_input", "too_large"), out
        assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS


def test_wsdl_inventory_classifies_input_fields():
    wadl = ok("importers.wsdl_inventory", {"text": wadl_doc(2)})
    operation = wadl["operations"][0]
    assert wadl["format"] == "wadl" and wadl["page"]["total"] == 2
    assert operation["method"] == "GET" and operation["path"] == "/items0/{itemId}"
    assert operation["checklist"]["identifiers"] == ["template:itemId"]
    assert operation["checklist"]["free_text"] == ["query:filter"]
    assert "requests" not in wadl
    soap = ok("importers.wsdl_inventory", {"text": WSDL})
    assert soap["format"] == "wsdl" and soap["page"]["total"] == 1
    assert "GetAccount" in json.dumps(soap["operations"][0])


def test_wsdl_inventory_pages_and_scope():
    paged = ok("importers.wsdl_inventory", {"text": wadl_doc(120), "limit": 10, "offset": 115})
    assert paged["page"] == {"offset": 115, "limit": 10, "returned": 5, "total": 120, "omitted": 115}
    outside = ok("importers.wsdl_inventory", {"text": wadl_doc(2)},
                 scope=scope_for("other.example.com"))
    assert outside["scope_applied"] is True
    assert all(operation["imported"] is False for operation in outside["operations"])


def test_wsdl_inventory_rejects_bad_input():
    assert "not a WSDL or WADL" in fail("importers.wsdl_inventory", {"text": "<svg/>"})
    assert "must be one of" in fail("importers.wsdl_inventory", {"text": WSDL, "format": "x"})
    fail("importers.wsdl_inventory", {"text": WSDL, "base_url": "javascript:alert(1)"})
    fail("importers.wsdl_inventory", {"text": WSDL, "max_body_chars": 5}, code="unknown_parameter")


def test_wsdl_signals_are_review_priorities():
    op = BY_ID["importers.wsdl_signals"]
    signals = ok(op.id, dict(op.example))
    kinds = [signal["kind"] for signal in signals]
    assert "wsdl.endpoint.plain-http" in kinds
    for signal in signals:
        assert signal["analyzer"] == "wsdl" and signal["title"]
        assert signal["severity"] in ("info", "low", "medium", "high")
        assert 0 <= signal["confidence"] <= 1


def test_wsdl_signals_use_the_source_url_and_limit():
    text = BY_ID["importers.wsdl_signals"].example["text"]
    plain = [signal["kind"] for signal in ok("importers.wsdl_signals", {"text": text})]
    moved = [signal["kind"] for signal in ok(
        "importers.wsdl_signals",
        {"text": text, "source_url": "https://portal.example.org/orders?wsdl"})]
    assert "wsdl.endpoint.host-mismatch" in moved
    assert "wsdl.endpoint.host-mismatch" not in plain
    assert len(ok("importers.wsdl_signals", {"text": text, "limit": 1})) == 1
    wadl = ok("importers.wsdl_signals",
              {"text": wadl_doc(2), "source_url": "https://portal.example.com/app.wadl"})
    assert [signal["kind"] for signal in wadl] == ["wadl.endpoint.host-mismatch"]


@pytest.mark.parametrize("params", [
    {"text": WSDL, "source_url": "javascript:alert(1)"},
    {"text": WSDL, "source_url": "//api.example.com/x"},
    {"text": WSDL, "limit": 0},
    {"text": WSDL, "limit": 1001},
    {"text": WSDL, "format": "auto "},
    {"text": "{}"},
])
def test_wsdl_signals_reject_bad_input(params):
    fail("importers.wsdl_signals", params)


# --------------------------------------------------------------------------- evidence_pack

def archive_of(result):
    archive = result["archive"]
    assert archive["included"] is True, archive
    data = base64.b64decode(archive["data_base64"])
    assert len(data) == archive["bytes"]
    assert hashlib.sha256(data).hexdigest() == archive["sha256"]
    return data


def test_evidence_build_returns_manifest_index_and_preflight():
    op = BY_ID["reportkit.evidence_pack_build"]
    result = ok(op.id, dict(op.example))
    manifest = result["manifest"]
    assert [item["path"] for item in manifest["items"]] == [
        "evidence/01-read-order.request.txt", "evidence/01-read-order.response.txt",
        "evidence/steps.md"]
    assert manifest["counts"]["items"] == 3 and manifest["created_at"] == "2024-01-01T10:00:00Z"
    assert manifest["counts"]["redactions"] == {"authorization-header": 1}
    assert result["index_markdown"].startswith("### Evidence index")
    assert result["preflight"]["counts"]["warning"] >= 1
    assert result["archive"]["included"] is False and "not requested" in result["archive"]["reason"]
    assert "Nothing was written to disk and nothing was submitted" in result["note"]


def test_evidence_build_never_confirms_the_statement():
    result = ok("reportkit.evidence_pack_build",
                example("reportkit.evidence_pack_build", attestation="I tested my own accounts."))
    assert result["attestation_confirmed"] is False
    assert result["manifest"]["attestation"]["confirmed"] is False
    assert result["manifest"]["attestation"]["statement"] == "I tested my own accounts."
    codes = [check["code"] for check in result["preflight"]["checks"]]
    assert "pack.statement_unconfirmed" in codes
    for op_id in PACK_OPS:
        fail(op_id, example(op_id, attestation_confirmed=True), code="unknown_parameter")


def test_evidence_build_redacts_secrets_in_every_output():
    result = ok("reportkit.evidence_pack_build", {"items": SECRET_ITEMS, "include_archive": True})
    assert_no_secret(result)
    assert result["manifest"]["counts"]["redactions_total"] >= 4
    with zipfile.ZipFile(io.BytesIO(archive_of(result))) as archive:
        names = archive.namelist()
        for name in names:
            content = archive.read(name).decode("utf-8", "replace")
            for secret in SECRETS:
                assert secret not in content, name
    assert "manifest.json" in names and "README.md" in names
    for op_id in ("reportkit.evidence_pack_preflight", "reportkit.evidence_pack_index"):
        assert_no_secret(ok(op_id, {"items": SECRET_ITEMS}))


def test_evidence_build_archive_round_trips_through_verify():
    built = ok("reportkit.evidence_pack_build",
               example("reportkit.evidence_pack_build", include_archive=True))
    assert built["archive"]["self_check_ok"] is True and built["archive"]["encoding"] == "base64"
    verified = ok("reportkit.evidence_pack_verify",
                  {"archive_base64": built["archive"]["data_base64"]})
    assert verified["ok"] is True and verified["problems"] == []
    assert verified["report"]["items_verified"] == 3
    assert verified["report"]["pack_sha256"] == built["manifest"]["pack_sha256"]
    assert verified["archive_sha256"] == built["archive"]["sha256"]


def test_evidence_build_withholds_an_archive_above_the_cap():
    blob = b"".join(hashlib.sha256(str(index).encode()).digest() for index in range(40000))
    out = run("reportkit.evidence_pack_build", {
        "items": [{"kind": "file", "name": "big.bin", "content_base64": b64(blob),
                   "media_type": "application/octet-stream", "description": "Sample"}],
        "include_archive": True})
    assert out["ok"] is True and "truncated" not in out
    archive = out["result"]["archive"]
    assert archive["included"] is False and "data_base64" not in archive
    assert archive["bytes"] > 1_000_000 and "manifest and the index" in archive["reason"]
    assert out["result"]["manifest"]["items"][0]["size"] == len(blob)
    assert len(json.dumps(out)) < 100_000


def test_evidence_build_names_are_labels_never_paths():
    result = ok("reportkit.evidence_pack_build", {"items": SECRET_ITEMS + BINARY_ITEMS})
    paths = [item["path"] for item in result["manifest"]["items"]]
    assert all(path.startswith("evidence/") and ".." not in path for path in paths)
    assert "evidence/passwd.md" in paths and "root:" not in json.dumps(result)


def test_evidence_build_flags_binary_items_for_manual_review():
    result = ok("reportkit.evidence_pack_build", {"items": BINARY_ITEMS})
    items = result["manifest"]["items"]
    assert [item["binary"] for item in items] == [True, True]
    assert all(item["redaction_status"] == "binary" and item["review"] for item in items)
    assert result["manifest"]["counts"]["manual_review"] == 2
    codes = [check["code"] for check in result["preflight"]["checks"]]
    assert codes.count("item.manual_review") == 2


def test_evidence_created_at_comes_from_the_parameter_or_the_injected_clock(monkeypatch):
    params = example("reportkit.evidence_pack_build")
    params.pop("created_at")
    monkeypatch.setattr(time, "time", lambda: 1.0e9)
    assert ok("reportkit.evidence_pack_build", params)["manifest"]["created_at"] == ""
    clocked = ok("reportkit.evidence_pack_build", params, now=1704103200.0)
    assert clocked["manifest"]["created_at"] == "2024-01-01T10:00:00Z"
    explicit = ok("reportkit.evidence_pack_build", dict(params, created_at="2023-05-06T07:08:09Z"),
                  now=1704103200.0)
    assert explicit["manifest"]["created_at"] == "2023-05-06T07:08:09Z"


def test_evidence_build_passes_the_personal_data_switch_through():
    off = ok("reportkit.evidence_pack_build", {"items": SECRET_ITEMS})
    on = ok("reportkit.evidence_pack_build", {"items": SECRET_ITEMS, "mask_personal_data": True})
    assert {item["personal_data"] for item in off["manifest"]["items"]} == {"off"}
    assert {item["personal_data"] for item in on["manifest"]["items"]} == {"masked"}
    fail("reportkit.evidence_pack_build", {"items": SECRET_ITEMS, "mask_personal_data": "maybe"})


BAD_ITEMS = [
    ("x", "invalid_input"),
    ([], "invalid_input"),
    ({"name": "a"}, "invalid_input"),
    ([1], "invalid_input"),
    ([{"name": "a", "kind": "note", "text": "t", "redact": False}], "invalid_input"),
    ([{"name": "a", "kind": "note", "text": "t", "path": "/etc/passwd"}], "invalid_input"),
    ([{"kind": "note", "text": "t"}], "invalid_input"),
    ([{"name": "a", "kind": "note"}], "invalid_input"),
    ([{"name": "a", "kind": "note", "text": "t", "content_base64": "AA=="}], "invalid_input"),
    ([{"name": "a", "kind": "screenshot", "text": "t"}], "invalid_input"),
    ([{"name": "a", "kind": "note", "content_base64": "AA=="}], "invalid_input"),
    ([{"name": "a", "kind": "file", "content_base64": "@@"}], "invalid_input"),
    ([{"name": "a", "kind": "note", "request": "GET / HTTP/1.1\r\n\r\n"}], "invalid_input"),
    ([{"name": "a", "kind": "bogus", "text": "t"}], "invalid_input"),
    ([{"name": "a", "request": "GET / HTTP/1.1\r\n\r\n", "combined": "yes"}], "invalid_input"),
    ([{"name": "a", "kind": "note", "text": 5}], "invalid_input"),
    ([{"name": "a", "kind": "note", "text": "t"}] * 201, "too_large"),
]


@pytest.mark.parametrize("op_id", PACK_OPS)
@pytest.mark.parametrize("items,code", BAD_ITEMS, ids=[str(i) for i in range(len(BAD_ITEMS))])
def test_evidence_operations_reject_bad_items(op_id, items, code):
    message = fail(op_id, {"items": items}, code=code)
    assert message and len(message) < 400


def test_evidence_operations_survive_hostile_items():
    cases = (
        [{"name": "\x00\x1b[31m" * 50, "kind": "note", "text": "\x00\x07\x1b[2J" * 2000}],
        [{"name": "n" * 5000, "kind": "note", "text": "t"}],
        [{"name": "a", "kind": "log", "text": "password=" * 100000}],
        [{"name": "a", "kind": "note", "text": "x", "description": "d" * 100000}],
        [{"name": "a", "kind": "file", "content_base64": "A" * 2_000_000}],
        [{"name": "a", "request": "\r\n" * 100000, "response": ":" * 100000}],
    )
    for items in cases:
        for op_id in PACK_OPS:
            started = time.perf_counter()
            out = run(op_id, {"items": items, "include_archive": True}
                      if op_id.endswith("_build") else {"items": items})
            assert time.perf_counter() - started < 5.0
            assert out["ok"] or out["error"]["code"] in ("invalid_input", "too_large"), out
            assert "truncated" not in out
            assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS


def test_evidence_preflight_lists_review_priorities():
    result = ok("reportkit.evidence_pack_preflight", {"items": SECRET_ITEMS + BINARY_ITEMS})
    codes = [check["code"] for check in result["checks"]]
    assert result["items"] == 6 and result["attestation_confirmed"] is False
    assert "pack.no_title" in codes and "item.manual_review" in codes
    assert "item.renamed" in codes and "pack.metadata_redacted" in codes
    assert result["counts"]["warning"] == sum(1 for c in result["checks"] if c["level"] == "warning")
    assert "not a verdict" in result["note"]


def test_evidence_preflight_is_quiet_for_a_complete_pack():
    op = BY_ID["reportkit.evidence_pack_preflight"]
    result = ok(op.id, dict(op.example))
    assert result["counts"]["error"] == 0
    assert [check["code"] for check in result["checks"]] == ["pack.statement_unconfirmed"]


def test_evidence_index_is_markdown_for_a_hand_written_report():
    op = BY_ID["reportkit.evidence_pack_index"]
    text = ok(op.id, dict(op.example))
    assert isinstance(text, str) and text.startswith("### Evidence index")
    assert "`evidence/steps.md`" in text and "| 3 |" in text
    assert "NOT YET CONFIRMED" in text
    assert "authorization-header x1" in text


def test_evidence_index_matches_the_build_operation():
    params = {"items": SECRET_ITEMS + BINARY_ITEMS, "title": "Order access"}
    index = ok("reportkit.evidence_pack_index", params)
    built = ok("reportkit.evidence_pack_build", params)
    assert index == built["index_markdown"]
    assert built["manifest"]["pack_sha256"] in index
    assert "review manually before sending" in index


def test_evidence_text_fields_are_bounded():
    fail("reportkit.evidence_pack_build",
         example("reportkit.evidence_pack_build", title="t" * 301), code="too_large")
    fail("reportkit.evidence_pack_index",
         example("reportkit.evidence_pack_index", attestation="a" * 2001), code="too_large")
    fail("reportkit.evidence_pack_preflight",
         example("reportkit.evidence_pack_preflight", created_at="2" * 65), code="too_large")


def test_evidence_verify_accepts_the_example_archive():
    op = BY_ID["reportkit.evidence_pack_verify"]
    result = ok(op.id, dict(op.example))
    assert result["ok"] is True and result["problems"] == [] and result["problems_omitted"] == 0
    assert result["report"]["items_listed"] == result["report"]["items_verified"] == 1
    assert re.fullmatch(r"[0-9a-f]{64}", result["archive_sha256"])
    assert "nothing was extracted to disk" in result["note"]


def test_evidence_verify_reports_tampering():
    built = ok("reportkit.evidence_pack_build",
               example("reportkit.evidence_pack_build", include_archive=True))
    buffer = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(archive_of(built))) as source, \
            zipfile.ZipFile(buffer, "w") as target:
        for info in source.infolist():
            data = source.read(info.filename)
            if info.filename.endswith("steps.md"):
                data += b"edited"
            target.writestr(info.filename, data)
    result = ok("reportkit.evidence_pack_verify", {"archive_base64": b64(buffer.getvalue())})
    codes = [problem["code"] for problem in result["problems"]]
    assert result["ok"] is False and result["report"]["ok"] is False
    assert "verify.size_mismatch" in codes and "verify.pack_hash" in codes
    assert any(problem["item"] == "evidence/steps.md" for problem in result["problems"])


def test_evidence_verify_reports_a_non_archive_without_raising():
    result = ok("reportkit.evidence_pack_verify", {"archive_base64": b64(b"not a zip at all")})
    assert result["ok"] is False and result["problems"][0]["code"] == "verify.not_zip"
    plain = io.BytesIO()
    with zipfile.ZipFile(plain, "w") as archive:
        archive.writestr("notes.txt", "token=" + TOKEN)
    other = ok("reportkit.evidence_pack_verify", {"archive_base64": b64(plain.getvalue())})
    assert other["ok"] is False and other["problems"]
    assert_no_secret(other)


@pytest.mark.parametrize("params,code", [
    ({}, "missing_parameter"),
    ({"archive_base64": ""}, "invalid_input"),
    ({"archive_base64": "@@@"}, "invalid_input"),
    ({"archive_base64": "not base64 at all!"}, "invalid_input"),
    ({"archive_base64": "A" * 2_700_004}, "too_large"),
    ({"archive_base64": "A" * 2_900_000}, "invalid_input"),
])
def test_evidence_verify_rejects_bad_input(params, code):
    out = run("reportkit.evidence_pack_verify", params)
    assert out["ok"] is False and "result" not in out
    assert out["error"]["code"] in (code, "too_large"), out


def test_evidence_verify_survives_a_compression_bomb():
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", b"\x00" * 50_000_000)
    started = time.perf_counter()
    out = run("reportkit.evidence_pack_verify", {"archive_base64": b64(buffer.getvalue())})
    assert time.perf_counter() - started < 3.0
    assert out["ok"] is True and out["result"]["ok"] is False
    assert len(json.dumps(out)) < 100_000
