import base64
import gzip
import hashlib
import json
import os
import re
import socket
import subprocess
import time

import pytest

from raven import toolkit
from raven.reqlab import http_raw
from raven.scope import Scope
from raven.toolkit import OpContext, Operation, ops_reqlab

GROUP = "reqlab"
WRAPPED = ("http_raw", "curl", "encoders", "variables", "sequencer", "textdiff")
OPS = ops_reqlab.operations()
IDS = [op.id for op in OPS]
ID_RE = re.compile(r"^reqlab\.(%s)(_[a-z0-9_]+)?$" % "|".join(WRAPPED))

# Fake secrets, always built from pieces (never a credential-shaped literal).
BEARER = "Bearer " + "abc" + "DEF" * 8
BEARER_SECRET = BEARER.split(" ", 1)[1]
PASSWORD = "hunter2" + "-" + "hunter2"
API_TOKEN = "tok" + "en-value-" + "12345"
COOKIE_VALUE = "abcdef" + "0123456789"
URL_TOKEN = "zzzz1111" + "yyyy2222"


@pytest.fixture(autouse=True)
def _isolated_registry(monkeypatch):
    # Only this module's operations are registered: sibling ops modules may be
    # missing or half-written and must not influence these tests.
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ())
    toolkit.reset_registry()
    for op in ops_reqlab.operations():
        toolkit.register(op)
    yield
    toolkit.reset_registry()


def run(name, params=None, **kwargs):
    return toolkit.run_operation(f"{GROUP}.{name}", params, **kwargs)


def ok(name, params=None, **kwargs):
    out = run(name, params, **kwargs)
    assert out["ok"] is True, out
    json.dumps(out)
    return out["result"]


def err(name, params=None, code="invalid_input"):
    out = run(name, params)
    assert out["ok"] is False, out
    assert out["error"]["code"] == code, out
    assert out["error"]["message"]
    return out["error"]["message"]


def dump(value):
    return json.dumps(value, ensure_ascii=False)


def hex_tokens(count, size=32):
    return [hashlib.sha256(str(i).encode()).hexdigest()[:size] for i in range(count)]


# --------------------------------------------------------------------------- catalogue

def test_operations_returns_operation_objects():
    assert len(OPS) == 24
    assert all(isinstance(op, Operation) for op in OPS)


def test_ids_are_unique_and_stable_between_calls():
    assert len(set(IDS)) == len(IDS)
    assert [op.id for op in ops_reqlab.operations()] == IDS


def test_module_exposes_only_operations():
    assert ops_reqlab.__all__ == ["operations"]


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_id_format_group_and_module_prefix(op):
    assert ID_RE.match(op.id), op.id
    assert op.group == GROUP


@pytest.mark.parametrize("module", WRAPPED)
def test_every_wrapped_module_has_one_to_four_operations(module):
    owned = [i for i in IDS if i.startswith(f"{GROUP}.{module}_")]
    assert 1 <= len(owned) <= 4


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_title_summary_tags_and_returns(op):
    assert op.title and len(op.title) <= 40
    assert op.summary.endswith(".") and "offline" in op.summary
    assert "vulnerab" not in op.summary.lower()
    assert 2 <= len(op.tags) <= 5
    assert all(tag == tag.lower() and " " not in tag for tag in op.tags)
    assert op.returns in ("json", "text", "signals")


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_params_have_valid_types_descriptions_and_caps(op):
    for param in op.params:
        assert param.type in toolkit.PARAM_TYPES
        assert param.description, (op.id, param.name)
        if param.type in ("string", "text"):
            assert param.max_chars > 0, (op.id, param.name)
        assert param.name not in ("path", "file", "filename", "command_line")


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_describe_is_json_serialisable(op):
    described = toolkit.describe(op)
    assert json.loads(json.dumps(described))["id"] == op.id
    assert described["example"]


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_example_runs_ok_with_a_non_trivial_result(op):
    out = toolkit.run_operation(op.id, dict(op.example))
    assert out["ok"] is True, out
    assert out["returns"] == op.returns
    assert out["result"]
    assert len(json.dumps(out["result"])) > 40


@pytest.mark.parametrize("op", OPS, ids=IDS)
def test_unknown_parameter_is_rejected(op):
    out = toolkit.run_operation(op.id, dict(op.example, path="/etc/hostname"))
    assert out["ok"] is False and out["error"]["code"] == "unknown_parameter"


@pytest.mark.parametrize("op", [o for o in OPS if any(p.required for p in o.params)],
                         ids=[o.id for o in OPS if any(p.required for p in o.params)])
def test_missing_required_parameter_gives_an_envelope(op):
    required = next(p.name for p in op.params if p.required)
    params = {k: v for k, v in dict(op.example).items() if k != required}
    out = toolkit.run_operation(op.id, params)
    assert out["ok"] is False and out["error"]["code"] == "missing_parameter"
    assert required in out["error"]["message"]


def test_examples_name_example_hosts_only():
    text = json.dumps([dict(op.example) for op in OPS])
    hosts = set(re.findall(r"https?://([A-Za-z0-9.-]+)", text))
    hosts |= set(re.findall(r"Host: ([A-Za-z0-9.-]+)", text))
    assert hosts == {"example.com"}


def test_curl_and_variables_summaries_say_nothing_is_run_or_sent():
    for op in OPS:
        if op.id.startswith("reqlab.curl_"):
            assert "never" in op.summary and "sent" in op.summary, op.id
        if op.id.startswith("reqlab.variables_"):
            assert "sent" in op.summary, op.id
    assert "TEMPLATE" in toolkit.get_operation("reqlab.variables_render_request").summary


def test_registry_loads_the_module_as_a_builtin(monkeypatch):
    monkeypatch.setattr(toolkit, "BUILTIN_MODULES", ("ops_reqlab",))
    toolkit.reset_registry()
    assert toolkit.load_errors() == {}
    assert [op.id for op in toolkit.list_operations(GROUP)] == sorted(IDS)


def test_examples_open_no_socket_and_start_no_process(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("an operation tried to leave the process")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(os, "system", refuse)
    for op in OPS:
        assert toolkit.run_operation(op.id, dict(op.example))["ok"] is True, op.id


def test_all_examples_together_are_fast():
    started = time.perf_counter()
    for op in OPS:
        assert toolkit.run_operation(op.id, dict(op.example))["ok"] is True
    assert time.perf_counter() - started < 2.0


def test_examples_are_deterministic():
    first = [toolkit.run_operation(op.id, dict(op.example))["result"] for op in OPS]
    second = [toolkit.run_operation(op.id, dict(op.example))["result"] for op in OPS]
    assert first == second


# --------------------------------------------------------------------------- http_raw

RAW_LOGIN = (
    "POST /login?api_key=" + URL_TOKEN + "&page=2 HTTP/1.1\r\n"
    "Host: example.com\r\n"
    "Authorization: " + BEARER + "\r\n"
    "Cookie: sid=" + COOKIE_VALUE + "\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 37\r\n\r\n"
    "user=alice&password=" + PASSWORD
)


def test_http_parse_request_structure():
    result = ok("http_raw_parse_request", {"text": RAW_LOGIN})
    assert result["method"] == "POST"
    assert result["url"].startswith("https://example.com/login?")
    assert [h["name"] for h in result["headers"]][:2] == ["Host", "Authorization"]
    assert result["body_size"] == len("user=alice&password=" + PASSWORD)
    assert "body_text" not in result


def test_http_parse_request_default_scheme():
    result = ok("http_raw_parse_request", {"text": "GET /a HTTP/1.1\r\nHost: example.com\r\n\r\n",
                                           "default_scheme": "http"})
    assert result["url"] == "http://example.com/a"
    err("http_raw_parse_request", {"text": "GET /a HTTP/1.1\r\n\r\n", "default_scheme": "ftp"})


def test_http_parse_request_redacts_headers_query_and_form_body():
    result = ok("http_raw_parse_request", {"text": RAW_LOGIN, "include_body": True})
    text = dump(result)
    for secret in (BEARER_SECRET, COOKIE_VALUE, URL_TOKEN, PASSWORD):
        assert secret not in text
    assert "user=alice" in result["body_text"] and "page=2" in result["url"]


def test_http_parse_request_notes_bare_lf_as_anomaly():
    result = ok("http_raw_parse_request", {"text": "GET / HTTP/1.1\nHost: example.com\n\n"})
    assert result["line_endings_normalised"] is True
    assert any(a.startswith("line-endings-normalised") for a in result["anomalies"])


@pytest.mark.parametrize("text", ["", "garbage", "\x00\x01\x02 \r\n\r\n", "GET"])
def test_http_parse_request_rejects_malformed_text(text):
    assert "HttpRawError" in err("http_raw_parse_request", {"text": text})


def test_http_parse_request_huge_input_is_bounded():
    long_line = "GET /" + "A" * 1_900_000 + " HTTP/1.1\r\nHost: example.com\r\n\r\n"
    err("http_raw_parse_request", {"text": long_line})
    too_long = run("http_raw_parse_request", {"text": "A" * 2_000_001})
    assert too_long["ok"] is False and too_long["error"]["code"] == "too_large"
    body = ok("http_raw_parse_request",
              {"text": "POST / HTTP/1.1\r\nHost: example.com\r\n\r\n" + "B" * 1_500_000,
               "include_body": True})
    assert body["body_size"] == 1_500_000 and body["body_truncated"] is True
    assert len(body["body_text"]) < 200_000


def test_http_parse_response_decodes_chunked_body():
    text = "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
    result = ok("http_raw_parse_response", {"text": text, "include_body": True})
    assert result["status"] == 201 and result["reason"] == "Created"
    assert result["body_text"] == "hello"
    assert any("chunked" in note for note in result["decode_notes"])


def test_http_parse_response_redacts_set_cookie():
    text = "HTTP/1.1 200 OK\r\nSet-Cookie: sid=" + COOKIE_VALUE + "; Path=/\r\n\r\nok"
    result = ok("http_raw_parse_response", {"text": text})
    assert COOKIE_VALUE not in dump(result)
    assert "decode_notes" not in result and "body_text" not in result


def test_http_parse_response_rejects_a_request():
    assert "HttpRawError" in err("http_raw_parse_response", {"text": "GET / HTTP/1.1\r\n\r\n"})


def test_http_diff_requests_reports_target_header_and_body():
    a = "POST /orders/1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\nqty=1"
    b = "POST /orders/2 HTTP/1.1\r\nHost: example.com\r\nAccept: text/html\r\nX-New: 1\r\n\r\nqty=22"
    result = ok("http_raw_diff_requests", {"a": a, "b": b})
    assert result["identical"] is False
    assert result["target"] == {"a": "/orders/1", "b": "/orders/2"}
    assert [c["name"] for c in result["headers"]["changed"]] == ["Accept"]
    assert result["body"]["equal"] is False and result["body"]["first_difference"] == 4


def test_http_diff_requests_identical_and_redacted():
    a = "GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: " + BEARER + "\r\n\r\n"
    same = ok("http_raw_diff_requests", {"a": a, "b": a})
    assert same["identical"] is True
    changed = ok("http_raw_diff_requests", {"a": a, "b": a.replace(BEARER, BEARER + "X")})
    assert changed["identical"] is False
    assert BEARER_SECRET not in dump(changed)


def test_http_diff_requests_bad_second_request():
    assert "HttpRawError" in err("http_raw_diff_requests",
                                 {"a": "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", "b": "nope"})


def test_form_decode_urlencoded_fields():
    result = ok("http_raw_form_decode", {"body": "a=1&b=%20x+y&a=2&flag"})
    assert result["kind"] == "urlencoded" and result["count"] == 4
    assert [(f["name"], f["value"]) for f in result["fields"]] == [
        ("a", "1"), ("b", " x y"), ("a", "2"), ("flag", "")]


def test_form_decode_masks_credential_named_fields_by_default():
    body = "user=alice&password=" + PASSWORD + "&csrf_token=" + API_TOKEN
    masked = ok("http_raw_form_decode", {"body": body})
    assert PASSWORD not in dump(masked) and API_TOKEN not in dump(masked)
    assert [f["redacted"] for f in masked["fields"]] == [False, True, True]
    shown = ok("http_raw_form_decode", {"body": body, "redact": False})
    assert shown["fields"][1]["value"] == PASSWORD


def test_form_decode_multipart_shows_fields_not_file_content():
    body, content_type = http_raw.build_multipart(
        [("note", "hello"), ("password", PASSWORD), ("upload", "FILE-BYTES", "a.txt", "text/plain")])
    result = ok("http_raw_form_decode", {"body": body.decode(), "content_type": content_type})
    assert result["kind"] == "multipart" and result["closed"] is True
    note, secret, upload = result["parts"]
    assert note["value"] == "hello" and note["redacted"] is False
    assert secret["redacted"] is True and PASSWORD not in dump(result)
    assert upload["filename"] == "a.txt" and "value" not in upload
    assert "FILE-BYTES" not in dump(result)


def test_form_decode_invalid_and_hostile_input():
    err("http_raw_form_decode", {"body": "x", "content_type": "multipart/form-data"})
    err("http_raw_form_decode", {"body": "&".join("k%d=v" % i for i in range(20_000))})
    long_value = ok("http_raw_form_decode", {"body": "a=" + "v" * 100_000})
    assert long_value["fields"][0]["truncated"] is True
    assert len(long_value["fields"][0]["value"]) == 4_096
    odd = ok("http_raw_form_decode", {"body": "a=%zz%00&\x00=\x01"})
    assert odd["count"] == 2


# --------------------------------------------------------------------------- curl

CURL_SECRET = (
    "curl 'https://example.com/x?token=" + URL_TOKEN + "' -H 'Authorization: " + BEARER + "' "
    "-b 'sid=" + COOKIE_VALUE + "' -u bob:" + PASSWORD + " -d 'password=" + PASSWORD + "' -k"
)


def test_curl_parse_structure_and_flags():
    result = ok("curl_parse", {"command": "curl -X PUT -L -k 'https://example.com/a' -H 'X-A: 1' -d 'q=1'"})
    assert result["method"] == "PUT" and result["url"] == "https://example.com/a"
    assert ["X-A", "1"] in result["headers"]
    assert result["body"] == "q=1" and result["body_kind"] == "form"
    assert result["flags"]["insecure"] is True and result["flags"]["follow_redirects"] is True
    assert result["dialect"] == "bash"


def test_curl_parse_redacts_every_credential():
    result = ok("curl_parse", {"command": CURL_SECRET})
    text = dump(result)
    for secret in (BEARER_SECRET, COOKIE_VALUE, URL_TOKEN, PASSWORD):
        assert secret not in text
    assert result["basic_auth"]["user"] == "bob"


def test_curl_parse_cmd_dialect():
    result = ok("curl_parse", {"command": 'curl ^"https://example.com/a^" -H ^"Accept: text/html^"',
                               "shell": "cmd"})
    assert result["dialect"] == "cmd" and result["url"] == "https://example.com/a"
    err("curl_parse", {"command": "curl https://example.com/", "shell": "fish"})


@pytest.mark.parametrize("command", [
    "curl https://example.com/; id",
    "curl https://example.com/ | sh",
    "curl https://example.com/$(id)",
    "curl https://example.com/ `id`",
    "curl https://example.com/ > /tmp/out",
    "curl https://example.com/\nid",
    "wget https://example.com/",
    "curl",
    "",
])
def test_curl_parse_rejects_anything_but_one_curl_command(command):
    assert "CurlParseError" in err("curl_parse", {"command": command})


def test_curl_parse_records_file_references_without_reading(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("a file was opened")

    monkeypatch.setattr("builtins.open", refuse)
    out = run("curl_parse", {"command": "curl -F 'doc=@/etc/hostname' -K /etc/hosts https://example.com/u"})
    monkeypatch.undo()
    assert out["ok"] is True
    assert out["result"]["file_refs"][0]["path"] == "/etc/hostname"
    assert out["result"]["body"] is None and out["result"]["body_kind"] == "multipart"


def test_curl_parse_hostile_sizes():
    many = "curl https://example.com/ " + " ".join("-H 'X-%d: v'" % i for i in range(11_000))
    started = time.perf_counter()
    err("curl_parse", {"command": many})
    out = run("curl_parse", {"command": "curl " + "A" * 1_100_000})
    assert out["ok"] is False and out["error"]["code"] == "too_large"
    assert time.perf_counter() - started < 2.0


def test_curl_to_raw_http_text():
    out = run("curl_to_raw_http", {"command": "curl https://example.com/a?b=1 -H 'Accept: text/html' -d 'x=1'"})
    assert out["ok"] is True and out["returns"] == "text"
    lines = out["result"].split("\r\n")
    assert lines[0] == "POST /a?b=1 HTTP/1.1" and "Host: example.com" in lines
    assert "Content-Length: 3" in lines and lines[-1] == "x=1"


def test_curl_to_raw_http_redacts_by_default_and_keeps_on_request():
    command = "curl 'https://example.com/x?token=" + URL_TOKEN + "' -H 'Authorization: " + BEARER + "'"
    masked = ok("curl_to_raw_http", {"command": command})
    assert BEARER_SECRET not in masked and URL_TOKEN not in masked
    assert "REDACTED" in masked
    kept = ok("curl_to_raw_http", {"command": command, "redact": False})
    assert "Authorization: " + BEARER in kept and URL_TOKEN in kept


def test_curl_to_raw_http_refuses_file_bodies_and_operators():
    assert "CurlExportError" in err("curl_to_raw_http",
                                    {"command": "curl -F 'a=@/etc/hostname' https://example.com/u"})
    assert "CurlParseError" in err("curl_to_raw_http", {"command": "curl https://example.com/ && id"})


@pytest.mark.parametrize("fmt, marker", [
    ("curl_bash", "curl -X PUT 'https://example.com/a?b=1'"),
    ("curl_cmd", 'curl -X PUT ^"https://example.com/a?b=1^"'),
    ("curl_powershell", "curl.exe -X PUT"),
    ("python_requests", "requests.request("),
    ("httpie", "http PUT 'https://example.com/a?b=1'"),
    ("fetch_js", 'fetch("https://example.com/a?b=1"'),
    ("raw_http", "PUT /a?b=1 HTTP/1.1\r\nHost: example.com"),
    ("powershell_iwr", "Invoke-WebRequest"),
])
def test_curl_from_request_every_format_and_redaction(fmt, marker):
    params = {"url": "https://example.com/a?b=1", "method": "PUT",
              "headers": "Authorization: " + BEARER + "\r\nX-A: 1", "body": "x=1", "format": fmt}
    text = ok("curl_from_request", params)
    assert marker in text and "X-A" in text
    assert BEARER_SECRET not in text and "REDACTED_AUTHORIZATION" in text
    assert BEARER_SECRET in ok("curl_from_request", dict(params, redact=False))


def test_curl_from_request_defaults_to_get_bash():
    text = ok("curl_from_request", {"url": "https://example.com/a", "headers": [["Accept", "*/*"]]})
    assert text == "curl 'https://example.com/a' \\\n  -H 'Accept: */*'"


def test_curl_from_request_quotes_shell_metacharacters():
    text = ok("curl_from_request", {"url": "https://example.com/$(id)`id`';id;'",
                                    "body": "'; id #", "redact": False})
    # Every single quote from the input is closed, escaped and reopened.
    assert "'\\''" in text and "$(id)`id`" in text
    back = ok("curl_parse", {"command": text})
    assert back["url"] == "https://example.com/$(id)`id`';id;'" and back["body"] == "'; id #"


@pytest.mark.parametrize("params", [
    {"url": "-o /tmp/x"},
    {"url": "https://example.com/a b"},
    {"url": "https://example.com/", "headers": {"X-A": "1\r\nEvil: 2"}},
    {"url": "https://example.com/", "headers": {"Bad Name": "1"}},
    {"url": "https://example.com/", "method": "GE T"},
    {"url": "https://example.com/", "format": "wget"},
    {"url": "https://example.com/", "headers": [["only-one"]]},
])
def test_curl_from_request_rejects_unsafe_or_invalid_requests(params):
    err("curl_from_request", params)


def test_curl_from_raw_http_drops_framing_headers():
    raw = ("POST /api/items HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/json\r\n"
           "Content-Length: 9\r\n\r\n{\"a\": 1}\n")
    text = ok("curl_from_raw_http", {"text": raw})
    assert text.startswith("curl 'https://example.com/api/items'")
    assert "Content-Length" not in text and "Host:" not in text
    assert "--data-raw" in text and "Content-Type: application/json" in text


def test_curl_from_raw_http_undoes_chunked_and_redacts():
    raw = ("POST /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: " + BEARER + "\r\n"
           "Content-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n")
    text = ok("curl_from_raw_http", {"text": raw})
    assert "--data-raw 'hello'" in text and "Transfer-Encoding" not in text
    assert BEARER_SECRET not in text
    assert BEARER_SECRET in ok("curl_from_raw_http", {"text": raw, "redact": False})


def test_curl_from_raw_http_keeps_a_mismatching_host_header():
    raw = "GET http://example.com/x HTTP/1.1\r\nHost: other.example.com\r\n\r\n"
    text = ok("curl_from_raw_http", {"text": raw, "shell": "powershell"})
    assert text.startswith("curl.exe 'http://example.com/x'") and "Host: other.example.com" in text


def test_curl_from_raw_http_round_trip_through_parse():
    raw = "DELETE /orders/7?soft=1 HTTP/1.1\r\nHost: example.com\r\nX-Trace: a b\r\n\r\n"
    back = ok("curl_parse", {"command": ok("curl_from_raw_http", {"text": raw})})
    assert back["method"] == "DELETE" and back["url"] == "https://example.com/orders/7?soft=1"
    assert ["X-Trace", "a b"] in back["headers"]


def test_curl_from_raw_http_needs_a_host_and_a_request_line():
    assert "URL is unknown" in err("curl_from_raw_http", {"text": "GET /x HTTP/1.1\r\n\r\n"})
    assert "HttpRawError" in err("curl_from_raw_http", {"text": "\x00\x00"})


# --------------------------------------------------------------------------- encoders

def test_encoders_apply_round_trip():
    encoded = ok("encoders_apply", {"codec": "base64", "data": "hello world"})
    assert encoded == {"type": "text", "size": 16, "text": "aGVsbG8gd29ybGQ=",
                       "codec": "base64", "direction": "encode"}
    decoded = ok("encoders_apply", {"codec": "base64", "data": encoded["text"], "direction": "decode"})
    assert decoded["text"] == "hello world"


def test_encoders_apply_options_and_binary_output():
    upper = ok("encoders_apply", {"codec": "hex", "data": "hello", "options": {"upper": True}})
    assert upper["text"] == "68656C6C6F"
    from_json_text = ok("encoders_apply", {"codec": "hex", "data": "hello", "options": '{"upper": true}'})
    assert from_json_text["text"] == upper["text"]
    packed = ok("encoders_apply", {"codec": "gzip", "data": "hello"})
    assert packed["type"] == "bytes"
    assert gzip.decompress(base64.b64decode(packed["base64"])) == b"hello"


@pytest.mark.parametrize("params", [
    {"codec": "nope", "data": "x"},
    {"codec": "md5", "data": "x", "direction": "decode"},
    {"codec": "base64", "data": "!!!", "direction": "decode"},
    {"codec": "hex", "data": "x", "options": {"zz": 1}},
    {"codec": "hex", "data": "x", "options": {"data": "y"}},
    {"codec": "hex", "data": "x", "options": {"direction": "decode"}},
    {"codec": "hex", "data": "x", "options": [1]},
    {"codec": "hex", "data": "x", "direction": "sideways"},
])
def test_encoders_apply_invalid_input(params):
    err("encoders_apply", params)


def test_encoders_apply_error_message_never_echoes_the_data():
    message = err("encoders_apply", {"codec": "base64", "data": "!!" + API_TOKEN, "direction": "decode"})
    assert API_TOKEN not in message


def test_encoders_apply_decompression_is_capped():
    bomb = base64.b64encode(gzip.compress(b"\0" * 30_000_000)).decode()
    started = time.perf_counter()
    out = run("encoders_chain", {"data": bomb, "steps": ["base64:decode", "gzip:decode"]})
    assert time.perf_counter() - started < 2.0
    assert out["ok"] is True and out["result"]["ok"] is False
    assert out["result"]["stopped"] == "error"
    assert len(json.dumps(out)) < 1_000_000
    too_big = run("encoders_apply", {"codec": "base64", "data": "A" * 2_000_001})
    assert too_big["ok"] is False and too_big["error"]["code"] == "too_large"


def test_encoders_chain_records_every_step():
    result = ok("encoders_chain", {"data": "hi", "steps": [
        "base64", {"codec": "hex", "direction": "encode", "params": {"upper": True}}, "hex:decode"]})
    assert result["ok"] is True and result["layers"] == 3
    assert [s["codec_id"] for s in result["steps"]] == ["base64", "hex", "hex"]
    assert result["steps"][1]["output"]["text"] == "61476B3D"
    assert result["output"]["text"] == "aGk="


def test_encoders_chain_failed_step_is_reported_not_raised():
    result = ok("encoders_chain", {"data": "not hex", "steps": ["hex:decode", "base64"]})
    assert result["ok"] is False and result["stopped"] == "error"
    assert len(result["steps"]) == 1 and result["steps"][0]["ok"] is False


@pytest.mark.parametrize("steps", [[], "base64", ["nope"], [1], ["base64"] * 17, {"codec": "hex"}])
def test_encoders_chain_invalid_steps(steps):
    err("encoders_chain", {"data": "x", "steps": steps})


def test_encoders_detect_ranks_base64_and_names_hash_shapes():
    layered = ok("encoders_detect", {"data": "JTdCJTIyYSUyMiUzQTElN0Q="})
    assert layered["guesses"][0]["kind"] == "base64" and layered["guesses"][0]["confidence"] >= 0.6
    digest = hashlib.md5(b"hello").hexdigest()
    shaped = ok("encoders_detect", {"data": digest})
    assert "MD5" in shaped["hash_candidates"] and shaped["guesses"][0]["kind"] == "hash"
    assert digest not in dump(shaped)


def test_encoders_detect_plain_words_and_hostile_input():
    plain = ok("encoders_detect", {"data": "hello"})
    assert plain == {"count": 0, "guesses": [], "hash_candidates": []}
    started = time.perf_counter()
    big = run("encoders_detect", {"data": "A" * 1_900_000})
    assert big["ok"] is True and time.perf_counter() - started < 2.0
    assert run("encoders_detect", {"data": "\x00\x01\x7f%%%\x1b[0m"})["ok"] is True


def test_encoders_smart_decode_peels_layers_to_json():
    result = ok("encoders_smart_decode", {"data": "JTdCJTIyYSUyMiUzQTElN0Q="})
    assert result["stopped"] == "json" and result["layers"] == 2
    assert [s["codec_id"] for s in result["steps"]] == ["base64", "url_component"]
    assert json.loads(result["output"]["text"]) == {"a": 1}


def test_encoders_smart_decode_layer_limit_and_range():
    one = ok("encoders_smart_decode", {"data": "JTdCJTIyYSUyMiUzQTElN0Q=", "max_layers": 1})
    assert one["layers"] == 1 and one["stopped"] == "layer-cap"
    err("encoders_smart_decode", {"data": "x", "max_layers": 0})
    err("encoders_smart_decode", {"data": "x", "max_layers": 17})
    err("encoders_smart_decode", {"data": "x", "max_layers": "many"})


def test_encoders_smart_decode_leaves_plain_text_alone():
    result = ok("encoders_smart_decode", {"data": "just words here"})
    assert result["layers"] == 0 and result["output"]["text"] == "just words here"


# --------------------------------------------------------------------------- variables

RESPONSE_BODY = '{"data":{"id":4711,"csrf":"' + API_TOKEN + '","items":[{"id":1},{"id":2}]}}'
RESPONSE_HEADERS = {"Content-Type": "application/json",
                    "Set-Cookie": "session=" + COOKIE_VALUE + "; Path=/; HttpOnly",
                    "Location": "/orders/991"}


def test_variables_extract_from_json_header_status_and_url():
    result = ok("variables_extract", {
        "extractors": [
            {"name": "order_id", "source": "body-json", "expression": "$.data.id"},
            {"name": "last_item", "source": "body-json", "expression": "$.data.items[-1].id"},
            {"name": "where", "source": "header", "expression": "location"},
            {"name": "code", "source": "status"},
            {"name": "host", "source": "url", "expression": "host"},
        ],
        "status": 201, "headers": RESPONSE_HEADERS, "body": RESPONSE_BODY,
        "url": "https://example.com/api/orders?x=1"})
    assert result["ok"] is True
    assert result["values"] == {"order_id": "4711", "last_item": "2", "where": "/orders/991",
                                "code": "201", "host": "example.com"}


def test_variables_extract_masks_secret_values_by_default():
    params = {"extractors": [{"name": "csrf_token", "source": "body-json", "expression": "$.data.csrf"},
                             {"name": "sess", "source": "cookie", "expression": "session"}],
              "headers": RESPONSE_HEADERS, "body": RESPONSE_BODY}
    masked = ok("variables_extract", params)
    assert masked["secret"] == ["csrf_token", "sess"]
    assert API_TOKEN not in dump(masked) and COOKIE_VALUE not in dump(masked)
    shown = ok("variables_extract", dict(params, redact=False))
    assert shown["values"] == {"csrf_token": API_TOKEN, "sess": COOKIE_VALUE}


def test_variables_extract_reports_unsafe_regex_and_missing_values():
    result = ok("variables_extract", {
        "extractors": [{"name": "bad", "source": "body-regex", "expression": "(a+)+$"},
                       {"name": "gone", "source": "body-json", "expression": "$.nope"},
                       {"name": "odd", "source": "wat"}],
        "body": RESPONSE_BODY})
    assert result["ok"] is False and result["values"] == {}
    assert "nested quantifier" in result["errors"]["bad"]
    assert result["errors"]["odd"] == "unknown source"
    assert result["missing_required"] == ["bad", "gone", "odd"]
    assert API_TOKEN not in dump(result["errors"])


@pytest.mark.parametrize("extractors", [{"name": "x"}, ["x"], [{"name": "x"}], [], "nope",
                                        [{"name": "x", "source": "status"}] * 501])
def test_variables_extract_invalid_extractor_lists(extractors):
    err("variables_extract", {"extractors": extractors})


def test_variables_extract_hostile_body_is_fast_and_clean():
    started = time.perf_counter()
    result = ok("variables_extract", {
        "extractors": [{"name": "t", "source": "body-regex", "expression": "a*a*a*a*b"},
                       {"name": "x", "source": "body-xpath-lite", "expression": "//a/@href"},
                       {"name": "j", "source": "body-json", "expression": "$..id"}],
        "body": "a" * 1_000_000 + "<!DOCTYPE x [<!ENTITY e 'v'>]>" + "[" * 50_000})
    assert time.perf_counter() - started < 2.0
    assert result["ok"] is False and "t" in result["errors"]


def test_variables_render_template_defaults_filters_and_unresolved():
    result = ok("variables_render_template", {
        "template": "GET {{base}}/o/{{id}}?p={{page|1}}&q={{name | upper}}&m={{missing}}",
        "variables": {"base": "https://example.com", "id": 4711, "name": "abc"}})
    assert result["text"] == "GET https://example.com/o/4711?p=1&q=ABC&m={{missing}}"
    assert result["ok"] is False and result["unresolved"] == ["missing"]
    assert result["names"] == ["base", "id", "page", "name", "missing"]


def test_variables_render_template_masks_secrets_and_honours_secret_names():
    params = {"template": "t={{api_token}} n={{note}}",
              "variables": {"api_token": API_TOKEN, "note": "private-note-0001"},
              "secret_names": ["note"]}
    masked = ok("variables_render_template", params)
    assert API_TOKEN not in dump(masked) and "private-note-0001" not in dump(masked)
    assert masked["secrets"] == ["api_token", "note"]
    shown = ok("variables_render_template", dict(params, redact=False))
    assert shown["text"] == "t=" + API_TOKEN + " n=private-note-0001"


def test_variables_render_template_uses_injected_clock_and_seed():
    ctx = OpContext(now=1_700_000_000.0)
    params = {"template": "{{$timestamp}} {{$uuid}} {{$randomInt}}", "seed": 7}
    first = ok("variables_render_template", params, context=ctx)
    second = ok("variables_render_template", params, context=ctx)
    assert first == second and first["text"].startswith("1700000000 ")
    other = ok("variables_render_template", dict(params, seed=8), context=ctx)
    assert other["text"] != first["text"]


def test_variables_render_template_strict_and_bad_variables():
    assert "unresolved" in err("variables_render_template", {"template": "{{x}}", "strict": True})
    err("variables_render_template", {"template": "{{x}}", "variables": [1]})
    err("variables_render_template", {"template": "{{x}}", "variables": {"x": {"a": 1}}})
    err("variables_render_template", {"template": "{{x}}", "variables": {"bad name!": "1"}})
    err("variables_render_template", {"template": "{{x}}", "variables": {"x": "v" * 70_000}})


def test_variables_render_template_does_not_expand_cycles_or_blow_up():
    cycle = ok("variables_render_template", {"template": "{{a}}", "variables": {"a": "{{b}}", "b": "{{a}}"}})
    assert cycle["ok"] is False and cycle["errors"]
    started = time.perf_counter()
    big = run("variables_render_template", {"template": "{{a}}" * 100_000, "variables": {"a": "{{a}}"}})
    assert big["ok"] is True and time.perf_counter() - started < 2.0
    assert len(json.dumps(big)) < toolkit.MAX_OUTPUT_CHARS + 50_000


def test_variables_render_request_encodes_by_context_and_is_not_sent():
    result = ok("variables_render_request", {
        "method": "POST", "url": "{{base}}/orders/{{id}}/notes?q={{q}}",
        "headers": {"Content-Type": "application/json", "X-Trace": "t-{{id}}"},
        "body": "{\"note\":\"{{note}}\"}",
        "variables": {"base": "https://example.com", "id": "47/11", "q": "a b&c", "note": "say \"hi\""}})
    assert result["ok"] is True and result["sent"] is False
    assert result["url"] == "https://example.com/orders/47%2F11/notes?q=a%20b%26c"
    assert result["headers"]["X-Trace"] == "t-47/11"
    assert json.loads(result["body"]) == {"note": "say \"hi\""}
    assert result["url_in_scope"] is None


def test_variables_render_request_masks_secrets_by_default():
    params = {"url": "https://example.com/x?t={{api_token}}",
              "headers": {"Authorization": "Bearer {{api_token}}"},
              "body": "pw={{password}}", "variables": {"api_token": API_TOKEN, "password": PASSWORD}}
    masked = ok("variables_render_request", params)
    assert API_TOKEN not in dump(masked) and PASSWORD not in dump(masked)
    assert masked["secrets"] == ["api_token", "password"]
    shown = ok("variables_render_request", dict(params, redact=False))
    assert shown["headers"]["Authorization"] == "Bearer " + API_TOKEN
    assert shown["body"] == "pw=" + PASSWORD and shown["sent"] is False


def test_variables_render_request_refuses_header_injection():
    message = err("variables_render_request", {
        "url": "https://example.com/", "headers": {"X-A": "{{h}}"},
        "variables": {"h": "a\r\nEvil: 1"}})
    assert "HeaderInjectionError" in message and "Evil" not in message


def test_variables_render_request_labels_scope_without_changing_it():
    scope = Scope(include=["example.com"], exclude=[], ports=[443])
    before = (list(scope.include), list(scope.exclude), list(scope.ports))
    params = {"url": "https://{{host}}/x", "variables": {"host": "example.com"}}
    inside = ok("variables_render_request", params, context=OpContext(scope=scope))
    assert inside["url_in_scope"] is True
    params["variables"] = {"host": "other.example.net"}
    outside = ok("variables_render_request", params, context=OpContext(scope=scope))
    assert outside["url_in_scope"] is False and outside["sent"] is False
    assert (list(scope.include), list(scope.exclude), list(scope.ports)) == before


def test_variables_render_request_invalid_input():
    err("variables_render_request", {"url": "https://example.com/{{x}}", "strict": True})
    err("variables_render_request", {"url": "https://example.com/", "body_mode": "xml"})
    err("variables_render_request", {"url": "https://example.com/", "variables": "[1, 2]"})
    err("variables_render_request", {"url": "https://example.com/", "headers": 5})


def test_variables_suggest_extractors_names_only():
    html = ("<html><form><input type=hidden name=csrf_token value=" + API_TOKEN + "></form></html>")
    result = ok("variables_suggest_extractors", {"body": html, "headers": {"Content-Type": "text/html"}})
    assert result["count"] == 1
    assert result["suggestions"][0]["source"] == "html-input"
    assert result["suggestions"][0]["secret"] is True
    assert API_TOKEN not in dump(result)


def test_variables_suggest_extractors_json_and_location():
    result = ok("variables_suggest_extractors", {
        "status": 201, "headers": "Content-Type: application/json\r\nLocation: /orders/991",
        "body": "{\"data\":{\"id\":4711}}"})
    assert {s["name"] for s in result["suggestions"]} == {"id", "location_id"}


def test_variables_suggest_extractors_hostile_body():
    started = time.perf_counter()
    result = ok("variables_suggest_extractors", {"body": "<" * 1_000_000 + "\x00{[" * 1000})
    assert time.perf_counter() - started < 2.0
    assert result == {"count": 0, "suggestions": []}
    err("variables_suggest_extractors", {"body": "x", "status": "two hundred"})


# --------------------------------------------------------------------------- sequencer

def test_sequencer_analyze_flags_a_counter_as_sequential():
    tokens = ["ORD-%06d" % (1000 + 3 * i) for i in range(40)]
    result = ok("sequencer_analyze", {"tokens": tokens, "label": "orders"})
    assert result["rating"] == "sequential" and result["label"] == "orders"
    assert result["sample_size"] == 40
    assert any("constant 3" in reason for reason in result["reasons"])
    assert not any(token in dump(result) for token in tokens)


def test_sequencer_analyze_random_looking_sample():
    result = ok("sequencer_analyze", {"tokens": hex_tokens(120)})
    assert result["rating"] == "no-weakness-observed"
    assert result["structure"]["format"] == "hex" and result["bits_per_token"] == 128.0
    assert "does not show that the tokens are unpredictable" in result["reasons"][0]


def test_sequencer_analyze_accepts_one_token_per_line_and_small_samples():
    result = ok("sequencer_analyze", {"tokens": "aa11\nbb22\n\ncc33\n"})
    assert result["received"] == 3 and result["rating"] == "insufficient-data"


def test_sequencer_analyze_issued_at_and_injected_now():
    tokens = hex_tokens(10)
    result = ok("sequencer_analyze", {"tokens": tokens, "issued_at": list(range(100, 110))},
                context=OpContext(now=1_700_000_000.0))
    assert result["sample_size"] == 10
    assert "SequencerError" in err("sequencer_analyze", {"tokens": tokens, "issued_at": [1]})
    err("sequencer_analyze", {"tokens": tokens, "issued_at": {"a": 1}})


@pytest.mark.parametrize("tokens", [[], "", "\n\n", [["nested"]], 5, {"a": 1}])
def test_sequencer_analyze_invalid_tokens(tokens):
    err("sequencer_analyze", {"tokens": tokens})


def test_sequencer_analyze_large_and_hostile_samples_are_bounded():
    started = time.perf_counter()
    big = ok("sequencer_analyze", {"tokens": hex_tokens(20_000, 64)})
    assert time.perf_counter() - started < 3.0
    assert big["sample_size"] == 20_000 and len(json.dumps(big)) < 100_000
    odd = ok("sequencer_analyze", {"tokens": ["\x00\x01", "\x7f" * 5000, "<script>", "%s%n"] * 5})
    assert odd["received"] == 20
    over = run("sequencer_analyze", {"tokens": ["t"] * 50_001})
    assert over["ok"] is False and over["error"]["code"] == "too_large"


def test_sequencer_signals_are_review_candidates():
    out = run("sequencer_signals", {"tokens": ["ORD-%06d" % (1000 + 3 * i) for i in range(40)]})
    assert out["ok"] is True and out["returns"] == "signals"
    kinds = [signal["kind"] for signal in out["result"]]
    assert "sequencer.sequential" in kinds
    for signal in out["result"]:
        assert signal["analyzer"] == "sequencer" and "review candidate" in signal["title"]
        assert signal["severity"] in ("info", "low", "medium", "high")
        assert "vulnerab" not in signal["title"].lower()


def test_sequencer_signals_empty_for_unremarkable_sample_and_invalid_input():
    assert ok("sequencer_signals", {"tokens": ["aa11", "bb22"]}) == []
    quiet = run("sequencer_signals", {"tokens": hex_tokens(200)})
    assert quiet["ok"] is True and quiet["result"] == []
    err("sequencer_signals", {"tokens": []})
    err("sequencer_signals", {"tokens": ["a"], "issued_at": "nope"})


def test_sequencer_compare_finds_per_sample_constants():
    tokens = hex_tokens(40)
    result = ok("sequencer_compare", {"a": ["u1-" + t for t in tokens[:20]],
                                      "b": ["u2-" + t for t in tokens[20:]],
                                      "label_a": "alice", "label_b": "bob"})
    assert (result["label_a"], result["label_b"]) == ("alice", "bob")
    assert result["same_length"] is True and result["per_sample_constant_positions"] == 1
    assert result["variable_positions"] == 32 and result["common_tokens"] == 0
    assert not any(t in dump(result) for t in tokens)


def test_sequencer_compare_default_labels_and_invalid_input():
    result = ok("sequencer_compare", {"a": ["aa", "ab"], "b": ["ba", "bb"]})
    assert (result["label_a"], result["label_b"]) == ("a", "b")
    err("sequencer_compare", {"a": [], "b": ["x"]})
    err("sequencer_compare", {"a": ["x"], "b": ""})
    err("sequencer_compare", {"a": ["x"], "b": ["y"], "label_a": "L" * 81}, code="too_large")


def test_sequencer_requirements_scale_with_token_size():
    result = ok("sequencer_requirements", {"bits_per_token": 128, "alphabet_size": 16})
    rows = {row["test"]: row for row in result["requirements"]}
    assert result["count"] == len(rows) >= 8
    assert rows["monobit"]["min_bits"] == 2048 and rows["monobit"]["min_tokens"] == 100
    assert rows["chi-square-per-position"]["min_tokens"] == 160
    defaults = ok("sequencer_requirements", {})
    assert {row["test"] for row in defaults["requirements"]} >= {"structure", "duplicates"}


@pytest.mark.parametrize("params", [{"bits_per_token": -1}, {"alphabet_size": -3},
                                    {"bits_per_token": "nan"}, {"alphabet_size": "x"},
                                    {"bits_per_token": [1]}])
def test_sequencer_requirements_invalid_numbers(params):
    err("sequencer_requirements", params)


# --------------------------------------------------------------------------- textdiff

def test_textdiff_text_line_diff_with_unified_view():
    result = ok("textdiff_text", {"a": "one\nrole: user\nthree\n", "b": "one\nrole: admin\nthree\n"})
    assert result["identical"] is False and result["has_changes"] is True
    assert result["counts"]["replace"] == 1 and result["mode"] == "line"
    assert "-role: user" in result["rendered"] and "+role: admin" in result["rendered"]


def test_textdiff_text_identical_inputs():
    result = ok("textdiff_text", {"a": "same\n", "b": "same\n"})
    assert result["identical"] is True and result["has_changes"] is False
    assert result["similarity"] == 1.0 and result["rendered"] == ""


def test_textdiff_text_modes_ignore_and_renderers():
    params = {"a": "ID 550e8400-e29b-41d4-a716-446655440000 Alpha",
              "b": "id 650e8400-e29b-41d4-a716-446655440001 alpha"}
    raw = ok("textdiff_text", dict(params, mode="word", render="none"))
    assert raw["mode"] == "word" and raw["has_changes"] is True and "rendered" not in raw
    quiet = ok("textdiff_text", dict(params, mode="word", ignore=["volatile", "case"]))
    assert quiet["has_changes"] is False and quiet["volatile"]["a"] == {"uuid": 1}
    wide = ok("textdiff_text", dict(params, render="side_by_side", width=10))
    assert " | " in wide["rendered"]


def test_textdiff_text_masks_credential_shaped_values_unless_asked():
    params = {"a": "token: " + "abc" + "DEF" * 8 + "\nx", "b": "token: " + "zzz" + "DEF" * 8 + "\ny"}
    masked = ok("textdiff_text", params)
    assert masked["redactions"] == 2
    assert "abc" + "DEF" * 8 not in dump(masked) and "zzz" + "DEF" * 8 not in dump(masked)
    shown = ok("textdiff_text", dict(params, redact=False))
    assert "abc" + "DEF" * 8 in dump(shown)


@pytest.mark.parametrize("extra", [{"ignore": ["nope"]}, {"context": -1}, {"context": 100_001},
                                   {"mode": "paragraph"}, {"render": "pdf"}, {"width": "wide"}])
def test_textdiff_text_invalid_options(extra):
    err("textdiff_text", dict({"a": "a", "b": "b"}, **extra))


def test_textdiff_text_large_and_hostile_input_is_bounded():
    started = time.perf_counter()
    out = run("textdiff_text", {"a": "x\n" * 900_000, "b": "y\n" * 900_000})
    assert time.perf_counter() - started < 4.0
    assert out["ok"] is True and out["result"]["truncated"] is True
    assert len(json.dumps(out)) < 500_000
    odd = ok("textdiff_text", {"a": "\x00\x1b[31m<script>\r\n" * 50, "b": "\x00\x1b[32m<b>\r" * 50})
    assert odd["has_changes"] is True and "\x1b" not in odd["rendered"]
    over = run("textdiff_text", {"a": "a" * 2_000_001, "b": "b"})
    assert over["ok"] is False and over["error"]["code"] == "too_large"


RESP_A = {"status": 200,
          "headers": {"Content-Type": "application/json", "Date": "Mon, 01 Jan 2026 00:00:00 GMT"},
          "body": '{"user":"alice","role":"user","items":[1,2]}'}
RESP_B = {"status": 200,
          "headers": {"Content-Type": "application/json", "Date": "Mon, 01 Jan 2026 00:00:05 GMT",
                      "X-Extra": "1"},
          "body": '{"user":"bob","role":"admin","items":[1,2,3]}'}


def test_textdiff_responses_json_bodies():
    result = ok("textdiff_responses", {"a": RESP_A, "b": RESP_B})
    assert result["verdict"] == "different" and result["body_kind"] == "json"
    assert result["status_changed"] is False
    assert [h["name"] for h in result["headers"]["added"]] == ["x-extra"]
    assert "date" in result["headers"]["ignored"]
    assert {e["pointer"] for e in result["json"]["entries"]} == {"/user", "/role", "/items/2"}
    assert "not an access-control or vulnerability verdict" in result["disclaimer"]


def test_textdiff_responses_identical_ignoring_volatile_and_raw():
    b = dict(RESP_A, headers=dict(RESP_A["headers"], Date="Mon, 01 Jan 2026 00:00:09 GMT"))
    quiet = ok("textdiff_responses", {"a": RESP_A, "b": b})
    assert quiet["verdict"] == "identical-ignoring-volatile"
    raw = ok("textdiff_responses", {"a": RESP_A, "b": b, "ignore_volatile": False})
    assert raw["verdict"] != "identical" and [h["name"] for h in raw["headers"]["changed"]] == ["date"]
    assert ok("textdiff_responses", {"a": RESP_A, "b": RESP_A})["verdict"] == "identical"


def test_textdiff_responses_status_change_and_json_string_input():
    result = ok("textdiff_responses", {"a": json.dumps(RESP_A),
                                       "b": json.dumps(dict(RESP_A, status=403, body="Forbidden"))})
    assert result["verdict"] == "different" and result["status_changed"] is True
    assert (result["status_a"], result["status_b"]) == (200, 403)


def test_textdiff_responses_redacts_credential_headers():
    a = dict(RESP_A, headers={"Authorization": BEARER})
    b = dict(RESP_A, headers={"Authorization": BEARER + "X"})
    result = ok("textdiff_responses", {"a": a, "b": b})
    assert BEARER_SECRET not in dump(result)
    assert result["headers"]["changed"][0]["redacted"] is True


@pytest.mark.parametrize("params", [
    {"a": "x", "b": {}},
    {"a": [1], "b": {}},
    {"a": {}, "b": 5},
    {"a": RESP_A, "b": RESP_B, "minor_threshold": 3},
    {"a": RESP_A, "b": RESP_B, "mode": "byte"},
    {"a": RESP_A, "b": RESP_B, "context": -2},
])
def test_textdiff_responses_invalid_input(params):
    err("textdiff_responses", params)


def test_textdiff_responses_hostile_html_is_bounded():
    a = {"status": 200, "headers": {"Content-Type": "text/html"},
         "body": "<html>" + "<p>x</p>" * 60_000 + "<" * 1000}
    b = {"status": 200, "headers": {"Content-Type": "text/html"},
         "body": "<html>" + "<p>y</p>" * 60_000 + "\x00" * 1000}
    started = time.perf_counter()
    out = run("textdiff_responses", {"a": a, "b": b})
    assert time.perf_counter() - started < 4.0
    assert out["ok"] is True and out["result"]["verdict"] in ("different", "minor-differences")
    assert len(json.dumps(out)) < toolkit.MAX_OUTPUT_CHARS + 50_000


def test_textdiff_headers_added_removed_changed():
    result = ok("textdiff_headers", {
        "a": "Content-Type: text/html\r\nCache-Control: no-store\r\nDate: Mon, 01 Jan 2026 00:00:00 GMT",
        "b": [["content-type", "application/json"], ["X-Frame-Options", "DENY"],
              ["Date", "Mon, 01 Jan 2026 00:00:07 GMT"]]})
    assert [h["name"] for h in result["added"]] == ["x-frame-options"]
    assert [h["name"] for h in result["removed"]] == ["cache-control"]
    assert [h["name"] for h in result["changed"]] == ["content-type"]
    assert result["ignored"] == ["date"] and result["equivalent"] is False


def test_textdiff_headers_redacts_credentials_and_can_show_volatile():
    result = ok("textdiff_headers", {"a": {"Authorization": BEARER, "Date": "x"},
                                     "b": {"Authorization": BEARER + "Y", "Date": "y"},
                                     "ignore_volatile": False})
    assert BEARER_SECRET not in dump(result)
    assert {h["name"] for h in result["changed"]} == {"authorization", "date"}
    same = ok("textdiff_headers", {"a": {"A": "1"}, "b": {"a": "1"}})
    assert same["identical"] is True


@pytest.mark.parametrize("params", [{"a": 5, "b": {}}, {"a": {}, "b": [["one"]]},
                                    {"a": {}, "b": {}, "ignore_volatile": "maybe"}])
def test_textdiff_headers_invalid_input(params):
    err("textdiff_headers", params)


def test_textdiff_headers_many_hostile_headers():
    a = "\r\n".join("X-%d: \x00%s" % (i, "v" * 50) for i in range(5000))
    started = time.perf_counter()
    out = run("textdiff_headers", {"a": a, "b": {}})
    assert out["ok"] is True and time.perf_counter() - started < 2.0
    assert len(out["result"]["removed"]) > 0


def test_textdiff_cluster_groups_by_status_and_content():
    page = "welcome back to your account overview and recent orders"
    responses = [{"status": 200, "headers": {}, "body": page},
                 {"status": 403, "headers": {}, "body": "Forbidden"},
                 {"status": 200, "headers": {}, "body": page + " today"},
                 {"status": 403, "headers": {}, "body": "Forbidden"}]
    result = ok("textdiff_cluster", {"responses": responses, "threshold": 0.8})
    assert result["responses"] == 4 and result["count"] == 2
    assert [c["members"] for c in result["classes"]] == [[0, 2], [1, 3]]
    assert result["classes"][1]["fingerprint"]["status"] == 403
    assert page not in dump(result) and "never a finding" in result["note"]


def test_textdiff_cluster_threshold_one_separates_near_matches():
    responses = [{"status": 200, "headers": {}, "body": "alpha beta gamma delta"},
                 {"status": 200, "headers": {}, "body": "alpha beta gamma delta epsilon zeta"}]
    assert ok("textdiff_cluster", {"responses": responses, "threshold": 1})["count"] == 2


@pytest.mark.parametrize("params", [
    {"responses": []},
    {"responses": ["x"]},
    {"responses": {"status": 200}},
    {"responses": [{"status": 200, "headers": {}, "body": "a"}], "threshold": 7},
    {"responses": [{"status": 200, "headers": {}, "body": "a"}] * 2001},
])
def test_textdiff_cluster_invalid_input(params):
    err("textdiff_cluster", params)


def test_textdiff_cluster_many_responses_is_fast():
    responses = [{"status": 200 if i % 3 else 404, "headers": {}, "body": "item %d " % i + "word " * 200}
                 for i in range(1500)]
    started = time.perf_counter()
    result = ok("textdiff_cluster", {"responses": responses})
    assert time.perf_counter() - started < 3.0
    assert sum(c["size"] for c in result["classes"]) == 1500
