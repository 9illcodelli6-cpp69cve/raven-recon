"""mitmproxy flow importer: array / JSONL import, redaction, caps and hostile input."""
import json

import pytest

from raven.importers import ImportResult, ImportedRequest
from raven.importers import mitmproxy_flows as mm
from raven.importers.mitmproxy_flows import REDACTED, import_mitmproxy_flows
from raven.scope import Scope

# Credential-shaped values are assembled from pieces (push protection) and only
# ever placed in SENSITIVE_HEADERS, which the importer masks.
BEARER = "Bearer " + "tok-" + "9f8e7d6c5b4a" * 3
SESSION = "sid=" + "0123456789abcdef" * 2
API_KEY = "sk_" "live_" + "a1B2c3D4" * 3


def req(method="GET", scheme="https", host="api.example.com", port=443,
        path="/v1/users", http_version="HTTP/1.1", headers=None, content=None):
    out = {
        "method": method,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "http_version": http_version,
        "headers": list(headers or [["Accept", "application/json"]]),
    }
    if content is not None:
        out["content"] = content
    return out


def flow(request=None, response=None, **overrides):
    f = {"request": request if request is not None else req()}
    if response is not None:
        f["response"] = response
    f.update(overrides)
    return f


def resp(status_code=200, headers=None, content='{"ok":true}'):
    return {
        "status_code": status_code,
        "http_version": "HTTP/1.1",
        "headers": list(headers or [["Content-Type", "application/json"]]),
        "content": content,
    }


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_import_json_array_happy_path():
    doc = [flow(req(method="POST", path="/v1/users?x=1", content='{"a":1}'), resp())]
    result = import_mitmproxy_flows(json.dumps(doc))
    assert isinstance(result, ImportResult)
    assert result.source == "mitmproxy"
    assert len(result.requests) == 1
    r = result.requests[0]
    assert isinstance(r, ImportedRequest)
    assert r.method == "POST"
    assert r.url == "https://api.example.com/v1/users?x=1"
    assert r.body == '{"a":1}'
    assert r.source == "mitmproxy"
    assert r.response_status == 200
    assert r.name == "POST /v1/users"
    assert result.meta["format"] == "mitmproxy"
    assert result.meta["imported"] == 1
    assert result.meta["flows"] == 1


def test_default_port_is_dropped_but_custom_port_kept():
    r = import_mitmproxy_flows(json.dumps([flow(req(port=443))])).requests[0]
    assert r.url == "https://api.example.com/v1/users"
    r2 = import_mitmproxy_flows(
        json.dumps([flow(req(scheme="http", port=8080))])).requests[0]
    assert r2.url == "http://api.example.com:8080/v1/users"


def test_jsonl_one_object_per_line():
    lines = "\n".join(json.dumps(flow(req(path=f"/v1/item/{i}"), resp())) for i in range(3))
    result = import_mitmproxy_flows(lines)
    assert len(result.requests) == 3
    assert {r.url for r in result.requests} == {
        f"https://api.example.com/v1/item/{i}" for i in range(3)}


def test_jsonl_blank_lines_ignored_and_bad_line_skipped():
    good = json.dumps(flow(req(path="/ok"), resp()))
    text = "\n\n" + good + "\n" + "{not json" + "\n\n"
    result = import_mitmproxy_flows(text)
    assert len(result.requests) == 1
    assert any("not valid JSON" in s["reason"] for s in result.skipped)


def test_already_parsed_list_and_single_dict():
    assert len(import_mitmproxy_flows([flow(req(), resp())]).requests) == 1
    assert len(import_mitmproxy_flows(flow(req(), resp())).requests) == 1


def test_bytes_input_with_bom():
    raw = ("\ufeff" + json.dumps([flow(req(), resp())])).encode("utf-8")
    assert len(import_mitmproxy_flows(raw).requests) == 1


def test_proto_and_websocket_tags():
    r = import_mitmproxy_flows(json.dumps([flow(
        req(http_version="HTTP/2.0"), resp())])).requests[0]
    assert "proto:h2" in r.tags
    ws = import_mitmproxy_flows(json.dumps([flow(
        req(scheme="wss", path="/socket"))])).requests[0]
    assert "websocket" in ws.tags
    assert ws.url == "wss://api.example.com/socket"


def test_response_half_optional_and_include_responses_flag():
    r = import_mitmproxy_flows(json.dumps([flow(req())])).requests[0]
    assert r.response_status is None
    assert "no-response" in r.tags
    withresp = import_mitmproxy_flows(
        json.dumps([flow(req(), resp())]), include_responses=False).requests[0]
    assert withresp.response_status == 200
    assert withresp.response_headers == {}
    assert withresp.response_body is None


# --------------------------------------------------------------------------- #
# Clean input → no signals / nothing invalid
# --------------------------------------------------------------------------- #

def test_clean_input_no_skips_no_warnings():
    doc = [flow(req(method="POST", path="/v1/a", content="{}"), resp())]
    result = import_mitmproxy_flows(json.dumps(doc))
    assert result.skipped == []
    assert result.warnings == []
    assert result.meta["invalid"] == 0


# --------------------------------------------------------------------------- #
# Redaction — a credential-shaped value never appears in output
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("name,value", [
    ("Authorization", BEARER),
    ("Cookie", SESSION),
    ("X-Api-Key", API_KEY),
    ("Set-Cookie", SESSION),
])
def test_sensitive_headers_masked(name, value):
    doc = [flow(
        req(headers=[["Accept", "application/json"], [name, value]]),
        resp(headers=[["Content-Type", "application/json"], [name, value]]),
    )]
    result = import_mitmproxy_flows(json.dumps(doc))
    r = result.requests[0]
    blob = json.dumps(r.to_dict()) + json.dumps(r.response_headers) + json.dumps(list(r.tags))
    assert value not in blob
    assert r.headers[name] == REDACTED
    # The full serialised result must not leak the credential either.
    assert value not in json.dumps(
        {"skipped": result.skipped, "warnings": result.warnings, "meta": result.meta})


def test_masked_header_still_present_by_name():
    doc = [flow(req(headers=[["Authorization", BEARER]]), resp())]
    r = import_mitmproxy_flows(json.dumps(doc)).requests[0]
    assert "Authorization" in r.headers
    assert r.headers["Authorization"] == REDACTED


# --------------------------------------------------------------------------- #
# Caps (count + bytes)
# --------------------------------------------------------------------------- #

def test_flow_count_cap(monkeypatch):
    monkeypatch.setattr(mm, "MAX_FLOWS", 2)
    doc = [flow(req(path=f"/v1/{i}"), resp()) for i in range(5)]
    result = import_mitmproxy_flows(json.dumps(doc))
    assert len(result.requests) == 2
    assert result.meta["flows"] == 5
    assert any("beyond the 2 flow limit" in w for w in result.warnings)


def test_oversized_text_truncated(monkeypatch):
    monkeypatch.setattr(mm, "MAX_FLOWS_CHARS", 50)
    result = import_mitmproxy_flows(json.dumps([flow(req(), resp())]))
    # Truncation makes the JSON unparseable; the importer notes it, never raises.
    assert isinstance(result, ImportResult)
    assert result.warnings


def test_body_byte_cap_tags_truncation():
    doc = [flow(req(method="POST", content="A" * 100), resp())]
    r = import_mitmproxy_flows(json.dumps(doc), max_body_chars=10).requests[0]
    assert r.body == "A" * 10
    assert "body-truncated" in r.tags


def test_header_count_cap(monkeypatch):
    monkeypatch.setattr(mm, "MAX_HEADERS", 3)
    headers = [[f"X-H{i}", str(i)] for i in range(10)]
    r = import_mitmproxy_flows(json.dumps([flow(req(headers=headers), resp())])).requests[0]
    assert len(r.headers) <= 3


def test_bad_max_body_chars_falls_back_not_raises():
    # Never raises on a bad cap value; falls back to the default.
    r = import_mitmproxy_flows(json.dumps([flow(req(method="POST", content="x"), resp())]),
                               max_body_chars="nope").requests[0]
    assert r.body == "x"


# --------------------------------------------------------------------------- #
# Defensive handling of junk input (never raises)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("junk", [
    "", "   ", "not json at all", "{", "[1,2,3", "null", "true", "123",
    b"\x00\x01\x02", 12345, 3.14, None, object(),
])
def test_junk_input_never_raises(junk):
    result = import_mitmproxy_flows(junk)
    assert isinstance(result, ImportResult)
    assert result.requests == []


def test_non_mapping_flows_recorded_as_skipped():
    doc = [123, "x", None, [], flow(req(), resp())]
    result = import_mitmproxy_flows(json.dumps(doc))
    assert len(result.requests) == 1
    assert result.meta["invalid"] == 4
    assert all("reason" in s and "item" in s for s in result.skipped)


def test_missing_request_and_bad_method_skipped():
    doc = [
        {"response": resp()},                       # missing request
        flow({"method": "GET GET", "scheme": "https", "host": "h", "path": "/"}),  # bad method
        flow(req(scheme="ftp")),                    # unsupported scheme
        flow(req(host="")),                         # missing host
    ]
    result = import_mitmproxy_flows(json.dumps(doc))
    assert result.requests == []
    reasons = {s["reason"] for s in result.skipped}
    assert "missing request" in reasons
    assert "invalid method" in reasons
    assert any("unsupported URL scheme" in x for x in reasons)
    assert "missing host" in reasons


def test_missing_method_defaults_to_get():
    bare = {"scheme": "https", "host": "api.example.com", "path": "/"}
    r = import_mitmproxy_flows(json.dumps([{"request": bare}])).requests[0]
    assert r.method == "GET"


def test_wrapper_object_with_flows_key():
    doc = {"flows": [flow(req(), resp())]}
    assert len(import_mitmproxy_flows(json.dumps(doc)).requests) == 1


def test_pseudo_headers_dropped():
    headers = [[":authority", "api.example.com"], [":method", "GET"], ["Accept", "*/*"]]
    result = import_mitmproxy_flows(json.dumps([flow(req(headers=headers), resp())]))
    r = result.requests[0]
    assert all(not k.startswith(":") for k in r.headers)
    assert result.meta["pseudo_headers_dropped"] == 2


# --------------------------------------------------------------------------- #
# Static-asset skipping and scope
# --------------------------------------------------------------------------- #

def test_static_assets_skipped_by_default():
    doc = [
        flow(req(path="/logo.png"), resp(headers=[["Content-Type", "image/png"]], content="")),
        flow(req(path="/v1/users"), resp()),
    ]
    result = import_mitmproxy_flows(json.dumps(doc))
    assert len(result.requests) == 1
    assert result.requests[0].url.endswith("/v1/users")
    assert result.meta["static"] == 1
    # Opt out.
    kept = import_mitmproxy_flows(json.dumps(doc), skip_static=False)
    assert len(kept.requests) == 2


def test_scope_filters_out_of_scope_flows():
    doc = [
        flow(req(host="api.example.com", path="/a"), resp()),
        flow(req(host="evil.test", path="/b"), resp()),
    ]
    scope = Scope(include=["api.example.com"], exclude=[], ports=[443])
    result = import_mitmproxy_flows(json.dumps(doc), scope=scope)
    assert len(result.requests) == 1
    assert result.requests[0].url == "https://api.example.com/a"
    assert [s["reason"] for s in result.skipped] == ["out of scope"]
    assert result.meta["out_of_scope"] == 1


# --------------------------------------------------------------------------- #
# Dedup, determinism, order-independence, neutral wording
# --------------------------------------------------------------------------- #

def test_identical_flows_merged_with_count():
    one = flow(req(method="POST", path="/v1/a", content="{}"), resp())
    result = import_mitmproxy_flows(json.dumps([one, dict(one), dict(one)]))
    assert len(result.requests) == 1
    assert "count:3" in result.requests[0].tags
    assert result.meta["duplicates"] == 2


def test_determinism_same_input_same_output():
    doc = json.dumps([flow(req(path="/a"), resp()), flow(req(path="/b"), resp())])
    first = import_mitmproxy_flows(doc)
    second = import_mitmproxy_flows(doc)
    assert [r.to_dict() for r in first.requests] == [r.to_dict() for r in second.requests]
    assert first.meta == second.meta


def test_order_independence_preserves_each_flow():
    a = flow(req(path="/a"), resp())
    b = flow(req(path="/b"), resp())
    forward = import_mitmproxy_flows(json.dumps([a, b]))
    backward = import_mitmproxy_flows(json.dumps([b, a]))
    assert {r.url for r in forward.requests} == {r.url for r in backward.requests}
    assert len(forward.requests) == len(backward.requests) == 2


def test_neutral_wording_no_verdicts():
    doc = [flow(req(method="POST", path="/v1/a", content="{}"),
                resp(status_code=500))]
    result = import_mitmproxy_flows(json.dumps(doc))
    blob = json.dumps({
        "skipped": result.skipped,
        "warnings": result.warnings,
        "names": [r.name for r in result.requests],
        "tags": [list(r.tags) for r in result.requests],
    }).lower()
    assert "vulnerable" not in blob
    assert "exploitable" not in blob


def test_public_import_function_discoverable():
    names = [n for n in dir(mm) if n.startswith("import_")]
    assert "import_mitmproxy_flows" in names
