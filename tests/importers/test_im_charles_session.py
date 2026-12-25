"""Charles Proxy session importer: array import, redaction, caps and hostile input."""
import json

import pytest

from raven.importers import ImportResult, ImportedRequest
from raven.importers import charles_session as cs
from raven.importers.charles_session import REDACTED, import_charles_session
from raven.scope import Scope

# Credential-shaped values are assembled from pieces (push protection) and only
# ever placed in SENSITIVE_HEADERS, which the importer masks.
BEARER = "Bearer " + "tok-" + "9f8e7d6c5b4a" * 3
SESSION = "sid=" + "0123456789abcdef" * 2
API_KEY = "sk_" "live_" + "a1B2c3D4" * 3


def _header_block(pairs):
    return {"headers": [{"name": n, "value": v} for n, v in pairs]}


def txn(method="GET", scheme="https", host="api.example.com", port=443,
        path="/v1/users", query=None, http_version="HTTP/1.1",
        req_headers=None, req_body=None, response=None, **overrides):
    out = {
        "method": method,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "request": {
            "header": _header_block(req_headers or [("Accept", "application/json")]),
            "http_version": http_version,
        },
    }
    if query is not None:
        out["query"] = query
    if req_body is not None:
        out["request"]["body"] = {"text": req_body}
    if response is not None:
        out["response"] = response
    out.update(overrides)
    return out


def resp(status=200, headers=None, content='{"ok":true}'):
    body = {}
    if content is not None:
        body = {"body": {"text": content}}
    return {
        "status": status,
        "header": _header_block(headers or [("Content-Type", "application/json")]),
        **body,
    }


# --------------------------------------------------------------------------- #
# Happy path
# --------------------------------------------------------------------------- #

def test_import_json_array_happy_path():
    doc = [txn(method="POST", path="/v1/users", query="x=1", req_body='{"a":1}',
               response=resp())]
    result = import_charles_session(json.dumps(doc))
    assert isinstance(result, ImportResult)
    assert result.source == "charles"
    assert len(result.requests) == 1
    r = result.requests[0]
    assert isinstance(r, ImportedRequest)
    assert r.method == "POST"
    assert r.url == "https://api.example.com/v1/users?x=1"
    assert r.body == '{"a":1}'
    assert r.source == "charles"
    assert r.response_status == 200
    assert r.response_body == '{"ok":true}'
    assert r.name == "POST /v1/users"
    assert result.meta["format"] == "charles"
    assert result.meta["imported"] == 1
    assert result.meta["transactions"] == 1


def test_protocol_field_used_as_scheme():
    doc = [txn(scheme=None, path="/v1/users", protocol="https")]
    doc[0].pop("scheme")
    r = import_charles_session(json.dumps(doc)).requests[0]
    assert r.url == "https://api.example.com/v1/users"


def test_default_port_dropped_but_custom_port_kept():
    r = import_charles_session(json.dumps([txn(port=443)])).requests[0]
    assert r.url == "https://api.example.com/v1/users"
    r2 = import_charles_session(
        json.dumps([txn(scheme="http", port=8080)])).requests[0]
    assert r2.url == "http://api.example.com:8080/v1/users"


def test_already_parsed_list_and_single_dict():
    assert len(import_charles_session([txn(response=resp())]).requests) == 1
    assert len(import_charles_session(txn(response=resp())).requests) == 1


def test_wrapper_object_with_transactions_key():
    doc = {"transactions": [txn(response=resp())]}
    assert len(import_charles_session(json.dumps(doc)).requests) == 1


def test_bytes_input_with_bom():
    raw = ("\ufeff" + json.dumps([txn(response=resp())])).encode("utf-8")
    assert len(import_charles_session(raw).requests) == 1


def test_proto_and_websocket_tags():
    r = import_charles_session(json.dumps([txn(http_version="HTTP/2.0", response=resp())])).requests[0]
    assert "proto:h2" in r.tags
    ws = import_charles_session(json.dumps([txn(scheme="wss", path="/socket")])).requests[0]
    assert "websocket" in ws.tags
    assert ws.url == "wss://api.example.com/socket"


def test_response_half_optional_and_include_responses_flag():
    r = import_charles_session(json.dumps([txn()])).requests[0]
    assert r.response_status is None
    assert "no-response" in r.tags
    withresp = import_charles_session(
        json.dumps([txn(response=resp())]), include_responses=False).requests[0]
    assert withresp.response_status == 200
    assert withresp.response_headers == {}
    assert withresp.response_body is None


# --------------------------------------------------------------------------- #
# Clean input → nothing skipped / no warnings
# --------------------------------------------------------------------------- #

def test_clean_input_no_skips_no_warnings():
    doc = [txn(method="POST", path="/v1/a", req_body="{}", response=resp())]
    result = import_charles_session(json.dumps(doc))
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
    doc = [txn(
        req_headers=[("Accept", "application/json"), (name, value)],
        response=resp(headers=[("Content-Type", "application/json"), (name, value)]),
    )]
    result = import_charles_session(json.dumps(doc))
    r = result.requests[0]
    blob = json.dumps(r.to_dict()) + json.dumps(r.response_headers) + json.dumps(list(r.tags))
    assert value not in blob
    assert r.headers[name] == REDACTED
    # The full serialised result must not leak the credential either.
    assert value not in json.dumps(
        {"skipped": result.skipped, "warnings": result.warnings, "meta": result.meta})


def test_masked_header_still_present_by_name():
    doc = [txn(req_headers=[("Authorization", BEARER)], response=resp())]
    r = import_charles_session(json.dumps(doc)).requests[0]
    assert "Authorization" in r.headers
    assert r.headers["Authorization"] == REDACTED


# --------------------------------------------------------------------------- #
# Caps (count + bytes)
# --------------------------------------------------------------------------- #

def test_transaction_count_cap(monkeypatch):
    monkeypatch.setattr(cs, "MAX_TRANSACTIONS", 2)
    doc = [txn(path=f"/v1/{i}", response=resp()) for i in range(5)]
    result = import_charles_session(json.dumps(doc))
    assert len(result.requests) == 2
    assert result.meta["transactions"] == 5
    assert any("beyond the 2 transaction limit" in w for w in result.warnings)


def test_oversized_text_truncated(monkeypatch):
    monkeypatch.setattr(cs, "MAX_SESSION_CHARS", 50)
    result = import_charles_session(json.dumps([txn(response=resp())]))
    # Truncation makes the JSON unparseable; the importer notes it, never raises.
    assert isinstance(result, ImportResult)
    assert result.warnings


def test_body_byte_cap_tags_truncation():
    doc = [txn(method="POST", req_body="A" * 100, response=resp())]
    r = import_charles_session(json.dumps(doc), max_body_chars=10).requests[0]
    assert r.body == "A" * 10
    assert "body-truncated" in r.tags


def test_header_count_cap(monkeypatch):
    monkeypatch.setattr(cs, "MAX_HEADERS", 3)
    headers = [(f"X-H{i}", str(i)) for i in range(10)]
    r = import_charles_session(json.dumps([txn(req_headers=headers, response=resp())])).requests[0]
    assert len(r.headers) <= 3


def test_bad_max_body_chars_falls_back_not_raises():
    r = import_charles_session(json.dumps([txn(method="POST", req_body="x", response=resp())]),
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
    result = import_charles_session(junk)
    assert isinstance(result, ImportResult)
    assert result.requests == []


def test_non_mapping_transactions_recorded_as_skipped():
    doc = [123, "x", None, [], txn(response=resp())]
    result = import_charles_session(json.dumps(doc))
    assert len(result.requests) == 1
    assert result.meta["invalid"] == 4
    assert all("reason" in s and "item" in s for s in result.skipped)


def test_bad_method_and_bad_url_skipped():
    doc = [
        txn(method="GET GET"),          # bad method
        txn(scheme="ftp"),              # unsupported scheme
        txn(host=""),                   # missing host
    ]
    result = import_charles_session(json.dumps(doc))
    assert result.requests == []
    reasons = {s["reason"] for s in result.skipped}
    assert "invalid method" in reasons
    assert any("unsupported URL scheme" in x for x in reasons)
    assert "missing host" in reasons


def test_missing_method_defaults_to_get():
    bare = {"scheme": "https", "host": "api.example.com", "path": "/",
            "request": {"header": _header_block([("Accept", "*/*")])}}
    r = import_charles_session(json.dumps([bare])).requests[0]
    assert r.method == "GET"


def test_missing_request_object_tolerated():
    bare = {"method": "GET", "scheme": "https", "host": "api.example.com", "path": "/x"}
    r = import_charles_session(json.dumps([bare])).requests[0]
    assert r.url == "https://api.example.com/x"
    assert r.headers == {}


def test_pseudo_headers_dropped():
    headers = [(":authority", "api.example.com"), (":method", "GET"), ("Accept", "*/*")]
    result = import_charles_session(json.dumps([txn(req_headers=headers, response=resp())]))
    r = result.requests[0]
    assert all(not k.startswith(":") for k in r.headers)
    assert result.meta["pseudo_headers_dropped"] == 2


# --------------------------------------------------------------------------- #
# Static-asset skipping and scope
# --------------------------------------------------------------------------- #

def test_static_assets_skipped_by_default():
    doc = [
        txn(path="/logo.png", response=resp(headers=[("Content-Type", "image/png")], content="")),
        txn(path="/v1/users", response=resp()),
    ]
    result = import_charles_session(json.dumps(doc))
    assert len(result.requests) == 1
    assert result.requests[0].url.endswith("/v1/users")
    assert result.meta["static"] == 1
    kept = import_charles_session(json.dumps(doc), skip_static=False)
    assert len(kept.requests) == 2


def test_scope_filters_out_of_scope_transactions():
    doc = [
        txn(host="api.example.com", path="/a", response=resp()),
        txn(host="evil.test", path="/b", response=resp()),
    ]
    scope = Scope(include=["api.example.com"], exclude=[], ports=[443])
    result = import_charles_session(json.dumps(doc), scope=scope)
    assert len(result.requests) == 1
    assert result.requests[0].url == "https://api.example.com/a"
    assert [s["reason"] for s in result.skipped] == ["out of scope"]
    assert result.meta["out_of_scope"] == 1


# --------------------------------------------------------------------------- #
# Dedup, determinism, order-independence, neutral wording
# --------------------------------------------------------------------------- #

def test_identical_transactions_merged_with_count():
    one = txn(method="POST", path="/v1/a", req_body="{}", response=resp())
    result = import_charles_session(json.dumps([one, json.loads(json.dumps(one)),
                                                json.loads(json.dumps(one))]))
    assert len(result.requests) == 1
    assert "count:3" in result.requests[0].tags
    assert result.meta["duplicates"] == 2


def test_determinism_same_input_same_output():
    doc = json.dumps([txn(path="/a", response=resp()), txn(path="/b", response=resp())])
    first = import_charles_session(doc)
    second = import_charles_session(doc)
    assert [r.to_dict() for r in first.requests] == [r.to_dict() for r in second.requests]
    assert first.meta == second.meta


def test_order_independence_preserves_each_transaction():
    a = txn(path="/a", response=resp())
    b = txn(path="/b", response=resp())
    forward = import_charles_session(json.dumps([a, b]))
    backward = import_charles_session(json.dumps([b, a]))
    assert {r.url for r in forward.requests} == {r.url for r in backward.requests}
    assert len(forward.requests) == len(backward.requests) == 2


def test_neutral_wording_no_verdicts():
    doc = [txn(method="POST", path="/v1/a", req_body="{}", response=resp(status=500))]
    result = import_charles_session(json.dumps(doc))
    blob = json.dumps({
        "skipped": result.skipped,
        "warnings": result.warnings,
        "names": [r.name for r in result.requests],
        "tags": [list(r.tags) for r in result.requests],
    }).lower()
    assert "vulnerable" not in blob
    assert "exploitable" not in blob


def test_public_import_function_discoverable():
    names = [n for n in dir(cs) if n.startswith("import_")]
    assert "import_charles_session" in names
