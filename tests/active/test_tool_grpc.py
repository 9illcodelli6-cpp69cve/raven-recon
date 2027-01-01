import base64
import json

import pytest

from raven.active.http import StopScan
from raven.active.raw import make_raw_sender
from raven.active.session import coerce_params
from raven.active.tools import grpc
from raven.importers.proto import encode_message, merge_protos

from .h2lab import H2Lab, certificate, raw_server, session
from .lab import Lab

# An independent encoder for the fixtures: RAVEN's .proto importer with the published descriptor schema.
SCHEMA = merge_protos({"descriptor.proto": """
syntax = "proto2";
message File { optional string name = 1; optional string package = 2; repeated string dependency = 3;
  repeated Message message_type = 4; repeated Service service = 6; optional string syntax = 12; }
message Message { optional string name = 1; repeated Field field = 2; repeated Message nested_type = 3; }
message Field { optional string name = 1; optional int32 number = 3; optional int32 label = 4; optional int32 type = 5;
  optional string type_name = 6; }
message Service { optional string name = 1; repeated Method method = 2; }
message Method { optional string name = 1; optional string input_type = 2; optional string output_type = 3;
  optional bool client_streaming = 5; optional bool server_streaming = 6; }
message Ask { optional string file_by_filename = 3; optional string file_containing_symbol = 4; optional string list_services = 7; }
message Reply { optional Files files = 4; optional Names names = 6; optional Error error = 7; }
message Files { repeated bytes file = 1; }
message Names { repeated Name service = 1; }
message Name { optional string name = 1; }
message Error { optional int32 code = 1; optional string message = 2; }
"""})


def encode(kind, obj):
    return encode_message(obj, kind, SCHEMA)


def fields(*specs):
    """``name:number`` strings, ``name:number:.type`` messages; a leading * means repeated."""
    out = []
    for spec in specs:
        name, number, *ref = spec.lstrip("*").split(":")
        kind = 9 if not ref else 11 if ref[0][0] == "." else int(ref[0])
        out.append({"name": name, "number": int(number), "type": kind, "label": 3 if spec[0] == "*" else 1,
                    **({"type_name": ref[0]} if kind == 11 else {})})
    return out


def method(name, out="Page", **kw):
    return {"name": name, "input_type": ".shop.Empty", "output_type": f".shop.{out}", **kw}


TYPES = {"name": "shop/types.proto", "package": "shop", "message_type": [
    {"name": "Empty"},
    {"name": "Page", "field": fields("*items:1:.shop.Page.Item", "next_page_token:2"),
     "nested_type": [{"name": "Item", "field": fields("title:1", "price:2:5")}]},
    {"name": "Person", "field": fields("id:1:5", "email:2", "api_key:3", "profile:4:.shop.Person")},
    {"name": "People", "field": fields("*users:1:.shop.Person", "next_page_token:2")}]}
FILE = {"name": "shop/api.proto", "package": "shop", "dependency": ["shop/types.proto"], "service": [
    {"name": "Catalog", "method": [method("ListItems"), method("GetItem"), method("CreateItem"), method("WatchItems", server_streaming=True),
                                   method("GetOrCreateCart"), method("CheckOut"), method("Reindex")]},
    {"name": "UserService", "method": [method("ListUsers", "People"), method("GetUser", "Person"), method("DeleteUser")]}]}

# wire data of answers: Page{items{title "Lamp", price 5}, next_page_token "abc"}, People{users{id 7, email, api_key}}
PAGE = b"\x0a\x08\x0a\x04Lamp\x10\x05\x12\x03abc"
PERSON = b"\x08\x07\x12\x0bmallory@x.y\x1a\x04k123"
PEOPLE = b"\x0a" + bytes((len(PERSON),)) + PERSON
SECRET = "sid=operator-secret-1"


class Service:
    """gRPC behaviour without a transport: ``methods`` maps a full name to ``(message, status, text)`` or a function
    of ``signed in``."""

    def __init__(self, methods, *, versions=("v1", "v1alpha"), reflection="open", files=(FILE, TYPES), names=None, default=(b"", 12, "unknown method")):
        self.methods, self.versions, self.reflection, self.default = methods, versions, reflection, default
        self.files = {f["name"]: encode("File", f) for f in files}
        self.symbols = {f"{f['package']}.{s['name']}": f["name"] for f in files for s in f.get("service", ())}
        self.names = names or [*self.symbols, "grpc.reflection.v1.ServerReflection", "grpc.health.v1.Health"]
        self.calls = []

    def answer(self, path, headers, data):
        signed = SECRET in headers.get("cookie", "")
        full = path.strip("/")
        self.calls.append((full, signed))
        service, _, name = full.partition("/")
        if name == "ServerReflectionInfo":
            if service.split(".")[2] not in self.versions:
                return [], 12, "unknown service"
            if self.reflection == "session" and not signed:
                return [], 16, "sign in first"
            return [self.reflect(m) for m in frames(data)], 0, ""
        out = self.methods.get(full, self.default)
        out = out(signed) if callable(out) else out
        return [out[0]] if out[1] == 0 else [], out[1], out[2]

    def reflect(self, ask):
        number, _, value = grpc.wire_fields(ask)[0]
        value = value.decode()
        if number == 7:
            return encode("Reply", {"names": {"service": [{"name": n} for n in self.names]}})
        name = value if number == 3 else self.symbols.get(value)
        if name not in self.files:
            return encode("Reply", {"error": {"code": 5, "message": "not found"}})
        return encode("Reply", {"files": {"file": [base64.b64encode(self.files[name]).decode()]}})

    def over_h2(self, r):
        messages, status, text = self.answer(r.path, r.headers, r.data)
        trailers = [("grpc-status", str(status)), ("grpc-message", text)]
        head = {"content-type": "application/grpc"}
        return (200, head, framed(messages), trailers) if messages else (200, {**head, **dict(trailers)}, b"", ())

    def over_web(self, r):
        assert r.headers["content-type"] == "application/grpc-web-text" and r.headers["x-grpc-web"] == "1"
        messages, status, text = self.answer(r.path, r.headers, base64.b64decode(r.body))
        tail = f"grpc-status:{status}\r\ngrpc-message:{text}\r\n".encode()
        # each part is base64 of its own, as proxies send it
        body = base64.b64encode(framed(messages)) + base64.b64encode(b"\x80" + len(tail).to_bytes(4, "big") + tail)
        return 200, {"Content-Type": "application/grpc-web-text+proto"}, body


def framed(messages):
    return b"".join(b"\0" + len(m).to_bytes(4, "big") + m for m in messages)


def frames(data):
    while data:
        size = int.from_bytes(data[1:5], "big")
        yield data[5:5 + size]
        data = data[5 + size:]


def refuse(signed):
    return (PERSON, 0, "") if signed else (b"", 16, "no session")


OPEN = {"shop.Catalog/ListItems": (PAGE, 0, ""), "shop.Catalog/GetItem": (b"", 5, "no item"),
        "shop.UserService/ListUsers": (PEOPLE, 0, ""), "shop.UserService/GetUser": refuse}
SAFE = {**OPEN, "shop.UserService/ListUsers": refuse}


@pytest.fixture
def pem(tmp_path, monkeypatch):
    path = certificate(tmp_path)
    monkeypatch.setenv("SSL_CERT_FILE", path)
    return path


def go(pem, service, *, headers=(("Cookie", SECRET),), alpn=("h2",), **params):
    with H2Lab({}, pem=pem, alpn=alpn, fallback=service.over_h2) as lab:
        s = lab.session(headers=headers)
        return grpc.run(s, coerce_params(grpc, {"url": lab.base, **params})), s


def leads(result):
    return [f for f in result.findings if f.check_id == "grpc.unauthenticated_access"]


def test_open_user_list_is_a_tentative_lead(pem):
    service = Service(OPEN)
    result, s = go(pem, service)
    info, = [f for f in result.findings if f.check_id == "grpc.reflection"]
    assert info.severity == "info" and info.confidence == "firm" and "without credentials" in info.evidence
    (lead,) = leads(result)
    assert lead.confidence == "tentative" and lead.severity == "medium" and lead.url.endswith("/shop.UserService/ListUsers")
    assert lead.detail["private_fields"] == ["users.api_key", "users.email"] and "Same answer with the session" in lead.evidence
    assert lead.detail["reproduce"].startswith("grpcurl -d '{}' 127.0.0.1:") and "UNIMPLEMENTED" in lead.evidence
    rows = {m["method"]: m for ms in result.data["services"].values() for m in ms}
    assert rows["GetUser"]["anonymous"]["status"] == 16 and rows["GetUser"]["session"]["status"] == 0
    assert rows["GetItem"]["anonymous"]["answer"] == "NOT_FOUND (no item)" and rows["ListItems"]["anonymous"]["status"] == 0
    assert result.data["messages"]["shop.Person"][:2] == ["int32 id = 1", "string email = 2"]
    assert result.data["messages"]["shop.Page"][0] == "repeated shop.Page.Item items = 1"
    text = json.dumps(result.to_dict())
    assert "mallory" not in text and "k123" not in text and "operator-secret" not in text
    assert s.client.sent == len(service.calls) and len(result.urls) == 10


def test_only_read_methods_are_called(pem):
    service = Service(OPEN)
    result, _ = go(pem, service)
    called = {path.split("/")[1] for path, _ in service.calls if path.startswith("shop.")}
    assert {c for c in called if not c.startswith("Raven")} == {"ListItems", "GetItem", "ListUsers", "GetUser"}
    kinds = {m["method"]: m["kind"] for ms in result.data["services"].values() for m in ms}
    assert [kinds[n] for n in ("CreateItem", "GetOrCreateCart", "CheckOut", "Reindex", "DeleteUser")] == ["other"] * 5
    assert kinds["WatchItems"] == "streaming" and any("6 methods listed and not called" in ln for ln in result.lines)
    assert not any("grpc.health" in path for path, _ in service.calls)
    service = Service(OPEN)
    result, _ = go(pem, service, call=False)
    assert all("Reflection" in path for path, _ in service.calls) and not leads(result)


@pytest.mark.parametrize("name, kind", [
    ("GetUser", "read"), ("BatchGetUsers", "read"), ("SearchAPIKeys", "read"), ("CheckAvailability", "read"), ("get_user", "read"),
    ("GetNextJob", "other"), ("CheckIn", "other"), ("GetUploadUrl", "other"), ("GetToken", "other"), ("ListAndDelete", "other"),
    ("UpdateUser", "other"), ("Getaway", "other"), ("SendCode", "other"), ("_", "other"), ("FetchAndLock", "other")])
def test_kind_of_a_method(name, kind):
    assert grpc.Method("a.B", name).kind == kind


@pytest.mark.parametrize("methods, default", [
    (SAFE, (b"", 12, "unknown method")),                                                   # refused without a session
    ({"shop.Catalog/ListItems": (PAGE, 0, "")}, (b"", 12, "")),                            # a public catalogue (page token only)
    ({"shop.UserService/ListUsers": (b"", 0, "")}, (b"", 12, "")),                         # answers, but with nothing
    (OPEN, (PEOPLE, 0, "")),                                                               # answers everything alike
    ({"shop.UserService/ListUsers": (b"\x12\x03abc", 0, "")}, (b"", 12, "")),              # empty list, nobody refused
])
def test_safe_twins_give_no_lead(pem, methods, default):
    result, _ = go(pem, Service(methods, default=default))
    assert not leads(result) and [f.check_id for f in result.findings] == ["grpc.reflection"]


def test_answer_that_does_not_repeat_is_no_lead(pem):
    seen = []

    def once(signed):
        seen.append(signed)
        return (PEOPLE, 0, "") if seen.count(False) < 2 else (b"", 16, "")
    result, _ = go(pem, Service({"shop.UserService/ListUsers": once}))
    assert not leads(result) and any("not when repeated" in n for n in result.data["notes"])


def test_private_name_counts_only_where_others_are_refused(pem):
    listing = {"shop.UserService/ListUsers": (b"\x0a\x02\x08\x07", 0, "")}              # an id, no private field
    assert not leads(go(pem, Service(listing))[0])
    (lead,) = leads(go(pem, Service({**listing, "shop.UserService/GetUser": refuse}))[0])
    assert lead.severity == "low" and lead.confidence == "tentative" and "refuses anonymous callers elsewhere" in lead.evidence


def test_reflection_versions_session_and_off(pem):
    service = Service(OPEN, versions=("v1alpha",))
    result, _ = go(pem, service)
    assert result.data["reflection"] == "v1alpha" and result.data["reflection_anonymous"] and leads(result)
    result, _ = go(pem, Service(SAFE, reflection="session"))
    assert result.data["reflection"] == "v1" and not result.data["reflection_anonymous"]
    assert "with the session" in result.findings[0].evidence and result.data["services"]["shop.Catalog"]
    service = Service(SAFE, reflection="session")
    result, _ = go(pem, service, headers=())
    assert not result.findings and any("off or refused" in ln for ln in result.lines) and len(service.calls) == 2
    service = Service(OPEN, versions=())
    result, _ = go(pem, service)
    assert not result.findings and result.data["transport"] == "gRPC over HTTP/2" and len(service.calls) == 2


def test_without_session_only_anonymous_calls(pem):
    service = Service(OPEN)
    result, _ = go(pem, service, headers=())
    assert leads(result) and any("only anonymous calls" in ln for ln in result.lines)
    assert "session" not in result.data["services"]["shop.UserService"][0] and not any(signed for _, signed in service.calls)


def test_service_filter_and_method_limit(pem):
    service = Service(OPEN)
    result, _ = go(pem, service, services=["shop.Catalog"], max_methods=1)
    assert list(result.data["services"]) == ["shop.Catalog"] and not leads(result)
    assert any("1 more read-looking" in n for n in result.data["notes"])
    assert {p for p, _ in service.calls if p.startswith("shop")} == {"shop.Catalog/ListItems"}


def test_grpc_web_over_http1():
    service = Service(OPEN)
    lab = Lab({}, fallback=service.over_web)
    with lab.session(headers={"Cookie": SECRET}) as s:                      # no raw sender: HTTP/1.1 is all there is
        result = grpc.run(s, coerce_params(grpc, {"url": lab.base + "/"}))
    (lead,) = leads(result)
    assert result.data["transport"] == "gRPC-Web over HTTP/1.1" and lead.detail["private_fields"] == ["users.api_key", "users.email"]
    assert lead.request.body == "AAAAAAA=" and "application/grpc-web-text" in lead.request.to_curl()
    assert len(lab.hits) == s.client.sent == len(service.calls)


def test_web_is_tried_when_http2_is_missing_or_not_grpc(pem):
    def page(r):
        return 200, {"content-type": "text/html"}, "<h1>hi</h1>"
    with H2Lab({}, pem=pem, fallback=page) as lab:
        result = grpc.run(lab.session(), coerce_params(grpc, {"url": lab.base}))
        assert result.lines[-1] == "no gRPC answer from this URL" and not result.findings and len(lab.hits) == 1
        assert any("gRPC-Web over HTTP/1.1, reflection v1" in n for n in result.data["notes"])
    result, _ = go(pem, Service(OPEN), alpn=("http/1.1",), transport="h2")
    assert "does not offer HTTP/2" in result.lines[0] and len(result.data["notes"]) == 1


def test_limits_scope_and_stop(pem):
    with H2Lab({}, pem=pem, fallback=Service(OPEN).over_h2) as lab:
        s = lab.session()
        result = grpc.run(s, coerce_params(grpc, {"url": "https://example.com"}))
        assert "scope" in result.lines[0] and s.client.sent == 0
        for bad in ({"url": "127.0.0.1:443"}, {"url": lab.base, "max_methods": 0}, {"url": lab.base, "transport": "x"}):
            with pytest.raises(ValueError):
                grpc.run(s, coerce_params(grpc, bad))
        small = lab.session(budget=5)
        with pytest.raises(StopScan) as stopped:
            grpc.run(small, coerce_params(grpc, {"url": lab.base}))
        partial = small.stopped_result(stopped.value)
        assert partial.data["services"] and partial.findings and "partial results kept" in partial.lines[-1]


def test_resource_exhausted_slows_the_client_down(pem):
    service = Service({"shop.Catalog/ListItems": (b"", 8, "slow down")})
    with H2Lab({}, pem=pem, fallback=service.over_h2) as lab:
        s = lab.session()
        waits = []
        s.client.back_off = lambda host, resp, *_: waits.append((host, resp.status))
        grpc.run(s, coerce_params(grpc, {"url": lab.base}))
        assert waits.count(("127.0.0.1", 429)) == 1


def test_large_answer_is_cut_and_still_judged(pem):
    service = Service({"shop.UserService/ListUsers": (PEOPLE * 20_000, 0, "")})
    (lead,) = leads(go(pem, service)[0])
    assert "OK, cut" in lead.evidence and "users.email" in lead.detail["private_fields"]


# ── hostile descriptors ──────────────────────────────────────────────────────

def nested(depth):
    return {"name": "M", "nested_type": [nested(depth - 1)] if depth else []}


@pytest.mark.parametrize("data", [
    b"", b"\x00", b"\xff" * 50, b"\x0b\x0c", b"\x0a\x7f", encode("File", FILE)[:-3], b"\x22\x02\x12\xff", b"\x32\x03\x12\x01\x08"])
def test_broken_descriptors_do_not_raise(data):
    schema = grpc.Schema()
    schema.add(data)
    schema.filled(data, "shop.Person")


def test_hostile_names_and_depth():
    evil = {"name": "e.proto", "package": "p", "message_type": [nested(30), {"name": "x; rm -rf"}],
            "service": [{"name": "S$(id)", "method": [method("GetA")]}, {"name": "S", "method": [method("Get`id`"), method("GetA")]}]}
    schema = grpc.Schema()
    schema.add(encode("File", evil))
    assert list(schema.services) == ["p.S"] and [m.name for m in schema.services["p.S"]] == ["GetA"]
    assert len(schema.messages) == grpc.MAX_DEPTH + 1
    # a message that contains itself: the reader follows the data, not the type
    schema.messages = {"R": [grpc.Field("r", 1, 11, "R"), grpc.Field("email", 2, 9)]}
    data = b"\x12\x01x"
    for _ in range(40):
        data = b"\x0a" + (bytes((len(data),)) if len(data) < 128 else bytes((len(data) & 127 | 128, len(data) >> 7))) + data
    assert len(schema.filled(data, "R")) <= 1


def test_size_limits(monkeypatch):
    monkeypatch.setattr(grpc, "MAX_SCHEMA", 100)
    schema = grpc.Schema()
    schema.add(encode("File", FILE))
    assert not schema.services and "size limit" in schema.notes[0]
    monkeypatch.setattr(grpc, "MAX_FIELDS", 10)
    with pytest.raises(ValueError):
        grpc.wire_fields(b"\x08\x01" * 20)
    assert len(grpc.wire_fields(b"\x08\x01" * 20, strict=False)) == 11


def test_server_that_ends_the_stream_at_an_unknown_symbol(pem):
    service = Service(OPEN, names=["shop.Gone", "shop.Catalog", "shop.UserService"])
    real = service.answer

    def strict(path, headers, data):
        asked = list(frames(data))
        if "Reflection" in path and any(b"Gone" in a for a in asked):
            return [], 5, "symbol not found"
        return real(path, headers, data)
    service.answer = strict
    result, _ = go(pem, service)
    assert set(result.data["services"]) == {"shop.Catalog", "shop.UserService"} and leads(result)
    assert "no description for: shop.Gone" in result.data["notes"]


def test_raw_sender_without_a_bound_client_works_too():
    service = Service(OPEN)
    with H2Lab({}, fallback=service.over_h2) as lab:                         # cleartext, local lab
        s = lab.session()
        s.raw_send = make_raw_sender(s.scope, True, 5, s.client)
        result = grpc.run(s, coerce_params(grpc, {"url": lab.base}))
        assert leads(result) and "-plaintext" in leads(result)[0].detail["reproduce"]


def test_silent_server_ends_the_run():
    with raw_server(lambda conn: conn.recv(1)) as port:
        s = session(port, timeout=0.3)
        result = grpc.run(s, coerce_params(grpc, {"url": f"http://127.0.0.1:{port}"}))
        assert result.lines[-1] == "no gRPC answer from this URL" and s.client.sent == 2
