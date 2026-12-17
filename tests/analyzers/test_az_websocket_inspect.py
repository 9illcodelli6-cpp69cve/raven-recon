"""Passive WebSocket capture review: handshake, frame decoding, protocol detection, signals."""
import base64
import json
import socket
import struct
import subprocess
import time
import zlib

import pytest

import raven.analyzers.websocket_inspect as wsi
from raven.analyzers.base import Signal
from raven.analyzers.websocket_inspect import (
    ANALYZER,
    WS_GUID,
    Frame,
    Handshake,
    MessageSummary,
    RawDecodeResult,
    WebSocketParseError,
    analyze_handshake,
    analyze_messages,
    classify_messages,
    decode_frames_raw,
    expected_accept,
    frames_from_har,
    message_templates,
    parse_frames_raw,
)

SEND, RECV = "send", "receive"


# --- helpers ---------------------------------------------------------------

def b64u(data):
    if isinstance(data, (dict, list)):
        data = json.dumps(data, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def fake_jwt(subject="1234567890"):
    # Built at run time so no token-shaped literal sits in this file.
    return ".".join([b64u({"alg": "HS256", "typ": "JWT"}), b64u({"sub": subject}), "S1g" * 14])


JWT = fake_jwt()
OPAQUE = "q7" + "Zt9" + "LmX2" + "vB4n" + "K8pR" + "3sW6" + "yH1d"       # 24 mixed characters
COOKIE_SECRET = "c00k1e" + "-" + "Va1ue" + "-" + "9f8e7d6c5b4a"
PASSWORD = "Tr0ub4dor" + "&" + "3xample"
AWS_ID = "AK" + "IA" + "Z7QXPLMN4RSTUVWY"
GH_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
KEY = base64.b64encode(b"0123456789abcdef").decode("ascii")


def kinds(signals):
    return [s.kind for s in signals]


def by_kind(signals, kind):
    return [s for s in signals if s.kind == f"{ANALYZER}.{kind}"]


def one(signals, kind):
    found = by_kind(signals, kind)
    assert len(found) == 1, (kind, kinds(signals))
    return found[0]


def dump(value):
    """Everything a caller could print or serialise from a result."""
    if isinstance(value, (list, tuple)):
        return "\n".join(dump(v) for v in value)
    if hasattr(value, "to_dict"):
        return json.dumps(value.to_dict(), ensure_ascii=False, default=str) + "\n" + repr(value.to_dict())
    return json.dumps(value, ensure_ascii=False, default=str)


def handshake(url="wss://app.example.com/socket", status=101, request=None, response=None, **kw):
    req = {"Sec-WebSocket-Key": KEY}
    req.update(request or {})
    resp = {"Sec-WebSocket-Accept": expected_accept(KEY)} if status == 101 else {}
    resp.update(response or {})
    return Handshake(url=url, request_headers=req, status=status, response_headers=resp, **kw)


def ws_frame(opcode, payload=b"", *, fin=True, mask=None, rsv1=False, rsv2=False, length_bytes=None):
    """One RFC 6455 frame; ``length_bytes`` (2 or 8) forces an extended length field."""
    first = (0x80 if fin else 0) | (0x40 if rsv1 else 0) | (0x20 if rsv2 else 0) | opcode
    size = len(payload)
    mask_bit = 0x80 if mask else 0
    if length_bytes == 2 or (length_bytes is None and 126 <= size < 65536):
        head = bytes([first, mask_bit | 126]) + struct.pack(">H", size)
    elif length_bytes == 8 or (length_bytes is None and size >= 65536):
        head = bytes([first, mask_bit | 127]) + struct.pack(">Q", size)
    else:
        head = bytes([first, mask_bit | size])
    if mask:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        head += mask
    return head + payload


def deflate_message(data, compressor=None):
    """permessage-deflate body: raw deflate, sync flush, trailing 00 00 ff ff removed."""
    compressor = compressor or zlib.compressobj(wbits=-zlib.MAX_WBITS)
    out = compressor.compress(data) + compressor.flush(zlib.Z_SYNC_FLUSH)
    assert out.endswith(b"\x00\x00\xff\xff")
    return out[:-4]


def deflate_final(data):
    """A complete raw deflate stream (last block has BFINAL set)."""
    compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    return compressor.compress(data) + compressor.flush()


def text(direction, value):
    if not isinstance(value, str):
        value = json.dumps(value)
    return Frame(direction, "text", value)


def fastest_of_two(fn, limit=2.0):
    """Elapsed seconds of ``fn``; a slow first run is measured again and the faster one counts."""
    start = time.perf_counter()
    fn()
    elapsed = time.perf_counter() - start
    if elapsed >= limit:
        start = time.perf_counter()
        fn()
        elapsed = min(elapsed, time.perf_counter() - start)
    return elapsed


# --- module contract -------------------------------------------------------

def test_public_api_is_complete():
    assert ANALYZER == "websocket"
    for name in wsi.__all__:
        assert hasattr(wsi, name), name
    assert len(set(wsi.__all__)) == len(wsi.__all__)
    assert issubclass(WebSocketParseError, ValueError)


def test_module_holds_no_network_process_or_unsafe_modules():
    forbidden = {"socket", "ssl", "subprocess", "os", "pickle", "marshal", "shutil", "http",
                 "urllib.request", "asyncio", "tempfile", "ctypes", "xml"}
    imported = {v.__name__ for v in vars(wsi).values() if type(v).__name__ == "module"}
    assert not imported & forbidden
    assert not hasattr(wsi, "eval") and not hasattr(wsi, "exec")


def test_full_api_runs_without_socket_process_or_file_access(monkeypatch):
    capture = [text(SEND, {"type": "auth", "token": JWT}), text(RECV, {"type": "ok", "userId": 5})]
    analyze_messages(capture)          # first call imports the sibling scanners

    def refuse(*_args, **_kwargs):
        raise AssertionError("the analyzer must stay offline and pure")

    monkeypatch.setattr(socket, "socket", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr("builtins.open", refuse)
    assert analyze_handshake(handshake(url="ws://chat.example.com/s?token=" + JWT))
    assert analyze_messages(capture)
    assert classify_messages(capture).total == 2
    assert message_templates(capture)
    assert frames_from_har([{"type": "send", "opcode": 1, "data": "hi"}])
    stream = ws_frame(0x1, deflate_message(b"hello"), rsv1=True)
    assert decode_frames_raw(stream, compressed=True).frames[0].payload == "hello"


# --- handshake: accept key -------------------------------------------------

def test_expected_accept_matches_rfc6455_example():
    assert WS_GUID == "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
    assert expected_accept("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    assert expected_accept("  dGhlIHNhbXBsZSBub25jZQ==  ") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="


def test_matching_accept_gives_no_accept_signal():
    found = kinds(analyze_handshake(handshake(request={"Origin": "https://app.example.com"})))
    assert "websocket.accept-mismatch" not in found
    assert "websocket.accept-missing" not in found
    assert "websocket.key-malformed" not in found


def test_accept_mismatch_is_reported_with_expected_value():
    signal = one(analyze_handshake(handshake(response={"Sec-WebSocket-Accept": "bm90LXRoZS1yaWdodC1vbmU="})),
                 "accept-mismatch")
    assert signal.severity == "low"
    assert signal.detail["expected"] == expected_accept(KEY)
    assert signal.detail["observed"] == "bm90LXRoZS1yaWdodC1vbmU="


def test_accept_missing_on_101():
    h = Handshake(url="wss://app.example.com/s", request_headers={"Sec-WebSocket-Key": KEY}, status=101)
    signal = one(analyze_handshake(h), "accept-missing")
    assert signal.detail["expected"] == expected_accept(KEY)


def test_malformed_key_is_reported():
    h = Handshake(url="wss://app.example.com/s", request_headers={"Sec-WebSocket-Key": "short"},
                  status=101, response_headers={"Sec-WebSocket-Accept": expected_accept("short")})
    assert one(analyze_handshake(h), "key-malformed").detail == {"length": 5}


# --- handshake: transport --------------------------------------------------

@pytest.mark.parametrize("url, severity, host_class", [
    ("ws://chat.example.com/socket", "low", "public"),
    ("ws://10.1.2.3:8080/socket", "info", "private"),
    ("ws://intranet/socket", "info", "private"),
])
def test_cleartext_transport_priority_follows_host_class(url, severity, host_class):
    signal = one(analyze_handshake(handshake(url=url)), "cleartext-transport")
    assert signal.severity == severity
    assert signal.detail["host_class"] == host_class


@pytest.mark.parametrize("url", [
    "wss://chat.example.com/socket", "ws://localhost:3000/socket", "ws://127.0.0.1/socket", "ws://[::1]:9000/s",
])
def test_no_cleartext_signal_for_tls_or_loopback(url):
    found = kinds(analyze_handshake(handshake(url=url)))
    assert "websocket.cleartext-transport" not in found
    assert "websocket.cleartext-from-https-page" not in found


def test_cleartext_from_https_page_context():
    h = handshake(url="ws://chat.example.com/socket", request={"Origin": "https://www.example.com"})
    signal = one(analyze_handshake(h), "cleartext-from-https-page")
    assert signal.severity == "medium"
    assert not by_kind(analyze_handshake(h), "cleartext-transport")
    explicit = handshake(url="ws://chat.example.com/socket", page_url="https://www.example.com/app")
    assert by_kind(analyze_handshake(explicit), "cleartext-from-https-page")


# --- handshake: credentials in URL and subprotocol -------------------------

def test_jwt_in_query_is_flagged_and_redacted():
    signals = analyze_handshake(handshake(url="wss://app.example.com/socket?room=7&token=" + JWT))
    signal = one(signals, "token-in-url")
    assert signal.severity == "low"
    assert signal.detail["where"] == "query" and signal.detail["name"] == "token"
    assert signal.detail["length"] == len(JWT)
    assert "room=7" in signal.location
    assert JWT not in dump(signals) and JWT[:20] not in dump(signals)


def test_userinfo_password_is_flagged_and_redacted():
    h = handshake(url="wss://alice:" + PASSWORD.replace("&", "%26") + "@app.example.com/socket")
    signals = analyze_handshake(h)
    signal = one(signals, "token-in-url")
    assert signal.severity == "medium" and signal.detail["where"] == "userinfo"
    for text_out in (dump(signals), dump(h)):
        assert "Tr0ub4dor" not in text_out and "3xample" not in text_out


def test_token_shaped_path_segment_is_flagged():
    signals = analyze_handshake(handshake(url="wss://app.example.com/ws/" + OPAQUE + "/stream"))
    signal = one(signals, "token-in-url")
    assert signal.detail["where"] == "path"
    assert OPAQUE not in dump(signals)
    assert "/stream" in signal.location


def test_opaque_value_under_plain_parameter_name_is_flagged():
    signals = analyze_handshake(handshake(url="wss://app.example.com/ws?v=2&x=" + OPAQUE))
    signal = one(signals, "token-in-url")
    assert signal.detail["reason"] == "token-shaped value"
    assert OPAQUE not in dump(signals)


def test_engine_io_sid_is_info_and_does_not_count_as_token():
    h = handshake(url="wss://app.example.com/socket.io/?EIO=4&transport=websocket&sid=Ab3dEf9hIjK1",
                  request={"Cookie": "session=" + COOKIE_SECRET})
    signals = analyze_handshake(h)
    signal = one(signals, "token-in-url")
    assert signal.severity == "info" and signal.detail["reason"] == "Engine.IO session id"
    candidate = one(signals, "cswsh-review-candidate")
    assert "engine_io_sid" in candidate.detail
    assert "Ab3dEf9hIjK1" not in dump(signals)


def test_plain_urls_and_subprotocols_give_no_token_signal():
    h = handshake(url="wss://app.example.com/api/v2/socket?room=lobby&lang=en",
                  request={"Sec-WebSocket-Protocol": "graphql-transport-ws, v10.stomp, mqtt"})
    found = kinds(analyze_handshake(h))
    assert "websocket.token-in-url" not in found
    assert "websocket.token-in-subprotocol" not in found


def test_jwt_in_subprotocol_is_flagged_and_redacted():
    h = handshake(request={"Sec-WebSocket-Protocol": "access_token, " + JWT},
                  response={"Sec-WebSocket-Protocol": "access_token"})
    signals = analyze_handshake(h)
    signal = one(signals, "token-in-subprotocol")
    assert signal.detail["index"] == 1 and signal.detail["echoed_by_server"] is False
    assert JWT not in dump(signals) and JWT not in dump(h)


def test_value_after_carrier_subprotocol_name_is_flagged():
    h = handshake(request={"Sec-WebSocket-Protocol": "bearer, Zx9-q7_Lm2"})
    signal = one(analyze_handshake(h), "token-in-subprotocol")
    assert signal.detail["reason"] == "value follows a credential-carrier subprotocol name"
    assert "Zx9-q7_Lm2" not in dump(analyze_handshake(h))


# --- handshake: origin and cookies ----------------------------------------

def test_origin_not_sent():
    signal = one(analyze_handshake(handshake()), "origin-not-sent")
    assert signal.severity == "info"


def test_origin_sent_same_host_only_records_it():
    signals = analyze_handshake(handshake(request={"Origin": "https://app.example.com"}))
    assert one(signals, "origin-sent").detail["handshake_accepted"] is True
    assert not by_kind(signals, "origin-other-host-accepted")
    assert not by_kind(signals, "origin-null-accepted")


def test_origin_null_accepted():
    signals = analyze_handshake(handshake(request={"Origin": "null"}))
    assert one(signals, "origin-null-accepted").severity == "low"


@pytest.mark.parametrize("origin, severity, same_site", [
    ("https://www.example.com", "info", True),
    ("https://attacker.example.net", "low", False),
])
def test_origin_on_other_host_accepted(origin, severity, same_site):
    signal = one(analyze_handshake(handshake(request={"Origin": origin})), "origin-other-host-accepted")
    assert signal.severity == severity
    assert signal.detail["same_parent_domain"] is same_site
    assert "vulnerab" not in signal.title.lower()


def test_other_origin_is_not_called_accepted_without_101():
    signals = analyze_handshake(handshake(status=403, request={"Origin": "https://attacker.example.net"}))
    assert not by_kind(signals, "origin-other-host-accepted")
    assert one(signals, "origin-sent").detail["handshake_accepted"] is False


def test_cswsh_candidate_for_cookie_only_handshake():
    h = handshake(request={"Origin": "https://app.example.com",
                           "Cookie": "session=" + COOKIE_SECRET + "; theme=dark"})
    signals = analyze_handshake(h)
    signal = one(signals, "cswsh-review-candidate")
    assert signal.severity == "low" and signal.confidence == 0.4
    assert signal.detail["cookie_names"] == ["session", "theme"]
    assert signal.detail["note"] == wsi.CSWSH_NOTE
    assert "review candidate" in signal.title
    assert COOKIE_SECRET not in dump(signals) and COOKIE_SECRET not in dump(h)


def test_cswsh_candidate_is_medium_when_cross_site_origin_was_accepted():
    h = handshake(request={"Origin": "https://attacker.example.net", "Cookie": "sid=" + COOKIE_SECRET})
    signal = one(analyze_handshake(h), "cswsh-review-candidate")
    assert signal.severity == "medium" and signal.confidence == 0.5
    assert signal.detail["acceptance_observed_for_other_origin"] == "cross-site"


@pytest.mark.parametrize("extra", [
    {"url": "wss://app.example.com/socket?access_token=" + JWT},
    {"request": {"Authorization": "Bearer " + JWT}},
    {"request": {"Sec-WebSocket-Protocol": "access_token, " + JWT}},
    {"request": {"X-Auth-Token": OPAQUE}},
])
def test_no_cswsh_candidate_when_a_per_connection_token_is_visible(extra):
    request = {"Cookie": "sid=" + COOKIE_SECRET}
    request.update(extra.get("request", {}))
    h = handshake(url=extra.get("url", "wss://app.example.com/socket"), request=request)
    signals = analyze_handshake(h)
    assert not by_kind(signals, "cswsh-review-candidate")
    assert JWT not in dump(signals) and OPAQUE not in dump(signals) and JWT not in dump(h)


def test_no_cswsh_candidate_when_handshake_was_refused_or_has_no_cookie():
    refused = handshake(status=403, request={"Cookie": "sid=" + COOKIE_SECRET})
    assert not by_kind(analyze_handshake(refused), "cswsh-review-candidate")
    assert not by_kind(analyze_handshake(handshake()), "cswsh-review-candidate")


def test_value_only_cookie_is_never_listed_as_a_cookie_name():
    h = handshake(request={"Cookie": COOKIE_SECRET + "; a=b"})
    signals = analyze_handshake(h)
    assert one(signals, "cswsh-review-candidate").detail["cookie_names"] == ["(unnamed)", "a"]
    assert COOKIE_SECRET not in dump(signals) and COOKIE_SECRET not in dump(h)


# --- handshake: status, extensions, input shapes ---------------------------

@pytest.mark.parametrize("status, severity", [(403, "info"), (401, "info"), (302, "info"), (500, "low"), (200, "low")])
def test_status_other_than_101(status, severity):
    signal = one(analyze_handshake(handshake(status=status)), "handshake-not-101")
    assert signal.severity == severity and signal.detail["status"] == status
    assert str(status) in signal.title


def test_http2_extended_connect_is_recognised():
    h = Handshake(url="wss://app.example.com/s", status=200,
                  request_headers={":method": "CONNECT", ":protocol": "websocket"})
    signals = analyze_handshake(h)
    assert by_kind(signals, "extended-connect") and not by_kind(signals, "handshake-not-101")


def test_compression_negotiated_lists_parameters():
    h = handshake(response={"Sec-WebSocket-Extensions": "permessage-deflate; server_no_context_takeover; "
                                                        "client_max_window_bits=15"})
    signal = one(analyze_handshake(h), "compression-negotiated")
    assert signal.detail["parameters"] == ["client_max_window_bits", "server_no_context_takeover"]


def test_header_input_shapes_are_equivalent():
    pairs = [("Origin", "https://attacker.example.net"), ("Cookie", "sid=" + COOKIE_SECRET),
             ("Sec-WebSocket-Key", KEY)]
    shapes = [
        dict(pairs),
        pairs,
        [{"name": n, "value": v} for n, v in pairs],
        "GET /socket HTTP/1.1\r\n" + "".join(f"{n}: {v}\r\n" for n, v in pairs),
        ("".join(f"{n}: {v}\r\n" for n, v in pairs)).encode("ascii"),
    ]
    response = {"Sec-WebSocket-Accept": expected_accept(KEY)}
    results = [
        [s.to_dict() for s in analyze_handshake(Handshake("wss://app.example.com/socket", shape, 101, response))]
        for shape in shapes
    ]
    assert all(result == results[0] for result in results)
    assert "websocket.cswsh-review-candidate" in [r["kind"] for r in results[0]]


def test_har_entry_mapping_is_accepted():
    entry = {
        "request": {"url": "wss://app.example.com/socket?token=" + JWT,
                    "headers": [{"name": "Origin", "value": "https://app.example.com"},
                                {"name": "Sec-WebSocket-Key", "value": KEY}]},
        "response": {"status": 101,
                     "headers": [{"name": "Sec-WebSocket-Accept", "value": expected_accept(KEY)}]},
    }
    built = Handshake.from_har_entry(entry)
    assert built.status == 101 and built.url.startswith("wss://app.example.com/socket")
    assert [s.to_dict() for s in analyze_handshake(entry)] == [s.to_dict() for s in analyze_handshake(built)]
    assert by_kind(analyze_handshake(entry), "token-in-url")


@pytest.mark.parametrize("bad", [None, "", "wss://app.example.com/s", 5, [], object()])
def test_analyze_handshake_rejects_other_types(bad):
    with pytest.raises(TypeError):
        analyze_handshake(bad)
    with pytest.raises(TypeError):
        Handshake.from_har_entry(bad)


def test_handshake_to_dict_redacts_and_serialises():
    h = Handshake(
        url="wss://app.example.com/socket?api_key=" + OPAQUE,
        request_headers={"Cookie": "sid=" + COOKIE_SECRET, "Authorization": "Bearer " + JWT,
                         "X-Api-Key": OPAQUE, "Referer": "https://app.example.com/page?token=" + JWT,
                         "User-Agent": "capture-client/1.0"},
        status="101",
        response_headers=[("Set-Cookie", "refresh=" + COOKIE_SECRET + "; HttpOnly; Path=/")],
    )
    data = h.to_dict()
    rendered = json.dumps(data)
    for secret in (OPAQUE, COOKIE_SECRET, JWT):
        assert secret not in rendered
    assert data["status"] == 101
    assert data["request_headers"]["user-agent"] == ["capture-client/1.0"]
    assert data["request_headers"]["authorization"][0].startswith("Bearer ")
    assert "HttpOnly" in data["response_headers"]["set-cookie"][0]
    assert list(data["request_headers"]) == sorted(data["request_headers"])


@pytest.mark.parametrize("url", ["ws://[::1", "ws://host.example.com:99999/x", "wss://exa mple.com:port/"])
def test_unparseable_url_is_noted_without_a_crash(url):
    signals = analyze_handshake(Handshake(url=url, status=101))
    assert all(isinstance(s, Signal) for s in signals)
    assert by_kind(signals, "url-unparseable")


@pytest.mark.parametrize("url, shown", [
    ("app.example.com/socket", "app.example.com/socket"),
    ("/socket?room=1", "/socket?room=1"),
    ("//app.example.com/socket", "//app.example.com/socket"),
    ("wss://app.example.com/socket#frag", "wss://app.example.com/socket"),
])
def test_relative_and_schemeless_urls_are_shown_as_given(url, shown):
    assert Handshake(url=url).to_dict()["url"] == shown
    assert all(isinstance(s, Signal) for s in analyze_handshake(Handshake(url=url, status=101)))


@pytest.mark.parametrize("url", [None, 5, 1.5, ["wss://app.example.com"], {"a": 1}])
def test_non_text_url_counts_as_absent(url):
    h = Handshake(url=url, page_url=url)
    assert kinds(analyze_handshake(h)) == ["websocket.origin-not-sent"]
    assert h.to_dict()["url"] == "" and h.to_dict()["page_url"] == ""


def test_malformed_headers_and_status_are_tolerated():
    h = Handshake(
        url=b"wss://app.example.com/\xff\xfe",
        request_headers=[None, 5, ("only-one",), {"name": None}, {"name": "Origin", "value": 5},
                         ("Cookie", ["a=b"]), ("X-Nested", {"a": 1})],
        status="abc", response_headers=object(), page_url=7,
    )
    signals = analyze_handshake(h)
    assert "websocket.origin-sent" in kinds(signals)
    assert json.dumps(h.to_dict())


def test_header_count_and_value_length_are_capped():
    many = {f"x-header-{i}": "v" * 20_000 for i in range(5_000)}
    data = Handshake(url="wss://app.example.com/s", request_headers=many).to_dict()
    assert len(data["request_headers"]) == wsi.MAX_HEADERS
    assert all(len(v[0]) <= 300 for v in data["request_headers"].values())


def test_handshake_signals_are_sorted_factual_and_deterministic():
    h = handshake(url="ws://bob:" + OPAQUE + "@chat.example.com/s?token=" + JWT,
                  request={"Origin": "https://attacker.example.net", "Cookie": "sid=" + COOKIE_SECRET},
                  response={"Sec-WebSocket-Accept": "d3Jvbmc="})
    first = analyze_handshake(h)
    ranks = [s.rank for s in first]
    assert ranks == sorted(ranks, reverse=True)
    assert [s.to_dict() for s in first] == [s.to_dict() for s in analyze_handshake(h)]
    for signal in first:
        assert signal.analyzer == ANALYZER and signal.kind.startswith("websocket.")
        assert "vulnerab" not in signal.title.lower() and "exploit" not in signal.title.lower()
        assert signal.references
        json.dumps(signal.to_dict())


# --- Frame -----------------------------------------------------------------

def test_frame_normalises_its_fields():
    frame = Frame(direction="SENT", opcode=1, payload=b"caf\xc3\xa9", timestamp=3, close_code=None, notes="n")
    assert (frame.direction, frame.opcode, frame.payload, frame.timestamp) == ("send", "text", "caf\u00e9", 3.0)
    assert frame.type == "text" and frame.length == 4 and frame.notes == ("n",)
    assert Frame("server", 2, "abc").payload == b"abc" and Frame("server", 2, "abc").direction == "receive"
    assert Frame(payload=bytearray(b"\x00\x01")).opcode == "binary"
    assert Frame(payload=memoryview(b"\x00\x01")).payload == b"\x00\x01"
    assert Frame(payload="plain").opcode == "text"
    assert Frame(opcode=" Ping ").opcode == "ping"


def test_frame_tolerates_wrong_field_types():
    frame = Frame(direction=5, opcode=object(), payload=None, timestamp=float("nan"),
                  close_code=70_000, notes=None)
    assert frame.to_dict() == {"direction": "", "type": "text", "length": 0, "timestamp": None, "preview": ""}
    assert Frame(opcode=True, timestamp=True, close_code=True).timestamp is None
    assert Frame(opcode=7, payload=b"x").opcode == "binary"
    assert Frame(opcode="bogus", payload="x").opcode == "text"
    assert Frame(timestamp="12").timestamp is None


def test_frame_to_dict_masks_text_and_never_dumps_binary():
    shown = Frame(SEND, "text", json.dumps({"token": JWT, "note": "hello"})).to_dict()
    assert JWT not in json.dumps(shown) and "hello" in shown["preview"]
    blob = bytes(range(256)) * 4
    binary = Frame(RECV, "binary", blob).to_dict()
    assert binary["hex_prefix"] == blob[:16].hex() and binary["length"] == 1024
    assert "preview" not in binary
    long_text = Frame(SEND, "text", "word " * 10_000).to_dict()
    assert len(long_text["preview"]) <= 160 and long_text["length"] == 50_000


def test_frame_preview_masks_a_token_cut_by_the_window():
    payload = "x" * 1990 + " " + OPAQUE * 4
    assert OPAQUE[:10] not in Frame(SEND, "text", payload).to_dict()["preview"]
    assert PASSWORD not in Frame(SEND, "text", "login password=" + PASSWORD).to_dict()["preview"]


# --- frames_from_har -------------------------------------------------------

HAR_MESSAGES = [
    {"type": "send", "time": 1700000000.5, "opcode": 1, "data": '{"type":"hello"}'},
    {"type": "receive", "time": 1700000001.0, "opcode": 2, "data": base64.b64encode(b"\x00\x01\x02").decode()},
    {"type": "receive", "time": 1700000002.0, "opcode": 8,
     "data": base64.b64encode(struct.pack(">H", 1008) + b"policy").decode()},
]


def test_frames_from_har_reads_every_container_shape():
    document = {"log": {"entries": [{"request": {}, "_webSocketMessages": HAR_MESSAGES}]}}
    entry = {"_webSocketMessages": HAR_MESSAGES}
    shapes = [document, entry, HAR_MESSAGES, json.dumps(document), json.dumps(entry).encode("utf-8"),
              "\ufeff" + json.dumps(HAR_MESSAGES)]
    results = [frames_from_har(shape) for shape in shapes]
    assert all(result == results[0] for result in results)
    first, second, third = results[0]
    assert (first.direction, first.opcode, first.payload, first.timestamp) == \
        ("send", "text", '{"type":"hello"}', 1700000000.5)
    assert (second.direction, second.opcode, second.payload) == ("receive", "binary", b"\x00\x01\x02")
    assert (third.opcode, third.close_code, third.payload) == ("close", 1008, "policy")
    assert third.to_dict()["close_meaning"] == "policy violation"


def test_frames_from_har_keeps_capture_order_across_entries():
    document = {"log": {"entries": [
        {"_webSocketMessages": [{"type": "send", "opcode": 1, "data": "a1"}, {"type": "send", "opcode": 1, "data": "a2"}]},
        {"_webSocketMessages": [{"type": "receive", "opcode": 1, "data": "b1"}]},
    ]}}
    assert [f.payload for f in frames_from_har(document)] == ["a1", "a2", "b1"]


@pytest.mark.parametrize("empty", [None, "", "   ", b"", {}, [], {"log": {"entries": []}}, 5, 1.5, object(),
                                   [None, 5, "x", {}, {"data": 1}], '{"log": 1}', "[]"])
def test_frames_from_har_without_messages_gives_empty_list(empty):
    assert frames_from_har(empty) == []


@pytest.mark.parametrize("bad", ["not json", "[1, 2", b"\xff\xfe\x00", "{" * 50, "[" * 200_000])
def test_frames_from_har_rejects_text_that_is_not_json(bad):
    with pytest.raises(WebSocketParseError):
        frames_from_har(bad)


def test_frames_from_har_rejects_oversize_text(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_HAR_CHARS", 1000)
    with pytest.raises(WebSocketParseError, match="larger than 1000"):
        frames_from_har("[" + " " * 1000 + "]")
    with pytest.raises(WebSocketParseError, match="larger than 1000"):
        frames_from_har(b"[" + b" " * 1000 + b"]")


def test_frames_from_har_notes_odd_messages():
    frames = frames_from_har([
        {"type": "receive", "opcode": 2, "data": "not base64 !!"},
        {"type": "send", "opcode": 77, "data": "AAEC"},
        {"type": "send", "opcode": "1", "data": 12.5},
        {"type": "send", "opcode": 1, "data": {"nested": 1}},
        {"type": "upward", "data": "plain"},
    ])
    assert len(frames) == 4
    assert frames[0].payload == b"not base64 !!" and "not valid base64" in frames[0].notes[0]
    assert frames[1].opcode == "binary" and "unknown opcode 77" in frames[1].notes[0]
    assert frames[2].payload == "12.5" and frames[2].opcode == "text"
    assert frames[3].direction == "" and frames[3].payload == "plain"


def test_frames_from_har_caps_payload_and_frame_count(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_PAYLOAD_CHARS", 100)
    monkeypatch.setattr(wsi, "MAX_FRAMES", 7)
    frames = frames_from_har([{"type": "send", "opcode": 1, "data": "z" * 5000}] * 50)
    assert len(frames) == 7
    assert all(len(f.payload) == 100 and "truncated" in f.notes[0] for f in frames)


# --- raw decoder: framing --------------------------------------------------

def test_raw_decodes_unmasked_text_and_masked_binary():
    stream = ws_frame(0x1, b"hello") + ws_frame(0x2, b"\x00\xff\x10", mask=b"\x37\xfa\x21\x3d")
    result = decode_frames_raw(stream)
    assert isinstance(result, RawDecodeResult)
    assert [(f.direction, f.opcode, f.payload) for f in result.frames] == \
        [("receive", "text", "hello"), ("send", "binary", b"\x00\xff\x10")]
    assert result.errors == () and result.truncated is False and result.consumed == len(stream)
    assert parse_frames_raw(stream) == list(result.frames)


def test_raw_decodes_rfc6455_masked_hello_example():
    stream = bytes.fromhex("818537fa213d7f9f4d5158")
    assert parse_frames_raw(stream, masked=True)[0].payload == "Hello"


@pytest.mark.parametrize("size", [0, 1, 125, 126, 127, 65535, 65536, 70_000])
def test_raw_length_encodings_round_trip(size):
    payload = bytes(i % 251 for i in range(size))
    for mask in (None, b"\x01\x02\x03\x04"):
        result = decode_frames_raw(ws_frame(0x2, payload, mask=mask))
        assert result.errors == () and result.frames[0].payload == payload
        assert result.frames[0].notes == ()


def test_raw_notes_non_minimal_length_encodings():
    short16 = decode_frames_raw(ws_frame(0x1, b"abcde", length_bytes=2)).frames[0]
    short64 = decode_frames_raw(ws_frame(0x1, b"abcde", length_bytes=8)).frames[0]
    assert short16.payload == short64.payload == "abcde"
    assert short16.notes == ("non-minimal 16-bit length encoding",)
    assert short64.notes == ("non-minimal 64-bit length encoding",)


def test_raw_reassembles_fragments_around_a_control_frame():
    stream = (ws_frame(0x1, b"Hel", fin=False) + ws_frame(0x9, b"ping!") + ws_frame(0x0, b"lo ", fin=False)
              + ws_frame(0x0, b"world"))
    frames = parse_frames_raw(stream)
    assert [(f.opcode, f.payload) for f in frames] == [("ping", b"ping!"), ("text", "Hello world")]
    assert frames[1].notes == ("reassembled from 3 fragments",)


def test_raw_fragment_split_inside_a_utf8_character_is_reassembled():
    data = "h\u00e9llo w\u00f6rld".encode("utf-8")
    stream = ws_frame(0x1, data[:2], fin=False) + ws_frame(0x0, data[2:])
    frame = parse_frames_raw(stream)[0]
    assert frame.payload == "h\u00e9llo w\u00f6rld" and "not valid UTF-8" not in " ".join(frame.notes)


def test_raw_notes_protocol_irregularities():
    stream = (ws_frame(0x0, b"orphan") + ws_frame(0x1, b"first", fin=False) + ws_frame(0x1, b"second")
              + ws_frame(0x1, b"\xff\xfe") + ws_frame(0x2, b"x", rsv2=True) + ws_frame(0x9, b"p", fin=False)
              + ws_frame(0xA, b"q" * 126))
    frames = parse_frames_raw(stream)
    assert frames[0].opcode == "continuation" and "without a preceding data frame" in frames[0].notes[0]
    assert frames[1].payload == "first"
    assert "interrupted by a new data frame" in " ".join(frames[1].notes)
    assert "fragmented message without a final frame" in frames[1].notes
    assert frames[2].payload == "second"
    assert frames[3].notes == ("text message is not valid UTF-8",)
    assert "RSV2/RSV3" in frames[4].notes[0]
    assert frames[5].notes == ("fragmented control frame",)
    assert frames[6].notes == ("control frame payload above 125 bytes",)


def test_raw_close_frames():
    stream = (ws_frame(0x8, struct.pack(">H", 1000) + b"bye") + ws_frame(0x8, b"\x03")
              + ws_frame(0x8, struct.pack(">H", 1006)) + ws_frame(0x8, struct.pack(">H", 4001) + b"\xff")
              + ws_frame(0x8, b""))
    frames = parse_frames_raw(stream)
    assert [(f.close_code, f.payload) for f in frames[:1]] == [(1000, "bye")]
    assert frames[0].to_dict()["close_meaning"] == "normal closure"
    assert frames[1].close_code is None and "1-byte body" in frames[1].notes[0]
    assert frames[2].close_code == 1006 and "must not appear on the wire" in frames[2].notes[0]
    assert frames[3].to_dict()["close_meaning"] == "private application code"
    assert "close reason is not valid UTF-8" in frames[3].notes
    assert frames[4].close_code is None and frames[4].notes == ()


def test_raw_mask_expectation_and_direction_label():
    stream = ws_frame(0x1, b"a") + ws_frame(0x1, b"b", mask=b"abcd")
    client = parse_frames_raw(stream, masked=True)
    server = parse_frames_raw(stream, masked=False)
    assert "not masked although client-to-server" in client[0].notes[0] and client[1].notes == ()
    assert server[0].notes == () and "masked although server-to-client" in server[1].notes[0]
    assert [f.payload for f in client] == ["a", "b"]
    assert [f.direction for f in parse_frames_raw(stream, direction="received")] == ["receive", "receive"]
    assert [f.direction for f in parse_frames_raw(stream, direction="nonsense")] == ["receive", "send"]


@pytest.mark.parametrize("stream, fragment, truncated", [
    (b"\x81", "truncated frame header at offset 0", True),
    (b"\x81\x7e\x00", "truncated frame header at offset 0", True),
    (b"\x81\x7f\x00\x00\x00", "truncated frame header at offset 0", True),
    (b"\x81\x05ab", "5 payload bytes declared, 2 present", True),
    (b"\x81\x85\x01\x02", "truncated frame at offset 0", True),
    (b"\x83\x00", "reserved opcode 0x3 at offset 0", False),
    (b"\x8f\x00", "reserved opcode 0xF at offset 0", False),
    (b"\x82\x7f" + b"\xff" * 8, "top bit of its 64-bit length set", False),
    (b"\x82\x7f" + struct.pack(">Q", 2 ** 40), "above the 16777216 byte cap", False),
    (b"\x01\x03abc", "stream ended inside a fragmented message", True),
])
def test_raw_stream_errors_stop_decoding(stream, fragment, truncated):
    good = ws_frame(0x1, b"ok")
    result = decode_frames_raw(good + stream)
    assert fragment in result.errors[-1].replace(f"offset {len(good)}", "offset 0")
    assert result.truncated is truncated
    assert result.frames[0].payload == "ok"
    assert result.consumed <= len(good + stream)
    assert parse_frames_raw(good + stream)[0].payload == "ok"
    with pytest.raises(WebSocketParseError):
        parse_frames_raw(good + stream, strict=True)


def test_raw_declared_length_never_allocates():
    # A header that declares 16 MiB with nothing behind it must only report the gap.
    result = decode_frames_raw(b"\x82\x7f" + struct.pack(">Q", wsi.MAX_FRAME_BYTES))
    assert result.frames == () and "0 present" in result.errors[0]


@pytest.mark.parametrize("bad", ["text", 5, 2 ** 40, 1.5, [0x81, 0x00], {"a": 1}, object()])
def test_raw_rejects_non_bytes_input(bad):
    with pytest.raises(TypeError):
        decode_frames_raw(bad)
    with pytest.raises(TypeError):
        parse_frames_raw(bad)


def test_raw_accepts_bytes_like_and_none():
    stream = ws_frame(0x1, b"hi")
    assert decode_frames_raw(None) == RawDecodeResult()
    assert decode_frames_raw(b"") == RawDecodeResult()
    for value in (bytearray(stream), memoryview(stream)):
        assert decode_frames_raw(value).frames[0].payload == "hi"


def test_raw_input_frame_and_message_caps(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_FRAMES", 5)
    capped = decode_frames_raw(ws_frame(0x1, b"x") * 50)
    assert len(capped.frames) == 5 and capped.truncated and "frame cap of 5 reached" in capped.errors
    monkeypatch.setattr(wsi, "MAX_RAW_BYTES", 9)
    cut = decode_frames_raw(ws_frame(0x1, b"x") * 50)
    assert len(cut.frames) == 3 and cut.truncated and "input above 9 bytes" in cut.errors[0]
    monkeypatch.setattr(wsi, "MAX_RAW_BYTES", 10_000)
    monkeypatch.setattr(wsi, "MAX_MESSAGE_BYTES", 10)
    big = decode_frames_raw(ws_frame(0x2, b"a" * 8, fin=False) + ws_frame(0x0, b"b" * 8))
    assert big.frames[0].payload == b"a" * 8 + b"b" * 2
    assert "reassembled message capped at 10 bytes" in big.frames[0].notes


def test_raw_fragment_flood_is_cut_at_the_wire_frame_cap(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_WIRE_FRAMES", 100)
    stream = ws_frame(0x1, b"a", fin=False) + ws_frame(0x0, b"", fin=False) * 5000
    result = decode_frames_raw(stream)
    assert "wire frame cap of 100 reached" in result.errors
    assert result.truncated and result.consumed == 3 + 2 * 99
    assert len(result.frames) == 1 and result.frames[0].payload == "a"


def test_raw_result_to_dict_serialises():
    result = decode_frames_raw(ws_frame(0x1, json.dumps({"token": JWT}).encode()) + b"\x81")
    data = result.to_dict()
    assert set(data) == {"frames", "errors", "consumed", "truncated"}
    assert JWT not in json.dumps(data) and data["truncated"] is True


# --- raw decoder: bounded decompression ------------------------------------

def test_compressed_message_is_inflated():
    body = json.dumps({"type": "greeting", "text": "hello " * 50}).encode()
    frame = parse_frames_raw(ws_frame(0x1, deflate_message(body), rsv1=True), compressed=True)[0]
    assert frame.opcode == "text" and frame.payload == body.decode()
    assert frame.notes == ("permessage-deflate payload inflated",)


def test_compression_context_is_shared_across_messages():
    compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
    first, second = b"the same sentence appears twice. " * 4, b"the same sentence appears twice. again"
    stream = (ws_frame(0x1, deflate_message(first, compressor), rsv1=True)
              + ws_frame(0x1, deflate_message(second, compressor), rsv1=True))
    frames = parse_frames_raw(stream, compressed=True)
    assert [f.payload for f in frames] == [first.decode(), second.decode()]


def test_messages_without_context_takeover_are_inflated():
    stream = b"".join(ws_frame(0x1, deflate_message(f"message number {i} ".encode() * 3), rsv1=True)
                      for i in range(4))
    frames = parse_frames_raw(stream, compressed=True)
    assert [f.payload for f in frames] == [f"message number {i} " * 3 for i in range(4)]


def test_messages_ending_in_a_final_deflate_block_do_not_blank_later_ones():
    stream = (ws_frame(0x1, deflate_final(b"first message"), rsv1=True)
              + ws_frame(0x1, deflate_final(b"second message"), rsv1=True)
              + ws_frame(0x1, deflate_message(b"third message"), rsv1=True))
    frames = parse_frames_raw(stream, compressed=True)
    assert [f.payload for f in frames] == ["first message", "second message", "third message"]


def test_fragmented_compressed_message_is_inflated_after_reassembly():
    body = deflate_message(b"fragmented and compressed " * 20)
    stream = ws_frame(0x1, body[:7], fin=False, rsv1=True) + ws_frame(0x0, body[7:])
    frame = parse_frames_raw(stream, compressed=True)[0]
    assert frame.payload == "fragmented and compressed " * 20
    assert "reassembled from 2 fragments" in frame.notes


def test_uncompressed_frames_pass_through_when_compression_is_negotiated():
    stream = ws_frame(0x1, b"plain") + ws_frame(0x1, deflate_message(b"packed"), rsv1=True)
    assert [f.payload for f in parse_frames_raw(stream, compressed=True)] == ["plain", "packed"]


def test_rsv1_without_declared_compression_is_left_as_captured():
    body = deflate_message(b"hello hello hello")
    frame = parse_frames_raw(ws_frame(0x1, body, rsv1=True))[0]
    assert frame.opcode == "binary" and frame.payload == body
    assert "compression was not declared" in frame.notes[0]


def test_corrupt_compressed_payload_is_left_compressed():
    frames = parse_frames_raw(ws_frame(0x1, b"\xff\xff\xff\xff\xff", rsv1=True)
                              + ws_frame(0x1, deflate_message(b"still fine"), rsv1=True), compressed=True)
    assert frames[0].opcode == "binary" and frames[0].payload == b"\xff\xff\xff\xff\xff"
    assert "could not be inflated; left compressed" in frames[0].notes[0]
    assert frames[1].payload == "still fine"


def test_incomplete_compressed_message_is_left_compressed():
    body = deflate_message(b"never finished " * 10)
    result = decode_frames_raw(ws_frame(0x1, body, fin=False, rsv1=True), compressed=True)
    assert result.frames[0].opcode == "binary" and result.frames[0].payload == body
    assert "compressed message is incomplete; payload left compressed" in result.frames[0].notes


def test_decompression_bomb_is_capped_per_message():
    bomb = deflate_message(b"\x00" * (64 * 1024 * 1024))
    assert len(bomb) < 100_000
    stream = ws_frame(0x2, bomb, rsv1=True) + ws_frame(0x1, deflate_message(b"after"), rsv1=True)
    start = time.perf_counter()
    frames = parse_frames_raw(stream, compressed=True)
    assert time.perf_counter() - start < 2.0
    assert len(frames[0].payload) == wsi.MAX_INFLATED_BYTES
    assert f"inflated output capped at {wsi.MAX_INFLATED_BYTES} bytes" in frames[0].notes
    assert frames[1].payload == "after"     # a fresh context is used after dropped output


def test_inflation_cap_is_exact_at_the_boundary(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_INFLATED_BYTES", 1000)
    monkeypatch.setattr(wsi, "INFLATE_STEP_BYTES", 64)
    exact = parse_frames_raw(ws_frame(0x2, deflate_message(b"e" * 1000), rsv1=True), compressed=True)[0]
    over = parse_frames_raw(ws_frame(0x2, deflate_message(b"o" * 1001), rsv1=True), compressed=True)[0]
    assert exact.payload == b"e" * 1000 and exact.notes == ("permessage-deflate payload inflated",)
    assert over.payload == b"o" * 1000 and "inflated output capped at 1000 bytes" in over.notes


def test_corrupt_data_beyond_the_cap_keeps_the_capped_output(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_INFLATED_BYTES", 1000)
    # zlib has not reached the corrupt tail when the cap stops it: the capped output is kept.
    late = deflate_message(bytes(range(256)) * 40) + b"\xff" * 8
    frame = parse_frames_raw(ws_frame(0x2, late, rsv1=True), compressed=True)[0]
    assert frame.payload == (bytes(range(256)) * 4)[:1000]
    assert "inflated output capped at 1000 bytes" in frame.notes
    # Corruption that zlib sees before the cap leaves the payload as captured.
    early = deflate_message(b"e" * 900) + b"\xff" * 8
    frame = parse_frames_raw(ws_frame(0x2, early, rsv1=True), compressed=True)[0]
    assert frame.payload == early and "could not be inflated; left compressed" in frame.notes[-1]


@pytest.mark.parametrize("size", [0, 1, 63, 64, 65, 128, 4096, 5000])
def test_stepped_inflation_returns_the_whole_message(monkeypatch, size):
    monkeypatch.setattr(wsi, "INFLATE_STEP_BYTES", 64)
    body = bytes((i * 7) % 256 for i in range(size))
    frame = parse_frames_raw(ws_frame(0x2, deflate_message(body), rsv1=True), compressed=True)[0]
    assert frame.payload == body and frame.notes == ("permessage-deflate payload inflated",)


def test_every_decompress_call_is_bounded_by_the_step(monkeypatch):
    calls = []

    class SpyObject:
        def __init__(self, real):
            self._real = real

        def decompress(self, data, max_length=0):
            calls.append(max_length)
            return self._real.decompress(data, max_length)

        @property
        def unconsumed_tail(self):
            return self._real.unconsumed_tail

        @property
        def eof(self):
            return self._real.eof

    class SpyZlib:
        # No one-shot ``decompress`` here: an unbounded call would fail the test.
        MAX_WBITS = zlib.MAX_WBITS
        error = zlib.error

        @staticmethod
        def decompressobj(*args, **kwargs):
            return SpyObject(zlib.decompressobj(*args, **kwargs))

    monkeypatch.setattr(wsi, "zlib", SpyZlib)
    monkeypatch.setattr(wsi, "INFLATE_STEP_BYTES", 1024)
    monkeypatch.setattr(wsi, "MAX_INFLATED_BYTES", 50_000)
    stream = (ws_frame(0x2, deflate_message(b"\x00" * 10_000_000), rsv1=True)
              + ws_frame(0x2, b"\xff\xff\xff", rsv1=True)
              + ws_frame(0x2, deflate_message(b"small"), rsv1=True))
    frames = parse_frames_raw(stream, compressed=True)
    assert len(frames[0].payload) == 50_000 and frames[2].payload == b"small"
    assert len(calls) >= 50
    assert all(isinstance(limit, int) and 0 < limit <= 1024 for limit in calls)


def test_total_inflated_output_is_capped_per_stream(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_INFLATED_BYTES", 60_000)
    monkeypatch.setattr(wsi, "MAX_TOTAL_INFLATED_BYTES", 150_000)
    bomb = deflate_message(b"\x00" * 1_000_000)
    result = decode_frames_raw(ws_frame(0x2, bomb, rsv1=True) * 40, compressed=True)
    assert len(result.frames) == 40
    inflated = [f for f in result.frames if "permessage-deflate payload inflated" in f.notes]
    assert [len(f.payload) for f in inflated] == [60_000, 60_000, 30_000]
    assert "inflated output capped at 30000 bytes" in inflated[2].notes
    left = result.frames[3:]
    assert all(f.payload == bomb and "budget of 150000 bytes" in f.notes[-1] for f in left)
    assert sum(len(f.payload) for f in inflated) == 150_000


def test_failed_inflation_attempts_also_use_the_stream_budget(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_INFLATED_BYTES", 60_000)
    monkeypatch.setattr(wsi, "MAX_TOTAL_INFLATED_BYTES", 200_000)
    # Valid deflate data followed by garbage: output is produced, then the stream turns corrupt.
    broken = deflate_message(b"\x00" * 50_000) + b"\xff" * 8
    result = decode_frames_raw(ws_frame(0x2, broken, rsv1=True) * 30, compressed=True)
    notes = [f.notes[-1] for f in result.frames]
    assert "could not be inflated" in notes[0] and result.frames[0].payload == broken
    assert "budget of 200000 bytes" in notes[-1] and result.frames[-1].payload == broken
    assert sum("could not be inflated" in note for note in notes) <= 3
    # A message can still be cut by the shrinking budget before its corrupt part is reached.
    inflated = [f for f in result.frames if f.payload != broken]
    assert len(inflated) <= 1 and sum(len(f.payload) for f in inflated) <= 60_000
    assert all("inflated output capped at" in " ".join(f.notes) for f in inflated)
    assert sum("budget of 200000 bytes" in note for note in notes) >= 25


def test_one_megabyte_of_compressed_bombs_stays_bounded():
    bomb = ws_frame(0x2, deflate_message(b"\x00" * (32 * 1024 * 1024)), rsv1=True)
    stream = bomb * (1_000_000 // len(bomb) + 1)
    holder = {}
    elapsed = fastest_of_two(lambda: holder.update(result=decode_frames_raw(stream, compressed=True)))
    assert elapsed < 2.0
    inflated = sum(len(f.payload) for f in holder["result"].frames
                   if "permessage-deflate payload inflated" in f.notes)
    assert inflated == wsi.MAX_TOTAL_INFLATED_BYTES


# --- classify_messages -----------------------------------------------------

def graphql_capture():
    return [
        text(SEND, {"type": "connection_init", "payload": {"authToken": JWT}}),
        text(RECV, {"type": "connection_ack"}),
        text(SEND, {"id": "1", "type": "subscribe", "payload": {
            "query": "subscription OnMessage($roomId: ID!) { message(roomId: $roomId) { id body } }",
            "variables": {"roomId": "42"}}}),
        text(RECV, {"id": "1", "type": "next", "payload": {"data": {"message": {"id": 9, "body": "hi"}}}}),
        text(SEND, {"id": "1", "type": "complete"}),
    ]


def socketio_capture():
    return [
        text(RECV, '0{"sid":"Ab3dEf9h","upgrades":[],"pingInterval":25000,"pingTimeout":20000}'),
        text(SEND, "40"),
        text(RECV, '40{"sid":"Zy8xWv7u"}'),
        text(SEND, '42["join","room-1234567"]'),
        text(SEND, '42/admin,7["getUser",42]'),
        text(RECV, '43/admin,7[{"name":"x"}]'),
        text(RECV, "2"),
        text(SEND, "3"),
    ]


def stomp_capture():
    return [
        text(SEND, "CONNECT\naccept-version:1.2\nlogin:bob\npasscode:" + PASSWORD + "\n\n\x00"),
        text(RECV, "CONNECTED\nversion:1.2\n\n\x00"),
        text(SEND, "SUBSCRIBE\nid:sub-0\ndestination:/user/1234/queue/updates\n\n\x00"),
        text(RECV, 'MESSAGE\ndestination:/user/1234/queue/updates\nmessage-id:7\n\n{"status":"ok"}\x00'),
        text(SEND, "\n"),
    ]


def signalr_capture():
    return [
        text(SEND, '{"protocol":"json","version":1}\x1e'),
        text(RECV, "{}\x1e"),
        text(SEND, '{"type":1,"target":"JoinGroup","arguments":["tenant-998877"],"invocationId":"0"}\x1e'),
        text(RECV, '{"type":3,"invocationId":"0","result":null}\x1e{"type":6}\x1e'),
    ]


def test_classify_graphql_transport_ws():
    summary = classify_messages(graphql_capture())
    assert isinstance(summary, MessageSummary)
    assert summary.protocol == "graphql-transport-ws"
    assert (summary.total, summary.sent, summary.received, summary.text) == (5, 3, 2, 5)
    assert summary.details["graphql"]["operations"] == {"subscription OnMessage": 1}
    assert summary.protocols[0]["messages"] == 5 and summary.protocols[0]["strong"] >= 3
    assert JWT not in dump(summary)


def test_classify_legacy_graphql_ws():
    frames = [text(SEND, {"type": "connection_init"}), text(RECV, {"type": "connection_ack"}),
              text(SEND, {"id": "1", "type": "start", "payload": {"query": "{ me { id } }"}}),
              text(RECV, {"id": "1", "type": "data", "payload": {"data": {"me": {"id": 1}}}}),
              text(RECV, {"type": "ka"})]
    summary = classify_messages(frames)
    assert summary.protocol == "graphql-ws"
    assert summary.details["graphql"]["operations"] == {"query (anonymous)": 1}


def test_classify_socket_io():
    summary = classify_messages(socketio_capture())
    assert summary.protocol == "socket.io"
    assert [p["name"] for p in summary.protocols] == ["socket.io"] and summary.protocols[0]["messages"] == 8
    details = summary.details["socket.io"]
    assert details["events"] == {"getUser": 1, "join": 1}
    assert details["namespaces"] == {"/admin": 2}
    assert details["socket_io_packets"] == {"ACK": 1, "CONNECT": 2, "EVENT": 2}


def test_classify_stomp():
    summary = classify_messages(stomp_capture())
    assert summary.protocol == "stomp"
    assert summary.details["stomp"]["commands"] == {"CONNECT": 1, "CONNECTED": 1, "MESSAGE": 1,
                                                    "SUBSCRIBE": 1, "heart-beat": 1}
    assert summary.details["stomp"]["destinations"] == {"/user/1234/queue/updates": 2}
    assert PASSWORD not in dump(summary)


def test_classify_signalr_splits_records():
    summary = classify_messages(signalr_capture())
    assert summary.protocol == "signalr"
    assert summary.total == 4 and summary.protocols[0]["messages"] == 5
    assert summary.details["signalr"]["targets"] == {"JoinGroup": 1}
    assert summary.details["signalr"]["message_types"]["Completion"] == 1


def test_classify_mqtt_from_fixed_header():
    connect = b"\x10\x10\x00\x04MQTT\x04\x02\x00\x3c\x00\x04abcd"
    frames = [Frame(SEND, "binary", connect), Frame(RECV, "binary", b"\x20\x02\x00\x00"),
              Frame(SEND, "binary", b"\x82\x09\x00\x01\x00\x04a/b1\x00"), Frame(SEND, "binary", b"\xc0\x00")]
    summary = classify_messages(frames)
    assert summary.protocol == "mqtt" and summary.binary == 4
    assert summary.details["mqtt"]["packet_types"] == {"CONNACK": 1, "CONNECT": 1, "PINGREQ": 1, "SUBSCRIBE": 1}


def test_classify_phoenix_actioncable_and_json_rpc():
    phoenix = [text(SEND, ["1", "1", "room:1234", "phx_join", {}]),
               text(RECV, ["1", "1", "room:1234", "phx_reply", {"status": "ok", "response": {}}])]
    assert classify_messages(phoenix).protocol == "phoenix"
    assert classify_messages(phoenix).details["phoenix"]["topics"] == {"room:1234": 2}
    identifier = json.dumps({"channel": "ChatChannel", "room_id": 55})
    cable = [text(RECV, {"type": "welcome"}), text(SEND, {"command": "subscribe", "identifier": identifier}),
             text(RECV, {"type": "confirm_subscription", "identifier": identifier}),
             text(SEND, {"command": "message", "identifier": identifier,
                         "data": json.dumps({"action": "speak", "body": "hello all"})})]
    summary = classify_messages(cable)
    assert summary.protocol == "actioncable"
    assert summary.details["actioncable"]["message_types"]["message#speak"] == 1
    rpc = [text(SEND, {"jsonrpc": "2.0", "id": 1, "method": "getAccount", "params": {"accountId": 7}}),
           text(RECV, {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}),
           text(SEND, {"jsonrpc": "2.0", "method": "notifyTyping", "params": {}})]
    summary = classify_messages(rpc)
    assert summary.protocol == "json-rpc"
    assert summary.details["json-rpc"]["methods"] == {"getAccount": 1, "notifyTyping": 1}
    assert summary.details["json-rpc"]["notifications"] == {"notifyTyping": 1}
    assert {"direction": "receive", "protocol": "json-rpc", "field": "result",
            "type": "result:getAccount", "count": 1} in summary.message_types


@pytest.mark.parametrize("frames, protocol", [
    ([], "empty"),
    ([Frame(RECV, "ping", b"")], "empty"),
    ([text(SEND, "hello"), text(RECV, "world")], "text"),
    ([Frame(SEND, "binary", b"\x00\x01\x02\x03")], "binary"),
    ([text(SEND, {"type": "move", "x": 1}), text(RECV, "ok")], "json"),
    ([text(SEND, "2"), text(RECV, "3")], "text"),
    ([text(SEND, {"type": "ping"}), text(RECV, {"type": "pong"})], "json"),
    ([text(SEND, "42"), text(SEND, "6")], "text"),
    ([text(SEND, "SEND me the report\nplease")], "text"),
    ([Frame(SEND, "binary", b"\x30\x00")], "binary"),
])
def test_weak_look_alikes_do_not_name_a_protocol(frames, protocol):
    summary = classify_messages(frames)
    assert summary.protocol == protocol
    assert summary.protocols == () and summary.details == {}


def test_classify_counts_and_inventories():
    frames = [
        text(SEND, {"type": "move", "data": {"x": 1, "y": 2}}),
        text(SEND, {"type": "move", "data": {"x": 3, "y": 4}}),
        text(RECV, {"event": "moved", "op": 3}),
        Frame(RECV, "binary", b"\xde\xad\xbe\xef" * 10),
        Frame(RECV, "ping", b""),
        Frame(RECV, "close", "bye", close_code=1001),
        Frame("", "text", "untagged"),
    ]
    summary = classify_messages(frames)
    assert (summary.total, summary.sent, summary.received) == (7, 2, 4)
    assert (summary.text, summary.binary, summary.control) == (4, 1, 2)
    assert summary.protocol == "json"
    assert summary.type_fields == {"event": {"moved": 1}, "op": {"3": 1}, "type": {"move": 2}}
    assert summary.json_keys["data.x"] == 2 and summary.json_keys["type"] == 2
    assert summary.close_codes == {"1001": 1}
    assert summary.binary_samples == ({"direction": "receive", "length": 40, "hex_prefix": "deadbeef" * 4},)
    assert summary.message_types[0] == {"direction": "send", "protocol": "json", "field": "type",
                                        "type": "move", "count": 2}
    assert json.loads(json.dumps(summary.to_dict()))["total"] == 7


def test_classify_accepts_har_mappings_and_skips_other_items():
    frames = [{"type": "send", "opcode": 1, "data": '{"type":"hello"}', "time": 3}, {"x": 1}, 5, None,
              text(RECV, {"type": "hello"})]
    summary = classify_messages(frames)
    assert summary.total == 2 and summary.sent == 1 and summary.received == 1
    assert summary.notes == ("3 item(s) were not frames and were skipped",)
    assert classify_messages(f for f in frames if isinstance(f, Frame)).total == 1


@pytest.mark.parametrize("value", [None, "", "text", b"bytes", 5, 1.5, {}, {"data": "x", "type": "send"}, object(),
                                   Frame(SEND, "text", "single frame, not a list")])
def test_message_functions_treat_non_iterables_as_empty(value):
    assert classify_messages(value).protocol == "empty" and classify_messages(value).total == 0
    assert analyze_messages(value) == []
    assert message_templates(value) == []


def test_analysis_budget_and_oversize_messages_are_noted(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_MESSAGE_CHARS", 200)
    monkeypatch.setattr(wsi, "MAX_TOTAL_CHARS", 500)
    big = text(SEND, {"type": "huge", "pad": "p" * 400})
    small = text(SEND, {"type": "small", "userId": 7})
    summary = classify_messages([big] + [small] * 30)
    assert summary.total == 31 and summary.truncated is True
    assert "analysis budget of 500 characters used up" in summary.notes[0]
    types = {t["type"]: t["count"] for t in summary.message_types}
    assert types["small"] < 30 and types["text"] >= 2      # oversize and unparsed are counted as text
    assert len(message_templates([big] + [small] * 30)) == 2


def test_frame_count_cap_in_analysis(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_FRAMES", 10)
    summary = classify_messages(text(SEND, {"type": "tick"}) for _ in range(1000))
    assert summary.total == 10 and summary.truncated
    assert summary.notes == ("only the first 10 frames were analysed",)


# --- analyze_messages ------------------------------------------------------

def generic_capture():
    return [
        text(SEND, {"type": "subscribe", "channel": "orders:1234", "userId": 1234}),
        text(SEND, {"type": "auth", "token": JWT}),
        text(RECV, {"type": "auth_ok", "sessionToken": OPAQUE, "user": {"id": 1234}}),
        text(SEND, {"type": "chat", "roomId": "5f1d7f3e9b1e8a0012345678", "text": "<b>hello world</b>"}),
        text(RECV, {"type": "chat", "from": 7, "text": "<b>hello world</b>"}),
        text(RECV, {"type": "error", "message": "failed", "stackTrace": "at handler (/srv/app/ws.js:10:5) " * 3}),
    ]


def test_generic_capture_signals():
    signals = analyze_messages(generic_capture())
    assert all(isinstance(s, Signal) and s.analyzer == ANALYZER for s in signals)
    ranks = [s.rank for s in signals]
    assert ranks == sorted(ranks, reverse=True)
    found = set(kinds(signals))
    assert {"websocket.credential-in-message", "websocket.client-id-field", "websocket.channel-with-id",
            "websocket.messages-before-auth", "websocket.error-detail-field",
            "websocket.client-value-reflected"} <= found
    assert "websocket.no-auth-message" not in found
    rendered = dump(signals)
    assert JWT not in rendered and OPAQUE not in rendered
    for signal in signals:
        assert "vulnerab" not in signal.title.lower()


def test_credential_fields_are_redacted_and_prioritised_by_direction():
    signals = by_kind(analyze_messages(generic_capture()), "credential-in-message")
    by_field = {s.detail["field"]: s for s in signals}
    assert by_field["token"].severity == "info" and by_field["token"].detail["jwt_shaped"] is True
    assert by_field["token"].detail["length"] == len(JWT)
    assert by_field["sessionToken"].severity == "low"
    assert by_field["sessionToken"].detail["direction"] == "receive"
    assert by_field["token"].evidence.startswith("token = ") and "redacted" in by_field["token"].evidence


def test_short_password_field_is_still_a_credential():
    signals = analyze_messages([text(SEND, {"type": "login", "user": "bob", "password": "pw1"})])
    signal = one(signals, "credential-in-message")
    assert signal.detail["field"] == "password" and "pw1" not in dump(signals)


def test_client_id_fields_are_categorised():
    frames = [text(SEND, {"type": "fetch", "userId": 1234, "orgId": "9f8b7c6d-1234-4abc-8def-0123456789ab",
                          "documentId": "5f1d7f3e9b1e8a0012345678", "requestId": "r-1", "volume": 11,
                          "name": "plain"})]
    signals = by_kind(analyze_messages(frames), "client-id-field")
    by_field = {s.detail["field"]: s for s in signals}
    assert set(by_field) == {"userId", "orgId", "documentId"}
    assert (by_field["userId"].detail["category"], by_field["userId"].severity) == ("user", "low")
    assert (by_field["orgId"].detail["category"], by_field["orgId"].detail["shapes"]) == ("tenant", ["uuid"])
    assert (by_field["documentId"].detail["category"], by_field["documentId"].severity) == ("object", "info")
    assert [s.detail["category"] for s in signals] == ["user", "tenant", "object"]
    assert "second test account you own" in by_field["userId"].detail["note"]


def test_server_side_ids_and_protocol_correlation_ids_are_not_client_id_fields():
    frames = [text(RECV, {"type": "update", "userId": 55}),
              text(SEND, {"jsonrpc": "2.0", "id": 31337, "method": "ping", "params": {}})]
    assert not by_kind(analyze_messages(frames), "client-id-field")


def test_id_field_overflow_is_reported(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_SIGNALS_PER_KIND", 3)
    frames = [text(SEND, {"type": f"op{i}", "itemId": i}) for i in range(10)]
    signals = analyze_messages(frames)
    assert len(by_kind(signals, "client-id-field")) == 3
    assert "7 more identifier fields" in one(signals, "client-id-field-overflow").title


def test_channel_names_with_identifiers():
    signals = analyze_messages(generic_capture())
    signal = one(signals, "channel-with-id")
    assert signal.detail["template"] == "orders:{id}" and signal.detail["client_subscribes"] is True
    assert signal.severity == "low"
    passive = analyze_messages([text(RECV, {"type": "update", "channel": "orders:1234"})])
    assert one(passive, "channel-with-id").severity == "info"
    assert not by_kind(analyze_messages([text(SEND, {"type": "subscribe", "channel": "lobby"})]),
                       "channel-with-id")


def test_protocol_channels_feed_the_channel_signal():
    for capture, template in ((stomp_capture(), "/user/{id}/queue/updates"), (socketio_capture(), "room-{id}"),
                              (signalr_capture(), "tenant-{id}")):
        templates = [s.detail["template"] for s in by_kind(analyze_messages(capture), "channel-with-id")]
        assert template in templates


def test_messages_before_auth_and_no_auth_message():
    signals = analyze_messages(generic_capture())
    signal = one(signals, "messages-before-auth")
    assert signal.detail["first_auth_index"] == 1 and signal.detail["message_types"] == {"subscribe": 1}
    ordered = [text(SEND, {"type": "auth", "token": JWT}), text(SEND, {"type": "subscribe", "channel": "a"})]
    assert not by_kind(analyze_messages(ordered), "messages-before-auth")
    assert not by_kind(analyze_messages(ordered), "no-auth-message")
    anonymous = analyze_messages([text(SEND, {"type": "move", "x": 1})])
    assert one(anonymous, "no-auth-message").detail["client_messages"] == 1
    assert not by_kind(analyze_messages([text(RECV, {"type": "tick"})]), "no-auth-message")


def test_personal_fields_for_many_ids():
    def record(i):
        return {"id": i, "email": f"user{i}@example.com", "phone": f"+1555000{i:04d}", "firstName": "N"}

    few = analyze_messages([text(RECV, {"type": "users", "items": [record(i) for i in range(4)]})])
    assert not by_kind(few, "personal-fields-many-ids")
    some = analyze_messages([text(RECV, {"type": "users", "items": [record(i) for i in range(6)]})])
    signal = one(some, "personal-fields-many-ids")
    assert signal.severity == "low" and signal.detail["distinct_ids"] == 6
    assert set(signal.detail["field_kinds"]) == {"email", "name", "phone"}
    many = analyze_messages([text(RECV, {"type": "user", "item": record(i)}) for i in range(60)])
    assert one(many, "personal-fields-many-ids").severity == "medium"
    assert "user7@example.com" not in dump(some) and "+15550000007" not in dump(many)
    repeated = analyze_messages([text(RECV, {"type": "user", "item": record(1)})] * 60)
    assert not by_kind(repeated, "personal-fields-many-ids")


def test_error_detail_field_only_for_server_messages():
    signal = one(analyze_messages(generic_capture()), "error-detail-field")
    assert signal.detail["field"] == "stackTrace" and signal.detail["message_type"] == "error"
    assert "/srv/app" not in signal.evidence
    client = analyze_messages([text(SEND, {"type": "report", "stackTrace": "at handler (app.js:10:5) " * 3})])
    assert not by_kind(client, "error-detail-field")


def test_reflection_needs_a_later_server_message():
    signals = analyze_messages(generic_capture())
    signal = one(signals, "client-value-reflected")
    assert signal.severity == "low" and signal.detail["markup_characters_returned_verbatim"] is True
    assert signal.location == "message 3 -> message 4"
    plain = analyze_messages([text(SEND, {"type": "chat", "text": "plain words here"}),
                              text(RECV, {"type": "chat", "text": "plain words here"})])
    assert one(plain, "client-value-reflected").severity == "info"
    earlier = analyze_messages([text(RECV, {"type": "chat", "text": "plain words here"}),
                                text(SEND, {"type": "chat", "text": "plain words here"})])
    assert not by_kind(earlier, "client-value-reflected")
    secret = analyze_messages([text(SEND, {"type": "chat", "text": OPAQUE}), text(RECV, {"echo": OPAQUE})])
    assert not by_kind(secret, "client-value-reflected") and OPAQUE not in dump(secret)


def test_protocol_detected_signal_and_stomp_passcode_redaction():
    signals = analyze_messages(stomp_capture())
    detected = one(signals, "protocol-detected")
    assert detected.title == "Application protocol over WebSocket: stomp" and detected.severity == "info"
    credential = one(signals, "credential-in-message")
    assert credential.detail["field"] == "header:passcode"
    assert PASSWORD not in dump(signals) and "3xample" not in dump(signals)
    assert not by_kind(signals, "no-auth-message") and not by_kind(signals, "messages-before-auth")


def test_secret_patterns_are_reported_through_the_sibling_scanner():
    if wsi._reused("secrets", "scan_secrets") is None:
        pytest.skip("raven.analyzers.secrets is not importable in this tree")
    frames = [text(SEND, "hello there"),
              text(RECV, {"type": "config", "storage": {"accessKeyId": AWS_ID}, "ci": GH_TOKEN})]
    signals = by_kind(analyze_messages(frames), "secret-in-message")
    assert len(signals) == 2
    assert {s.detail["message_index"] for s in signals} == {1}
    assert all(s.location == "message 1" and s.detail["message_type"] == "config" for s in signals)
    rendered = dump(signals)
    assert AWS_ID not in rendered and GH_TOKEN not in rendered


def test_error_text_is_reported_once_per_rule_and_message():
    if wsi._reused("error_leak", "scan_errors") is None:
        pytest.skip("raven.analyzers.error_leak is not importable in this tree")
    leak = "ERROR 1064 (42000): You have an error in your SQL syntax; check the manual near 'x' at line 1"
    frames = [text(SEND, {"type": "search", "q": "x'"}), text(RECV, "all good"), text(RECV, leak),
              text(SEND, leak)]
    signals = by_kind(analyze_messages(frames), "error-leak")
    assert len(signals) == 1
    assert signals[0].location == "message 2" and signals[0].detail["message_index"] == 2
    assert signals[0].detail["matches"] >= 1
    assert signals[0].title.startswith("Server message exposes error internals: ")


def test_sibling_scanner_results_are_mapped_to_messages(monkeypatch):
    def fake_secrets(blob, *, source=""):
        lines = blob.split("\n")
        assert source == "websocket messages" and len(lines) == 3
        return [Signal("secrets", "secrets.fake", "Fake key observed", "high", 0.9, evidence="fake\u2026",
                       detail={"rule": "fake", "fingerprint": "abc", "length": 9, "line": 3}),
                "not a signal"]

    def fake_errors(blob):
        offset = blob.index("second")
        detail = {"rule": "fake.error", "technology": "T", "category": "c", "occurrences": 1, "offset": offset}
        return [Signal("error_leak", "error_leak.fake", "Fake error observed", "low", 0.5,
                       evidence="password=" + PASSWORD, detail=detail)] * 2

    fakes = {"scan_secrets": fake_secrets, "scan_errors": fake_errors}
    monkeypatch.setattr(wsi, "_reused", lambda module, function: fakes[function])
    frames = [text(RECV, "first\nline"), text(SEND, "client text"), text(RECV, "the second one")]
    signals = analyze_messages(frames)
    secret = one(signals, "secret-in-message")
    assert secret.severity == "high" and secret.detail["message_index"] == 2
    assert secret.detail["fingerprint"] == "abc" and secret.location == "message 2"
    error = one(signals, "error-leak")
    assert error.detail["message_index"] == 2 and error.detail["matches"] == 2
    assert PASSWORD not in dump(signals)


def test_missing_or_failing_sibling_scanners_only_lose_their_checks(monkeypatch):
    def broken(*_args, **_kwargs):
        raise RuntimeError("scanner bug")

    expected = [s.to_dict() for s in analyze_messages(generic_capture())
                if s.kind not in ("websocket.secret-in-message", "websocket.error-leak")]
    for replacement in (lambda module, function: None, lambda module, function: broken,
                        lambda module, function: (lambda *a, **k: "garbage")):
        monkeypatch.setattr(wsi, "_reused", replacement)
        assert [s.to_dict() for s in analyze_messages(generic_capture())] == expected


def test_reused_scanner_lookup_is_limited_to_the_two_siblings():
    assert wsi._reused("os", "system") is None
    assert wsi._reused("secrets", "does_not_exist") is None
    assert wsi._reused("no_such_module", "scan_secrets") is None


def test_message_analysis_is_deterministic():
    for capture in (generic_capture, graphql_capture, socketio_capture, stomp_capture, signalr_capture):
        first = [s.to_dict() for s in analyze_messages(capture())]
        assert first == [s.to_dict() for s in analyze_messages(capture())]
        assert classify_messages(capture()).to_dict() == classify_messages(capture()).to_dict()
        assert message_templates(capture()) == message_templates(capture())
        json.dumps(first)


def test_only_control_frames_give_no_signals():
    assert analyze_messages([Frame(RECV, "ping", b""), Frame(SEND, "pong", b""), Frame(RECV, "close", "")]) == []
    assert analyze_messages([]) == []


# --- message_templates -----------------------------------------------------

def test_templates_replace_values_with_typed_placeholders():
    frames = [text(SEND, {"type": "update", "userId": 1234, "email": "bob@example.com", "active": True,
                          "ratio": 0.5, "note": "a private remark", "when": "2024-05-01T10:00:00Z",
                          "link": "https://example.com/a", "ref": None, "token": JWT, "blob": OPAQUE,
                          "docId": "9f8b7c6d-1234-4abc-8def-0123456789ab", "tags": ["x", "y"], "empty": ""}),
              text(RECV, {"type": "update_ok"})]
    templates = message_templates(frames)
    assert len(templates) == 1
    entry = templates[0]
    assert entry["shape"] == {
        "type": "update", "userId": "<int>", "email": "<email>", "active": "<bool>", "ratio": "<float>",
        "note": "<string>", "when": "<datetime>", "link": "<url>", "ref": "<null>", "token": "<credential>",
        "blob": "<token>", "docId": "<uuid>", "tags": ["<string>"], "empty": "<empty>",
    }
    assert json.loads(entry["text"]) == entry["shape"]
    assert (entry["protocol"], entry["type"], entry["type_field"], entry["direction"]) == \
        ("json", "update", "type", "send")
    assert {"path": "userId", "category": "user", "shape": "int"} in entry["id_fields"]
    assert any(check.startswith("token: credential-like field") for check in entry["checks"])
    for captured in ("bob@example.com", "a private remark", JWT, OPAQUE, "1234", "9f8b7c6d"):
        assert captured not in json.dumps(templates)


def test_templates_are_deduplicated_by_shape_and_ordered_by_first_use():
    frames = [text(SEND, {"type": "move", "x": i, "y": -i}) for i in range(5)]
    frames += [text(SEND, {"type": "move", "x": 1}), text(SEND, {"type": "stop"})] + frames[:2]
    templates = message_templates(frames)
    assert [(t["type"], t["count"], t["first_index"]) for t in templates] == \
        [("move", 7, 0), ("move", 1, 5), ("stop", 1, 6)]


def test_templates_skip_keepalives_and_control_frames():
    frames = [text(SEND, "2"), text(SEND, "3"), text(RECV, '0{"sid":"Ab3dEf9h"}'), text(SEND, "40"),
              text(SEND, '42["chat message",{"roomId":7,"text":"hello"}]'), Frame(SEND, "ping", b""),
              Frame(SEND, "close", "")]
    templates = message_templates(frames)
    assert [t["type"] for t in templates] == ["CONNECT", "EVENT:chat message"]
    assert templates[1]["shape"] == {"packet": "EVENT", "namespace": "/",
                                     "payload": ["chat message", {"roomId": "<int>", "text": "<string>"}]}
    assert templates[1]["id_fields"] == [{"path": "[].roomId", "category": "object", "shape": "int"}]


def test_templates_for_graphql_stomp_and_plain_text():
    graphql = message_templates(graphql_capture())
    assert [t["type"] for t in graphql] == ["connection_init", "subscribe", "complete"]
    assert graphql[0]["shape"]["payload"] == {"authToken": "<credential>"}
    assert graphql[1]["shape"]["payload"]["query"] == "<graphql subscription OnMessage>"
    assert "GraphQL subscription OnMessage: review the variables it accepts" in graphql[1]["checks"]
    stomp = message_templates(stomp_capture())
    assert [t["type"] for t in stomp] == ["CONNECT", "SUBSCRIBE"]
    assert stomp[1]["channel"] == "/user/{id}/queue/updates"
    assert "channel name carries an identifier: /user/{id}/queue/updates" in stomp[1]["checks"]
    assert PASSWORD not in json.dumps(stomp)
    plain = message_templates([text(SEND, "JOIN room 42 as 9f8b7c6d-1234-4abc-8def-0123456789ab"),
                               Frame(SEND, "binary", b"\x00\x01\x02")])
    assert plain[0]["shape"] == "JOIN room <int> as <uuid>" and plain[1]["shape"] == "<binary>"


def test_template_count_is_capped(monkeypatch):
    monkeypatch.setattr(wsi, "MAX_TEMPLATES", 5)
    frames = [text(SEND, {"type": f"kind{i}"}) for i in range(50)] + [text(SEND, {"type": "kind0"})]
    templates = message_templates(frames)
    assert len(templates) == 5 and templates[0]["count"] == 2


# --- hostile input ---------------------------------------------------------

HOSTILE_TEXTS = [
    "[" * 200_000,
    '{"a":' * 50_000,
    "[" * 400 + "]" * 400,
    '{"email":"a@example.com","x":' * 300 + "1" + "}" * 300,
    '{"userId": ' + "9" * 4000 + "}",
    '{"userId": ' + "9" * 6000 + "}",
    '{"type": NaN, "op": 1e999, "id": -Infinity}',
    '{"type": {"nested": []}, "event": ["x"], "channel": {"a": 1}}',
    "42" + "[" * 100_000,
    '42/ns,' + "9" * 50_000 + '["evt"]',
    "0{" * 10_000,
    "CONNECT\n" + "a" * 100_000,
    "SEND\n" + "k:v\n" * 50_000,
    "{}\x1e" * 20_000,
    '{"type":1}\x1e' + "\x1e" * 50_000,
    "\x00" * 10_000,
    "\ud800\udfff lone surrogates \x7f\x1b[31m",
    json.dumps({"identifier": '{"channel": ' * 2000, "command": "subscribe"}),
    json.dumps({"k" * 5000: {"v" * 5000: ["{" * 5000] * 50}}),
    json.dumps([[[[[[[[[[[[[[[[{"userId": 1, "token": "t" * 40}]]]]]]]]]]]]]]]]),
    json.dumps({str(i): {"email": f"u{i}@example.com", "id": i} for i in range(3000)}),
    ("eyJ" + "a" * 60 + ".") * 2000,
    ("password" + "x" * 24 + "=") * 3000,
    "a@" * 60_000,
]


@pytest.mark.parametrize("index", range(len(HOSTILE_TEXTS)))
def test_hostile_message_text_never_crashes(index):
    payload = HOSTILE_TEXTS[index]
    for direction in (SEND, RECV, ""):
        frames = [Frame(direction, "text", payload), Frame(direction, "binary", payload[:5000])]
        signals = analyze_messages(frames)
        assert all(isinstance(s, Signal) for s in signals)
        json.dumps([s.to_dict() for s in signals])
        json.dumps(classify_messages(frames).to_dict())
        json.dumps(message_templates(frames))
        json.dumps([f.to_dict() for f in frames])


@pytest.mark.parametrize("payload", [
    b"", b"\x00", b"\x10", b"\x10\xff\xff\xff\xff", b"\x10\x80", b"\xf0\x00", b"\x30\x7f" + b"a" * 127,
    b"CONNECT\n\xff\xfe\n\n\x00", b"SEND\r\n" + b"\xff" * 1000, bytes(range(256)) * 300,
])
def test_hostile_binary_payloads_never_crash(payload):
    frames = [Frame(SEND, "binary", payload), Frame(RECV, "binary", payload)]
    json.dumps([s.to_dict() for s in analyze_messages(frames)])
    summary = classify_messages(frames)
    assert summary.binary + summary.text == 2
    json.dumps(message_templates(frames))


def test_random_looking_byte_streams_decode_to_a_clean_result():
    seed = 0x9E3779B9
    for _round in range(200):
        chunk = bytearray()
        for _ in range(64):
            seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
            chunk.append((seed >> 16) & 0xFF)
        for compressed in (False, True):
            result = decode_frames_raw(bytes(chunk), compressed=compressed)
            assert 0 <= result.consumed <= len(chunk)
            json.dumps(result.to_dict())
            json.dumps(classify_messages(result.frames).to_dict())


def test_hostile_labels_are_masked_in_titles_and_templates():
    frames = [text(SEND, {"type": OPAQUE, "channel": "room:" + OPAQUE, OPAQUE + "Id": 5}),
              text(SEND, '42["' + JWT + '",{"id":1}]'), text(RECV, '0{"sid":"Ab3dEf9h"}')]
    rendered = dump(analyze_messages(frames)) + dump(classify_messages(frames)) + json.dumps(message_templates(frames))
    assert OPAQUE not in rendered and JWT not in rendered


def test_control_characters_do_not_reach_titles_or_evidence():
    frames = [text(SEND, {"type": "evil\r\n\x1b[2Jtitle", "roomId": 5}),
              text(SEND, {"type": "auth", "token": JWT})]
    for signal in analyze_messages(frames):
        assert "\n" not in signal.title and "\x1b" not in signal.title and "\r" not in signal.evidence
        assert len(signal.title) <= 200 and len(signal.evidence) <= 300


# --- performance guards ----------------------------------------------------

def test_one_megabyte_of_hostile_messages_is_fast():
    chunk = 250_000
    payloads = [
        '{"a":' * (chunk // 5),
        "42" + "[" * chunk,
        ("token=" + "eyJ" + "a" * 40 + "." + "b" * 40 + ".c ") * (chunk // 96),
        json.dumps([{"userId": i, "email": f"u{i}@example.com", "sessionToken": "t" * 30, "channel": f"room:{i}"}
                    for i in range(2500)]),
    ]
    assert sum(len(p) for p in payloads) >= 900_000
    frames = [Frame(d, "text", p) for p in payloads for d in (SEND, RECV)]

    def run():
        analyze_messages(frames)
        classify_messages(frames).to_dict()
        message_templates(frames)

    analyze_messages(frames[:1])       # sibling scanners are imported outside the timed run
    assert fastest_of_two(run) < 2.0


def test_one_megabyte_raw_floods_are_fast():
    streams = [
        ws_frame(0x1, b"a", fin=False) + ws_frame(0x0, b"", fin=False) * 500_000,
        ws_frame(0x1, b"", fin=False) * 500_000,
        ws_frame(0x9, b"") * 500_000,
        b"\xff" * 1_000_000,
        ws_frame(0x2, b"z" * 1_000_000, mask=b"\x11\x22\x33\x44"),
    ]

    def run():
        for stream in streams:
            result = decode_frames_raw(stream)
            assert len(result.frames) <= wsi.MAX_FRAMES

    assert fastest_of_two(run) < 2.0


def test_one_megabyte_handshake_and_har_inputs_are_fast():
    big = 1_000_000
    h = Handshake(
        url="wss://u:" + "p" * big + "@app.example.com/" + "a/" * big + "?" + "t=1&" * big,
        request_headers={"Cookie": "a=b; " * (big // 5), "Origin": "https://" + "a." * (big // 2) + "com",
                         "Sec-WebSocket-Protocol": "x1Y2z3," * (big // 7), "Authorization": "Bearer " + "x" * big},
        status=101,
        response_headers="X-Pad: y\r\n" * (big // 10),
    )
    har = json.dumps({"log": {"entries": [{"_webSocketMessages": [
        {"type": "send", "time": 1.0, "opcode": 1, "data": "x" * 50}] * 12_000}]}})
    assert len(har) >= big

    def run():
        analyze_handshake(h)
        h.to_dict()
        assert len(frames_from_har(har)) == 12_000

    assert fastest_of_two(run) < 2.0
