import contextlib
import json
import threading
import time

import pytest

from raven.active import h2
from raven.active.h2 import H2Error, H2Sender, H2Unavailable, HpackDecoder, frame, hpack_encode, huffman_decode
from raven.active.http import Req, StopScan
from raven.active.session import coerce_params
from raven.active.tools import h2race

from .h2lab import H2Lab, PREFACE, certificate, raw_server, read_exact, read_frame, session
from .test_tool_race import Shop

# ── HPACK: the examples of RFC 7541, Appendix C ──────────────────────────────

FIRST = [(b":method", b"GET"), (b":scheme", b"http"), (b":path", b"/"), (b":authority", b"www.example.com")]
THIRD = [(b":method", b"GET"), (b":scheme", b"https"), (b":path", b"/index.html"), (b":authority", b"www.example.com"),
         (b"custom-key", b"custom-value")]
DATES = [b"Mon, 21 Oct 2013 20:13:21 GMT", b"Mon, 21 Oct 2013 20:13:22 GMT"]
ANSWERS = [[(b":status", status), (b"cache-control", b"private"), (b"date", date), (b"location", b"https://www.example.com"), *more]
           for status, date, more in ((b"302", DATES[0], []), (b"307", DATES[0], []), (b"200", DATES[1], [
               (b"content-encoding", b"gzip"), (b"set-cookie", b"foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1")]))]


def table(decoder):
    return [(k.decode(), v.decode()) for k, v in decoder.table]


@pytest.mark.parametrize("blocks", [
    ("828684410f7777772e6578616d706c652e636f6d", "828684be58086e6f2d6361636865",                                   # C.3
     "828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565"),
    ("828684418cf1e3c2e5f23a6ba0ab90f4ff", "828684be5886a8eb10649cbf", "828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf"),   # C.4
])
def test_rfc_requests_plain_and_huffman(blocks):
    d = HpackDecoder()
    assert d.decode(bytes.fromhex(blocks[0])) == FIRST and d.size == 57
    assert d.decode(bytes.fromhex(blocks[1])) == [*FIRST, (b"cache-control", b"no-cache")] and d.size == 110
    assert d.decode(bytes.fromhex(blocks[2])) == THIRD and d.size == 164
    assert table(d) == [("custom-key", "custom-value"), ("cache-control", "no-cache"), (":authority", "www.example.com")]


@pytest.mark.parametrize("blocks", [
    ("4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f"
     "7777772e6578616d706c652e636f6d", "4803333037c1c0bf",
     "88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a58"
     "4f5157454f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31"),                          # C.5
    ("488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
     "4883640effc1c0bf",
     "88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab27"
     "0fb5291f9587316065c003ed4ee5b1063d5007"),                                                                     # C.6
])
def test_rfc_responses_with_eviction_plain_and_huffman(blocks):
    d = HpackDecoder(256)
    for block, want in zip(blocks, ANSWERS):
        assert d.decode(bytes.fromhex(block)) == want
    assert d.size == 215 and [k for k, _ in table(d)] == ["set-cookie", "content-encoding", "date"]


def test_rfc_integers_and_literals():
    assert h2._integer(10, 5) == b"\x0a" and h2._integer(1337, 5) == bytes.fromhex("1f9a0a") and h2._integer(42, 8) == b"\x2a"   # C.1
    for block, want, kept in (("400a637573746f6d2d6b65790d637573746f6d2d686561646572", (b"custom-key", b"custom-header"), 1),      # C.2
                              ("040c2f73616d706c652f70617468", (b":path", b"/sample/path"), 0),
                              ("100870617373776f726406736563726574", (b"password", b"secret"), 0), ("82", (b":method", b"GET"), 0)):
        d = HpackDecoder()
        assert d.decode(bytes.fromhex(block)) == [want] and len(d.table) == kept


def test_own_blocks_read_back_and_mark_credentials_never_indexed():
    headers = [*THIRD, (b"cookie", b"sid=1"), (b"authorization", b"Bearer x"), (b"x-long", b"v" * 5000), (b"x-empty", b"")]
    block, d = hpack_encode(headers), HpackDecoder()
    assert d.decode(block) == headers and not d.table
    assert block.startswith(bytes.fromhex("828785")) and hpack_encode([(b"cookie", b"a")])[0] == 0x1F
    assert hpack_encode([(b"x-session", b"a")])[0] == 0x10


@pytest.mark.parametrize("block", [
    "80", "ff8001", "c0", "be",                     # indexes that do not exist
    "3fe21f", "8220",                               # table larger than allowed, size update after a header
    "41", "410f7777", "40", "1f", "7f8080808080808001",     # truncated, oversized integer
    "4184ffffffff", "4181ff", "418100",     # EOS, a whole byte of padding, padding of zeros
])
def test_broken_header_blocks_are_refused(block):
    with pytest.raises(H2Error):
        HpackDecoder().decode(bytes.fromhex(block))


def test_header_bomb_and_padding():
    d = HpackDecoder()
    d.decode(hpack_indexed(b"x", b"a" * 3900))
    with pytest.raises(H2Error, match="oversized"):
        d.decode(b"\xbe" * 1000)
    assert huffman_decode(b"") == b"" and huffman_decode(bytes.fromhex("f1e3c2e5f23a6ba0ab90f4ff")) == b"www.example.com"
    d.decode(b"\x20")
    assert not d.table and not d.size


def hpack_indexed(name, value):
    return b"\x40" + h2._integer(len(name), 7) + name + h2._integer(len(value), 7) + value


# ── requests ─────────────────────────────────────────────────────────────────

@pytest.fixture
def pem(tmp_path, monkeypatch):
    path = certificate(tmp_path)
    monkeypatch.setenv("SSL_CERT_FILE", path)           # what create_default_context() trusts
    return path


def echo(r):
    return 200, [("Content-Type", "application/json"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")], \
        json.dumps({"method": r.method, "path": r.raw_path, "headers": r.headers, "size": len(r.data)})


def test_request_over_tls(pem):
    with H2Lab({"/e": echo, "/t": lambda r: (200, {"content-type": "application/grpc"}, b"\0\xff", [("grpc-status", "0")])}, pem=pem) as lab:
        s = lab.session(headers={"Cookie": "sid=abc", "X-Team": "blue"})
        seen = []
        s.client.observers.append(lambda q, r: seen.append(r.status))
        sender = H2Sender(s.raw_send)
        assert sender.probe(lab.base) == {"max_streams": 100}
        r = sender.request(Req(lab.base + "/e?a=1", "POST", {"Connection": "x", "TE": "gzip", "X-Bad": "a\r\nb: c"}, "é" * 10))
        got = json.loads(r.body)
        assert (r.ok, r.status, r.header_all("set-cookie")) == (True, 200, ["a=1", "b=2"])
        assert got["method"] == "POST" and got["path"] == "/e?a=1" and got["size"] == 20
        assert got["headers"][":authority"] == f"127.0.0.1:{lab.port}" and got["headers"]["content-length"] == "20"
        assert got["headers"]["cookie"] == "sid=abc" and got["headers"]["x-team"] == "blue"
        assert not {"connection", "te", "x-bad", "host"} & set(got["headers"])
        anonymous = json.loads(sender.request(Req(lab.base + "/e"), identity=False).body)
        assert "cookie" not in anonymous["headers"] and anonymous["method"] == "GET"
        t = sender.request(Req(lab.base + "/t", "POST"), body=b"\xff\0")
        assert t.raw == b"\0\xff" and t.trailers == {"grpc-status": "0"} and lab.hits[-1].data == b"\xff\0"
        assert s.client.sent == 4 and seen == [200] * 3


def test_session_headers_stay_with_the_named_host(pem):
    with H2Lab({"/e": echo}, pem=pem) as lab:
        s = lab.session(headers={"Cookie": "sid=abc"})
        s.client.bind_credentials(hosts=["localhost"])
        H2Sender(s.raw_send).request(Req(lab.base + "/e"))
        H2Sender(s.raw_send).request(Req(lab.base.replace("127.0.0.1", "localhost") + "/e"))
        assert ["cookie" in h.headers for h in lab.hits] == [False, True] and s.client.withheld == {"127.0.0.1"}


@pytest.mark.parametrize("credit, size, ok", [(True, 40_000, True), (False, 40_000, False)])
def test_flow_control_of_the_request_body(pem, credit, size, ok):
    # the lab opens streams with a window of 10,000 bytes
    with H2Lab({"/e": echo}, pem=pem, settings=((3, 100), (4, 10_000)), credit=credit) as lab:
        r = H2Sender(lab.session(timeout=0.5).raw_send).request(Req(lab.base + "/e", "POST", (), "x" * size))
        assert r.ok is ok and (json.loads(r.body)["size"] == size if ok else r.error == "timed out")
        sent = sum(n for kind, _, _, n in lab.frames if kind == h2.DATA)
        assert sent == (size if ok else 10_000)


def test_flow_control_of_the_answer_and_its_limit(pem):
    with H2Lab({"/big": lambda r: "b" * 900_000, "/huge": lambda r: "h" * 3_000_000}, pem=pem) as lab:
        sender = H2Sender(lab.session().raw_send)
        r = sender.request(Req(lab.base + "/big"))
        assert r.ok and len(r.raw) == 900_000 and not r.truncated
        r = sender.request(Req(lab.base + "/huge"))
        assert r.ok and r.truncated and len(r.raw) == h2.MAX_BODY
        assert sender.request(Req(lab.base + "/big"), max_body=1000).raw == b"b" * 1000


def test_same_gates_as_the_raw_sender(pem):
    with H2Lab({"/e": echo}, pem=pem) as lab:
        s = lab.session()
        sender = H2Sender(s.raw_send)
        for url in ("https://127.0.0.2/", f"https://127.0.0.1:{lab.port + 1}/", "ftp://127.0.0.1/", "https://example.com/"):
            r = sender.request(Req(url))
            assert r.blocked and not r.ok
            assert all(x.blocked for x in sender.race_window([Req(lab.base + "/e"), Req(url)]))
            with pytest.raises(H2Unavailable):
                sender.probe(url)
        public_only = H2Sender(lab.session(private=False).raw_send).request(Req(lab.base + "/e"))
        assert public_only.blocked and "non-public" in public_only.error
        assert s.client.sent == 0 and not lab.hits
        small = lab.session(budget=3)
        with pytest.raises(StopScan, match="budget"):
            H2Sender(small.raw_send).race_window([Req(lab.base + "/e")] * 3)
        assert small.client.sent == 0
        s.client.stop.set()
        with pytest.raises(StopScan):
            sender.request(Req(lab.base + "/e"))
        assert not lab.hits


def test_certificate_is_checked(tmp_path):
    with H2Lab({"/e": echo}, pem=certificate(tmp_path)) as lab:            # not trusted here
        r = H2Sender(lab.session().raw_send).request(Req(lab.base + "/e"))
        assert not r.ok and "CERTIFICATE" in r.error.upper() and not lab.hits


def test_back_off_is_shared_with_the_client(pem):
    with H2Lab({"/e": lambda r: (429, {"retry-after": "7"}, "slow down")}, pem=pem) as lab:
        s = lab.session()
        H2Sender(s.raw_send).request(Req(lab.base + "/e"))
        assert s.client._next["127.0.0.1"] - time.monotonic() > 6


def test_cleartext_only_for_a_local_lab(monkeypatch):
    with H2Lab({"/e": echo}) as lab:
        s = lab.session()
        assert H2Sender(s.raw_send).request(Req(lab.base + "/e")).ok
        monkeypatch.setattr(h2, "_public", lambda ip: True)                  # as if the address were public
        r = H2Sender(s.raw_send).request(Req(lab.base + "/e"))
        assert r.blocked and "https" in r.error and len(lab.hits) == 1


def test_server_without_http2(pem):
    with H2Lab({}, pem=pem, alpn=("http/1.1",)) as lab:
        sender = H2Sender(lab.session().raw_send)
        with pytest.raises(H2Unavailable, match="does not offer HTTP/2"):
            sender.probe(lab.base)
        assert "does not offer HTTP/2" in sender.request(Req(lab.base + "/")).error

    def http1(conn):
        conn.recv(1000)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
    with raw_server(http1) as port, pytest.raises(H2Unavailable, match="HTTP/1.x"):
        H2Sender(session(port).raw_send).probe(f"http://127.0.0.1:{port}/")


# ── hostile and unusual servers ──────────────────────────────────────────────

OK = hpack_encode([(b":status", b"200"), (b"x", b"y")])
HEAD = frame(h2.HEADERS, h2.END_HEADERS, 1, OK)


def scripted(*answer, timeout=3.0, settings=b"", **kw):
    """Response to one GET from a server that writes ``answer`` once the request is there."""
    got = []

    def handler(conn):
        assert read_exact(conn, len(PREFACE)) == PREFACE
        conn.sendall(frame(h2.SETTINGS, 0, 0, settings))
        while (f := read_frame(conn))[0] != h2.HEADERS:
            got.append(f)
        got.append(f)
        for data in answer:
            conn.sendall(data)
        while True:
            got.append(read_frame(conn))
    with raw_server(handler) as port:
        s = session(port, timeout=timeout, **kw)
        r = H2Sender(s.raw_send).request(Req(f"http://127.0.0.1:{port}/"))
        for _ in range(50):
            if got and got[-1][0] == h2.GOAWAY:
                break
            time.sleep(0.005)
    return r, got


def test_padding_priority_continuation_informational_and_trailers():
    early = frame(h2.HEADERS, h2.END_HEADERS, 1, hpack_encode([(b":status", b"103"), (b"link", b"</a>")]))
    padded = frame(h2.HEADERS, h2.PADDED | h2.HAS_PRIORITY, 1, b"\x03" + bytes(5) + OK[:4] + b"ppp")
    rest = frame(h2.CONTINUATION, 0, 1, OK[4:6]) + frame(h2.CONTINUATION, h2.END_HEADERS, 1, OK[6:])
    r, got = scripted(early, frame(h2.PING, 0, 0, b"12345678"), frame(0xBB, 9, 77, b"unknown"), frame(h2.PRIORITY, 0, 1, bytes(5)),
                      padded + rest, frame(h2.DATA, h2.PADDED, 1, b"\x02hello__"), frame(h2.DATA, 0, 1, b" you"),
                      frame(h2.HEADERS, h2.END_HEADERS | h2.END_STREAM, 1, hpack_encode([(b"grpc-status", b"5")])))
    assert r.ok and r.status == 200 and r.body == "hello you" and r.headers == {"x": "y"} and r.trailers == {"grpc-status": "5"}
    assert (h2.PING, h2.ACK, 0, b"12345678") in got and (h2.SETTINGS, h2.ACK, 0, b"") in got
    assert got[-1][0] == h2.GOAWAY and got[-1][3][4:] == bytes(4)


@pytest.mark.parametrize("answer, text, code", [
    (frame(h2.RST_STREAM, 0, 1, b"\0\0\0\x07"), "REFUSED_STREAM", 0),
    (HEAD + frame(h2.DATA, 0, 1, b"half") + frame(h2.RST_STREAM, 0, 1, b"\0\0\0\x02"), "INTERNAL_ERROR", 0),
    (frame(h2.GOAWAY, 0, 0, bytes(4) + b"\0\0\0\x0b"), "ENHANCE_YOUR_CALM, request not processed", 0),
    (frame(h2.DATA, 0, 1, b"x"), "body before the headers", 0),
    (frame(h2.HEADERS, h2.END_HEADERS, 1, hpack_encode([(b"a", b"b")])), "no valid :status", 0),
    (HEAD + HEAD, "second header block", 0),
    (b"\xff\xff\xff\0\0\0\0\0\x01", "oversized frame", 6),
    (frame(h2.HEADERS, 0, 1, OK) + frame(h2.PING, 0, 0, bytes(8)), "interrupted", 1),
    (frame(h2.HEADERS, 0, 1, OK) + frame(h2.CONTINUATION, 0, 1, bytes(16_000)) * 5, "oversized response header block", 11),
    (frame(h2.HEADERS, h2.END_HEADERS, 1, b"\xff\xff\x01"), "HPACK index", 9),
    (frame(h2.HEADERS, h2.END_HEADERS, 3, OK), "never opened", 1),
    (frame(h2.HEADERS, h2.END_HEADERS, 2, OK), "never opened", 1),
    (frame(h2.PUSH_PROMISE, h2.END_HEADERS, 1, b"\0\0\0\x02" + OK), "push", 1),
    (frame(h2.CONTINUATION, h2.END_HEADERS, 1, OK), "without HEADERS", 1),
    (HEAD + frame(h2.DATA, h2.PADDED, 1, b"\x09abc"), "padding", 1),
    (frame(h2.WINDOW_UPDATE, 0, 0, b"\x7f\xff\xff\xff"), "WINDOW_UPDATE", 3),
    (frame(h2.WINDOW_UPDATE, 0, 1, bytes(4)), "WINDOW_UPDATE", 1),
    (frame(h2.SETTINGS, 0, 0, b"\0\x04\xff\xff\xff\xff"), "initial window", 3),
    (frame(h2.SETTINGS, 0, 0, b"abc"), "SETTINGS length", 6),
    (frame(h2.PING, 0, 0, b"abc"), "frame length", 6),
])
def test_broken_answers_end_in_an_error(answer, text, code):
    r, got = scripted(answer)
    assert not r.ok and text in r.error
    assert got[-1][0] == h2.GOAWAY and got[-1][3][7] == code


def test_frame_flood_and_silence_end(monkeypatch):
    monkeypatch.setattr(h2, "MAX_FRAMES", 300)
    r, _ = scripted(HEAD, frame(h2.DATA, 0, 1) * 400)
    assert "too many frames" in r.error
    started = time.monotonic()
    r, _ = scripted(HEAD + frame(h2.DATA, 0, 1, b"x"), timeout=0.3)         # and then nothing more
    assert r.error == "timed out" and r.status == 200 and not r.ok and time.monotonic() - started < 1


def test_connection_closed_and_not_http2_at_all():
    def closing(conn):
        conn.recv(10)
    with raw_server(closing) as port:
        r = H2Sender(session(port).raw_send).request(Req(f"http://127.0.0.1:{port}/"))
        assert not r.ok and r.error
    with raw_server(lambda c: c.sendall(frame(h2.PING, 0, 0, bytes(8))) or c.recv(10)) as port:
        r = H2Sender(session(port).raw_send).request(Req(f"http://127.0.0.1:{port}/"))
        assert "did not start with SETTINGS" in r.error


def test_smaller_encoder_table_is_acknowledged_once():
    answer = HEAD + frame(h2.DATA, h2.END_STREAM, 1)
    r, got = scripted(answer, settings=b"\0\x01\0\0\0\0")
    block = next(p for kind, _, _, p in got if kind == h2.HEADERS)
    assert r.ok and block[0] == 0x20 and HpackDecoder(0).decode(block)[0] == (b":method", b"GET")


def test_stop_ends_a_waiting_request():
    with raw_server(lambda c: c.sendall(frame(h2.SETTINGS, 0, 0)) or (s.client.stop.set(), c.recv(1), time.sleep(0.4))) as port:
        s = session(port)
        with pytest.raises(StopScan):
            H2Sender(s.raw_send).request(Req(f"http://127.0.0.1:{port}/"))


# ── the race window ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("method, body", [("POST", "code=1"), ("GET", ""), ("POST", "x" * 5000)])
def test_all_requests_are_completed_by_one_read(pem, method, body):
    with H2Lab({"/r": lambda r: r.query["n"]}, pem=pem) as lab:
        s = lab.session()
        seen = []
        s.client.observers.append(lambda q, r: seen.append(q.url))
        reqs = [Req(f"{lab.base}/r?n={i}", method, (), body) for i in range(30 if len(body) < 99 else 20)]
        out = H2Sender(s.raw_send).race_window(reqs)
        assert [r.body for r in out] == [str(i) for i in range(len(reqs))] and all(r.ok for r in out)
        warm, *raced = lab.hits
        assert warm.raw_path == "/" and len(raced) == len(reqs) and {h.body for h in raced} == {body}
        assert len({h.read for h in raced}) == 1 and raced[0].read > warm.read and len({h.connection for h in lab.hits}) == 1
        assert s.client.sent == len(reqs) + 1 and seen == [r.url for r in reqs]


def test_race_limits(pem):
    with H2Lab({"/r": lambda r: "x"}, pem=pem, settings=((3, 5),)) as lab:
        sender, req = H2Sender(lab.session().raw_send), Req(lab.base + "/r")
        for bad in ([], [req] * 31):
            with pytest.raises(ValueError):
                sender.race_window(bad)
        out = sender.race_window([req] * 6)
        assert len(out) == 6 and all("only 5 requests at once" in r.error for r in out) and not lab.hits
        out = sender.race_window([req, Req(req.url.replace("127.0.0.1", "localhost"))])
        assert all("one origin" in r.error for r in out) and not lab.hits


def test_stop_before_the_release_completes_no_request(pem, monkeypatch):
    with H2Lab({"/r": lambda r: "x"}, pem=pem) as lab:
        s = lab.session()
        real = h2.H2Connection.ping
        monkeypatch.setattr(h2.H2Connection, "ping", lambda self: (real(self), s.client.stop.set()))
        with pytest.raises(StopScan):
            H2Sender(s.raw_send).race_window([Req(lab.base + "/r", "POST", (), "a=1")] * 5, warmup=False)
        assert not lab.hits and sum(kind == h2.HEADERS for kind, *_ in lab.frames) == 5


# ── the tool ─────────────────────────────────────────────────────────────────

def shop_requests(lab, codes):
    return "\n###\n".join(f"POST {lab.base}/apply HTTP/1.1\nHost: 127.0.0.1:{lab.port}\n"
                          f"Content-Type: application/x-www-form-urlencoded\n\ncode={c}\n" for c in codes)


def race(pem, shop, *, codes=("AAAA-first", "BBBB-second", "CCCC-third"), lab_args=None, allow=("safe", "state_changing"), raw=True, **params):
    with H2Lab({"/apply": shop}, pem=pem, **(lab_args or {})) as lab:
        s = lab.session(allow=allow)
        if not raw:
            s.raw_send = None
        return h2race.run(s, coerce_params(h2race, {"request": shop_requests(lab, codes), "count": 6, **params})), lab, s


def test_toctou_coupon_is_found(pem):
    shop = Shop()
    result, lab, s = race(pem, shop)
    (f,) = result.findings
    assert f.check_id == "race.limit_overrun" and f.confidence == "confirmed" and "one packet" in f.evidence
    assert shop.uses("AAAA-first") == 1 and f.detail["parallel_successes"] == [shop.uses("BBBB-second"), shop.uses("CCCC-third")]
    assert result.data["transport"].startswith("HTTP/2") and s.client.sent <= 1 + 4 + 2 * 7
    json.dumps(result.to_dict())


@pytest.mark.parametrize("limit", [1, 3])
def test_locked_coupon_is_not_reported(pem, limit):
    result, _, _ = race(pem, Shop(safe=True, limit=limit))
    assert not result.findings and [r["successes"] for r in result.data["rounds"]] == [limit, limit]


@pytest.mark.parametrize("handler", [
    lambda r: (200, {}, '{"ok": true}'),                    # no limit
    lambda r: (409, {}, "used"),                            # used up
    lambda r: (500, {}, "boom"),
])
def test_no_visible_limit_means_no_group(pem, handler):
    result, lab, _ = race(pem, handler)
    assert not result.findings and not result.data["rounds"] and len(lab.hits) == 6


def test_one_answer_repeated_is_only_tentative(pem):
    used = {}

    def idempotent(r):
        code = r.form["code"]
        used[code] = used.get(code, 0) + 1
        if code.startswith("AAAA") and used[code] > 1:
            return 409, {}, "used"
        return 200, {"content-type": "application/json"}, json.dumps({"ok": True, "order": 7000 + ord(code[0])})
    result, _, _ = race(pem, idempotent)
    assert [(f.confidence, f.severity) for f in result.findings] == [("tentative", "medium")]


def test_tool_refuses_or_adapts(pem):
    shop = Shop()
    result, lab, _ = race(pem, shop, lab_args={"alpn": ("http/1.1",)})
    assert not result.data["ran"] and "does not offer HTTP/2" in result.lines[0] and "race tool" in result.lines[0]
    assert not lab.hits
    result, lab, _ = race(pem, shop, lab_args={"settings": ((3, 2),)})
    assert not result.data["ran"] and "allows only 2" in result.lines[0] and not lab.hits
    result, _, _ = race(pem, shop, lab_args={"settings": ((3, 4),)})
    assert "groups of 4 instead of 6" in result.lines[0] and result.data["count"] == 4 and result.findings
    for kw, word in (({"allow": ("safe",)}, "state_changing"), ({"raw": False}, "not available")):
        result, lab, s = race(pem, shop, **kw)
        assert word in result.lines[0] and not lab.hits and s.client.sent == 0
    for bad in ({"count": 31}, {"count": 2}, {"rounds": 0}):
        with pytest.raises(ValueError):
            race(pem, shop, **bad)


@pytest.mark.parametrize("safe", [False, True])
def test_group_of_different_requests_over_one_packet(pem, safe):
    """Two codes, one allowed per cart: each endpoint call is fine alone, together both are taken."""
    carts, lock = {}, threading.Lock() if safe else contextlib.nullcontext()

    def code(r):
        cart = carts.setdefault(r.form["cart"], [])
        with lock:
            if cart:
                return 409, {}, "one code per cart"
            time.sleep(0.05)
            cart.append(r.form["code"])
        return 200, {}, "ok"
    with H2Lab({"/code": code}, pem=pem) as lab:
        def one(cart, name, host="127.0.0.1"):
            return (f"POST https://{host}:{lab.port}/code HTTP/1.1\nHost: x\nContent-Type: application/x-www-form-urlencoded\n\n"
                    f"cart=cart-{cart}&code={name}\n")
        text = "\n###\n".join(one(i, "AAAA") + "\n###+\n" + one(i, "BBBB") for i in range(5))
        s = lab.session(allow=("state_changing",))
        result = h2race.run(s, coerce_params(h2race, {"request": text}))
        assert [(f.check_id, f.confidence) for f in result.findings] == ([] if safe else [("race.multi_endpoint", "firm")])
        assert result.data["transport"].startswith("HTTP/2") and s.client.sent <= 1 + 2 * 5 + 2
        before = s.client.sent
        mixed = h2race.run(s, coerce_params(h2race, {"request": one(8, "AAAA") + "\n###+\n" + one(8, "BBBB", "localhost"), "limit": 1}))
        assert not mixed.data["ran"] and s.client.sent == before


def test_partial_result_after_a_stop(pem):
    with H2Lab({"/apply": Shop()}, pem=pem) as lab:
        s = lab.session(allow=("state_changing",), budget=8)
        with pytest.raises(StopScan) as stopped:
            h2race.run(s, coerce_params(h2race, {"request": shop_requests(lab, ("AAAA-1", "BBBB-2")), "count": 6}))
        result = s.stopped_result(stopped.value)
        assert result.data["control"]["allowed"] == 1 and "partial results kept" in result.lines[-1]


def test_stopped_requests_are_told_to_the_journal(pem):
    told, started = [], threading.Event()

    def slow(r):
        started.set()
        time.sleep(1.5)
        return 200, {}, "late"
    with H2Lab({"/slow": slow, "/": echo}, pem=pem) as lab:
        s = lab.session()
        s.client.journal = lambda req, why: told.append((req.method, req.url.rpartition("/")[2]))
        threading.Thread(target=lambda: (started.wait(5), s.client.stop.set()), daemon=True).start()
        with pytest.raises(StopScan):
            H2Sender(s.raw_send).request(Req(lab.base + "/slow"))
        assert told == [("GET", "slow")]
        told.clear(), started.clear(), s.client.stop.clear()
        threading.Thread(target=lambda: (started.wait(5), s.client.stop.set()), daemon=True).start()
        with pytest.raises(StopScan):
            H2Sender(s.raw_send).race_window([Req(lab.base + "/slow", "POST", (), "a=1")] * 3, warmup=False)
        assert told == [("POST", "slow")] * 3
