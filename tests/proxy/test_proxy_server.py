"""The recording proxy between a verifying client and loopback TLS origins, hostile ones included."""
import base64
import gzip
import hashlib
import json
import os
import re
import ssl
import threading
import time

import pytest

from raven.proxy import server
from raven.proxy.server import RecordingProxy, peer_uid

from .lab import Origin, answer, ok, read_all, read_one, wait_for
from .test_proxy_parts import frame


def head(origin, line="GET / HTTP/1.1", *more, host="app.test"):
    return "\r\n".join([line, f"Host: {host}:{origin.port}", *more, "", ""]).encode()


# ── ordinary browsing ────────────────────────────────────────────────────────

def test_get_is_passed_on_and_recorded(lab):
    l = lab()
    o = l.origin(lambda r: ok(b"<h1>hi</h1>", "text/html", "X-B: 1", "X-A: 2"))
    l.start()
    status, headers, body = l.get(o, "/a/b?x=1", "X-Two: b", "x-one: a", "Accept-Encoding: gzip, br, zstd")
    assert (status, body, headers["x-b"]) == (200, b"<h1>hi</h1>", "1")
    sent = o.requests[0]
    assert sent.target == "/a/b?x=1" and [k for k, _ in sent.pairs][:3] == ["Host", "X-Two", "x-one"]
    assert sent.headers["accept-encoding"] == "gzip" and "proxy-authorization" not in sent.headers
    row, = l.rows()
    assert row["url"] == f"https://app.test:{o.port}/a/b?x=1" and row["resp_data"] == b"<h1>hi</h1>" and row["label"] == "a"
    assert row["resp_sha"] == hashlib.sha256(body).hexdigest() and not row["truncated"] and not row["error"]
    assert row["resp_head"].index("X-B") < row["resp_head"].index("X-A")


def test_connections_are_kept_on_both_sides(lab):
    l = lab()
    o = l.origin(lambda r: ok(r.target.encode()))
    l.start()
    with l.tunnel("app.test", o.port) as s:
        for i in range(5):
            s.sendall(head(o, f"GET /{i} HTTP/1.1"))
            assert answer(read_one(s))[2] == b"/%d" % i
        s.sendall(head(o, "GET /p1 HTTP/1.1") + head(o, "GET /p2 HTTP/1.1", "Connection: close"))      # pipelined
        data = read_all(s)
    assert data.index(b"/p1") < data.index(b"/p2") and data.count(b"200 OK") == 2
    assert o.connections == 1 and len(l.rows(7)) == 7


@pytest.mark.parametrize("chunked", [False, True])
def test_bodies_both_ways(lab, chunked):
    l = lab()
    blob = os.urandom(300_000)
    got = []

    def reply(r):
        got.append(r.body())
        return b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n" + b"".join(
            b"%x\r\n%b\r\n" % (len(blob[i:i + 70_000]), blob[i:i + 70_000]) for i in range(0, len(blob), 70_000)) + b"0\r\nT: x\r\n\r\n"
    o = l.origin(reply)
    l.start()
    if chunked:
        data = head(o, "POST /up HTTP/1.1", "Transfer-Encoding: chunked", "Connection: close") + b"%x\r\n" % len(blob) + blob + b"\r\n0\r\n\r\n"
    else:
        data = head(o, "POST /up HTTP/1.1", f"Content-Length: {len(blob)}", "Connection: close") + blob
    status, headers, body = answer(l.raw("app.test", o.port, data))
    assert status == 201 and body == blob and headers["complete"] == "yes" and got == [blob]
    row, = l.rows()
    assert row["req_data"] == blob == row["resp_data"] and row["req_len"] == row["resp_len"] == len(blob)


def test_bodiless_answers_and_old_servers(lab):
    l = lab()

    def reply(r):
        if r.method == "HEAD":
            return b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n"
        if r.target == "/hints":
            return b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n" + ok(b"final")
        if r.target == "/close":
            r.sock.sendall(b"HTTP/1.0 200 OK\nContent-Type: text/plain\n\nuntil the end")       # bare line feeds, no length
            return None
        return b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n" if r.target == "/304" else b"HTTP/1.1 204 No Content\r\n\r\n"
    o = l.origin(reply)
    l.start()
    with l.tunnel("app.test", o.port) as s:
        for line, status in (("GET /204 HTTP/1.1", 204), ("GET /hints HTTP/1.1", 200), ("HEAD / HTTP/1.1", 200), ("GET /304 HTTP/1.1", 304)):
            s.sendall(head(o, line))
            data = s.recv(4096) if status == 304 or "HEAD" in line else read_one(s)       # their length is not that of a body
            assert answer(data)[0] == status
            assert data.endswith(b"final") == (line == "GET /hints HTTP/1.1")
    status, headers, body = l.get(o, "/close")
    assert status == 200 and body == b"until the end" and headers["complete"] == "yes"
    assert all(not r["error"] and not r["truncated"] for r in l.rows(5))


def test_answers_are_streamed(lab):
    l, go = lab(), threading.Event()

    def reply(r):
        r.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n")
        go.wait(10)
        r.sock.sendall(b"data: 2\n\n")
    o = l.origin(reply)
    l.start()
    with l.tunnel("app.test", o.port) as s:
        s.sendall(head(o))
        seen = b""
        while b"data: 1" not in seen:
            seen += s.recv(4096)
        assert b"data: 2" not in seen
        go.set()
        while b"data: 2" not in seen:
            seen += s.recv(4096)


def test_expect_continue_is_answered_here(lab):
    l = lab()
    o = l.origin(lambda r: ok(r.body()))
    l.start()
    with l.tunnel("app.test", o.port) as s:
        s.sendall(head(o, "POST / HTTP/1.1", "Content-Length: 3", "Expect: 100-continue"))
        assert s.recv(100).startswith(b"HTTP/1.1 100")
        s.sendall(b"abc")
        assert answer(read_one(s))[2] == b"abc"
    assert "expect" not in o.requests[0].headers


def test_plain_http_by_absolute_form_and_inside_connect(lab):
    l = lab()
    o = l.origin(lambda r: ok(r.target.encode()), tls=False)
    l.start()
    with l.dial() as s:
        for i in range(2):
            s.sendall(f"GET http://app.test:{o.port}/p?{i} HTTP/1.1\r\nHost: app.test:{o.port}\r\nProxy-Authorization: {l.auth()}\r\n\r\n".encode())
            assert answer(read_one(s))[2] == b"/p?%d" % i
    status, s = l.connect("app.test", o.port)                # how Chrome opens ws://
    with s:
        s.sendall(head(o, "GET /in HTTP/1.1", "Connection: close"))
        assert status == 200 and answer(read_all(s))[2] == b"/in"
    assert [r["scheme"] for r in l.rows(3)] == ["http"] * 3
    assert "proxy-authorization" not in o.requests[0].headers


def test_a_stale_kept_connection_is_replaced_for_reads(lab):
    l = lab()
    calls = []

    def reply(r):
        calls.append(r.target)
        r.body()
        r.sock.sendall(ok(b"x"))                     # says nothing about closing, and closes
    o = l.origin(reply)
    l.start()
    with l.tunnel("app.test", o.port) as s:
        for i in range(3):
            s.sendall(head(o, f"GET /{i} HTTP/1.1"))
            assert answer(read_one(s))[0] == 200
            time.sleep(0.05)
    assert calls == ["/0", "/1", "/2"] and o.connections == 3


# ── size limits, throughput, never waiting ───────────────────────────────────

def test_large_body_passes_whole_and_is_recorded_in_part(lab):
    l = lab()
    blob = os.urandom(1 << 20) * 30

    def reply(r):
        r.sock.sendall(f"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {len(blob)}\r\n\r\n".encode() + blob)
    o = l.origin(reply)
    l.start(cap=1 << 20)
    status, _, body = l.get(o)
    assert status == 200 and hashlib.sha256(body).digest() == hashlib.sha256(blob).digest()
    row, = l.rows()
    assert row["truncated"] and len(row["resp_data"]) == 1 << 20 and row["resp_len"] == len(blob)
    assert row["resp_sha"] == hashlib.sha256(blob).hexdigest() and "only the first" in row["notes"][0]


def test_compressed_answers_are_searchable_and_bombs_stop(lab):
    l = lab()
    o = l.origin(lambda r: ok(gzip.compress(b"\0" * 80_000_000 if r.target == "/bomb" else b'{"needle":"haystack42"}'),
                              "application/json", "Content-Encoding: gzip") if r.target != "/br" else
                 ok(b"\x0b\x02\x80SECRET", "text/plain", "Content-Encoding: br"))
    l.start(cap=100_000)
    assert gzip.decompress(l.get(o)[2]) == b'{"needle":"haystack42"}'          # the browser gets the original bytes
    l.get(o, "/bomb")
    l.get(o, "/br")
    plain, bomb, br = l.rows(3)
    assert plain["resp_data"] == b'{"needle":"haystack42"}'
    assert len(bomb["resp_data"]) == 400_000 and any("stopped" in n for n in bomb["notes"])
    assert br["resp_data"] is None and br["resp_len"] == 9 and "cannot be checked" in br["notes"][0]


def test_recording_never_makes_the_browser_wait(lab):
    """The writer is stuck for the whole test; every answer still arrives, and the losses are counted."""
    l = lab()
    o = l.origin(lambda r: ok(b"x" * 1000))
    l.start()
    gate, real = threading.Event(), l.store._save
    l.store._save = lambda db, batch: (gate.wait(20), real(db, batch))
    l.store._queue.maxsize = 5
    with l.tunnel("app.test", o.port) as s:
        for i in range(100):
            s.sendall(head(o, f"GET /{i} HTTP/1.1"))
            assert read_one(s).endswith(b"x" * 1000)
    assert l.proxy.requests >= 99 and not gate.is_set()
    gate.set()
    l.store.flush()
    assert l.store.stats["lost"] > 0 and l.store.stats["recorded"] + l.store.stats["lost"] == 100
    assert l.store._used == 0                        # no captured byte stays reserved


def test_memory_limit_cuts_bodies_not_rows(lab, monkeypatch):
    monkeypatch.setattr("raven.proxy.store.MEMORY", 1000)
    l = lab()
    o = l.origin(lambda r: ok(b"y" * 5000))
    l.start()
    assert l.get(o)[2] == b"y" * 5000
    row, = l.rows()
    assert row["truncated"] and row["resp_len"] == 5000 and "behind" in row["notes"][0]


def test_throughput(lab, capsys):
    """A measurement with a floor low enough for a busy machine."""
    l = lab()
    page = ("<p>" + "lorem ipsum dolor sit amet " * 400 + "</p>").encode()
    blob = os.urandom(1 << 20) * 40
    o = l.origin(lambda r: ok(blob, "application/octet-stream") if r.target == "/big" else ok(page, "text/html"))
    l.start()
    count, workers = 1000, 8

    def work(n):
        with l.tunnel("app.test", o.port) as s:
            for i in range(count // workers):
                s.sendall(head(o, f"GET /{n}/{i} HTTP/1.1"))
                assert len(read_one(s)) > len(page)
    threads = [threading.Thread(target=work, args=(n,)) for n in range(workers)]
    started = time.monotonic()
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    small = time.monotonic() - started
    started = time.monotonic()
    assert len(l.get(o, "/big")[2]) == len(blob)
    big = time.monotonic() - started
    l.store.flush(30)
    written = time.monotonic() - started
    with capsys.disabled():
        print(f"\n  proxy: {count / small:.0f} pages/s of 11 KB over {workers} connections, {len(blob) / 1e6 / big:.0f} MB/s in one download, "
              f"record complete {written:.1f} s after the pages")
    assert count / small > 10 and len(blob) / 1e6 / big > 1
    assert l.store.stats["recorded"] == count + 1 and not l.store.stats["lost"]


# ── who may use it, and for what ─────────────────────────────────────────────

def test_password_is_required_and_web_pages_reach_nothing(lab):
    l = lab()
    o = l.origin(lambda r: ok())
    l.start()
    status, s = l.connect("app.test", o.port, auth=False)
    s.close()
    assert status == 407
    with l.dial() as s:
        s.sendall(f"GET http://app.test:{o.port}/ HTTP/1.1\r\nHost: app.test\r\nProxy-Authorization: Basic cmF2ZW46eA==\r\n\r\n".encode())
        assert read_all(s).startswith(b"HTTP/1.1 407")
    for request in ("GET / HTTP/1.1\r\nHost: 127.0.0.1:{p}", "GET /?key=x HTTP/1.1\r\nHost: 127.0.0.1:{p}",
                    "POST / HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nContent-Length: 0", "GET /?key={k} HTTP/1.1\r\nHost: rebound.test:{p}",
                    "GET /?key={k} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nOrigin: https://evil.test",
                    "GET /?key={k} HTTP/1.1\r\nHost: 127.0.0.1:{p}\r\nSec-Fetch-Site: cross-site"):
        with l.dial() as s:
            s.sendall((request.format(p=l.port, k=l.proxy.key) + "\r\n\r\n").encode())
            data = read_all(s)
        assert data.startswith(b"HTTP/1.1 404") and b"RAVEN proxy:" not in data and b"Access-Control" not in data
    with l.dial() as s:
        s.sendall(f"GET /?key={l.proxy.key} HTTP/1.1\r\nHost: 127.0.0.1:{l.port}\r\n\r\n".encode())
        page = read_all(s)
    assert page.startswith(b"HTTP/1.1 200") and b"app.test" in page and l.proxy.password.encode() not in page
    assert not o.requests and not l.lookups and not l.rows(0)


def test_listens_on_loopback_only_and_offers_no_choice(lab):
    l = lab().start()
    assert {s.getsockname()[0] for s in l.proxy._listeners} == {"127.0.0.1"}
    import inspect
    assert not {"bind", "address", "listen"} & set(inspect.signature(RecordingProxy.__init__).parameters)


@pytest.mark.skipif(not os.path.exists("/proc/net/tcp"), reason="Linux")
def test_browser_door_checks_the_user(lab, monkeypatch):
    l = lab()
    o = l.origin(lambda r: ok())
    l.start()
    l.port = l.proxy.open_door()
    with l.tunnel("app.test", o.port) as s:          # our own uid, no password
        s.sendall(head(o, "GET / HTTP/1.1", "Connection: close"))
        assert answer(read_all(s))[0] == 200
    with l.dial() as s:
        assert peer_uid(s.getsockname(), s.getpeername()) == os.getuid()
    monkeypatch.setattr(server, "peer_uid", lambda *a: os.getuid() + 1)
    with l.dial() as s:
        s.sendall(b"CONNECT app.test:443 HTTP/1.1\r\n\r\n")
        assert read_all(s) == b""


def test_out_of_scope_is_blocked_before_any_lookup(lab):
    l = lab(exclude=("admin.app.test",), include=("app.test", "*.app.test"))
    o = l.origin(lambda r: ok())
    other = Origin(lambda r: ok())
    l.start()
    for host, port in (("cdn.test", o.port), ("admin.app.test", o.port), ("app.test", other.port), ("127.0.0.1", o.port)):
        status, s = l.connect(host, port)
        s.close()
        assert status == 403
    with l.dial() as s:
        s.sendall(f"GET http://cdn.test/secret HTTP/1.1\r\nHost: cdn.test\r\nProxy-Authorization: {l.auth()}\r\n\r\n".encode())
        assert read_all(s).startswith(b"HTTP/1.1 403")
    assert not l.lookups and o.connections == other.connections == 0 and not l.rows(0)
    assert l.proxy.blocked["cdn.test"] == 2 and sum("cdn.test" in line for line in l.logs) == 1
    other.close()


def test_passed_hosts_are_a_blind_tunnel(lab):
    l = lab(pass_hosts=["cdn.test"])
    cdn = l.origin(lambda r: ok(b"from the cdn"), host="cdn.test")
    l.start()
    status, s = l.connect("cdn.test", cdn.port)
    assert status == 200
    with l.public.client.wrap_socket(s, server_hostname="cdn.test") as s:       # the real certificate, not ours
        s.sendall(head(cdn, "GET /private HTTP/1.1", "Connection: close", host="cdn.test"))
        assert answer(read_one(s))[2] == b"from the cdn"
    assert l.proxy.passed["cdn.test"] == 1 and not l.rows(0)
    assert b"cdn.test" not in b"".join(p.read_bytes() for p in l.dir.iterdir())


def test_private_addresses_need_the_lab_switch(lab):
    l = lab()
    o = l.origin(lambda r: ok())
    l.start(allow_private=False, pass_hosts=["cdn.test"])
    assert l.get(o)[0] == 403 and o.connections == 0
    assert "non-public" in l.rows()[0]["error"]
    status, s = l.connect("cdn.test", o.port)
    s.close()
    assert status == 403 and o.connections == 0


def test_the_proxy_does_not_connect_to_itself(lab):
    l = lab()
    l.ports.add(1)
    l.start()
    l.scope.ports.append(l.port)
    with l.dial() as s:
        s.sendall(f"GET http://app.test:{l.port}/ HTTP/1.1\r\nHost: app.test:{l.port}\r\nProxy-Authorization: {l.auth()}\r\n\r\n".encode())
        assert b"this proxy itself" in read_all(s)


def test_another_host_inside_the_tunnel_is_refused(lab):
    l = lab(include=("app.test", "b.test"))
    o = l.origin(lambda r: ok())
    l.start()
    assert l.get(o, host="app.test")[0] == 200
    with l.tunnel("app.test", o.port) as s:
        s.sendall(f"GET / HTTP/1.1\r\nHost: b.test:{o.port}\r\n\r\n".encode())
        assert answer(read_all(s))[0] == 421
    assert len(o.requests) == 1 and "Host names" in l.rows(2)[1]["error"]
    status, s = l.connect("app.test", o.port)
    with pytest.raises(ssl.SSLError):
        l.trust().wrap_socket(s, server_hostname="b.test")
    assert wait_for(lambda: l.proxy.refused_tls["app.test"] == 1)


def test_a_client_that_distrusts_us_leaves_a_row(lab):
    l = lab()
    o = l.origin(lambda r: ok())
    l.start()
    status, s = l.connect("app.test", o.port)
    with pytest.raises(ssl.SSLError):
        l.public.client.wrap_socket(s, server_hostname="app.test")
    row, = l.rows()
    assert row["method"] == "CONNECT" and "no TLS with the browser" in row["error"] and o.connections == 0


# ── hostile peers ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("lines", [
    ["Content-Length: 5", "Transfer-Encoding: chunked"], ["Content-Length: 5", "Content-Length: 6"], ["Transfer-Encoding: chunked, identity"],
    ["X: a", " folded: b"], ["Transfer-Encoding : chunked"], ["Connection: close, Authorization"], ["Host: other.test"], ["X: a\x00b"]])
def test_smuggling_shapes_never_reach_the_target(lab, lines):
    l = lab()
    o = l.origin(lambda r: ok())
    l.start()
    data = l.raw("app.test", o.port, head(o, "POST / HTTP/1.1", *lines) + b"0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: x\r\n\r\n")
    assert answer(data)[0] == 400 and not o.requests


def test_bytes_of_a_broken_upload_do_not_become_a_request(lab):
    l = lab()
    o = l.origin(lambda r: ok(r.body()))
    l.start()
    data = l.raw("app.test", o.port, head(o, "POST / HTTP/1.1", "Transfer-Encoding: chunked") + b"3\r\nabc\r\nzz\r\nGET /smuggled HTTP/1.1\r\n\r\n")
    assert answer(data)[0] == 400 and [r.target for r in o.requests] == ["/"]
    row, = l.rows()
    assert row["truncated"] and "chunk size" in row["error"]


@pytest.mark.parametrize("raw, word", [
    (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", "Content-Length"),
    (b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "Transfer-Encoding"),
    (b"HTTP/1.1 200 OK\r\nX: " + b"a" * 70_000 + b"\r\n\r\n", "larger"), (b"HTTP/1.1 200 OK\r\n" + b"A: b\r\n" * 300 + b"\r\n", "fields"),
    (b"SSH-2.0-x\r\n\r\n", "status line"), (b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\n", "WebSocket"),
    (b"HTTP/1.1 407 Nope\r\nProxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n", "407"), (b"HTTP/1.1 100 Continue\r\n\r\n" * 30, "1xx"), (b"", "without an answer")])
def test_malformed_answers_become_an_error_page(lab, raw, word):
    l = lab()

    def reply(r):
        r.sock.sendall(raw)
    o = l.origin(reply)
    l.start()
    status, headers, body = l.get(o)
    assert status == 502 and "proxy-authenticate" not in headers and body.startswith(b"RAVEN proxy")
    row, = l.rows()
    assert word in row["error"], row["error"]


def test_cut_answers_are_cut_for_the_browser_too(lab):
    l = lab()

    def reply(r):
        r.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhalf" if r.target == "/length" else
                       b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nhalf\r\n")
    o = l.origin(reply)
    l.start()
    assert l.get(o, "/length")[2] == b"half"
    status, headers, body = l.get(o, "/chunks")
    assert body == b"half" and "complete" not in headers
    for row in l.rows(2):
        assert row["truncated"] and row["resp_data"] == b"half" and row["error"]


def test_silent_and_slow_targets_time_out(lab, monkeypatch):
    monkeypatch.setattr(server, "ANSWER_SECONDS", 0.3)
    monkeypatch.setattr(server, "IO_SECONDS", 0.3)
    l = lab()

    def reply(r):
        if r.target == "/stall":
            r.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab")
        time.sleep(2)
    o = l.origin(reply)
    l.start()
    started = time.monotonic()
    assert l.get(o, "/silent")[0] == 502
    assert l.get(o, "/stall")[2] == b"ab"
    assert time.monotonic() - started < 2
    silent, stall = l.rows(2)
    assert "in time" in silent["error"] and "TimeoutError" in stall["error"]


def test_extra_bytes_after_an_answer_cannot_poison_the_next(lab):
    l = lab()
    o = l.origin(lambda r: ok(b"one") + ok(b"poison") if r.target == "/1" else ok(b"two"))
    l.start()
    with l.tunnel("app.test", o.port) as s:
        s.sendall(head(o, "GET /1 HTTP/1.1"))
        assert answer(read_one(s))[2] == b"one"
        s.sendall(head(o, "GET /2 HTTP/1.1"))
        assert answer(read_one(s))[2] == b"two"
    assert o.connections == 2 and "after the end" in l.rows(2)[0]["notes"][0]


def test_untrusted_certificate_of_the_target(lab):
    l = lab()
    o = l.origin(lambda r: ok(), host="wrong.test")
    l.start()
    status, _, body = l.get(o)
    assert status == 502 and b"certificate" in body and not o.requests
    assert "certificate" in l.rows()[0]["error"]
    default = RecordingProxy(l.scope, l.store, l.authority)
    assert default._tls.verify_mode == ssl.CERT_REQUIRED and default._tls.check_hostname


def test_early_refusal_of_an_upload(lab):
    l = lab()

    def reply(r):
        r.sock.sendall(ok(b"too large", status="413 Content Too Large"))
        r.sock.unwrap()
    o = l.origin(reply)
    l.start()
    status, _, _ = l.get(o, "/", method="POST", body=b"z" * 200)
    assert status in (413, 502)                      # the answer, or a visible error when the reset destroyed it
    assert l.rows()[0]["method"] == "POST"


def test_stop_ends_running_connections(lab):
    l = lab()

    def reply(r):
        r.sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\ndata: 1\n\n")
        time.sleep(10)
    o = l.origin(reply)
    l.start()
    s = l.tunnel("app.test", o.port)
    s.sendall(head(o))
    s.recv(4096)
    started = time.monotonic()
    l.proxy.close()
    assert time.monotonic() - started < 1 and not l.proxy._live
    with pytest.raises(OSError):
        l.dial()
    s.close()
    assert l.rows()[0]["truncated"]


def test_many_connections_at_once(lab):
    l = lab()
    o = l.origin(lambda r: ok(r.target.encode()))
    l.start()
    bad = []

    def work(n):
        try:
            if l.get(o, f"/{n}")[2] != b"/%d" % n:
                bad.append(n)
        except Exception as exc:
            bad.append(exc)
    threads = [threading.Thread(target=work, args=(n,)) for n in range(64)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert not bad and len(l.rows(64)) == 64
    assert wait_for(lambda: not l.proxy._live)


def test_pace_is_per_host():
    pace, stop = server.Pace(50), threading.Event()
    started = time.monotonic()
    for _ in range(75):
        pace.wait("a", stop)
    took = time.monotonic() - started
    for _ in range(40):
        pace.wait("b", stop)
    assert 0.35 < took < 3 and time.monotonic() - started - took < 0.35


# ── rules ────────────────────────────────────────────────────────────────────

def test_match_and_replace(lab):
    from raven.proxy.rules import load
    l = lab()

    def reply(r):
        if r.target == "/big":
            return ok(b'{"isPro":false}' + b" " * (1 << 20), "application/json")
        return ok(gzip.compress(b'{"isPro":false}'), "application/json", "Content-Encoding: gzip", "X-Frame-Options: DENY")
    o = l.origin(reply)
    rules = [{"host": "app.test", "in": "request", "part": "header", "name": "X-Role", "replace": "admin"},
             {"host": "app.test", "in": "request", "part": "url", "find": "debug=0", "replace": "debug=1"},
             {"host": "app.test", "in": "request", "part": "body", "find": "user", "replace": "administrator"},
             {"host": "app.test", "in": "response", "part": "header", "name": "X-Frame-Options", "replace": None},
             {"host": "app.test", "in": "response", "part": "body", "find": "false", "replace": "true"}]
    from raven.scope import Scope
    l.start(rules=load(json.dumps(rules), Scope(["app.test"], [], [443])))
    status, headers, body = l.get(o, "/?debug=0", "Content-Type: application/json", "Accept-Encoding: gzip", method="POST", body=b'{"role":"user"}')
    assert status == 200 and body == b'{"isPro":true}' and "x-frame-options" not in headers and "content-encoding" not in headers
    sent = o.requests[0]
    assert sent.target == "/?debug=1" and sent.headers["x-role"] == "admin" and sent.body() == b'{"role":"administrator"}'
    status, headers, body = l.get(o, "/big")
    assert body.startswith(b'{"isPro":false}') and len(body) > 1 << 20
    row, large = l.rows(2)
    assert row["resp_data"] == b'{"isPro":false}' and b"administrator" in row["req_data"]       # what went to and came from the target
    assert [n.split(" changed")[0] for n in row["notes"]] == ["rule 1", "rule 2", "rule 3", "rule 4", "rule 5"]
    assert any("larger than 1 MiB" in n for n in large["notes"]) and "x-role" in o.requests[1].headers


# ── WebSocket ────────────────────────────────────────────────────────────────

def accept(key):
    return base64.b64encode(__import__("hashlib").sha1(key.encode() + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest()).decode()


def ws_origin(l, after, accept_key=accept):
    def reply(r):
        r.sock.sendall(f"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                       f"Sec-WebSocket-Accept: {accept_key(r.headers['sec-websocket-key'])}\r\n\r\n".encode())
        after(r.sock)
    return l.origin(reply)


def ws_open(l, o):
    s = l.tunnel("app.test", o.port)
    s.sendall(head(o, "GET /socket HTTP/1.1", "Connection: keep-alive, Upgrade", "Upgrade: websocket", "Sec-WebSocket-Version: 13",
                   "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==", "Sec-WebSocket-Extensions: permessage-deflate"))
    data = b""
    while b"\r\n\r\n" not in data:
        got = s.recv(1)
        if not got:
            break
        data += got
    return s, data


def echo(sock):
    while data := sock.recv(65536):
        sock.sendall(data)


def test_websocket_is_relayed_and_recorded(lab):
    l = lab()
    big = b"B" * (1 << 20)
    sent = frame(1, b'{"token":"WSSECRET1234","id":7}', mask=b"abcd") + frame(1, b"one ", fin=False, mask=b"abcd") + frame(0, b"two", mask=b"efgh") \
        + frame(2, big, mask=b"\0\0\0\0")

    def origin(sock):
        sock.sendall(frame(1, b"welcome"))
        seen = b""
        while len(seen) < len(sent):
            seen += sock.recv(65536)
        sock.sendall(frame(2, big) + frame(8, b"\x03\xe8"))
        time.sleep(0.2)
    o = ws_origin(l, origin)
    l.start()
    s, data = ws_open(l, o)
    with s:
        assert data.startswith(b"HTTP/1.1 101") and "sec-websocket-extensions" not in o.requests[0].headers
        s.sendall(sent)
        back = read_all(s)
    assert back == frame(1, b"welcome") + frame(2, big) + frame(8, b"\x03\xe8")
    assert wait_for(lambda: l.store.stats["messages"] >= 7)
    row, = l.rows()
    got = [(m["direction"], m["kind"], m["size"]) for m in row["messages"]]
    assert ("in", "text", 7) in got and ("out", "text", 31) in got and ("out", "text", 7) in got and ("out", "binary", len(big)) in got
    assert ("in", "binary", len(big)) in got and got[-1][:2] == ("-", "end") and row["status"] == 101
    texts = [bytes(m["payload"]) for m in row["messages"] if m["kind"] == "text"]
    assert b"one two" in texts and not any(b"WSSECRET" in t for t in texts) and max(len(m["payload"]) for m in row["messages"]) == 64 * 1024


def test_invalid_frames_do_not_end_the_connection(lab):
    l = lab()
    o = ws_origin(l, echo)
    l.start()
    s, _ = ws_open(l, o)
    with s:
        s.sendall(b"\xff\xff not a frame")
        assert s.recv(100) == b"\xff\xff not a frame"
        s.sendall(b"still alive")
        assert s.recv(100) == b"still alive"
    assert wait_for(lambda: l.store.stats["messages"] >= 3)
    assert [m["kind"] for m in l.rows()[0]["messages"]].count("invalid") == 2


def test_websocket_recording_is_bounded(lab, monkeypatch):
    monkeypatch.setattr(server, "WS_MESSAGES", 10)
    l = lab()
    o = ws_origin(l, echo)
    l.start()
    s, _ = ws_open(l, o)
    data = b"".join(frame(1, b"%03d" % i, mask=b"abcd") for i in range(50))
    with s:
        s.sendall(data)
        got = b""
        while len(got) < len(data):
            got += s.recv(65536)
    assert got == data and wait_for(lambda: l.store.stats["messages"] >= 11)
    row, = l.rows()
    assert len(row["messages"]) == 11 and re.search(rb"(\d+) more messages were not recorded", bytes(row["messages"][-1]["payload"]))


def test_switching_without_a_valid_handshake_is_refused(lab):
    l = lab()
    o = ws_origin(l, echo, accept_key=lambda key: "wrong")
    l.start()
    s, data = ws_open(l, o)
    s.close()
    assert data.startswith(b"HTTP/1.1 502") and "handshake" in l.rows()[0]["error"]


def test_no_credential_of_a_browsing_session_reaches_disk_or_log(lab):
    l = lab()
    basic = base64.b64encode(b"joe:CANARYpass01").decode()

    def reply(r):
        if r.target == "/login":
            return ok(gzip.compress(b'{"jwt":"CANARYjwt0001","profile":{"name":"Joe"}}'), "application/json", "Content-Encoding: gzip",
                      "Set-Cookie: session=CANARYcookie1; HttpOnly")
        return ok(b"<p>your session is CANARYcookie1</p>", "text/html")
    o = l.origin(reply)
    l.start()
    l.get(o, "/login", "Content-Type: application/json", "Accept-Encoding: gzip", method="POST", body=b'{"user":"joe","password":"CANARYform01"}')
    l.get(o, "/me?access_token=CANARYquery01", "Cookie: session=CANARYcookie1", "Authorization: Bearer CANARYjwt0001")
    l.get(o, "/basic", f"Authorization: Basic {basic}")
    rows = l.rows(3)
    l.close()
    text = b"".join(p.read_bytes() for p in l.dir.rglob("*")) + "\n".join(l.logs).encode()
    assert b"canary" not in text.lower() and basic.encode() not in text and l.proxy.password.encode() not in text
    assert b'"name":"Joe"' in rows[0]["resp_data"] and o.requests[1].headers["cookie"] == "session=CANARYcookie1"     # the target got the real one
