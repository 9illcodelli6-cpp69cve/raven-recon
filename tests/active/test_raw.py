import contextlib
import datetime
import ipaddress
import re
import socket
import ssl
import threading
import time

import pytest

from raven.active import raw as raw_mod
from raven.active.http import Client, Req, StopScan
from raven.active.raw import MAX_BODY, RawSender, make_raw_sender
from raven.scope import Scope
from raven.sec_ai.cli import make_sender

from .lab import hangup

OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"


@contextlib.contextmanager
def server(handler, wrap=None):
    """Loopback TCP server: ``handler(conn)`` per connection."""
    ls = socket.create_server(("127.0.0.1", 0), backlog=64)
    conns = []

    def one(conn):
        with contextlib.suppress(OSError):
            if wrap:
                conn = wrap(conn)
            with conn:
                handler(conn)

    def loop():
        with contextlib.suppress(OSError):
            while True:
                conn, _ = ls.accept()
                conns.append(conn)
                threading.Thread(target=one, args=(conn,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    try:
        yield ls.getsockname()[1], conns
    finally:
        hangup(ls)


def sender(port, *, private=True, timeout=5, **kw):
    scope = Scope(include=["127.0.0.1", "localhost"], exclude=[], ports=[port])
    client = Client(lambda d: {"ok": True, "status": 200}, allows_url=scope.allows_url, **{"rate": 1e6, **kw})
    return make_raw_sender(scope, private, timeout, client)


def head(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        part = conn.recv(4096)
        if not part:
            break
        data += part
    return data


def reply(data):
    def handler(conn):
        head(conn)
        conn.sendall(data)
    return handler


def get(s, port, **kw):
    url = f"http://127.0.0.1:{port}/"
    return s.exchange(url, s.build(Req(url)), **kw)


def test_refuses_out_of_scope_private_and_bad_urls_without_connecting():
    with server(reply(OK)) as (port, conns):
        s = sender(port)
        data = s.build(Req(f"http://127.0.0.1:{port}/"))
        assert s.exchange(f"http://127.0.0.2:{port}/", data).blocked
        assert s.exchange("http://127.0.0.1:1/", data).blocked
        assert s.exchange(f"http://u:p@127.0.0.1:{port}/", data).blocked
        strict = sender(port, private=False)
        assert "non-public" in get(strict, port).error and get(strict, port).blocked
        assert strict.race([Req(f"http://127.0.0.1:{port}/")])[0].blocked
        assert strict.ws_handshake(f"ws://127.0.0.1:{port}/").blocked
        assert not conns and s.client.sent == strict.client.sent == 0


def test_client_scope_test_is_honoured_too():
    with server(reply(OK)) as (port, conns):
        s = sender(port)
        s.client._allows = lambda url: False
        assert get(s, port).blocked and not conns


def test_one_private_address_among_public_ones_is_refused(monkeypatch):
    s = sender(80, private=False)
    monkeypatch.setattr(raw_mod.socket, "getaddrinfo", lambda *a, **k: [
        (2, 1, 6, "", ("8.8.8.8", 80)), (2, 1, 6, "", ("10.0.0.1", 80))])
    assert get(s, 80).blocked


def test_connection_is_pinned_to_the_checked_address(monkeypatch):
    with server(reply(OK)) as (port, _):
        s, calls = sender(port), []
        real = socket.getaddrinfo

        def once(host, *a, **k):
            if host == "localhost":
                calls.append(host)
                assert len(calls) == 1, "name resolved a second time"
                host = "127.0.0.1"
            return real(host, *a, **k)
        monkeypatch.setattr(raw_mod.socket, "getaddrinfo", once)
        url = f"http://localhost:{port}/"
        assert s.exchange(url, s.build(Req(url))).status == 200


@pytest.mark.parametrize("data", [
    b"GET / HTTP/1.1\r\nHost: other.test\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: {a}\r\nhost : other.test\r\n\r\n",
    b"GET http://other.test/ HTTP/1.1\r\nHost: {a}\r\n\r\n",
    b"GET / HTTP/1.1\r\n\r\n",
    b"CONNECT other.test:443 HTTP/1.1\r\nHost: {a}\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: {a}\r\n\r\n" + b"a" * 70_000,
    b"GET / HTTP/1.1\r\nHost: {a}\r\n\r\nGET /x HTTP/1.1\r\nHost: other.test\r\n\r\n",         # a second request
    b"POST / HTTP/1.1\r\nHost: {a}\r\nContent-Length: 1\r\n\r\naDELETE /x HTTP/1.1\r\nHost: {a}\r\n\r\n",
    b"GET / HTTP/1.1\nHost: {a}\n\nGET /x HTTP/1.1\nX: 1\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: {a}\r\nX: 1\rHost: other.test\r\n\r\n",                             # bare CR
    b"GET / HTTP/1.1\r\nHost: {a}\0\r\n\r\n"])
def test_hand_built_bytes_cannot_address_another_host(data):
    with server(reply(OK)) as (port, conns):
        s = sender(port)
        r = s.exchange(f"http://127.0.0.1:{port}/", data.replace(b"{a}", b"127.0.0.1:%d" % port))
        assert r.blocked and not conns


def test_budget_stop_and_backoff_go_through_the_client():
    with server(reply(b"HTTP/1.1 429 Slow\r\nRetry-After: 9\r\nContent-Length: 0\r\n\r\n")) as (port, conns):
        s = sender(port, max_requests=1)
        assert get(s, port).status == 429
        assert s.client._next["127.0.0.1"] > time.monotonic() + 7
        with pytest.raises(StopScan):
            get(s, port)
        with pytest.raises(StopScan):
            s.race([Req(f"http://127.0.0.1:{port}/")] * 3)
        stopped = sender(port)
        stopped.client.stop.set()
        with pytest.raises(StopScan):
            get(stopped, port)
        assert len(conns) == 1


def test_build_drops_injection_and_framing_headers():
    s = sender(80, headers={"Cookie": "a=1", "X-Prog": "me"})
    text = s.build(Req("http://localhost/a?b=1", "POST", [("X-A", "1\r\nEvil: 1"), ("Bad Name", "x"), ("Host", "evil"),
                       ("Content-Length", "99"), ("Transfer-Encoding", "chunked"), ("x-prog", "other"), ("X-Ok", "é")], "q=é"))
    top, _, body = text.partition(b"\r\n\r\n")
    assert b"vil" not in top and b"Bad" not in top and b"ransfer" not in top and b"X-Prog" not in top
    assert top.startswith(b"POST /a?b=1 HTTP/1.1\r\nHost: localhost\r\n") and b"Cookie: a=1" in top
    assert b"x-prog: other" in top and b"Content-Length: 4" in top and body == "q=é".encode()
    assert b"Cookie" not in s.build(Req("http://localhost/"), identity=False)
    with pytest.raises(ValueError):
        s.build(Req("http://localhost/", "GET /x HTTP/1.1\r\nA:"))


def test_response_forms():
    cases = {
        b"HTTP/1.1 100 Continue\r\n\r\n" + OK + b"HTTP/1.1 400": (200, "ok", b"HTTP/1.1 400"),
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3;x=y\r\nabc\r\n2\r\nde\r\n0\r\nT: 1\r\n\r\n": (200, "abcde", b""),
        b"HTTP/1.0 302\r\nLocation: http://127.0.0.2/\r\n\r\nuntil close": (302, "until close", b""),
    }
    for data, (status, body, leftover) in cases.items():
        with server(reply(data)) as (port, conns):
            r = get(sender(port), port)
            assert (r.status, r.body, r.leftover) == (status, body, leftover), data
            assert not r.closed and not r.timed_out and r.to_resp().ok and len(conns) == 1


@pytest.mark.parametrize("data", [b"", b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc", b"garbage\r\n\r\n",
                                  b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\n"])
def test_broken_responses_are_not_ok(data):
    with server(reply(data)) as (port, _):
        r = get(sender(port), port)
        assert not r.timed_out and (r.closed or r.error) and not (data == b"" and r.status)
        assert r.to_resp().ok is False or "malformed" in r.error


def test_size_cap_and_wall_clock_deadline():
    with server(reply(b"HTTP/1.1 200 OK\r\n\r\n" + b"a" * (MAX_BODY + 5000))) as (port, _):
        r = get(sender(port), port)
        assert r.truncated and len(r.body) == MAX_BODY

    def drip(conn):
        head(conn)
        for _ in range(100):
            conn.sendall(b"H")
            time.sleep(0.03)
    with server(drip) as (port, _):
        r = get(sender(port), port, read_timeout=0.2)
        assert r.timed_out and r.elapsed_ms < 1000 and not r.silent
    with server(lambda c: (head(c), time.sleep(1))) as (port, _):
        r = get(sender(port), port, read_timeout=0.2)
        assert r.silent and not r.closed


def test_stop_interrupts_a_waiting_read():
    with server(lambda c: (head(c), time.sleep(3))) as (port, _):
        s = sender(port)
        threading.Timer(0.1, s.client.stop.set).start()
        began = time.monotonic()
        with pytest.raises(StopScan):
            get(s, port)
        assert time.monotonic() - began < 1.5


def _certificate(tmp_path, name):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    who = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(who).issuer_name(who).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(name)]), False)
            .add_extension(x509.BasicConstraints(True, None), True).sign(key, hashes.SHA256()))
    path = tmp_path / "c.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return str(path)


def test_tls_validates_certificate_and_name_and_offers_http11_only(tmp_path):
    pem, seen = _certificate(tmp_path, "localhost"), []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(pem)
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    ctx.sni_callback = lambda sock, name, c: seen.append(name)

    def handler(conn):
        seen.append(conn.selected_alpn_protocol())
        reply(OK)(conn)
    with server(handler, wrap=lambda c: ctx.wrap_socket(c, server_side=True)) as (port, _):
        s, url = sender(port), f"https://localhost:{port}/"
        bad = s.exchange(url, s.build(Req(url)))
        assert bad.status == 0 and "CERTIFICATE" in bad.error.upper()
        s._tls.load_verify_locations(pem)
        seen.clear()
        assert s.exchange(url, s.build(Req(url))).body == "ok"
        assert seen == ["localhost", "http/1.1"]
        assert [r.status for r in s.race([Req(url)] * 3, warmup=False)] == [200] * 3
        other = f"https://127.0.0.1:{port}/"
        assert s.exchange(other, s.build(Req(other))).status == 0        # wrong name


def test_race_holds_every_request_back_until_all_are_connected():
    lock, state = threading.Lock(), {"prefix": 0, "done": []}

    def handler(conn):
        conn.settimeout(3)
        data = b""
        while len(data) < want - 1:
            data += conn.recv(4096)
        with lock:
            state["prefix"] += 1
        data += conn.recv(10)
        with lock:
            state["done"].append((state["prefix"], time.monotonic()))
        conn.sendall(OK)
    with server(handler) as (port, conns):
        s = sender(port)
        req = Req(f"http://127.0.0.1:{port}/x", "POST", (), "code=1")
        want = len(s.build(req))
        seen = []
        s.client.observers.append(lambda q, r: seen.append(r.status))
        out = s.race([req] * 12)
        assert [r.status for r in out] == [200] * 12 == seen[1:] and all(r.ok for r in out)
        assert len(conns) == 12 and s.client.sent == 13                  # + the warm-up, which uses the normal sender
        assert all(n == 12 for n, _ in state["done"])
        assert max(t for _, t in state["done"]) - min(t for _, t in state["done"]) < 0.5
        with pytest.raises(ValueError):
            s.race([req] * 31)


def test_race_stop_before_release_sends_no_complete_request():
    got = []

    def handler(conn):
        conn.settimeout(3)
        data = b""
        while part := conn.recv(4096):
            data += part
        got.append(data)
    with server(handler) as (port, _):
        s = sender(port)
        real = s._connect

        def connect(t, timeout):
            s.client.stop.set()
            return real(t, timeout)
        s._connect = connect
        with pytest.raises(StopScan):
            s.race([Req(f"http://127.0.0.1:{port}/")] * 2, warmup=False)
        time.sleep(0.1)
        assert got and all(not d.endswith(b"\r\n\r\n") for d in got)


def test_race_reports_connections_that_fail():
    with server(reply(OK)) as (port, _):
        s, n = sender(port), []
        real = s._connect

        def connect(t, timeout):
            n.append(1)
            if len(n) == 1:
                raise ConnectionRefusedError("no")
            return real(t, timeout)
        s._connect = connect
        out = s.race([Req(f"http://127.0.0.1:{port}/")] * 3, warmup=False)
        assert sorted(r.status for r in out) == [0, 200, 200] and s.client.errors == 1


def test_sender_type_and_ws_scheme():
    with server(reply(b"HTTP/1.1 101 Switching\r\nSec-WebSocket-Accept: wrong\r\n\r\n\x81\x01a")) as (port, _):
        s = sender(port, headers={"Cookie": "a=1"})
        r = s.ws_handshake(f"ws://127.0.0.1:{port}/ws", {"Origin": "https://x.example"})
        assert isinstance(s, RawSender) and r.status == 101 and not r.upgraded and r.leftover == b"\x81\x01a"
        assert s.ws_handshake("ftp://127.0.0.1/").blocked


def test_ipv4_mapped_private_address_is_refused(monkeypatch):
    assert not ipaddress.ip_address("10.0.0.1").is_global
    s = sender(80, private=False)
    monkeypatch.setattr(raw_mod.socket, "getaddrinfo", lambda *a, **k: [(10, 1, 6, "", ("::ffff:10.0.0.1", 80, 0, 0))])
    assert get(s, 80).blocked


def test_line_breaks_and_foreign_headers_never_reach_the_wire():
    seen = []

    def handler(conn):
        seen.append(head(conn))
        conn.sendall(OK)
    with server(handler) as (port, conns):
        s = sender(port, headers={"Cookie": "a=1"})
        base = f"http://127.0.0.1:{port}"
        for url in (base + "/a\r\nHost: other.test", base + "/a b", base + "\\@other.test/", "http://127.0.0.1:%d@other.test/" % port):
            assert s.race([Req(url)], warmup=False)[0].blocked and s.ws_handshake(url).blocked
        assert not conns and s.client.sent == 0
        bad = [("X-A", "1\r\nHost: other.test"), ("Host", "other.test"), ("X\r\nHost", "other.test"), ("Upgrade", "h2c")]
        s.race([Req(base + "/%0d%0aHost:%20other.test", headers=bad)], warmup=False)
        s.ws_handshake(base + "/ws", bad)
        for data in seen:
            hosts = [ln for ln in data.split(b"\r\n") if ln.lower().startswith(b"host")]
            assert hosts == [b"Host: 127.0.0.1:%d" % port]
        assert b"h2c" not in seen[1] and b"Cookie" not in seen[1]


def test_race_and_handshake_respect_budget_stop_and_port():
    with server(reply(OK)) as (port, conns):
        s = sender(port, max_requests=2)
        url = f"http://127.0.0.1:{port}/"
        assert s.race([Req(url), Req("http://127.0.0.1:1/")])[1].blocked and not conns        # one bad target refuses the group
        assert s.ws_handshake("ws://127.0.0.1:1/").blocked and s.client.sent == 0
        s.ws_handshake(url), s.ws_handshake(url)
        with pytest.raises(StopScan):
            s.ws_handshake(url)
        stopped = sender(port)
        stopped.client.stop.set()
        for call in (lambda: stopped.ws_handshake(url), lambda: stopped.race([Req(url)], warmup=False)):
            with pytest.raises(StopScan):
                call()
        assert len(conns) == 2


def test_race_caps_every_answer():
    with server(reply(b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2/\r\n\r\n" + b"a" * (MAX_BODY + 5000))) as (port, conns):
        out = sender(port).race([Req(f"http://127.0.0.1:{port}/")] * 2, warmup=False)
        assert all(r.truncated and len(r.body) == MAX_BODY and r.status == 302 for r in out) and len(conns) == 2


def test_ipv6_target():
    try:
        ls = socket.create_server(("::1", 0), family=socket.AF_INET6)
    except OSError:
        pytest.skip("no IPv6 loopback")
    port, seen = ls.getsockname()[1], []

    def serve():
        conn, _ = ls.accept()
        seen.append(head(conn))
        conn.sendall(OK)
        conn.close()
    threading.Thread(target=serve, daemon=True).start()
    scope = Scope(include=["::1"], exclude=[], ports=[port])
    client = Client(lambda d: {}, allows_url=scope.allows_url, rate=1e6)
    url = f"http://[::1]:{port}/"
    strict, s = make_raw_sender(scope, False, 5, client), make_raw_sender(scope, True, 5, client)
    assert strict.exchange(url, s.build(Req(url))).blocked and not seen
    assert s.exchange(url, s.build(Req(url))).status == 200 and b"Host: [::1]:%d" % port in seen[0]
    ls.close()


@pytest.mark.parametrize("address", ["224.0.0.251", "240.0.0.1", "64:ff9b::a00:1", "::"])
def test_special_addresses_are_refused_like_in_the_other_sender(monkeypatch, address):
    s = sender(80, private=False)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [(family, socket.SOCK_STREAM, 6, "", (address, 80))])
    assert "non-public" in get(s, 80).error


def test_a_dead_ipv6_address_does_not_hide_the_server(monkeypatch):
    with server(reply(OK)) as (port, _):
        both = [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        monkeypatch.setattr(raw_mod.socket, "getaddrinfo",
                            lambda host, *a, **k: both if host == "localhost" else [both["." in host]])
        s = sender(port)
        url = f"http://localhost:{port}/"
        assert s.exchange(url, s.build(Req(url))).status == 200
        assert make_sender(s._scope, True)({"url": url})["status"] == 200


def test_send_host_keeps_the_name_and_the_limits():
    got = []

    def handler(conn):
        got.append(head(conn))
        conn.sendall(OK)
    with server(handler) as (port, _):
        s, req = sender(port), Req(f"http://127.0.0.1:{port}/a?b=1", "POST", {"Host": "evil.test"}, "x=1")
        assert s.send_host(req, ":41000").status == 200 and s.send_host(req, ":41000@rvn0123456789.example").ok
        assert [re.findall(rb"(?i)\r\nhost: ([^\r]*)", g) for g in got] == [[b"127.0.0.1:41000"], [b"127.0.0.1:41000@rvn0123456789.example"]]
        assert got[0].startswith(b"POST /a?b=1 HTTP/1.1") and s.client.sent == 2
        for bad in ("", "x", ".evil.test", ":80@evil.test", ":80\r\nX: 1", "@rvn0123456789.example", ":80 ", ":1@rvn0123456789.example.evil.test"):
            with pytest.raises(ValueError):
                s.send_host(req, bad)
        assert s.send_host(Req("http://127.0.0.2/"), ":1").blocked and s.client.sent == len(got) == 2
        s.client.max_requests = 2
        with pytest.raises(StopScan):
            s.send_host(req, ":1")
