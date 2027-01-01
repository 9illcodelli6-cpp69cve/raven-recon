import contextlib
import json
import socket
import ssl
import threading
import time

import pytest

from raven.active.http import Client, StopScan
from raven.active.session import Session, coerce_params
from raven.active.tools import ports
from raven.scope import Scope

from .test_raw import server
from .test_tool_tls import make_cert


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr(ports, "BANNER_WAIT", 0.15)
    monkeypatch.setattr(ports, "PROBE_WAIT", 1.0)


def session(*, scope_ports=(80,), allow=("safe", "intrusive"), private=True, budget=500, include=("127.0.0.1", "localhost")):
    scope = Scope(include=list(include), exclude=["no.example.test"], ports=list(scope_ports))

    def send(d):
        raise AssertionError("the tool must not use the HTTP client")
    return Session(Client(send, allows_url=scope.allows_url, max_requests=budget, rate=1e6, headers={"Cookie": "sid=secret"}),
                   scope, allow_risk=tuple(allow), allow_private=private)


def go(*numbers, s=None, hosts=("127.0.0.1",), **kw):
    s = s or session()
    result = ports.run(s, coerce_params(ports, {"hosts": list(hosts), "ports": ",".join(map(str, numbers)), **kw}))
    json.dumps(result.to_dict())
    return result


def silent(seen):
    """Like Redis or a printer: says nothing, remembers what it was sent."""
    def handler(conn):
        conn.settimeout(3)
        seen.append(conn.recv(4096))
    return handler


def says(data):
    return lambda conn: (conn.sendall(data), conn.recv(100))


def web(headers="", status="200 OK", seen=None):
    def handler(conn):
        conn.settimeout(3)
        data = conn.recv(4096)
        if seen is not None:
            seen.append(data)
        if data[:4] == b"HEAD":
            conn.sendall(f"HTTP/1.1 {status}\r\n{headers}Content-Length: 0\r\n\r\n".encode())
    return handler


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


def test_needs_intrusive_and_sends_nothing_without_it():
    with server(silent([])) as (port, conns):
        result = go(port, s=session(allow=("safe",)))
    assert result.data["ran"] is False and "program's rules" in result.lines[0] and not conns


def test_banner_web_and_closed_ports():
    seen = []
    with server(says(b"SSH-2.0-OpenSSH_9.6\r\n")) as (ssh, _), server(web("Server: thing/1\r\n", seen=seen)) as (http, _):
        gone = free_port()
        s = session()
        result = go(ssh, http, gone, s=s)
    (row,) = result.data["hosts"]
    by = {r["port"]: r for r in row["open"]}
    assert by[ssh]["service"] == "ssh" and by[ssh]["basis"] == "banner" and "OpenSSH_9.6" in by[ssh]["banner"]
    assert by[http]["service"] == "http" and by[http]["status"] == 200 and by[http]["server"] == "thing/1"
    assert result.urls == [f"http://127.0.0.1:{http}/"] and result.hosts == ["127.0.0.1"] and result.findings == []
    assert row["closed"] == 1 and row["checked"] == 3 and s.client.sent == 5          # two controls, three ports, one connection each
    assert seen[0].startswith(b"HEAD / HTTP/1.1\r\n") and f"Host: 127.0.0.1:{http}".encode() in seen[0] and b"secret" not in seen[0]
    assert any("outside your scope" in ln and str(http) in ln for ln in result.lines)


def test_tls_web_service_behind_a_plain_http_400(tmp_path):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(make_cert(tmp_path))

    def handler(conn):                          # like nginx: plain HTTP on the TLS port gets a 400
        if conn.recv(1, socket.MSG_PEEK) == b"\x16":
            with ctx.wrap_socket(conn, server_side=True) as tls:
                web()(tls)
        else:
            web(status="400 Bad Request")(conn)
    with server(handler) as (port, conns):
        result = go(port)
    (r,) = result.data["hosts"][0]["open"]
    assert r["service"] == "https" and r["tls"] and result.urls == [f"https://127.0.0.1:{port}/"] and len(conns) == 2


def test_known_non_http_service_gets_no_bytes_and_only_an_info_finding(monkeypatch):
    seen = []
    with server(silent(seen)) as (port, conns):
        monkeypatch.setitem(ports.SERVICES, port, ("redis", "qs"))
        result = go(port)
        time.sleep(0.05)
    assert seen == [b""] and len(conns) == 1
    (f,) = result.findings
    assert (f.check_id, f.severity, f.confidence) == ("ports.sensitive_service", "info", "tentative")
    assert "guess from the port number" in f.evidence and "not tested" in f.description and f.url == f"tcp://127.0.0.1:{port}"


@pytest.mark.parametrize("handler, service", [
    (says(b"J\x00\x00\x00\x0a8.0.36\x00abcdefgh\x00"), "mysql"),
    (says(b'INFO {"server_id":"N1","version":"2.10"}\r\n'), "nats"),
    (web("Server: Docker/26.1 (linux)\r\n", "404 Not Found"), "docker-api")])
def test_service_that_names_itself_is_firm(handler, service):
    with server(handler) as (port, _):
        (f,) = go(port).findings
    assert (f.severity, f.confidence, f.detail["service"]) == ("low", "firm", service)


@pytest.mark.parametrize("handler", [
    says(b'INFO {"server_id":"N1","auth_required":true}\r\n'),
    says(b"-DENIED Redis is running in protected mode\r\n"),
    says(b"E\x00\x00\x00\xffj\x04Host '10.0.0.1' is not allowed to connect to this MySQL server"),
    web("Server: nginx\r\n"),
    lambda conn: None])
def test_protected_or_ordinary_services_are_not_reported(handler, monkeypatch):
    with server(handler) as (port, _):
        monkeypatch.setitem(ports.SERVICES, port, ("elasticsearch", "s"))
        assert go(port).findings == []


def test_cdn_and_accept_everything_hosts_are_marked_meaningless(monkeypatch):
    with server(web("Server: cloudflare\r\nCF-RAY: 8a1b2c3d4e5f6789-FRA\r\n")) as (http, _), server(silent([])) as (port, _), \
            server(silent([])) as (other, _):
        monkeypatch.setitem(ports.SERVICES, port, ("redis", "qs"))
        edge = go(http, port)
        assert "Cloudflare" in edge.data["hosts"][0]["meaningless"] and not edge.findings and not edge.urls
        monkeypatch.setattr(ports, "control_ports", lambda used: [port, other])
        anything = go(port)
        assert "any port" in anything.data["hosts"][0]["meaningless"] and not anything.findings


def test_scope_and_private_addresses():
    with server(silent([])) as (port, conns):
        result = go(port, hosts=["evil.test", "no.example.test", "bad host/"])
        assert len(result.data["skipped"]) == 3 and not result.data["hosts"]
        refused = go(port, s=session(private=False))
        assert "non-public" in refused.data["skipped"][0]["reason"] and not conns


def test_name_is_resolved_once_and_pinned(monkeypatch):
    calls, real = [], socket.getaddrinfo

    def lookup(host, *a, **k):
        if host == "app.example.test":
            calls.append(host)
            return real("127.0.0.1", *a, **k)
        return real(host, *a, **k)
    monkeypatch.setattr(socket, "getaddrinfo", lookup)
    with server(web()) as (a, _), server(web()) as (b, _):
        result = go(a, b, s=session(include=("app.example.test",)), hosts=["https://app.example.test/x"])
    assert len(result.urls) == 2 and calls == ["app.example.test"]


def test_budget_and_stop_keep_partial_results():
    with server(says(b"SSH-2.0-x\r\n")) as (port, _):
        s = session(budget=4)
        with pytest.raises(StopScan):
            go(port, *(free_port() for _ in range(5)), s=s, concurrency=1)
        part = s.partial()
        assert part.data["hosts"][0]["open"][0]["service"] == "ssh" and part.data["hosts"][0]["complete"] is False
        assert part.findings == [] and s.client.sent == 4
        s = session()
        threading.Timer(0.1, s.client.stop.set).start()
        started = time.monotonic()
        with contextlib.suppress(StopScan), server(silent([])) as (quiet, _):
            ports.BANNER_WAIT = 2.0
            go(quiet, s=s)
            raise AssertionError("not stopped")
        assert time.monotonic() - started < 1.5


def test_port_lists():
    assert ports.parse_ports("1-3, 8080,2") == [1, 2, 3, 8080] and 100 <= len(ports.parse_ports("")) <= 160
    for bad in ("0", "70000", "5-1", "x", "1-6000"):
        with pytest.raises(ValueError):
            ports.parse_ports(bad)
    assert all("q" in ports.SERVICES[p][1] for p in (9100, 515, 6379, 3389, 8005))
    with pytest.raises(ValueError):
        go(80, concurrency=21)
