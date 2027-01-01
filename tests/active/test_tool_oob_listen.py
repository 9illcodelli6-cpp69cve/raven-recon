import json
import re
import socket
import struct
import threading
import time
import urllib.request
from types import SimpleNamespace

import pytest

from raven.active.session import coerce_params
from raven.active.tools import oob_listen as tool
from raven.active.tools.oob_listen import Listener, dns_answer, dns_question, payload_for

TOKEN = "00112233445566aa"


def wait_for(condition, seconds=3):
    end = time.monotonic() + seconds
    while not condition() and time.monotonic() < end:
        time.sleep(0.005)
    return condition()


def exchange(port, data, half_close=True):
    with socket.create_connection(("127.0.0.1", port), 5) as s:
        s.sendall(data)
        if half_close:
            s.shutdown(socket.SHUT_WR)
        out = b""
        while chunk := s.recv(4096):
            out += chunk
        return out


def query(name, qtype=1, flags=0x0100):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return b"\xab\xcd" + struct.pack("!HHHHH", flags, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!HH", qtype, 1)


def test_http_records_only_known_tokens_with_one_fixed_answer():
    with Listener([TOKEN]) as ls:
        known = exchange(ls.http_port, f"GET /{TOKEN.upper()} HTTP/1.1\r\nHost: a\r\nCookie: s=topsecret\r\n\r\n".encode())
        other = exchange(ls.http_port, b"GET /../../etc/hostname HTTP/1.1\r\nHost: a\r\n\r\n")
        host = exchange(ls.http_port, f"GET / HTTP/1.1\r\nHost: {TOKEN}.oob.test\r\n\r\n".encode(), half_close=False)
        assert known == other == host and known.startswith(b"HTTP/1.1 200") and known.endswith(b"\r\n\r\n")
        assert len(ls.hits) == 2 and ls.ignored == 1
        hit = ls.hits[0]
        assert (hit.token, hit.protocol, hit.remote) == (TOKEN, "http", "127.0.0.1")
        assert "topsecret" not in hit.raw and "GET /" in hit.raw
    with pytest.raises(OSError):
        socket.create_connection(("127.0.0.1", ls.http_port), 1)


def test_body_is_cut():
    with Listener([TOKEN]) as ls:
        head = f"POST /{TOKEN} HTTP/1.1\r\nContent-Length: 50000\r\n\r\n".encode()
        try:
            exchange(ls.http_port, head + b"z" * 50_000)
        except ConnectionError:                      # we stop reading early on purpose
            pass
        assert wait_for(lambda: ls.hits) and len(ls.hits[0].raw) <= 2048


def test_slow_and_huge_senders(monkeypatch):
    monkeypatch.setattr(tool, "REQUEST_TIME", 0.1)
    with Listener([TOKEN]) as ls:
        assert b"200" in exchange(ls.http_port, f"GET /{TOKEN}".encode(), half_close=False)
        assert len(ls.hits) == 1                     # an unfinished request still counts
        try:
            exchange(ls.http_port, b"A" * 200_000)
        except OSError:                              # the listener may hang up first
            pass
        assert wait_for(lambda: ls.ignored == 1)


def test_connection_limit(monkeypatch):
    monkeypatch.setattr(tool, "MAX_CONNECTIONS", 1)
    with Listener([TOKEN]) as ls:
        with socket.create_connection(("127.0.0.1", ls.http_port)) as first:
            first.sendall(b"G")
            assert wait_for(lambda: ls._open == 1)
            assert exchange(ls.http_port, b"", half_close=False) == b""


def test_tls_client_hello_is_recorded_from_its_server_name():
    import ssl
    ctx = ssl.create_default_context()
    with Listener([TOKEN]) as ls:
        with socket.create_connection(("127.0.0.1", ls.http_port), 5) as s, pytest.raises((ssl.SSLError, OSError)):
            ctx.wrap_socket(s, server_hostname=f"{TOKEN}.oob.test")
        assert wait_for(lambda: ls.hits) and ls.hits[0].protocol == "tls"


def test_dns_answers_only_its_own_zone():
    with Listener([TOKEN], dns_port=0, domain="Oob.test", answer_ip="203.0.113.9") as ls, \
            socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.connect(("127.0.0.1", ls.dns_port))

        def ask(packet):
            s.send(packet)
            return s.recv(512)
        q = query(f"{TOKEN.upper()}.oOb.test")
        a = ask(q)
        assert a[:2] == q[:2] and a[12:len(q)] == q[12:] and a.endswith(socket.inet_aton("203.0.113.9"))
        assert struct.unpack("!HHHHH", a[2:12]) == (0x8500, 1, 1, 0, 0)
        assert struct.unpack("!H", ask(query("oob.test", qtype=2))[6:8]) == (0,)     # resolvers ask NS first
        s.settimeout(0.15)
        for silent in (query("evil.test"), query("notoob.test"), b"", b"junk" * 9, query("a.oob.test", flags=0x8000)):
            s.send(silent)
        with pytest.raises(TimeoutError):
            s.recv(512)
        assert [(h.token, h.protocol) for h in ls.hits] == [(TOKEN, "dns")] and "type 1" in ls.hits[0].raw


def test_dns_wire_edge_cases():
    q = query("a.b", qtype=28)
    assert dns_question(q)[:2] == ("a.b", 28)
    assert dns_answer(q, dns_question(q), "2001:db8::1").endswith(b"\x00\x01")
    assert len(dns_answer(q, dns_question(q), "203.0.113.9")) == len(q)
    for cut in range(len(q)):
        assert dns_question(q[:cut]) is None
    assert dns_question(q[:12] + b"\xc0\x0c" + q[14:]) is None                  # compression pointer
    assert dns_question(q[:12] + (b"\x3f" + b"a" * 63) * 5 + b"\0\0\x01\0\x01") is None     # too long


def test_payload_forms():
    ls = Listener([TOKEN], bind="0.0.0.0", http_port=80)
    assert payload_for(TOKEN, ls)["url"] == f"http://<address of this machine>/{TOKEN}"
    ls = Listener([TOKEN], http_port=81, domain="oob.test")
    assert payload_for(TOKEN, ls) == {"token": TOKEN, "host": f"{TOKEN}.oob.test", "url": f"http://{TOKEN}.oob.test:81/"}


def _run(capsys, call=True, **raw):
    """Run the tool on a thread; request the first printed payload like a target would."""
    out = []
    t = threading.Thread(target=lambda: out.append(tool.run(None, coerce_params(tool, raw))))
    t.start()
    seen = ""

    def ready():
        nonlocal seen
        seen += capsys.readouterr().err
        return "listening for" in seen
    assert wait_for(ready)
    url = re.search(r"payload (\S+)", seen).group(1)
    if call:
        urllib.request.build_opener(urllib.request.ProxyHandler({})).open(url, timeout=5).read()
    t.join(5)
    return out[0], seen + capsys.readouterr().err, url


def test_run_end_to_end(capsys):
    result, err, url = _run(capsys, http_port=0, seconds=1, new_tokens=2)
    assert "WARNING" not in err and "hit " in err
    assert len(result.data["payloads"]) == 2 and result.data["payloads"][0]["url"] == url
    assert [i["token"] for i in result.data["interactions"]] == [result.data["payloads"][0]["token"]]
    assert "1 hits" in result.lines[-1] and not result.findings
    json.dumps(result.to_dict())


def test_warning_when_not_loopback(monkeypatch, capsys):
    # Bind to loopback all the same: the test must not open a public port.
    real = tool.Listener
    monkeypatch.setattr(tool, "Listener", lambda tokens, **kw: real(tokens, **{**kw, "bind": "127.0.0.1"}))
    result, err, _ = _run(capsys, call=False, bind="0.0.0.0", http_port=0, seconds=1)
    assert err.startswith("WARNING") and result.lines[0].startswith("WARNING")


@pytest.mark.parametrize("bad", [{"bind": "example.test"}, {"http_port": 70000}, {"seconds": 0}, {"seconds": 10**6},
                                 {"new_tokens": 0}, {"dns_port": 5353}, {"domain": "a b"}, {"answer_ip": "x"}])
def test_bad_parameters(bad):
    with pytest.raises(ValueError):
        tool.run(None, coerce_params(tool, bad))


def test_port_in_use_is_reported():
    with Listener([TOKEN]) as ls, pytest.raises(OSError):
        tool.run(None, coerce_params(tool, {"http_port": ls.http_port, "seconds": 1}))


def test_ctrl_c_keeps_the_result():
    class Stop(threading.Event):
        def wait(self, timeout=None):
            raise KeyboardInterrupt
    said = []
    session = SimpleNamespace(client=SimpleNamespace(stop=Stop()), log=said.append)
    result = tool.run(session, coerce_params(tool, {"http_port": 0}))
    assert result.data["payloads"][0]["url"] in said[0] and result.lines[-1].startswith("0 hits")


def test_defaults_are_local_only():
    params = coerce_params(tool, {})
    assert tool.NEEDS_TARGET is False and params["bind"] == "127.0.0.1" and params["dns_port"] == 0
