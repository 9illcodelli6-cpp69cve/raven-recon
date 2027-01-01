import contextlib
import datetime
import ipaddress
import json
import socket
import ssl
import threading

import pytest

from raven.active.http import Client, StopScan
from raven.active.session import Session, coerce_params
from raven.active.tools import tls
from raven.scope import Scope

from .lab import hangup
from .test_raw import server

DAY = datetime.timedelta(days=1)


def make_cert(tmp_path, *, names=("localhost",), days=(-1, 90), bits=2048):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(7).not_valid_before(now + days[0] * DAY).not_valid_after(now + days[1] * DAY)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]
                                                       + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .sign(key, hashes.SHA256()))
    path = tmp_path / "srv.pem"
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM) + key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return path


@contextlib.contextmanager
def tls_server(pem, *, low=ssl.TLSVersion.TLSv1_2, high=ssl.TLSVersion.TLSv1_3, ciphers=""):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if ciphers:
        ctx.set_ciphers(ciphers)
    ctx.load_cert_chain(pem)
    ctx.minimum_version, ctx.maximum_version = low, high
    ctx.set_alpn_protocols(["h2", "http/1.1"])
    ls = socket.create_server(("127.0.0.1", 0), backlog=64)
    hits = []

    def one(conn):
        conn.settimeout(3)
        with contextlib.suppress(OSError), ctx.wrap_socket(conn, server_side=True) as s:
            s.recv(1)

    def loop():
        with contextlib.suppress(OSError):
            while True:
                conn, _ = ls.accept()
                hits.append(1)
                threading.Thread(target=one, args=(conn,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    try:
        yield ls.getsockname()[1], hits
    finally:
        hangup(ls)


def session(port, *, private=True, include=("localhost", "127.0.0.1", "*.example.test"), budget=500, send=None):
    scope = Scope(include=list(include), exclude=[], ports=[port])
    client = Client(send or (lambda d: {"ok": True, "status": 200, "headers": {}}), allows_url=scope.allows_url,
                    max_requests=budget, rate=1e6)
    return Session(client, scope, allow_private=private)


def go(port, host="localhost", **kw):
    s = session(port, **kw)
    result = tls.run(s, coerce_params(tls, {"hosts": [f"{host}:{port}"]}))
    json.dumps(result.to_dict())
    return result, s


def checks(result):
    return {f.check_id: f for f in result.findings}


def test_healthy_server_has_only_the_self_signed_certificate(tmp_path):
    pem = make_cert(tmp_path, names=("localhost", "api.example.test", "*.dev.example.test", "other.invalid"))
    with tls_server(pem, ciphers="ECDHE+AESGCM") as (port, hits):
        result, s = go(port)
    (row,) = result.data["hosts"]
    assert row["versions"] == {"TLSv1.3": True, "TLSv1.2": True, "SSLv3": False, "TLSv1.0": False, "TLSv1.1": False}
    assert row["alpn"] == "h2" and row["forward_secrecy"] and not row["weak_ciphers"] and not row["cbc"] and not row["static_rsa"]
    assert row["trusted"] is False and "self" in row["trust_error"] and row["hsts"] is None
    (f,) = result.findings
    assert f.check_id == "tls.certificate" and f.severity == "low" and "self-signed" in f.evidence and "mismatch" not in f.evidence
    assert result.hosts == ["api.example.test", "localhost"]
    assert row["certificate"]["names"]["out_of_scope"] == ["other.invalid"]
    assert row["certificate"]["names"]["wildcards"] == ["*.dev.example.test"]
    assert len(hits) == s.client.sent == 9 and any("exclude TLS" in ln for ln in result.lines)


def test_trusted_certificate_gives_no_finding_and_hsts_is_read(tmp_path, monkeypatch):
    pem = make_cert(tmp_path)
    real = ssl.create_default_context
    monkeypatch.setattr(ssl, "create_default_context", lambda *a, **k: real(cafile=str(pem)))
    send = lambda d: {"ok": True, "status": 200, "headers": {"Strict-Transport-Security": "max-age=31536000"}}  # noqa: E731
    with tls_server(pem, ciphers="ECDHE+AESGCM") as (port, _):
        result, _ = go(port, send=send)
        plain, _ = go(port)
    assert result.findings == [] and result.data["hosts"][0]["trusted"] is True
    assert result.data["hosts"][0]["hsts"] == "max-age=31536000" and plain.data["hosts"][0]["hsts"] == ""
    assert "no HSTS" in plain.lines[0] and "no HSTS" not in result.lines[0]


def test_expired_short_key_and_wrong_name(tmp_path):
    pem = make_cert(tmp_path, names=("www.example.test",), days=(-400, -3), bits=1024)
    with tls_server(pem, ciphers="ECDHE+AESGCM:@SECLEVEL=0") as (port, _):
        f = checks(go(port)[0])["tls.certificate"]
        by_ip = checks(go(port, host="127.0.0.1")[0])["tls.certificate"]
    kinds = {p["kind"] for p in f.detail["problems"]}
    assert {"expired", "hostname-mismatch", "self-signed", "weak-rsa-key"} <= kinds and f.severity == "medium"
    assert "hostname-mismatch" not in {p["kind"] for p in by_ip.detail["problems"]}


@pytest.mark.parametrize("ciphers, family, severity", [
    ("NULL-SHA256:ECDHE+AESGCM:@SECLEVEL=0", "NULL", "medium"),
    ("AECDH-AES128-SHA:ECDHE+AESGCM:@SECLEVEL=0", "anonymous", "medium")])
def test_weak_suites_of_a_real_openssl_server(tmp_path, ciphers, family, severity):
    with tls_server(make_cert(tmp_path), ciphers=ciphers) as (port, hits):
        result, _ = go(port)
    f = checks(result)["tls.weak_cipher"]
    assert list(f.detail["suites"]) == [family] and f.severity == severity and f.confidence == "confirmed"
    assert "tls.legacy_protocol" not in checks(result) and len(hits) <= 19


def test_cbc_and_static_rsa_are_information_only(tmp_path):
    with tls_server(make_cert(tmp_path), high=ssl.TLSVersion.TLSv1_2, ciphers="AES128-SHA:@SECLEVEL=0") as (port, _):
        result, _ = go(port)
    row = result.data["hosts"][0]
    assert row["versions"]["TLSv1.3"] is False and row["forward_secrecy"] is False and row["static_rsa"]
    assert set(checks(result)) == {"tls.certificate"} and any("static RSA" in ln for ln in result.lines)


def server_hello(version, suite):
    body = version.to_bytes(2, "big") + bytes(32) + b"\0" + suite.to_bytes(2, "big") + b"\0"
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16" + version.to_bytes(2, "big") + len(hs).to_bytes(2, "big") + hs


ALERT = b"\x15\x03\x00\x00\x02\x02\x28"
WARNING = b"\x15\x03\x01\x00\x02\x01\x70"


def old_server(versions, accepts, blind=False, warn=b"", trailing=None):
    """Answers a ClientHello with a ServerHello of the same version, as an old stack would."""
    trailing = [] if trailing is None else trailing

    def handler(conn):
        head = conn.recv(5)
        data = b""
        while len(data) < int.from_bytes(head[3:5], "big"):
            data += conn.recv(65536)
        version = int.from_bytes(data[4:6], "big")
        size = int.from_bytes(data[39:41], "big")
        offered = [int.from_bytes(data[41 + i:43 + i], "big") for i in range(0, size, 2)]
        pick = next((s for s in accepts if s in offered), 0)
        version = version if version in versions else max((v for v in versions if v < version), default=0)
        if blind:
            conn.sendall(server_hello(version or 0x0300, offered[0]))
        else:
            conn.sendall(warn + server_hello(version, pick) if version and pick else ALERT)
        with contextlib.suppress(OSError):
            rest = conn.recv(10)
            trailing.append(rest)
    return handler


def test_legacy_only_server_sslv3_rc4_export():
    sent_after = []
    with server(old_server({0x0300, 0x0301}, [0x0005, 0x000A, 0x0003], warn=WARNING, trailing=sent_after)) as (port, conns):
        result, _ = go(port)
    row, found = result.data["hosts"][0], checks(result)
    assert row["versions"]["SSLv3"] and row["versions"]["TLSv1.0"] and not row["versions"]["TLSv1.1"]
    assert found["tls.legacy_protocol"].severity == "medium" and found["tls.legacy_protocol"].confidence == "confirmed"
    assert set(row["weak_ciphers"]) == {"RC4", "3DES", "EXPORT"} and found["tls.weak_cipher"].severity == "medium"
    assert row["certificate"] == {} and any("only speaks obsolete" in ln for ln in result.lines)
    # No handshake is continued: nothing, or the alert with which some OpenSSL builds refuse the old version.
    assert len(conns) <= 19 and len(sent_after) > 5 and all(d[:1] in (b"", b"\x15") for d in sent_after)


def test_server_that_agrees_to_everything_is_not_believed():
    with server(old_server({0x0300, 0x0301, 0x0302, 0x0303}, [], blind=True)) as (port, _):
        result, _ = go(port)
    assert result.findings == []


def test_no_tls_closed_port_and_garbage():
    with server(lambda c: (c.recv(100), c.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n"))) as (port, _):
        result, _ = go(port)
    assert not result.findings and not result.data["hosts"][0]["ok"] and "no TLS handshake" in result.lines[0]
    with socket.create_server(("127.0.0.1", 0)) as free:
        port = free.getsockname()[1]
    result, s = go(port)
    assert "Refused" in result.data["hosts"][0]["error"] and s.client.sent == 1


def test_scope_private_address_and_budget(tmp_path):
    with tls_server(make_cert(tmp_path)) as (port, hits):
        s = session(port)
        params = {"hosts": ["evil.test", "localhost:1", f"localhost:{port}"], "port": port}
        result = tls.run(s, coerce_params(tls, params))
        assert [x["reason"] for x in result.data["skipped"]] == ["outside the engagement scope"] * 2 and len(result.data["hosts"]) == 1
        before = len(hits)
        refused, _ = go(port, private=False)
        assert "non-public" in refused.data["skipped"][0]["reason"] and len(hits) == before
        s = session(port, budget=3)
        with pytest.raises(StopScan):
            tls.run(s, coerce_params(tls, {"hosts": ["localhost"], "port": port}))
        assert s.partial().data["hosts"] == [] and len(hits) == before + 3
        s.client.stop.set()
        with pytest.raises(StopScan):
            tls.run(s, coerce_params(tls, {"hosts": ["localhost"], "port": port}))


def test_hello_shape_and_answer_parser():
    hello = tls.client_hello("a.example", 0x0303, (0x0005,))
    assert hello[:3] == b"\x16\x03\x01" and int.from_bytes(hello[3:5], "big") == len(hello) - 5 and b"a.example" in hello
    assert b"127.0.0.1" not in tls.client_hello("127.0.0.1", 0x0301, (5,))
    full = server_hello(0x0301, 0x0005)
    assert tls.read_answer(full) == ("hello", 0x0301, 5) and tls.read_answer(WARNING * 2000 + ALERT) == ("alert", 0x28)
    assert all(tls.read_answer(full[:n]) is None for n in range(len(full) - 1))
    for bad in (b"HTTP/1.1", b"\x16\x03\x01\x00\x00", b"\x16\x03\x01\xff\xff", b"\x16\x03\x01\x00\x02\x0b\x00"):
        assert tls.read_answer(bad) == ("other",)
