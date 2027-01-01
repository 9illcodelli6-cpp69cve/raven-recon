"""InteractshOob against a fake interactsh server on loopback that does the real crypto."""
import base64
import http.client
import json
import logging
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from raven.active import registry
from raven.active.engine import Scanner, ScanOptions
from raven.active.interactsh import InteractshOob, OobError, _base_url, redact_raw
from raven.active.model import Check, CheckInfo
from raven.active.oob import NoOob
from raven.security.redaction import redact

from .lab import Lab


def encrypt(key, text, mode="ctr"):
    iv = os.urandom(16)
    if mode == "ctr":
        out = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor().update(text)
    else:                                           # CFB-128 block by block, from its definition
        ecb, previous, out = Cipher(algorithms.AES(key), modes.ECB()).encryptor(), iv, b""
        for i in range(0, len(text), 16):
            previous = bytes(a ^ b for a, b in zip(text[i:i + 16], ecb.update(previous)))
            out += previous
    return base64.b64encode(iv + out).decode()


class FakeServer:
    """The public protocol: sessions by correlation id, any other request whose Host holds
    a 33-character id of a known session is an interaction."""

    def __init__(self, token="", mode="ctr"):
        self.sessions, self.calls, self.mode, self.override = {}, [], mode, None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _run(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                u = urlsplit(self.path)
                api = u.path in ("/register", "/poll", "/deregister")
                if api:
                    fake.calls.append((self.command, self.path, dict(self.headers), body))
                if api and fake.override:
                    status, headers, out = fake.override
                elif api and token and self.headers.get("Authorization") != token:
                    status, headers, out = 401, {}, b""
                elif api:
                    status, headers, out = fake.api(u, body)
                else:
                    raw = f"{self.command} {self.path} HTTP/1.1\r\n{self.headers}"
                    fake.hit(self.headers.get("Host", ""), "http", self.client_address[0], raw)
                    status, headers, out = 200, {}, b"<html></html>"
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            do_GET = do_POST = _run

            def log_message(self, *a):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http.daemon_threads = True
        self.port = self.http.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.http.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def api(self, u, body):
        reply = lambda status, **doc: (status, {"Content-Type": "application/json"}, json.dumps(doc).encode())
        if u.path == "/poll":
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            ses = self.sessions.get(q["id"])
            if not ses or ses["secret"] != q["secret"]:
                return reply(400, error="could not get correlation-id from cache")
            rows, ses["rows"] = ses["rows"], []
            return reply(200, data=[encrypt(ses["aes"], r, self.mode) for r in rows] or None, extra=None,
                         aes_key=ses["wrapped"], tlddata=['{"unique-id":"someone-else"}'])
        doc = json.loads(body)
        cid, secret = doc["correlation-id"], doc["secret-key"]
        if u.path == "/deregister":
            assert self.sessions.pop(cid)["secret"] == secret
            return reply(200, message="deregistration successful")
        if not re.fullmatch(r"[a-z0-9]{20}", cid):
            return reply(400, error="invalid correlation-id")
        key = serialization.load_pem_public_key(base64.b64decode(doc["public-key"]))
        assert key.key_size == 2048
        aes = os.urandom(16).hex().encode()
        oaep = padding.OAEP(padding.MGF1(hashes.SHA256()), hashes.SHA256(), None)
        self.sessions[cid] = {"secret": secret, "aes": aes, "rows": [],
                              "wrapped": base64.b64encode(key.encrypt(aes, oaep)).decode()}
        return reply(200, message="registration successful", capabilities={"upload": False})

    def hit(self, host, protocol="dns", remote="198.51.100.7", raw=""):
        for cid, ses in self.sessions.items():
            m = re.search(cid + r"[a-z0-9]{13}", host.lower())
            if m:
                ses["rows"].append(json.dumps({
                    "protocol": protocol, "unique-id": m.group(), "full-id": host.split(".")[0], "raw-request": raw,
                    "remote-address": remote, "timestamp": "2027-01-01T10:00:00.123456789Z"}).encode() + b"\n")

    def close(self):
        self.http.shutdown()
        self.http.server_close()


@pytest.fixture
def server():
    made = []

    def make(**kw):
        made.append(FakeServer(**kw))
        return made[-1]
    yield make
    for s in made:
        s.close()


@pytest.mark.parametrize("mode", ["ctr", "cfb"])
def test_round_trip(server, mode):
    fake = server(mode=mode)
    oob = InteractshOob.register(fake.url)
    assert oob.enabled and oob.poll() == []
    a, b = oob.new("A"), oob.new("B")
    assert re.fullmatch(r"[a-z0-9]{33}\.127\.0\.0\.1", a.host) and a.token != b.token
    fake.hit("x." + a.host.upper(), raw="GET /p HTTP/1.1\r\nHost: h\r\nCookie: sid=verysecret, b=2\r\nX: y\r\n")
    fake.hit(oob.correlation_id + "0" * 13 + ".x")          # right session, never handed out
    got = oob.poll()
    assert [(i.token, i.protocol, i.remote) for i in got] == [(a.token, "dns", "198.51.100.7")]
    assert oob.handles[got[0].token].finding == "A" and got[0].at.startswith("2027-01-01T10:00")
    assert "GET /p" in got[0].raw and "verysecret" not in got[0].raw and "X: y" in got[0].raw
    assert oob.poll() == []
    oob.close(), oob.close()
    assert not fake.sessions and not oob.enabled and oob.new() is None and oob.poll() == []
    assert [c[1].split("?")[0] for c in fake.calls] == ["/register", "/poll", "/poll", "/poll", "/deregister"]


def test_token_is_sent_and_required(server):
    fake = server(token="operator-token-1")
    with pytest.raises(OobError, match="token") as err:
        InteractshOob.register(fake.url, token="wrong-token-22")
    assert "wrong-token-22" not in str(err.value)
    oob = InteractshOob.register(fake.url, token="operator-token-1")
    assert oob.poll() == [] and not oob._warned
    oob.close()
    assert not fake.sessions


def test_server_errors_are_logged_once_and_never_raise(server, caplog):
    fake = server()
    oob = InteractshOob.register(fake.url)
    oob.new()
    with caplog.at_level(logging.WARNING):
        for bad in ((500, {}, b"x"), (200, {}, b"not json"), (200, {}, b"[1]"), (200, {}, b'{"data":5}'),
                    (200, {}, b'{"data":["AA=="],"aes_key":"AAAA"}'), (200, {}, b'{"data":["AA=="]}')):
            fake.override = bad
            assert oob.poll() == []
        fake.override = None
        fake.sessions[oob.correlation_id]["rows"] += [b"not json at all, longer than a block", b"[]"]
        good = oob.new()
        fake.hit(good.host)
        assert [i.token for i in oob.poll()] == [good.token]     # bad rows do not hide a good one
        fake.close()
        assert oob.poll() == []
        oob.close()
    assert len(caplog.records) == 1 and "HTTP 500" in caplog.text
    assert oob._secret not in caplog.text
    fake.close = lambda: None


def test_redirect_is_not_followed(server):
    fake, other = server(), server()
    fake.override = (302, {"Location": other.url + "/register"}, b"")
    with pytest.raises(OobError, match="302"):
        InteractshOob.register(fake.url)
    assert not other.calls


def test_oversized_answer_is_refused(server, monkeypatch):
    monkeypatch.setattr("raven.active.interactsh.MAX_RESPONSE", 1000)
    fake = server()
    fake.override = (200, {}, b" " * 5000)
    with pytest.raises(OobError, match="too large"):
        InteractshOob.register(fake.url)


def test_not_an_interactsh_server(server):
    fake = server()
    fake.override = (200, {}, b'{"message":"hi"}')
    with pytest.raises(OobError, match="interactsh"):
        InteractshOob.register(fake.url)


@pytest.mark.parametrize("bad", ["", "  ", "http://oob.test", "ftp://oob.test", "https://u:p@oob.test", "oob.test/path",
                                 "oob.test?x=1", "192.0.2.1", "a b", "one.test,two.test", "oob.test:99999", "https://"])
def test_bad_server_addresses(bad):
    with pytest.raises(OobError):
        InteractshOob.register(bad, fetch=lambda *a: pytest.fail("must not connect"))


def test_good_server_addresses():
    assert _base_url("oob.example.net") == ("https://oob.example.net", "oob.example.net")
    assert _base_url("https://OOB.example.net:8443/") == ("https://oob.example.net:8443", "oob.example.net")
    assert _base_url("http://[::1]:81")[0] == "http://[::1]:81"


def test_header_injection_in_token_refused():
    with pytest.raises(OobError):
        InteractshOob.register("oob.test", "a\r\nX: 1", fetch=lambda *a: pytest.fail("must not connect"))


def test_secret_is_masked_while_open():
    oob = InteractshOob.register("oob.test", fetch=lambda *a: (200, b'{"message":"registration successful"}'))
    assert oob._secret not in redact("x " + oob._secret)
    oob.close()


def test_redact_raw():
    raw = ("POST /a HTTP/1.1\r\nAuthorization: Basic Zm9vOmJhcg==\r\nX-Internal-Token: abc\r\n  folded-rest\r\n"
           "Accept: */*\r\n\r\n\x1b[31mbody")
    out = redact_raw(raw)
    assert "Zm9v" not in out and "abc" not in out and "folded-rest" not in out and "\x1b" not in out
    assert "POST /a" in out and "Accept: */*" in out and "body" in out
    assert len(redact_raw("a" * 99_999)) <= 2048


# ── with the engine ──────────────────────────────────────────────────────────

class _BlindSsrf(Check):
    info = CheckInfo("test.blind-ssrf", "Blind SSRF", severity="high", needs_oob=True)

    def run_point(self, ctx, point, baseline):
        handle = ctx.oob.new()
        if handle:
            req = point.build(handle.url)
            handle.finding = self.finding(url=req.url, evidence="server-side request", confidence="tentative",
                                          point=point, request=req)
            ctx.send(req)
        return ()


def _scan(fake, oob, monkeypatch):
    def vulnerable(r):                                  # fetches the URL; "DNS" sends every name to the fake
        host = urlsplit(r.query["u"]).hostname
        if host and host.endswith(".127.0.0.1"):
            c = http.client.HTTPConnection("127.0.0.1", fake.port, timeout=5)
            c.request("GET", "/", headers={"Host": host, "Authorization": "Bearer targetsownsecret"})
            c.getresponse().read()
            c.close()
        return "ok"
    monkeypatch.setattr(registry, "load", lambda: {"test.blind-ssrf": _BlindSsrf()})
    lab = Lab({"/vuln": vulnerable, "/safe": lambda r: "ok " + r.query["u"]})
    with lab.session(oob=oob, headers={"Cookie": "sid=operatorsession", "X-Program": "hunter-name"}) as s:
        return Scanner(s, ScanOptions(oob_wait=0)).run([lab.url("/vuln?u=a"), lab.url("/safe?u=a")]), lab


def test_blind_finding_is_confirmed_by_interaction(server, monkeypatch):
    fake = server()
    oob = InteractshOob.register(fake.url)
    report, lab = _scan(fake, oob, monkeypatch)
    oob.close()
    assert [(f.check_id, f.confidence, urlsplit(f.url).path) for f in report.findings] == [
        ("test.blind-ssrf", "confirmed", "/vuln")]
    hit = report.findings[0].detail["interactions"][0]
    assert hit["protocol"] == "http" and hit["remote"] == "127.0.0.1"
    json.dumps(report.to_dict())
    # The out-of-band server learns nothing about the scan from us.
    sent = repr(fake.calls)
    for private in ("operatorsession", "hunter-name", "/vuln", f":{lab.port}"):
        assert private not in sent


def test_dead_server_does_not_break_the_scan(server, monkeypatch):
    fake = server()
    oob = InteractshOob.register(fake.url)
    fake.override = (503, {}, b"")
    report, _ = _scan(fake, oob, monkeypatch)
    oob.close()
    assert report.findings == [] and report.errors == [] and report.targets == 2


def test_off_by_default(server, monkeypatch):
    report, _ = _scan(server(), NoOob(), monkeypatch)
    assert not report.findings and report.skipped == ["test.blind-ssrf: needs an out-of-band server"]
