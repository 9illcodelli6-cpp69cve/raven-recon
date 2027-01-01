"""Parts of the recording proxy that need no connection: CA, framing, frames, rules, masking."""
import datetime as dt
import gzip
import json
import os
import socket
import ssl
import stat
import struct
import threading
import time
import zlib

import pytest

from raven.proxy import ca, wire, ws
from raven.proxy.ca import Authority, UnsafeFile
from raven.proxy.mask import Vault, secret_name
from raven.proxy.rules import BLOCK, PASS, RECORD, Decision, Rewriter, load
from raven.proxy.wire import Conn, Cut, Malformed
from raven.scope import Scope


def scope(*include, exclude=(), ports=(443,)):
    return Scope(list(include), list(exclude), list(ports))


# ── certificate authority ────────────────────────────────────────────────────

def shake(server_context, trust, name):
    a, b = socket.socketpair()
    out = {}

    def serve():
        try:
            with server_context.wrap_socket(a, server_side=True) as s:
                out["alpn"] = s.selected_alpn_protocol()
                s.recv(1)
        except OSError as exc:
            out["server"] = exc
    t = threading.Thread(target=serve)
    t.start()
    try:
        trust.set_alpn_protocols(["h2", "http/1.1"])
        with trust.wrap_socket(b, server_hostname=name) as s:
            s.sendall(b"x")
            out["client"] = s.version()
    except ssl.SSLError as exc:
        out["error"] = str(exc)
        b.close()
    t.join(5)
    return out


def test_ca_serves_a_verifying_client_and_only_http1(tmp_path):
    auth = Authority(tmp_path, scope("*.app.test", "10.0.0.1"))
    trust = ssl.create_default_context(cafile=str(auth.cert_path))
    got = shake(auth.context("a.app.test"), trust, "a.app.test")
    assert got["alpn"] == "http/1.1" and got["client"] in ("TLSv1.2", "TLSv1.3")
    assert "error" not in shake(auth.context("10.0.0.1"), ssl.create_default_context(cafile=str(auth.cert_path)), "10.0.0.1")
    assert "error" in shake(auth.context("a.app.test"), ssl.create_default_context(cafile=str(auth.cert_path)), "b.app.test")
    with pytest.raises(ValueError):
        auth.context("bank.test")
    assert sorted(os.listdir(tmp_path)) == ["ca-key.pem", "ca.pem"]


@pytest.mark.parametrize("include, foreign", [(("app.test",), "bank.test"), (("app.test",), "10.9.9.9"), (("10.0.0.1",), "bank.test"),
                                              (("10.0.0.1",), "10.0.0.2")])
def test_a_stolen_key_cannot_sign_for_other_names(tmp_path, include, foreign):
    auth = Authority(tmp_path, scope(*include))
    auth.scope = scope(foreign)                      # what a thief would do: sign anyway
    got = shake(auth.context(foreign), ssl.create_default_context(cafile=str(auth.cert_path)), foreign)
    assert "subtree" in got["error"] or "verify failed" in got["error"]


def test_ca_is_kept_for_the_same_scope_and_short_lived(tmp_path):
    first = Authority(tmp_path, scope("app.test"))
    assert first.cert.not_valid_after_utc - first.cert.not_valid_before_utc <= dt.timedelta(days=8)
    assert stat.S_IMODE(os.stat(tmp_path / "ca-key.pem").st_mode) == 0o600
    again = Authority(tmp_path, scope("app.test"))
    assert again.cert == first.cert and again.leaf_hash() != first.leaf_hash()
    assert Authority(tmp_path, scope("other.test")).cert != first.cert


def test_expired_ca_is_replaced(tmp_path, monkeypatch):
    monkeypatch.setattr(ca, "CA_DAYS", 1)            # less than a day left counts as expired
    first = Authority(tmp_path, scope("app.test"))
    monkeypatch.undo()
    assert Authority(tmp_path, scope("app.test")).cert != first.cert


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX permissions")
def test_key_files_others_could_touch_are_refused(tmp_path):
    Authority(tmp_path, scope("app.test"))
    key = tmp_path / "ca-key.pem"
    key.chmod(0o640)
    with pytest.raises(UnsafeFile):
        Authority(tmp_path, scope("app.test"))
    key.chmod(0o600)
    os.link(key, tmp_path / "second")
    with pytest.raises(UnsafeFile):
        Authority(tmp_path, scope("app.test"))
    (tmp_path / "second").unlink()
    key.rename(tmp_path / "real")
    key.symlink_to(tmp_path / "real")
    with pytest.raises(UnsafeFile):
        Authority(tmp_path, scope("app.test"))


# ── framing ──────────────────────────────────────────────────────────────────

GOOD = [("Host", "a.test")]


def test_request_head_keeps_order_and_spelling():
    got = wire.request_head(b"GET /a?b HTTP/1.1\r\nhOst: a.test\r\nX-B:  1 \r\nX-A: 2\r\nX-B: 3\r\n\r\n")
    assert got == ("GET", "/a?b", "HTTP/1.1", [("hOst", "a.test"), ("X-B", "1"), ("X-A", "2"), ("X-B", "3")])


@pytest.mark.parametrize("raw", [
    b"GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n", b"GET / HTTP/1.1\r\nHost : a\r\n\r\n", b"GET / HTTP/1.1\r\nHost: a\nX: b\r\n\r\n",
    b"GET / HTTP/1.1\r\nHost: a\rb\r\n\r\n", b"GET / HTTP/1.1\r\nX: a\0b\r\n\r\n", b"GET  / HTTP/1.1\r\n\r\n", b"GET / HTTP/2\r\n\r\n",
    b"GET /a b HTTP/1.1\r\n\r\n", b"G\x01T / HTTP/1.1\r\n\r\n", b"GET / HTTP/1.1\r\n" + b"A: b\r\n" * 201 + b"\r\n"])
def test_malformed_request_heads(raw):
    with pytest.raises(Malformed):
        wire.request_head(raw)


@pytest.mark.parametrize("pairs", [
    [("Content-Length", "1"), ("Content-Length", "2")], [("Content-Length", "1"), ("Content-Length", "1")], [("Content-Length", "+1")],
    [("Content-Length", "1, 1")], [("Content-Length", "")], [("Content-Length", "5"), ("Transfer-Encoding", "chunked")],
    [("Transfer-Encoding", "gzip, chunked")], [("Transfer-Encoding", "xchunked")], [("Transfer-Encoding", "chunked"), ("Transfer-Encoding", "chunked")],
    [("Connection", "close, Cookie")], [("Connection", "Content-Length")]])
def test_ambiguous_requests_are_refused(pairs):
    with pytest.raises(Malformed):
        wire.request_size([*GOOD, *pairs], "HTTP/1.1")


def test_sizes():
    assert wire.request_size([("Transfer-Encoding", "Chunked")], "HTTP/1.1") == "chunked"
    with pytest.raises(Malformed):
        wire.request_size([("Transfer-Encoding", "chunked")], "HTTP/1.0")
    same = [("Content-Length", "7"), ("Content-Length", "7")]
    assert wire.response_size("GET", 200, same, "HTTP/1.1") == 7 and wire.response_size("HEAD", 200, same, "HTTP/1.1") == 0
    assert wire.response_size("GET", 304, same, "HTTP/1.1") == 0 and wire.response_size("GET", 200, [], "HTTP/1.1") == "close"
    with pytest.raises(Malformed):
        wire.response_size("GET", 200, [*same, ("Transfer-Encoding", "chunked")], "HTTP/1.1")


def piped(data, *, close=True):
    a, b = socket.socketpair()
    a.sendall(data)
    if close:
        a.close()
    return Conn(b, 2)


def test_chunked_bodies():
    conn = piped(b"3\r\nabc\r\nA;x=y\r\n0123456789\r\n0\r\nTrailer: gone\r\n\r\nnext")
    assert b"".join(wire.body(conn, "chunked")) == b"abc0123456789" and conn.buf == b"next"
    for bad in (b"3\nabc\r\n0\r\n\r\n", b"0x3\r\nabc\r\n", b"3\r\nabcd\r\n0\r\n\r\n", b"-1\r\n", b"3;a\nb\r\nabc\r\n", b"f" * 20 + b"\r\n",
                b"1;" + b"x" * 5000, b"0\r\n" + b"A: b\r\n" * 5000):
        with pytest.raises(Malformed):
            list(wire.body(piped(bad), "chunked"))
    for short in (b"5\r\nab", b"5\r\nabcde\r\n", b"5"):
        with pytest.raises(Cut):
            list(wire.body(piped(short), "chunked"))


def test_heads_have_a_limit_and_a_deadline(monkeypatch):
    with pytest.raises(Malformed):
        piped(b"GET / HTTP/1.1\r\nX: " + b"a" * 70_000).head(1, strict=True)
    monkeypatch.setattr(wire, "HEAD_SECONDS", 0.3)
    a, b = socket.socketpair()

    def drip():
        for _ in range(100):
            try:
                a.sendall(b"x")
            except OSError:
                return
            time.sleep(0.02)
    threading.Thread(target=drip, daemon=True).start()
    started = time.monotonic()
    with pytest.raises(TimeoutError):
        Conn(b, 2).head(1, strict=True)
    b.close()
    assert time.monotonic() - started < 2


def test_decode_is_bounded():
    text = b"hello " * 1000
    raw = zlib.compressobj(wbits=-15)
    assert wire.decode("gzip", gzip.compress(text) + gzip.compress(b"!"), 10_000) == (text + b"!", "")
    assert wire.decode("deflate", zlib.compress(text), 10_000)[0] == text == wire.decode("deflate", raw.compress(text) + raw.flush(), 10_000)[0]
    out, note = wire.decode("gzip", gzip.compress(b"\0" * 50_000_000), 100_000)
    assert len(out) == 100_000 and "stopped" in note
    assert wire.decode("gzip", gzip.compress(text)[:-20], 10_000)[0][:4] == b"hell"         # a cut capture still gives its start
    assert wire.decode("br", b"x", 10)[0] is None and wire.decode("gzip, gzip", b"x", 10)[0] is None
    assert "damaged" in wire.decode("gzip", b"garbage", 10)[1]


# ── WebSocket frames ─────────────────────────────────────────────────────────

def frame(opcode, payload=b"", fin=True, mask=b"", size=None):
    size = len(payload) if size is None else size
    head = bytes([opcode | 128 * fin]) + (bytes([size | 128 * bool(mask)]) if size < 126 else
                                          bytes([126 | 128 * bool(mask)]) + struct.pack("!H", size) if size < 65536 else
                                          bytes([127 | 128 * bool(mask)]) + struct.pack("!Q", size))
    return head + mask + (bytes(c ^ mask[i % 4] for i, c in enumerate(payload)) if mask else payload)


@pytest.mark.parametrize("step", [1, 3, 1000, 10 ** 6])
def test_frames_in_any_cut(step):
    got = []
    big = bytes(range(256)) * 300
    data = (frame(1, b"he", fin=False, mask=b"abcd") + frame(9, b"ping", mask=b"1234") + frame(0, b"llo", mask=b"wxyz")
            + frame(2, big, mask=b"\0\1\2\3") + frame(1, b"", mask=b"abcd") + frame(8, b"\x03\xe8bye", mask=b"abcd"))
    reader = ws.Reader(True, lambda *m: got.append(m))
    for i in range(0, len(data), step):
        reader.feed(data[i:i + step])
    assert got == [("text", 5, b"hello"), ("binary", len(big), big[:ws.MAX_MESSAGE]), ("text", 0, b""), ("close", 5, b"\x03\xe8bye")]


@pytest.mark.parametrize("bad", [frame(1, b"x"), bytes([0xC1, 0x80]), frame(3, mask=b"abcd"), frame(0, b"x", mask=b"abcd"),
                                 frame(9, b"x", fin=False, mask=b"abcd"), bytes([0x81, 0xFF]) + b"\xff" * 12])
def test_invalid_frames_end_the_recording_once(bad):
    got = []
    reader = ws.Reader(True, lambda *m: got.append(m))
    reader.feed(frame(1, b"ok", mask=b"abcd") + bad)
    reader.feed(frame(1, b"later", mask=b"abcd"))
    assert [g[0] for g in got] == ["text", "invalid"] and reader.broken


# ── hosts and rules ──────────────────────────────────────────────────────────

def test_decisions():
    s = scope("*.app.test", exclude=["admin.app.test"], ports=[443, 8443])
    decide = Decision(s, PASS)
    assert decide("a.app.test", 443) == (RECORD, "") and decide("a.app.test", 8443)[0] == RECORD
    assert decide("a.app.test", 22)[0] == BLOCK and decide("admin.app.test", 443)[0] == BLOCK     # never passed on unseen
    assert decide("cdn.test", 443)[0] == PASS and decide("cdn.test", 25)[0] == BLOCK
    only = Decision(s, BLOCK, ["*.cdn.test"])
    assert only("x.cdn.test", 443)[0] == PASS and only("cdn.test", 443)[0] == BLOCK and only("a.app.test", 443)[0] == RECORD


def test_rules_are_checked():
    s = scope("*.app.test", "one.test")
    header = {"host": "one.test", "in": "request", "part": "header", "name": "X-Role", "replace": "admin"}
    assert len(load(json.dumps([header, {**header, "name": "Authorization"}]), s)) == 2
    for bad in ({**header, "host": "evil.test"}, {**header, "host": "*.test"}, {**header, "name": "Host"}, {**header, "name": "Content-Length"},
                {**header, "name": "Transfer-Encoding"}, {**header, "name": "Proxy-Authorization"}, {**header, "replace": "a\r\nX: y"},
                {**header, "host": "*.app.test", "name": "Cookie"}, {**header, "extra": "1"}, {**header, "in": "both"}, {**header, "find": 3},
                {**header, "part": "url", "find": "a", "replace": "b c", "name": None}, {**header, "part": "url", "in": "response"},
                {**header, "part": "body", "find": "", "name": None}):
        with pytest.raises(ValueError):
            load(json.dumps([bad]), s)
    for text in ("{}", "x", json.dumps([header] * 51)):
        with pytest.raises(ValueError):
            load(text, s)


def test_rules_never_carry_a_credential_elsewhere():
    s, vault, edits = scope("one.test", "two.test"), Vault(), []
    vault.learn("session", "S3cr3tSession99", "one.test")
    rules = load(json.dumps([{"host": "two.test", "in": "request", "part": "header", "name": "X-Note", "replace": "see S3cr3tSession99"},
                             {"host": "two.test", "in": "request", "part": "url", "find": "a=1", "replace": "a=S3cr3tSession99"},
                             {"host": "one.test", "in": "request", "part": "header", "name": "X-Note", "replace": "see S3cr3tSession99"},
                             {"host": "one.test", "in": "request", "part": "header", "name": "X-Api-Key", "replace": "mine"}]), s)
    rewrite = Rewriter(rules, vault)
    assert rewrite.headers([], "two.test", True, "request", edits) == [] and rewrite.url("/?a=1", "two.test", True, edits) == "/?a=1"
    assert all("another host" in e for e in edits) and len(edits) == 2
    assert dict(rewrite.headers([], "one.test", True, "request", [])) == {"X-Note": "see S3cr3tSession99", "X-Api-Key": "mine"}
    assert "X-Api-Key" not in dict(rewrite.headers([], "one.test", False, "request", edits)) and "plain http" in edits[-1]
    assert rewrite.headers([("X-Note", "a")], "three.test", True, "request", []) == [("X-Note", "a")]


# ── masking ──────────────────────────────────────────────────────────────────

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl"


def test_named_fields_are_masked_everywhere():
    v, h = Vault(), "a.test"
    cases = [
        v.url("https://a.test/cb?code=abc123abc123abc123&state=xy&next=https%3A%2F%2Fa.test%2F%3Ftoken%3DTOKENVALUE1#access_token=FRAGTOKEN12", h),
        v.url("https://joe:PASSWORD77@a.test/", h),
        *(x for _, x in v.headers([("Cookie", "sid=COOKIEVALUE12; lang=en"), ("Authorization", "Basic am9lOkJBU0lDUEFTUzEy"), ("X-Api-Key", "k"),
                                   ("Referer", "https://a.test/?token=REFTOKEN123")], h, answer=False)),
        v.body('{"user":"joe","password":"has space 1","nested":{"refresh_token":"REFRESH1234"},"otp":123456}', "application/json", h, answer=False),
        v.body("user=joe&passwd=FORMPASS11&csrf_token=CSRF0011aa", "application/x-www-form-urlencoded", h, answer=False),
        v.body('--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nPARTPASS123\r\n--b--', "multipart/form-data", h, answer=False),
        v.body('<input type="hidden" name="csrf" value="HTMLCSRF123"><meta name=csrf-token content=METACSRF12>', "text/html", h, answer=True),
        v.body("<script>window.cfg={authToken:'INLINETOKEN1',title:\"Your password\"}</script>", "text/html", h, answer=True),
        v.body('{"data":"{\\"accessToken\\":\\"ESCAPED12345\\"}"}', "application/json", h, answer=True),
        v.body(f"hello {JWT} there", "text/plain", h, answer=True)]
    text = "\n".join(cases)
    for secret in ("abc123abc123", "TOKENVALUE1", "FRAGTOKEN12", "PASSWORD77", "COOKIEVALUE12", "=en", "am9l", "REFTOKEN123", "has space", "REFRESH1234",
                   "123456", "FORMPASS11", "CSRF0011aa", "PARTPASS123", "HTMLCSRF123", "METACSRF12", "INLINETOKEN1", "ESCAPED12345", JWT):
        assert secret not in text, secret
    for kept in ("state=xy", "user", "joe", "nested", "Your password", "hello ", " there", "lang="):
        assert kept in text, kept
    assert v.known("basicpass BASICPASS12") != "basicpass BASICPASS12" and v.known("x FORMPASS11 y").startswith("x RAVEN.masked.passwd.")


def test_ordinary_values_stay():
    v, h = Vault(), "a.test"
    for text, mime in (('{"code":"NOT_FOUND","key":"title","id":481516,"nextPageToken":"abcdef123456","token_type":"bearer"}', "application/json"),
                       ('{"message":"Please enter a password","password":"Password is too short"}', "application/json"),
                       ("var apiKey='AIzaSyLEAKEDleakedLEAKED1234567890abc';", "application/javascript")):
        assert v.body(text, mime, h, answer=True) == text
    assert v.headers([("WWW-Authenticate", 'Bearer realm="x"'), ("Access-Control-Allow-Headers", "authorization"), ("ETag", "abc")], h, answer=True)[0][1] \
        == 'Bearer realm="x"'
    v.headers([("Cookie", "uid=8b1f9a3e-1c1e-4c52-9a53-0123456789ab; theme=darkmode")], h, answer=False)
    assert v.known("8b1f9a3e-1c1e-4c52-9a53-0123456789ab darkmode") == "8b1f9a3e-1c1e-4c52-9a53-0123456789ab darkmode"
    assert secret_name("sessionId", "x") and not secret_name("author", "x") and not secret_name("monkey", "x")


def test_placeholders_are_stable_within_a_run_and_keyed():
    one, two = Vault(), Vault()
    a = one.learn("token", "same value/1", "h")
    assert a == one.learn("other", "same value/1", "h") and a != two.learn("token", "same value/1", "h")
    assert one.known("same%20value%2F1") == a and one.learn("x", a, "h") == a


def test_masking_hostile_text_is_fast():
    v = Vault()
    started = time.monotonic()
    for text in ("a" * 400_000, "token" * 80_000, 'token:"' * 50_000, "<input " * 50_000, 'content-disposition: form-data; name="' * 10_000,
                 "eyJ" * 130_000, '{"token":' * 40_000, "token\\\\\\" * 40_000, "a.b.c.$" * 50_000):
        for mime in ("text/html", "application/json", "multipart/form-data", ""):
            v.body(text, mime, "h", answer=True)
    assert time.monotonic() - started < 20
