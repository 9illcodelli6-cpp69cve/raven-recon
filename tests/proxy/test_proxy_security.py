"""Attacks on the recording proxy that worked once: a target that stalls or blinds the record, credentials that stayed in
it, and other users of the machine."""
import gzip
import json
import os
import socket
import sys
import time

import pytest

from raven.active.cli import main
from raven.proxy import server, store as store_module
from raven.proxy.mask import Vault
from raven.proxy.store import TrafficStore
from raven.proxy.wire import MAX_MEMBERS, decode

from .lab import answer, ok, read_all, wait_for
from .test_proxy_store import on_disk, put


@pytest.mark.parametrize("body, mime, secret", [
    (b"<Login><wsse:Password Type='x'>XMLCANARY1</wsse:Password></Login>", "text/xml", "XMLCANARY1"),
    (b"<Login><Password><![CDATA[CDATACANARY1]]></Password></Login>", "application/soap+xml", "CDATACANARY1"),
    (b'{"password":"first\\"SECONDHALF1"}', "application/json", "SECONDHALF1"),
    (b"--x\r\nContent-Disposition: form-data; name=password\r\n\r\nBARENAME123\r\n--x--", "multipart/form-data", "BARENAME123"),
    (b"<input type=password name=p value=TYPECANARY1>", "text/html", "TYPECANARY1"),
])
def test_credentials_in_other_shapes_are_masked(body, mime, secret, tmp_path):
    made = TrafficStore(tmp_path, writer=True)
    put(made, "/login", method="POST", body=body, request=[("Content-Type", mime)])
    made.close()
    assert secret.encode() not in on_disk(tmp_path) and b"RAVEN.masked.password" in on_disk(tmp_path)


def test_ordinary_xml_stays():
    for text in ("<Contents><Key>2027/report-8812-final.pdf</Key><Size>7</Size></Contents>", "<p>Use <code>1234</code></p>",
                 "<error><password>Password is too short</password></error>"):
        assert Vault().body(text, "application/xml", "h", answer=True) == text


def test_an_answer_full_of_tokens_neither_stalls_the_record_nor_unmasks_the_session(tmp_path):
    made = TrafficStore(tmp_path, writer=True)
    put(made, "/echo", b'{"note":"SESSIONCANARY1 is unnamed here"}')
    flood = json.dumps([{"token": f"{i:06d}abcdef{i:06d}"} for i in range(20_000)] + [{"note": "SESSIONCANARY1"}]).encode()
    started = time.monotonic()
    put(made, "/flood", flood, request=[("Authorization", "Bearer SESSIONCANARY1")])
    put(made, "/after", b'{"note":"SESSIONCANARY1"}')
    made.flush(60)
    took = time.monotonic() - started
    assert made.stats["recorded"] == 3 and took < 10
    made.close()
    assert b"SESSIONCANARY1" not in on_disk(tmp_path)


def test_a_body_of_empty_gzip_streams_is_cheap_and_said():
    started = time.monotonic()
    data, note = decode("gzip", gzip.compress(b"start") + gzip.compress(b"") * 200_000 + gzip.compress(b"end"), 1 << 20)
    assert data == b"start" and str(MAX_MEMBERS) in note and time.monotonic() - started < 1
    assert decode("gzip", gzip.compress(b"a") * 20, 1 << 20) == (b"a" * 20, "")


def test_heads_count_against_a_limit_too(tmp_path, monkeypatch):
    monkeypatch.setattr(store_module, "HEADS", 200_000)
    made = TrafficStore(tmp_path, writer=True)
    save = made._save
    monkeypatch.setattr(made, "_save", lambda db, batch: (time.sleep(0.5), save(db, batch)))
    for i in range(40):
        put(made, f"/{i}", response=[(f"X-{n}", "v" * 1000) for n in range(40)])
    made.flush(20)
    assert made.stats["lost"] > 20 and made.stats["recorded"] + made.stats["lost"] == 40
    put(made, "/later")                                  # what was written is given back
    made.flush()
    assert made._heads_used == 0 and made.recent(limit=1)[0]["url"].endswith("/later")
    made.close()


def _table(folder, name, rows):
    (folder / name).write_text("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid\n" + "".join(
        f"   0: {a} {b} 01 00000000:00000000 00:00000000 00000000  {uid}        0 1\n" for a, b, uid in rows))


def test_an_ipv6_socket_does_not_hide_its_user(tmp_path):
    peer, own = ("127.0.0.1", 0x1234), ("127.0.0.1", 0x5678)
    loop = f"{int.from_bytes(socket.inet_aton('127.0.0.1'), sys.byteorder):08X}"
    mapped = "0" * 16 + f"{int.from_bytes(bytes((0, 0, 255, 255)), sys.byteorder):08X}" + loop
    assert server.peer_uid(peer, own, f"{tmp_path}/") is None                        # no such system
    _table(tmp_path, "tcp", [])
    _table(tmp_path, "tcp6", [(f"{mapped}:1234", f"{mapped}:5678", 4242)])
    assert server.peer_uid(peer, own, f"{tmp_path}/") == 4242
    _table(tmp_path, "tcp6", [])
    assert server.peer_uid(peer, own, f"{tmp_path}/") == -1                          # known to nobody: not ours
    _table(tmp_path, "tcp", [(f"{loop}:1234", f"{loop}:5678", 7)])
    assert server.peer_uid(peer, own, f"{tmp_path}/") == 7


def test_the_status_page_is_for_the_same_user_even_with_its_key(lab, monkeypatch):
    l = lab()
    l.origin(lambda r: ok())
    l.start()
    ask = f"GET /?key={l.proxy.key} HTTP/1.1\r\nHost: 127.0.0.1:{l.port}\r\n\r\n".encode()
    for uid, status in ((os.getuid(), 200), (os.getuid() + 1, 404), (-1, 404), (None, 200)):
        monkeypatch.setattr(server, "peer_uid", lambda *a, uid=uid: uid)
        with l.dial() as s:
            s.sendall(ask)
            assert answer(read_all(s))[0] == status


def test_silent_strangers_do_not_take_all_places(lab):
    l = lab()
    o = l.origin(lambda r: ok(), tls=False)
    l.start()
    idle = [l.dial() for _ in range(300)]
    try:
        assert wait_for(lambda: len(l.proxy._silent) == server.MAX_SILENT and len(l.proxy._live) <= server.MAX_SILENT + 1)
        with l.dial() as s:
            s.sendall(f"GET http://app.test:{o.port}/ HTTP/1.1\r\nHost: app.test:{o.port}\r\nProxy-Authorization: {l.auth()}\r\nConnection: close\r\n\r\n".encode())
            assert answer(read_all(s))[0] == 200
    finally:
        for s in idle:
            s.close()


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_a_folder_others_can_write_to_is_refused(tmp_path, capsys):
    folder = tmp_path / "open"
    folder.mkdir()
    for mode in (0o777, 0o1777, 0o775):
        folder.chmod(mode)
        assert main(["proxy", str(folder), "--scope", "app.test", "--seconds", "1"]) == 2
        assert "chmod go-w" in capsys.readouterr().err and not list(folder.iterdir())


def test_masking_new_shapes_is_fast():
    started = time.monotonic()
    for text in ("<a" * 200_000, "<password>" * 40_000, "<password " * 40_000, "</password" * 40_000, 'password="\\"' * 40_000, 'password="a\\"b"' * 30_000,
                 "<password>" + "a" * 400_000, "<a>" + "]" * 400_000):
        for mime in ("text/xml", "application/json", ""):
            Vault().body(text, mime, "h", answer=False)
    assert time.monotonic() - started < 15
