"""The record of the proxy: credentials stay off the disk, search, value trace, exports, deletion, crashes."""
import json
import os
import signal
import stat
import subprocess
import sys
import time

import pytest

from raven.active.seeds import parse
from raven.importers.har import import_har
from raven.proxy.store import Exchange, TrafficStore
from raven.scope import Scope

JSON = ("Content-Type", "application/json")


def put(store, target="/", answer=b"", *, method="GET", body=b"", request=(), response=(JSON,), status=200, host="app.test", label="a", **more):
    ex = Exchange(label, "https", host, 443, method, target, request=[("Host", host), *request], response=list(response), status=status, reason="OK", **more)
    for name, data in (("req_body", body), ("resp_body", answer)):
        tee = store.tee()
        tee.feed(data)
        tee.complete = True
        setattr(ex, name, tee)
    store.submit(ex)
    return ex


@pytest.fixture(params=[True, False], ids=["indexed", "scanned"])
def store(tmp_path, request):
    made = TrafficStore(tmp_path, writer=True, index=request.param)
    yield made
    made.close()


def on_disk(folder) -> bytes:
    return b"".join(p.read_bytes() for p in folder.rglob("*") if p.is_file())


def test_files_are_private(store, tmp_path):
    put(store)
    store.flush()
    if os.name == "posix":
        assert {stat.S_IMODE(p.stat().st_mode) for p in tmp_path.iterdir()} == {0o600} and len(list(tmp_path.iterdir())) >= 2
        store.path.chmod(0o644)
        with pytest.raises(ValueError):
            TrafficStore(tmp_path)


def test_credentials_never_reach_the_disk(store, tmp_path):
    put(store, "/login?token=QUERYCANARY1", b'{"access_token":"ANSWERCANARY1","user":{"id":7}}', method="POST",
        body=b'{"email":"me@app.test","password":"BODYCANARY12"}', status=200,
        request=[("Cookie", "sid=COOKIECANARY1"), JSON], response=[JSON, ("Set-Cookie", "sid=SETCANARY123; HttpOnly")])
    put(store, "/form", b"ok", method="POST", body=b"csrf=FORMCANARY12&x=1", request=[("Content-Type", "application/x-www-form-urlencoded")])
    put(store, "/me", b'{"echo":"ANSWERCANARY1","cookie_was":"SETCANARY123"}', request=[("Authorization", "Bearer ANSWERCANARY1")])
    put(store, "/fail", error="could not reach ?token=QUERYCANARY1")
    store.flush()
    text = on_disk(tmp_path)
    for canary in (b"QUERYCANARY1", b"ANSWERCANARY1", b"BODYCANARY12", b"COOKIECANARY1", b"SETCANARY123", b"FORMCANARY12"):
        assert canary not in text and canary.lower() not in text
    assert b"me@app.test" in text
    me = store.get(3)
    mark = me["req_head"].rpartition("Bearer ")[2].split("\r\n")[0]
    assert mark.startswith("RAVEN.masked.") and mark.encode() in store.get(1)["resp_data"] and mark.encode() in me["resp_data"]     # same value, same mark
    assert store.get(1)["req_sha"].startswith("keyed:") and not store.search("CANARY")


def test_a_value_recognised_later_is_removed_from_earlier_rows(store, tmp_path):
    """The first answer shows the token under a name that says nothing."""
    put(store, "/start?x=LATERCANARY1", b'{"data":{"t":"LATERCANARY1"}}')
    ws = put(store, "/ws", status=101)
    store.message(ws, 1, "in", "text", 20, b"hello LATERCANARY1 ")
    store.flush()
    wait = time.monotonic() + 5
    while store._index and store.db.execute("SELECT count(*) FROM bodies WHERE indexed=0").fetchone()[0] and time.monotonic() < wait:
        time.sleep(0.05)
    assert len(store.search("LATERCANARY1")) == 2
    before = store.get(1)["resp_sha"]
    put(store, "/next", request=[("Authorization", "Bearer LATERCANARY1")])
    store.flush()
    assert not store.search("LATERCANARY1") and b"RAVEN.masked" in store.get(1)["resp_data"] and store.get(1)["resp_sha"] != before
    assert b"RAVEN.masked" in store.get(2)["messages"][0]["payload"]
    store.close()
    assert b"LATERCANARY1" not in on_disk(tmp_path)


def test_search(store):
    put(store, "/a", '{"name":"Müller GmbH","note":"Hello World"}'.encode())
    put(store, "/b", b"", method="POST", body=b'{"q":"hello there"}', request=[("X-Trace", "abcHELLOxyz")])
    put(store, "/c", b'{"q":"nothing"}', host="b.test", label="b")
    socket = put(store, "/ws", status=101)
    store.message(socket, 1, "in", "text", 5, b"say hello")
    store.flush()
    rows = store.search("hello")
    assert [(r["id"], r["found"]) for r in rows] == [(4, ["WebSocket message"]), (2, ["head", "request body"]), (1, ["answer body"])]
    assert [r["id"] for r in store.search("müller")] == [1] and [r["id"] for r in store.search("o w")] == [1]
    assert [r["id"] for r in store.search("q\"", host="b.test")] == [3] and not store.search("q\"", host="b.test", label="a")
    assert not store.search('no "such* thing') and len(store.search("he")) >= 3 and len(store.search("hello", limit=1)) == 1
    with pytest.raises(ValueError):
        store.search(" ")


def test_trace_finds_where_a_value_came_from(store):
    put(store, "/orders", b'{"orders":[{"id":1000481516,"total":5},{"id":481516,"total":7}]}')
    put(store, "/orders/481516", b'{"id":481516,"owner":{"uid":9}}')
    put(store, "/pay", b"{}", method="POST", body=b'{"order":{"ref":"481516"},"n":2}', request=[("X-Order", "481516"), JSON])
    put(store, "/x?q=5550001", b"{}")
    store.flush()
    got = store.trace("481516")
    assert got["exchanges"] == 3 and "first shown by the server in #1, first sent in #2" in got["verdict"]
    assert [(s["id"], s["sent"], s["shown"]) for s in got["steps"]] == [
        (1, [], ["body orders[1].id"]), (2, ["path segment 2"], ["body id"]), (3, ["header X-Order", "body order.ref"], [])]
    typed = store.trace("5550001")
    assert "no earlier answer" in typed["verdict"] and typed["steps"][0]["sent"] == ["query q"]
    assert store.trace("481")["exchanges"] == 0 and "not in the record" in store.trace("zzzzz")["verdict"]
    with pytest.raises(ValueError):
        store.trace("12")


def test_same_body_is_kept_once(store):
    for i in range(5):
        put(store, f"/{i}", b"function bundle(){}" * 100, response=[("Content-Type", "application/javascript")])
    put(store, "/img", b"\x89PNG" * 100, response=[("Content-Type", "image/png")])
    store.flush()
    assert store.db.execute("SELECT count(*) FROM bodies").fetchone()[0] == 1 and len(store.search("bundle")) == 5
    image = store.get(6)
    assert image["resp_data"] is None and image["resp_len"] == 400 and len(image["resp_sha"]) == 64


def test_har_is_redacted_and_reads_back(store):
    put(store, "/a?token=HARCANARY123&x=1", b'{"secret":"HARSECRET123","v":1}', method="POST", body=b'{"password":"short","a":1}',
        request=[("Cookie", "sid=HARCOOKIE123"), JSON], response=[JSON, ("Set-Cookie", "a=b1; Path=/"), ("Set-Cookie", "c=d1")], ms=42)
    put(store, "/pdf", b"%PDF\0\1\2\3", response=[("Content-Type", "application/pdf")])
    socket = put(store, "/ws", status=101)
    store.message(socket, 1, "out", "text", 9, b'{"password":"abc"}')
    store.flush()
    doc = store.har()
    text = json.dumps(doc)
    for canary in ("HARCANARY", "HARSECRET", "HARCOOKIE", "short", "b1", "abc"):
        assert canary not in text, canary
    first, pdf, ws = doc["log"]["entries"]
    assert first["time"] == 42 and first["startedDateTime"].startswith("20") and sum(h["name"] == "Set-Cookie" for h in first["response"]["headers"]) == 2
    assert pdf["response"]["content"]["encoding"] == "base64" and ws["_webSocketMessages"][0]["type"] == "send"
    back = import_har(text, scope=Scope(["app.test"], [], [443]))
    assert [r.method for r in back.requests][:1] == ["POST"] and back.requests[0].response_status == 200


def test_seeds_are_what_the_engine_reads(store):
    put(store, "/orders/17?sort=a&api_token=SEEDCANARY12", b'{"ok":1}', request=[("Cookie", "sid=SEEDCOOKIE12"), ("X-Api-Key", "k"), ("X-Client", "web"),
                                                                                ("Sec-Fetch-Site", "none"), ("If-None-Match", "x")])
    put(store, "/orders/18?sort=b&api_token=SEEDCANARY12", b'{"ok":1}')
    put(store, "/orders/19?sort=b", b"no", status=404)
    put(store, "/save", b"{}", method="POST", body=b'{"name":"x"}', request=[JSON])
    put(store, "/login", b"{}", method="POST", body=b'{"password":"LOGINCANARY1"}', request=[JSON])
    put(store, "/logo.png", b"\x89PNG", response=[("Content-Type", "image/png")])
    put(store, "/down", status=0, error="no connection")
    put(store, "/other", b"{}", host="b.test", label="b")
    store.flush()
    doc, notes = store.seeds()
    text = json.dumps(doc)
    reqs = {(r.method, r.url): r for r in parse(text)}
    assert "CANARY" not in text and "SEEDCOOKIE" not in text and "RAVEN.masked" not in text
    assert set(reqs) == {("GET", "https://app.test/orders/18?sort=b"), ("POST", "https://app.test/save"), ("GET", "https://b.test/other")}
    assert reqs["POST", "https://app.test/save"].body == '{"name":"x"}'
    assert any("1 exchanges were left out" in n for n in notes) and any("1 of them can change data" in n for n in notes)
    only, _ = store.seeds(label="b")
    assert len(only["log"]["entries"]) == 1 and len(store.seeds(limit=1)[0]["log"]["entries"]) == 1


def test_forget_and_prune(store, tmp_path):
    put(store, "/a", b'{"v":"FORGETME123"}', host="b.test")
    put(store, "/b", b'{"v":"keep"}')
    put(store, "/old", b'{"v":"OLDVALUE123"}', started=time.time() - 30 * 86400)
    store.flush()
    assert store.forget(host="b.test") == 1 and store.prune(days=14) == 1
    assert [r["url"] for r in store.recent()] == ["https://app.test/b"] and not store.search("FORGETME123")
    with pytest.raises(ValueError):
        store.forget()
    for i in range(200):
        put(store, f"/{i}", os.urandom(20_000).hex().encode())
    store.flush()
    last = store.recent(limit=1)[0]["id"]
    assert store.prune(size=3_000_000) > 50 and store._content() <= 3_000_000 and store.recent(limit=1)[0]["id"] == last
    store.close()
    text = on_disk(tmp_path)
    assert b"FORGETME123" not in text and b"OLDVALUE123" not in text


def test_two_proxies_share_one_record(tmp_path):
    one, two = TrafficStore(tmp_path, writer=True), TrafficStore(tmp_path, writer=True)
    for i in range(200):
        put(one, f"/{i}", b"%d" % i, label="a")
        put(two, f"/{i}", b"%d" % i, label="b")
    one.close()
    two.close()
    reader = TrafficStore(tmp_path)
    assert {h["label"]: h["exchanges"] for h in reader.hosts()} == {"a": 200, "b": 200} and one.stats["lost"] == two.stats["lost"] == 0
    reader.close()


def test_a_reader_needs_an_existing_record(tmp_path):
    with pytest.raises(ValueError):
        TrafficStore(tmp_path)
    assert not list(tmp_path.iterdir())


@pytest.mark.skipif(os.name != "posix", reason="SIGKILL")
def test_record_survives_a_kill_while_writing(tmp_path):
    code = ("import sys; sys.path[:0] = [%r, %r]\n"
            "from pathlib import Path\nfrom tests.proxy.test_proxy_store import put\nfrom raven.proxy.store import TrafficStore\n"
            "s = TrafficStore(Path(%r), writer=True)\ni = 0\n"
            "while True:\n put(s, f'/{i}', b'x%%d' %% i * 500); i += 1\n if i %% 200 == 0: s.flush(); print(i, flush=True)\n"
            % (os.getcwd(), os.path.dirname(os.path.dirname(os.path.dirname(__file__))), str(tmp_path)))
    child = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE)
    child.stdout.readline()
    child.stdout.readline()
    child.send_signal(signal.SIGKILL)
    child.wait(10)
    store = TrafficStore(tmp_path)
    assert store.db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    rows = store.recent(limit=100_000)
    assert len(rows) >= 400 and store.search("x399")
    store.close()


def test_losses_are_counted_and_said(tmp_path, monkeypatch):
    said = []
    store = TrafficStore(tmp_path, writer=True, log=said.append)
    real = store.vault.url
    monkeypatch.setattr(store.vault, "url", lambda url, host: 1 / 0 if "odd" in url else real(url, host))
    put(store, "/odd")
    put(store, "/fine")
    store.flush()
    assert store.stats["lost"] == 1 and store.stats["recorded"] == 1 and "not recorded" in said[0]
    store.close()
    put(store, "/late")
    store.close()
    assert store.stats["recorded"] == 1


def test_unmasked_text_is_never_the_fallback(tmp_path, monkeypatch):
    """When masking fails, the exchange is lost rather than stored as it came."""
    store = TrafficStore(tmp_path, writer=True)
    monkeypatch.setattr(store.vault, "body", lambda *a, **k: 1 / 0)
    put(store, "/", b'{"token":"FALLBACK1234"}')
    store.flush()
    store.close()
    assert store.stats["lost"] == 1 and b"FALLBACK1234" not in on_disk(tmp_path)
