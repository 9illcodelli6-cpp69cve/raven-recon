"""The DevTools driver against a fake browser (any machine) and against an installed Chrome (where there is one)."""
import base64
import gzip
import json
import os
import socket
import stat
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

from raven.active import cdp
from raven.active.cdp import Browser, BrowserError, Tripwire, browser_flags, find_browser, unpacked
from raven.active.http import Resp, StopScan

from .lab import Lab

# A program that takes Chrome's flags and speaks enough of the protocol for these tests. It asks for every request through
# Fetch, as Chrome does, and "runs" the list of steps a page carries in <!--do [...]-->.
FAKE = r'''#!%s -SE
import base64, hashlib, json, os, re, socket, struct, sys, threading, time
from urllib.parse import parse_qs, unquote, urljoin, urlsplit
flags = dict((a.split("=", 1) + [""])[:2] for a in sys.argv[1:])
mode = os.environ.get("FAKE_MODE", "")
if os.environ.get("FAKE_LOG"):
    with open(os.environ["FAKE_LOG"], "a") as f:
        f.write(json.dumps({"argv": sys.argv[1:], "env": dict(os.environ), "pid": os.getpid()}) + "\n")
if mode == "die":
    sys.exit("cannot open display")
profile = flags["--user-data-dir"]
os.makedirs(profile, exist_ok=True)
open(os.path.join(profile, "Cookies"), "w").write("x")
lock, out_lock = threading.Lock(), threading.Lock()
pages, paused, contexts, state = {}, {}, {}, {"n": 0, "once": set()}

if "--remote-debugging-pipe" in flags:
    def write(text):
        data = text.encode() + b"\0"
        with out_lock:
            while data:
                data = data[os.write(4, data):]
    def read():
        buf = b""
        while True:
            data = os.read(3, 65536)
            if not data:
                return
            buf += data
            *whole, buf = buf.split(b"\0")
            yield from whole
else:
    srv = socket.create_server(("127.0.0.1", 0))
    open(os.path.join(profile, "DevToolsActivePort"), "w").write("%%d\n/devtools/browser/abc-1" %% srv.getsockname()[1])
    conn = srv.accept()[0]
    head = b""
    while b"\r\n\r\n" not in head:
        head += conn.recv(4096)
    assert b"Origin" not in head
    key = re.search(rb"Sec-WebSocket-Key: (\S+)", head)[1]
    accept = base64.b64encode(hashlib.sha1(key + b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest())
    conn.sendall(b"HTTP/1.1 101 Switching Protocols\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n")
    def frame(first, data):
        n = len(data)
        conn.sendall(bytes([first]) + (bytes([n]) if n < 126 else b"\x7e" + struct.pack("!H", n) if n < 65536 else b"\x7f" + struct.pack("!Q", n)) + data)
    def write(text):                            # every message in two fragments with a ping between them
        data = text.encode()
        with out_lock:
            frame(1, data[:10]); frame(0x89, b"hi"); frame(0x80, data[10:])
    def exactly(n):
        data = b""
        while len(data) < n:
            more = conn.recv(n - len(data))
            if not more:
                raise EOFError
            data += more
        return data
    def read():
        try:
            while True:
                first, n = exactly(2)
                assert n & 128, "client frames must be masked"
                n &= 127
                n = struct.unpack("!H", exactly(2))[0] if n == 126 else struct.unpack("!Q", exactly(8))[0] if n == 127 else n
                mask, data = exactly(4), exactly(n)
                if first & 15 == 1:
                    yield bytes(b ^ mask[i %% 4] for i, b in enumerate(data))
        except (EOFError, OSError):
            return

def event(method, params, sid=""):
    write(json.dumps({"method": method, "params": params, **({"sessionId": sid} if sid else {})}))

def number():
    with lock:
        state["n"] += 1
        return state["n"]

def ask(page, sid, url, kind, method="GET", body="", headers=None, frame=None):
    """One request through Fetch; None when it was refused."""
    url, _, fragment = url.partition("#")
    for _ in range(6):
        if page["fetch"] is not True:
            return None
        rid, box = "r%%d" %% number(), {"ready": threading.Event()}
        paused[rid] = box
        head = {"User-Agent": "Fake", "Accept-Encoding": "gzip, br", "Accept": "*/*", **(headers or {})}
        host = urlsplit(url).netloc
        if contexts[page["context"]].get(host):
            head["Cookie"] = "; ".join("%%s=%%s" %% c for c in contexts[page["context"]][host].items())
        request = {"url": url, "method": method, "headers": head}
        if body:
            request.update(hasPostData=True, postData=body, postDataEntries=[{"bytes": base64.b64encode(body.encode("latin-1" if "\xff" in body else "utf-8")).decode()}])
        event("Fetch.requestPaused", {"requestId": rid, "request": request, "resourceType": kind, "frameId": frame or page["frame"]}, sid)
        box["ready"].wait(20)
        answer = box.get("answer")
        if answer is None:
            return None
        for h in answer["responseHeaders"]:
            if h["name"].lower() == "set-cookie":
                name, _, value = h["value"].split(";")[0].partition("=")
                contexts[page["context"]].setdefault(host, {})[name] = value
        where = next((h["value"] for h in answer["responseHeaders"] if h["name"].lower() == "location"), "")
        if 300 <= answer["responseCode"] < 400 and where:
            url, method, body = urljoin(url, where), "GET", ""
            continue
        return answer["responseCode"], base64.b64decode(answer["body"]).decode("utf-8", "replace"), url + ("#" + fragment if fragment else ""), answer
    return None

def call(page, sid, text):
    m = re.search(r"(\w+)\('(\w+)'\)", text)
    if m and m[1] in page["bindings"]:
        event("Runtime.bindingCalled", {"name": m[1], "payload": m[2], "executionContextId": page["world"]}, sid)
    page["hooked"] = [{"sink": "Element.innerHTML", "stack": "at render (http://x/app.js:3:5)"}] if m and m[2] in page["hook"] else []

def source(page, name):
    kind, _, key = name.partition(":")
    u = urlsplit(page["url"])
    if kind == "query":
        return parse_qs(u.query, keep_blank_values=True).get(key, [""])[0]
    if kind == "hash":
        return unquote(u.fragment)
    return page["name"] if kind == "name" else unquote(page["referrer"]).partition("q=")[2]

def sink(page, sid, step):
    value, kind = source(page, step["source"]), step["sink"]
    if kind == "html" and re.search(r"<img [^>]*onerror=", value):
        call(page, sid, value.split("onerror=", 1)[1])
    elif kind == "url" and value.startswith("javascript:"):
        call(page, sid, value)
    elif kind == "link" and value.startswith("javascript:"):
        page["links"].append(value)
    elif kind == "string" and value.startswith("'-"):
        call(page, sid, value)
    elif kind == "once" and "('" in value and page["url"].split("?")[0] not in state["once"]:
        state["once"].add(page["url"].split("?")[0])
        call(page, sid, value)
    elif kind == "greedy":                      # a page that calls whatever function name it finds
        m = re.search(r"(rv\w+)..(\w+)", value)
        if m:
            call(page, sid, "%%s('%%s')" %% m.groups())

def run(page, sid, steps):
    for step in steps:
        if "fetch" in step:
            got = ask(page, sid, urljoin(page["url"], step["fetch"]), step.get("kind", "Fetch"), step.get("method", "GET"), step.get("body", ""), step.get("headers"))
            for key in ("ok", "failed"):
                if step.get(key) and (got is not None) == (key == "ok"):
                    page["html"] += step[key]
        elif "ws" in step:
            event("Network.webSocketCreated", {"requestId": "w", "url": step["ws"]}, sid)
            around(urlsplit(step["ws"]).netloc)
        elif "around" in step:                  # traffic that interception does not see
            around(step["around"])
        elif "push" in step:
            page["url"] = urljoin(page["url"], step["push"])
            event("Page.navigatedWithinDocument", {"frameId": page["frame"], "url": page["url"]}, sid)
        elif "html" in step:
            page["html"] += step["html"]
        elif "clickable" in step:
            page["items"] = step["clickable"]
        elif "dialog" in step:
            page["dialog"] = threading.Event()
            event("Page.javascriptDialogOpening", {"type": step["dialog"], "message": "?"}, sid)
            page["html"] += "<p>dialog %%s</p>" %% (page["dialog"].wait(5) and page["accepted"])
        elif "popup" in step:
            event("Page.windowOpen", {"url": urljoin(page["url"], step["popup"]), "windowName": ""}, sid)
            target = "P%%d" %% number()
            event("Target.attachedToTarget", {"sessionId": "S" + target, "waitingForDebugger": True, "targetInfo": {
                "targetId": target, "type": "page", "url": "", **({"openerId": page["target"]} if step.get("opener", True) else {})}})
        elif "frame" in step:
            target = "F%%d" %% number()
            child = {**page, "frame": target, "fetch": None, "bindings": set(), "go": threading.Event(), "target": target, "url": "", "html": ""}
            pages["S" + target] = child
            event("Target.attachedToTarget", {"sessionId": "S" + target, "waitingForDebugger": True,
                                              "targetInfo": {"targetId": target, "type": step.get("type", "iframe"), "url": ""}}, sid)
            child["go"].wait(5)
            load(child, "S" + target, urljoin(page["url"], step["frame"]), step.get("origin"))
        elif "error" in step:
            event("Runtime.exceptionThrown", {"exceptionDetails": {"text": "Uncaught", "exception": {"description": step["error"]}}}, sid)
            event("Runtime.consoleAPICalled", {"type": "log", "args": [{"value": "not an error"}]}, sid)
        elif "render" in step:
            page["render"] = step["render"]
        elif "raw" in step:
            write(step["raw"])
        elif "event" in step:
            event(step["event"], step["params"], sid)
        elif "sink" in step:
            sink(page, sid, step)
        elif "crash" in step:
            event("Inspector.targetCrashed", {}, sid)
            time.sleep(0.2)
        elif "exit" in step:
            os._exit(1)
        elif "sleep" in step:
            time.sleep(step["sleep"])

def around(netloc):
    host, _, port = flags["--proxy-server"].removeprefix("http://").partition(":")
    with socket.create_connection((host, int(port)), 5) as s:
        s.sendall(("CONNECT %%s HTTP/1.1\r\nHost: %%s\r\n\r\n" %% (netloc, netloc)).encode())
        assert b" 403 " in s.recv(200)

def load(page, sid, url, origin=None):
    got = ask(page, sid, url, "Document", headers={"Referer": page["referrer"]} if page["referrer"] else None)
    if got is None:
        return "net::ERR_BLOCKED_BY_CLIENT"
    page.update(url=got[2], html=got[1], items=[], links=[], render={}, world=number(), hooked=[])
    event("Runtime.executionContextCreated", {"context": {"id": page["world"], "origin": origin or "%%s://%%s" %% urlsplit(got[2])[:2]}}, sid)
    event("Page.frameNavigated", {"frame": {"id": page["frame"], "url": got[2].split("#")[0], "urlFragment": got[2][len(got[2].split("#")[0]):]}}, sid)
    for kind, src in [("Script", s) for s in re.findall(r'<script src="([^"]+)"', got[1])] + [("Image", s) for s in re.findall(r'<img src="([^"]+)"', got[1])]:
        script = ask(page, sid, urljoin(got[2], src), kind)
        if script and kind == "Script":
            run(page, sid, json.loads(script[1] or "[]"))
    for steps in re.findall(r"<!--do (.*?)-->", got[1], re.S):
        run(page, sid, json.loads(steps))
    event("Page.loadEventFired", {"timestamp": 1}, sid)
    return ""

def navigate(n, page, sid, p):
    page["referrer"] = p.get("referrer", "")
    error = load(page, sid, p["url"])
    write(json.dumps({"id": n, "result": {"frameId": page["frame"], **({"errorText": error} if error else {})}, "sessionId": sid}))

def evaluate(page, sid, text):
    what = re.search(r"/\*raven:([\w-]+)\*/", text)
    what = what[1] if what else text
    if what == "html":
        return page["html"]
    if what == "clickable":
        return [{k: v for k, v in i.items() if k != "do"} for i in page["items"]]
    if what == "click":
        i = int(re.search(r"ravenItems \|\| \[\]\)\[(\d+)\]", text)[1])
        threading.Thread(target=run, args=(page, sid, page["items"][i].get("do", [])), daemon=True).start()
        return True
    if what == "click-url":
        token = re.search(r'includes\("(\w+)"\)', text)[1]
        hits = [v for v in page["links"] if token in v]
        for v in hits:
            call(page, sid, v)
        return len(hits)
    if what == "sinks":
        return page["hooked"]
    if what == "render":
        return page["render"]
    return {"echo": text}

def answer(n, sid, method, p):
    page = pages.get(sid)
    if method == "Browser.getVersion":
        return {"product": "FakeChrome/1.0"}
    if method == "Target.createBrowserContext":
        cid = "C%%d" %% number()
        contexts[cid] = {}
        return {"browserContextId": cid}
    if method == "Target.createTarget":
        target = "T%%d" %% number()
        pages["S" + target] = {"target": target, "frame": target, "context": p["browserContextId"], "fetch": None, "bindings": set(), "go": threading.Event(),
                               "url": "about:blank", "html": "", "name": "", "referrer": "", "hook": "", "hooked": [], "items": [], "links": [], "render": {}, "world": 0}
        event("Target.attachedToTarget", {"sessionId": "S" + target, "waitingForDebugger": True,
                                          "targetInfo": {"targetId": target, "type": "page", "url": "about:blank", "browserContextId": p["browserContextId"]}})
        return {"targetId": target}
    if method == "Target.closeTarget":
        event("Target.detachedFromTarget", {"sessionId": "S" + p["targetId"]})
        return {"success": True}
    if method == "Fetch.enable":
        if mode == "nofetch":
            raise ValueError("'Fetch.enable' wasn't found")
        page["fetch"] = p["patterns"] == [{"urlPattern": "*", "requestStage": "Request"}]
    elif method == "Runtime.runIfWaitingForDebugger":
        page["go"].set()
    elif method in ("Fetch.fulfillRequest", "Fetch.failRequest", "Fetch.continueRequest"):
        box = paused.pop(p["requestId"], None)
        if box is None:
            raise ValueError("Invalid InterceptionId.")
        if method == "Fetch.fulfillRequest":
            if p["responseCode"] == 299:
                paused[p["requestId"]] = box
                raise ValueError("Invalid http status code or phrase")
            box["answer"] = p
        else:
            box["failed"] = p.get("errorReason", "continued")
            if os.environ.get("FAKE_FAILS"):
                with open(os.environ["FAKE_FAILS"], "a") as f:
                    f.write(box["failed"] + "\n")
        box["ready"].set()
    elif method == "Runtime.addBinding":
        page["bindings"].add(p["name"])
    elif method == "Page.addScriptToEvaluateOnNewDocument":
        m = re.search(r"window\.name = (\".*\");\n", p["source"])
        if m:
            page["name"] = json.loads(m[1])
        else:
            page["hook"] = p["source"]
    elif method == "Page.createIsolatedWorld":
        return {"executionContextId": 7000}
    elif method == "Page.handleJavaScriptDialog":
        page["accepted"] = p["accept"]
        page["dialog"].set()
    elif method == "Runtime.evaluate":
        if "HANG" in p["expression"]:
            return None
        if "THROW" in p["expression"]:
            return {"result": {"type": "object"}, "exceptionDetails": {"text": "Uncaught"}}
        return {"result": {"type": "object", "value": evaluate(page, sid, p["expression"])}}
    return {}

if os.environ.get("FAKE_BIG"):
    event("Log.noise", {"text": "x" * int(os.environ["FAKE_BIG"])})
for raw in read():
    if mode == "silent":
        continue
    m = json.loads(raw)
    sid = m.get("sessionId", "")
    if m["method"] == "Browser.close" and mode != "stubborn":
        break
    if m["method"] == "Page.navigate":
        threading.Thread(target=navigate, args=(m["id"], pages[sid], sid, m["params"]), daemon=True).start()
        continue
    try:
        result = answer(m["id"], sid, m["method"], m["params"])
    except ValueError as exc:
        write(json.dumps({"id": m["id"], "error": {"code": -32000, "message": str(exc)}}))
        continue
    if result is not None:
        write(json.dumps({"id": m["id"], "result": result, **({"sessionId": sid} if sid else {})}))
if mode == "stubborn":
    time.sleep(60)
os._exit(0)
'''

posix = pytest.mark.skipif(os.name == "nt", reason="the fake browser is a script with a shebang line")
CHROME = find_browser()
real = pytest.mark.skipif(not CHROME, reason="no Chrome, Chromium or Edge on this machine")
HTML = {"Content-Type": "text/html; charset=utf-8"}


def do(*steps, html="") -> str:
    """Steps for the fake browser, as a comment that a real one ignores."""
    return html + "<!--do " + json.dumps(steps) + "-->"


def page(*steps, html="", **headers):
    return lambda r: (200, {**HTML, **{k.replace("_", "-"): v for k, v in headers.items()}}, do(*steps, html=html))


@pytest.fixture
def fake(tmp_path, monkeypatch):
    """A fake browser chosen with RAVEN_BROWSER. ``log()`` lists its launches, ``fails()`` the reasons of refused requests."""
    script = tmp_path / "fake-chrome"
    script.write_text(FAKE % sys.executable)
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    home = tmp_path / "tmp"
    home.mkdir()
    monkeypatch.setenv("RAVEN_BROWSER", str(script))
    monkeypatch.setenv("FAKE_LOG", str(tmp_path / "log"))
    monkeypatch.setenv("FAKE_FAILS", str(tmp_path / "fails"))
    monkeypatch.setattr(cdp.tempfile, "tempdir", str(home))
    monkeypatch.setattr(cdp, "IDLE", 0.05)
    real = cdp.child_env                        # an allow-list: the settings of the fake need a way through
    monkeypatch.setattr(cdp, "child_env", lambda **kw: {**real(**kw), **{k: v for k, v in os.environ.items() if k.startswith("FAKE_")}})

    class Fake:
        path, temp = str(script), home

        @staticmethod
        def log():
            return [json.loads(x) for x in (tmp_path / "log").read_text().splitlines()]

        @staticmethod
        def fails():
            f = tmp_path / "fails"
            return f.read_text().split() if f.exists() else []
    yield Fake
    assert list(home.iterdir()) == [], "a browser profile was left behind"


def gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    return False


def paths(lab):
    return [h.raw_path for h in lab.hits]


# ── parts ────────────────────────────────────────────────────────────────────

def test_find_browser(tmp_path, monkeypatch):
    monkeypatch.delenv("RAVEN_BROWSER", raising=False)
    monkeypatch.setattr(cdp, "LINUX", ())
    monkeypatch.setattr(cdp.sys, "platform", "linux")
    monkeypatch.setenv("PATH", str(tmp_path))
    assert find_browser() == ""
    for name in ("chromium", "google-chrome"):
        (tmp_path / name).write_text("#!/bin/sh\n")
        (tmp_path / name).chmod(0o755)
    assert find_browser() == str(tmp_path / "google-chrome")
    direct = tmp_path / "opt-chrome"
    direct.write_text("")
    monkeypatch.setattr(cdp, "LINUX", (str(direct),))
    assert find_browser() == str(tmp_path / "google-chrome"), "a file that cannot run is no browser"
    direct.chmod(0o755)
    assert find_browser() == str(direct)
    monkeypatch.setenv("RAVEN_BROWSER", "chromium")
    assert find_browser() == str(tmp_path / "chromium")
    monkeypatch.setenv("RAVEN_BROWSER", "/no/such/browser")
    assert find_browser() == "", "a wrong choice must not fall back to another browser"


def test_flags_leave_no_way_out():
    flags = browser_flags("/p", 4711, pipe=True, root=False)
    assert "--proxy-server=http://127.0.0.1:4711" in flags and "--proxy-bypass-list=<-loopback>" in flags
    assert any(f.startswith("--host-resolver-rules=MAP * ~NOTFOUND") for f in flags)
    assert "--no-sandbox" not in flags and "--remote-debugging-pipe" in flags
    assert "--no-sandbox" in browser_flags("/p", 1, pipe=False, root=True)


def test_tripwire_refuses_and_counts():
    wire = Tripwire()
    try:
        for line in (b"CONNECT evil.example:443 HTTP/1.1", b"GET http://tracker.example/x?token=1 HTTP/1.1", b"\xff\xfe", b""):
            with socket.create_connection(("127.0.0.1", wire.port), 5) as s:
                s.sendall(line + b"\r\n\r\n")
                assert s.recv(100).startswith(b"HTTP/1.1 403")
        assert dict(wire.refused) == {"evil.example:443": 1, "tracker.example": 1}
    finally:
        wire.close()


def test_unpacked_bodies():
    raw = gzip.compress(b"hello")
    assert unpacked(Resp(True, 200, {"content-encoding": "gzip"}, raw=raw)) == b"hello"
    assert unpacked(Resp(True, 200, {"content-encoding": "gzip"}, raw=raw[:-4])) == b"hello"
    assert unpacked(Resp(True, 200, {"content-encoding": "deflate"}, raw=cdp.zlib.compress(b"hi"))) == b"hi"
    assert unpacked(Resp(True, 200, {}, body="é")) == "é".encode()
    assert len(unpacked(Resp(True, 200, {"content-encoding": "gzip"}, raw=gzip.compress(b"0" * (cdp.MAX_BODY + 9))))) == cdp.MAX_BODY
    for coding, data in (("br", b"x"), ("gzip", b"not gzip")):
        with pytest.raises(ValueError):
            unpacked(Resp(True, 200, {"content-encoding": coding}, raw=data))


@pytest.mark.parametrize("frames, message", [
    (b"\x81\x85aaaahello", "malformed"),                                     # a server must not mask
    (b"\x80\x01x", "malformed"),                                             # a continuation of nothing
    (b"\x81\x7f" + struct.pack("!Q", 1 << 40), "oversized"),
    (b"\x09\x01x", "malformed"),                                             # a fragmented ping
])
def test_websocket_client_rejects_bad_frames(frames, message):
    with socket.create_server(("127.0.0.1", 0)) as srv:
        def serve():
            sock, _ = srv.accept()
            with sock:
                key = [x for x in sock.recv(4096).split(b"\r\n") if x.startswith(b"Sec-WebSocket-Key")][0].split(b": ")[1]
                accept = base64.b64encode(cdp.hashlib.sha1(key + cdp._WS_GUID).digest())
                sock.sendall(b"HTTP/1.1 101 x\r\nsec-websocket-accept: " + accept + b"\r\n\r\n" + frames)
                sock.recv(10)
        threading.Thread(target=serve, daemon=True).start()
        ws = cdp.WebSocketTransport(srv.getsockname()[1], "/x")
        try:
            with pytest.raises(BrowserError, match=message):
                list(ws.messages())
        finally:
            ws.close()


def test_websocket_client_needs_a_real_handshake():
    with socket.create_server(("127.0.0.1", 0)) as srv:
        def serve():
            sock, _ = srv.accept()
            with sock:
                sock.recv(4096)
                sock.sendall(b"HTTP/1.1 101 x\r\nsec-websocket-accept: wrong\r\n\r\n")
        threading.Thread(target=serve, daemon=True).start()
        with pytest.raises(BrowserError, match="refused"):
            cdp.WebSocketTransport(srv.getsockname()[1], "/x")


# ── life cycle ───────────────────────────────────────────────────────────────

@posix
@pytest.mark.parametrize("pipe", [True, False])
def test_launch_load_close(fake, monkeypatch, pipe):
    monkeypatch.setenv("MY_API_TOKEN", "hidden")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:1")
    monkeypatch.setenv("FAKE_BIG", "300000")
    lab = Lab({"/": page(html="<title>é</title>" + "x" * 200_000)})
    with lab.session() as s:
        with Browser(s, pipe=pipe) as b:
            assert b.version == "FakeChrome/1.0"
            with b.page() as p:
                assert p.goto(lab.url("/#frag"), 5) == ""
                assert p.document.status == 200 and p.url == lab.url("/#frag") and not p.busy
                assert p.html().startswith("<title>é</title>xxx") and len(p.html()) > 200_000
        launch = fake.log()[0]
        assert paths(lab) == ["/"] and s.client.sent == 1
    assert gone(launch["pid"])
    assert "MY_API_TOKEN" not in launch["env"] and "RAVEN_BROWSER" not in launch["env"] and "PATH" in launch["env"] and "HTTPS_PROXY" not in launch["env"]
    root = os.geteuid() == 0
    assert ("--no-sandbox" in launch["argv"]) == root == any("--no-sandbox" in n for n in b.notes)
    assert b.conn.faults == 0


@posix
def test_a_browser_that_does_not_start_says_why(fake, monkeypatch):
    lab = Lab({})
    with lab.session() as s:
        monkeypatch.setenv("FAKE_MODE", "die")
        for pipe in (True, False):
            with pytest.raises(BrowserError, match="did not start.*cannot open display"):
                Browser(s, pipe=pipe)
        monkeypatch.setenv("FAKE_MODE", "silent")
        monkeypatch.setattr(cdp, "START_SECONDS", 0.3)
        monkeypatch.setattr(cdp, "CLOSE_SECONDS", 0.1)
        with pytest.raises(BrowserError, match="no answer"):
            Browser(s)
        assert all(gone(x["pid"]) for x in fake.log())
        monkeypatch.setenv("RAVEN_BROWSER", "/no/such")
        with pytest.raises(BrowserError, match="RAVEN_BROWSER does not name"):
            Browser(s)


@posix
def test_a_stubborn_browser_is_killed(fake, monkeypatch):
    monkeypatch.setenv("FAKE_MODE", "stubborn")
    monkeypatch.setattr(cdp, "CLOSE_SECONDS", 0.1)
    with Lab({}).session() as s:
        with pytest.raises(RuntimeError, match="mine"):
            with Browser(s):
                raise RuntimeError("mine")
    assert gone(fake.log()[0]["pid"])


@posix
def test_no_page_without_interception(fake, monkeypatch):
    monkeypatch.setenv("FAKE_MODE", "nofetch")
    lab = Lab({"/": page()})
    with lab.session() as s, Browser(s) as b:
        with pytest.raises(BrowserError, match="Fetch.enable"):
            b.page()
        assert lab.hits == []


@posix
def test_a_lost_browser_is_an_error_not_a_hang(fake):
    lab = Lab({"/": page({"exit": 1})})
    with lab.session() as s, Browser(s) as b:
        p = b.page()
        started = time.monotonic()
        with pytest.raises(BrowserError, match="ended the connection"):
            p.goto(lab.url("/"), 30)
        assert time.monotonic() - started < 5 and b.conn.closed
        with pytest.raises(BrowserError):
            b.page()


# ── the gate ─────────────────────────────────────────────────────────────────

@posix
def test_only_in_scope_reads_are_sent(fake):
    lab = Lab({"/": page({"fetch": "/api/me", "headers": {"X-App": "1"}}, {"fetch": "/api/save", "method": "POST", "body": "a=1", "failed": "<p>held"},
                         {"fetch": "http://other.example/track?id=5", "failed": "<p>other"}, {"fetch": "http://127.0.0.1:1/x", "failed": "<p>port"},
                         {"fetch": "file:///etc/passwd", "failed": "<p>file"}, {"fetch": "/logout", "failed": "<p>out"},
                         {"fetch": "/sw.js", "kind": "Other", "headers": {"Service-Worker": "script"}, "failed": "<p>sw"},
                         {"fetch": "/events", "kind": "EventSource", "failed": "<p>es"}, {"fetch": "data:text/plain,x"},
                         {"fetch": "/bin", "method": "QUERY", "body": "\xff\xfe", "failed": "<p>bin"}, {"ws": "ws://127.0.0.1:9/live"},
                         {"around": "update.example:443"}, html='<script src="https://cdn.example/lib.js?v=1"></script><img src="/logo.png">'),
               "/api/me": lambda r: (200, {"Content-Type": "application/json"}, "{}")})
    with lab.session() as s:
        with Browser(s, refuse=lambda u: u.endswith("/logout")) as b, b.page() as p:
            assert p.goto(lab.url("/"), 5) == ""
            html = p.html()
            requests, held, streams = [(r["request"].method, r["request"].url, r["type"], r["status"]) for r in p.requests], p.held, p.streams
        t = b.traffic()
    assert paths(lab) == ["/", "/api/me"] and s.client.sent == 2
    assert lab.hits[1].headers["x-app"] == "1" and lab.hits[1].headers["accept-encoding"] == "identity"
    assert requests == [("GET", lab.url("/"), "Document", 200), ("GET", lab.url("/api/me"), "Fetch", 200)]
    assert [(r.method, r.url, r.body) for r in held] == [("POST", lab.url("/api/save"), "a=1")]
    assert streams == [lab.url("/events"), "ws://127.0.0.1:9/live"]
    assert all(f"<p>{x}" in html for x in ("held", "other", "port", "file", "out", "sw", "es", "bin"))
    blocked = t["blocked"]
    assert blocked["third_party_script"] == {"https://cdn.example/lib.js": 1}
    assert blocked["out_of_scope"] == {"cdn.example": 1, "other.example": 1, "127.0.0.1": 1}
    assert blocked["state_changing"] == {f"POST {lab.url('/api/save')}": 1}
    assert set(blocked) == {"third_party_script", "out_of_scope", "state_changing", "scheme", "destructive", "service_worker", "event_stream",
                            "media", "body", "websocket"}
    assert t["refused_by_second_layer"] == {"127.0.0.1:9": 1, "update.example:443": 1}
    assert set(fake.fails()) == {"BlockedByClient", "continued"}


@posix
def test_writes_need_permission_and_media_a_wish(fake):
    lab = Lab({"/": page({"fetch": "/save", "method": "POST", "body": "né=1", "headers": {"Content-Type": "text/plain"}}, html='<img src="/a.png">'),
               "/save": lambda r: "ok", "/a.png": lambda r: (200, {"Content-Type": "image/png"}, b"\x89PNG")})
    with lab.session(allow=("safe", "state_changing")) as s, Browser(s, media=True) as b, b.page() as p:
        assert p.goto(lab.url("/"), 5) == ""
        assert sorted(paths(lab)) == ["/", "/a.png", "/save"]
        assert next(h for h in lab.hits if h.path == "/save").headers["content-length"] == "5"
        assert "state_changing" not in b.blocked


@posix
def test_redirects_are_checked_at_every_hop(fake):
    lab = Lab({"/a": lambda r: (302, {"Location": "/b"}, ""), "/b": page(html="here"),
               "/out": lambda r: (302, {"Location": "http://other.example/x"}, "")})
    with lab.session() as s, Browser(s) as b, b.page() as p:
        assert p.goto(lab.url("/a"), 5) == "" and p.url == lab.url("/b") and p.document.body.startswith("here")
        assert "ERR_BLOCKED_BY_CLIENT" in p.goto(lab.url("/out"), 5)
        assert p.document.status == 302 and b.blocked["out_of_scope"] == {"other.example": 1}


@posix
def test_session_and_cookies(fake):
    """The operator's header wins, cookies of the site are added, and neither goes to a host nobody named."""
    lab = Lab({"/": page({"fetch": "/api", "headers": {"Authorization": "Bearer page", "X-Id": "page"}}, Set_Cookie="lang=en; Path=/"),
               "/api": lambda r: (200, {"Set-Cookie": "sid=rotated"}, ""), "/2": page()})
    own = {"Cookie": "sid=operator; a=1", "Authorization": "Bearer operator", "X-Id": "operator", "User-Agent": "Program-Agent"}
    with lab.session(headers=own) as s, Browser(s) as b:
        with b.page() as p:
            p.goto(lab.url("/"), 5)
            p.goto(lab.url("/2"), 5)
        first, api, second = lab.hits
        assert first.cookies == {"sid": "operator", "a": "1"} and first.headers["user-agent"] == "Program-Agent"
        assert api.cookies == {"sid": "operator", "a": "1", "lang": "en"}
        assert api.headers["authorization"] == "Bearer operator" and api.headers["x-id"] == "operator"
        assert second.cookies == {"sid": "rotated", "a": "1", "lang": "en"}
        s.client.bind_credentials(hosts=["elsewhere.example"])
        lab.hits.clear()
        with b.page() as p:
            p.goto(lab.url("/"), 5)
        assert lab.hits[0].cookies == {} and lab.hits[1].cookies == {"lang": "en"}, "a new page starts with empty storage"
        assert lab.hits[1].headers["authorization"] == "Bearer page" and lab.hits[1].headers["x-id"] == "operator"


@posix
def test_budget_and_stop_end_the_wait(fake):
    lab = Lab({"/": page({"fetch": "/1"}, {"fetch": "/2"}, {"fetch": "/3"})})
    with lab.session(budget=2) as s:
        with pytest.raises(StopScan, match="budget"), Browser(s) as b:
            b.page().goto(lab.url("/"), 10)
        assert paths(lab) == ["/", "/1"]
    lab = Lab({"/": page({"sleep": 20})})
    with lab.session() as s:
        threading.Timer(0.3, s.client.stop.set).start()
        started = time.monotonic()
        with pytest.raises(StopScan), Browser(s) as b:
            b.page().goto(lab.url("/"), 30)
        assert time.monotonic() - started < 8


@posix
def test_limits_cache_and_odd_answers(fake, monkeypatch):
    monkeypatch.setattr(cdp, "MAX_PAGE_REQUESTS", 6)
    lab = Lab({"/": page(*({"fetch": f"/n/{i}"} for i in range(9)), html='<script src="/app.js"></script><script src="/app.js?2"></script>'),
               "/n/*": lambda r: "x", "/app.js": lambda r: (200, {"Cache-Control": "no-store"} if r.query_all or "?" in r.raw_path else {}, "[]"),
               "/odd": page({"fetch": "/299"}, {"fetch": "/br", "failed": "<p>br"}, {"fetch": "/gz", "ok": "<p>gz"}, {"fetch": "/999", "failed": "<p>999"}),
               "/299": lambda r: (299, {}, ""), "/999": lambda r: (999, {}, ""),
               "/br": lambda r: (200, {"Content-Encoding": "br"}, b"?"), "/gz": lambda r: (200, {"Content-Encoding": "gzip"}, gzip.compress(b"ok"))})
    with lab.session() as s, Browser(s) as b, b.page() as p:
        p.goto(lab.url("/"), 5)
        assert len(lab.hits) == 6 and sum(b.blocked["page_limit"].values()) == 6
        p.goto(lab.url("/"), 5)
        assert paths(lab).count("/app.js") == 1 and paths(lab).count("/app.js?2") == 2
        p.goto(lab.url("/odd"), 5)
        html = p.html()
        assert "<p>br" in html and "<p>gz" in html and "<p>999" in html
        assert "Failed" in fake.fails(), "an answer the browser does not take must not leave the request waiting"


@posix
def test_dialogs_popups_frames_and_workers(fake):
    lab = Lab({"/": page({"dialog": "confirm"}, {"dialog": "beforeunload"}, {"popup": "/pop"}, {"popup": "/pop2", "opener": False},
                         {"frame": "/inner"}, {"frame": "/worker.js", "type": "worker"}, {"error": "TypeError: x is null"}),
               "/inner": page({"event": "Runtime.bindingCalled", "params": {"name": "tell", "payload": "inner", "executionContextId": 1}},
                              {"event": "Runtime.bindingCalled", "params": {"name": "other", "payload": "no"}}), "/worker.js": page()})
    with lab.session() as s, Browser(s) as b, b.page() as p:
        p.bind("tell")
        assert p.goto(lab.url("/"), 5) == ""
        html = p.html()
        assert "dialog False" in html and "dialog True" in html
        assert b.blocked["popup"]["closed"] == 2 and p.windows == [lab.url("/pop"), lab.url("/pop2")]
        assert paths(lab) == ["/", "/inner", "/worker.js"] and p.url == lab.url("/") and p.document.body.startswith("<!--do")
        assert p.calls == [("tell", "inner", "")] and p.console == ["TypeError: x is null"]


@posix
def test_hostile_messages_and_scripts(fake):
    junk = [{"event": "Fetch.requestPaused", "params": {"requestId": "x1"}}, {"event": "Fetch.requestPaused", "params": {"requestId": 5, "request": [1]}},
            {"event": "Page.frameNavigated", "params": {"frame": 3}}, {"event": "Runtime.exceptionThrown", "params": {"exceptionDetails": "x"}},
            {"event": "Target.attachedToTarget", "params": {}}, {"raw": "[1]"}, {"raw": "not json"}, {"raw": "[" * 100_000},
            {"raw": '{"id":"a","result":1}'}, {"raw": '{"id":999999,"result":{}}'}, {"raw": '{"method":"x","params":7}'}]
    lab = Lab({"/": page(*junk, html="fine")})
    with lab.session() as s, Browser(s) as b, b.page() as p:
        assert p.goto(lab.url("/"), 5) == "" and p.html().startswith("fine")
        assert b.conn.faults > 3 and paths(lab) == ["/"]
        with pytest.raises(BrowserError, match="script error"):
            p.eval("THROW")
        with pytest.raises(BrowserError, match="no answer"):
            p.call("Runtime.evaluate", {"expression": "HANG"}, 0.1)
        assert p.eval("1", isolated=False) == {"echo": "1"}


@posix
def test_slow_busy_and_crashed_pages(fake):
    lab = Lab({"/busy": page({"sleep": 5}), "/crash": page({"crash": 1}), "/never": lambda r: time.sleep(0.5) or "late"})
    with lab.session() as s, Browser(s) as b:
        p = b.page()
        assert p.goto(lab.url("/busy"), 0.3) == "" and p.busy
        q = b.page()
        assert q.goto(lab.url("/never"), 0.1) == "the page did not load in time"
        assert b.page().goto(lab.url("/crash"), 5) == "the page crashed"


# ── an installed browser ─────────────────────────────────────────────────────

def eventually(condition, seconds=10.0) -> bool:
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(0.1)
    return True


def why(b, p=None):
    """What a failing test on another machine needs to say."""
    return json.dumps({"browser": b.version, "path": CHROME, "traffic": b.traffic(), "faults": b.conn.faults, **({} if p is None else {
        "url": p.url, "busy": p.busy, "console": p.console, "committed": p.committed, "loaded": p.loaded, "inflight": p.inflight,
        "document": p.document and (p.document.status, p.document.body[:300]), "origins": [str(v) for v in p.origins.values()][:10],
        "sent": [(r["request"].method, r["request"].url, r["type"], r["status"]) for r in p.requests][:40]})}, indent=1, default=str)


@real
def test_real_page_scripts_fetch_and_cookies():
    lab = Lab({"/": page(html="""<title>t</title><script src="/app.js"></script>""", Set_Cookie="lang=en; Path=/"),
               "/app.js": lambda r: (200, {"Content-Type": "text/javascript"}, """
                    fetch("/api/one", {headers: {"X-App": "1"}}).then(r => r.json()).then(d => {
                      document.body.insertAdjacentHTML("beforeend", `<p id="got">${d.value} ${document.cookie}</p>`);
                      console.error("from the page"); history.pushState({}, "", "/route/7"); });"""),
               "/api/one": lambda r: (200, {"Content-Type": "application/json"}, '{"value": "seen"}')})
    with lab.session(headers={"Cookie": "sid=operator"}) as s, Browser(s) as b, b.page() as p:
        error = p.goto(lab.url("/"), 30)
        assert error == "" and not p.busy, error + why(b, p)
        assert '<p id="got">seen lang=en</p>' in p.html(), why(b, p)
        assert sorted(paths(lab)) == ["/", "/api/one", "/app.js"], why(b, p)
        api = next(h for h in lab.hits if h.path == "/api/one")
        assert api.headers["x-app"] == "1" and api.cookies == {"sid": "operator", "lang": "en"}, (api.headers, why(b, p))
        assert p.routes == [lab.url("/route/7")] and p.url == lab.url("/route/7"), why(b, p)
        assert any("from the page" in c for c in p.console), why(b, p)
        assert p.eval("location.href") == lab.url("/route/7") == p.eval("location.href", isolated=False)


@real
def test_real_browser_reaches_nothing_by_itself():
    """Every way out a page has ends at the gate or at the dead-end proxy. A second server counts what leaks."""
    other = Lab({"*": lambda r: "leak"})
    lab = Lab({"/": lambda r: (200, HTML, """<link rel="dns-prefetch" href="//leak.example"><link rel="preconnect" href="%(o)s">
        <link rel="stylesheet" href="%(o)s/s.css"><script src="%(o)s/lib.js?x=1"></script><img src="%(o)s/i.png"><iframe src="%(o)s/frame"></iframe>
        <iframe src="/inner"></iframe><img src="/own.png"><script>
        const done = (k) => () => document.body.insertAdjacentHTML("beforeend", `<i>${k}</i>`);
        fetch("%(o)s/fetch").catch(done("fetch"));
        fetch("/save", {method: "POST", body: "a=1"}).catch(done("post"));
        fetch("file:///etc/hostname").catch(done("file"));
        navigator.sendBeacon("%(o)s/beacon", "x");
        new WebSocket("%(w)s/ws").onerror = done("ws");
        new EventSource("/events").onerror = done("events");
        new Worker(URL.createObjectURL(new Blob([`fetch("%(o)s/worker").catch(() => postMessage(1))`]))).onmessage = done("worker");
        try { window.open("%(o)s/popup"); } catch (e) {}
        alert("blocks until it is dismissed"); done("dialog")();
        </script>""" % {"o": other.base, "w": other.base.replace("http", "ws")}),
        "/inner": lambda r: (200, HTML, f'<script>fetch("{other.base}/inner").catch(() => 0); fetch("/from-inner")</script>'),
        "/from-inner": lambda r: "ok"})
    try:
        with lab.session() as s:
            with Browser(s) as b, b.page() as p:
                error = p.goto(lab.url("/"), 30)
                ways = ("fetch", "post", "file", "ws", "events", "worker", "dialog")
                eventually(lambda: all(f"<i>{k}</i>" in p.html() for k in ways))
                html, state = p.html(), why(b, p)
            assert error == "", error + state
            assert paths(other) == [], "traffic left the scope\n" + state
            assert sorted(set(paths(lab))) == ["/", "/events", "/from-inner", "/inner"], state
            missing = [k for k in ways if f"<i>{k}</i>" not in html]
            assert not missing, (missing, state)
            assert list(b.blocked["third_party_script"]) == [other.url("/lib.js")], state
            assert [r.method for r in p.held][:1] == ["POST"], state
            assert other.base.replace("http", "ws") + "/ws" in p.streams, state
    finally:
        other.close()


@real
def test_real_redirects_and_errors():
    lab = Lab({"/a": lambda r: (302, {"Location": "/b?x=1"}, ""), "/b": page(html="<p>here"),
               "/out": lambda r: (302, {"Location": "http://other.example/x"}, ""), "/js": page(html='<script>location = "/b?x=2"</script>'),
               "/gone": lambda r: (404, HTML, "<p>no such page"), "/file": lambda r: (200, {
                   "Content-Type": "application/octet-stream", "Content-Disposition": "attachment; filename=x.bin"}, b"data")})
    with lab.session() as s, Browser(s) as b, b.page() as p:
        assert p.goto(lab.url("/a"), 30) == "" and p.url == lab.url("/b?x=1") and "here" in p.html(), why(b, p)
        assert p.goto(lab.url("/js#f"), 30) == "" and p.url == lab.url("/b?x=2"), why(b, p)
        assert p.goto(lab.url("/gone"), 30) == "" and p.document.status == 404 and "no such page" in p.html(), why(b, p)
        error = p.goto(lab.url("/out"), 30)
        assert "BLOCKED_BY_CLIENT" in error and "other.example" in b.blocked["out_of_scope"], error + why(b, p)
        assert p.goto(lab.url("/file"), 30), "a download must not count as a page " + why(b, p)
        assert p.goto(lab.url("/b"), 30) == "" and "here" in p.html(), "the tab is not usable after a refused page " + why(b, p)


@real
def test_real_binding_isolated_world_and_storage():
    lab = Lab({"/": page(html="""<script>Document.prototype.querySelectorAll = () => { throw 1 }; localStorage.n = 1 + Number(localStorage.n || 0);
        tell(localStorage.n + window.name)</script><iframe sandbox="allow-scripts" srcdoc="<script>tell('sandboxed')</script>"></iframe>""")})
    with lab.session() as s, Browser(s) as b:
        for _ in range(2):                  # a new page has empty storage
            with b.page() as p:
                p.bind("tell")
                p.before_load('window.name = "N";')
                assert p.goto(lab.url("/"), 30) == "", why(b, p)
                p.settle(0.3, 5, until=lambda: len(p.calls) >= 2)
                calls = {text: origin for _, text, origin in p.calls}
                assert calls.get("1N") == lab.base, (p.calls, why(b, p))
                assert "sandboxed" in calls and calls["sandboxed"] != lab.base, (p.calls, why(b, p))
                assert p.eval("document.querySelectorAll('script').length") == 1, why(b, p)


@real
@pytest.mark.skipif(os.name == "nt", reason="the port is the default there")
def test_real_browser_over_the_port_and_clean_end():
    lab = Lab({"/": page(html="<p>port")})
    with lab.session() as s:
        with Browser(s, pipe=False) as b, b.page() as p:
            assert p.goto(lab.url("/"), 30) == "" and "port" in p.html(), why(b, p)
            pid, folder = b._process.pid, Path(b._dir)
            assert folder.exists()
        assert gone(pid) and not folder.exists() and not any("profile" in n for n in b.notes), b.notes


@real
def test_real_stop_and_budget():
    lab = Lab({"/": page(html="<script>for (let i = 0; i < 20; i++) fetch('/n/' + i)</script>"), "/n/*": lambda r: "x"})
    with lab.session(budget=5) as s:
        with pytest.raises(StopScan, match="budget"):
            with Browser(s) as b, b.page() as p:
                p.goto(lab.url("/"), 30)
        assert len(lab.hits) == 5
