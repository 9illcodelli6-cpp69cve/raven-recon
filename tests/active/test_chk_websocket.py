import base64
import hashlib
import re
from urllib.parse import urlsplit

import pytest

from raven.active.checks.websocket import CrossOriginWebSocket, find_endpoints
from raven.active.http import Req
from raven.active.raw import make_raw_sender

from .lab import Lab, run_check

HTML = {"Content-Type": "text/html"}
PAGE = "<html><script>const s = new WebSocket('ws://' + location.host + '/ws');</script></html>"


def ws(allow_origin=lambda origin, host: True, need_cookie=True, refuse=403):
    def handler(r):
        if r.headers.get("upgrade", "").lower() != "websocket":
            return 426, {"Upgrade": "websocket"}, "upgrade required"
        if need_cookie and r.cookies.get("session") != "abc":
            return refuse, HTML, "login"
        if not allow_origin(r.headers.get("origin", ""), r.headers["host"]):
            return 403, HTML, "origin"
        digest = hashlib.sha1((r.headers["sec-websocket-key"] + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()
        return 101, {"Upgrade": "websocket", "Connection": "Upgrade",
                     "Sec-WebSocket-Accept": base64.b64encode(digest).decode()}, ""
    return handler


def check(routes, path="/", *, cookie="session=abc", raw=True, headers=(), times=1):
    lab = Lab(routes)
    out = []
    with lab.session(headers={**({"Cookie": cookie} if cookie else {}), **dict(headers)}) as s:
        if raw:
            s.raw_send = make_raw_sender(s.scope, True, 5, s.client)
        for _ in range(times):
            out += run_check(s, CHECK, Req(lab.url(path)))
    return out, [h for h in lab.hits if h.headers.get("upgrade")], lab


CHECK = CrossOriginWebSocket()


def test_no_origin_check_is_confirmed_from_page_script():
    (f,), shakes, lab = check({"/": lambda r: PAGE, "/ws": ws()})
    assert f.confidence == "confirmed" and f.url == lab.url("/ws") and "abc" not in f.request.to_curl()
    assert len(shakes) == 5 and all(h.method == "GET" and not h.body for h in shakes)
    foreign = {urlsplit(h.headers["origin"]).hostname for h in shakes} - {"127.0.0.1"}
    assert len(foreign) == 2 and all(h.endswith(".example") for h in foreign)


def test_direct_request_url_and_external_script():
    found, _, _ = check({"/ws": ws()}, "/ws")
    assert len(found) == 1
    page = '<html><script src="/app.js"></script><script src="https://cdn.example/x.js"></script></html>'
    found, _, lab = check({"/": lambda r: page, "/app.js": lambda r: (200, {"Content-Type": "text/javascript"}, PAGE),
                           "/ws": ws()}, times=3)
    assert len(found) == 1 and sum(h.path == "/app.js" for h in lab.hits) == 1


def test_prefix_match_of_the_origin_is_found():
    weak = ws(lambda origin, host: urlsplit(origin).netloc.startswith(host.split(":")[0]))
    (f,), shakes, _ = check({"/": lambda r: PAGE, "/ws": weak})
    assert "merely starts" in f.description and len(shakes) <= 7


@pytest.mark.parametrize("handler, most", [
    (ws(lambda origin, host: urlsplit(origin).netloc == host), 3),                          # exact allow-list
    (ws(need_cookie=False), 3),                                                             # public socket
    (ws(lambda origin, host: urlsplit(origin).netloc == host, need_cookie=False), 3),
    (lambda r: (200, HTML, "always the same page"), 1),
    (lambda r: (101, {"Upgrade": "websocket", "Sec-WebSocket-Accept": "constant"}, ""), 1),  # not a real handshake
    (ws(refuse=429), 3), (ws(refuse=503), 3),                                               # anonymous side unclear
])
def test_safe_twins(handler, most):
    found, shakes, _ = check({"/": lambda r: PAGE, "/ws": handler})
    assert not found and len(shakes) <= most


def test_nothing_is_sent_without_cookies_raw_sender_or_with_a_token_in_the_url():
    assert check({"/": lambda r: PAGE, "/ws": ws()}, cookie="")[:2] == ([], [])
    assert check({"/": lambda r: PAGE, "/ws": ws()}, raw=False)[:2] == ([], [])
    page = PAGE.replace("/ws'", "/ws?ticket=9f8e7d'")
    assert check({"/": lambda r: page, "/ws": ws()})[:2] == ([], [])


def test_other_credentials_are_not_sent_but_program_headers_are():
    _, shakes, _ = check({"/": lambda r: PAGE, "/ws": ws()},
                         headers={"Authorization": "Bearer x", "X-Api-Key": "k", "X-Bug-Bounty": "me"})
    assert shakes and all("authorization" not in h.headers and "x-api-key" not in h.headers
                          and h.headers["x-bug-bounty"] == "me" for h in shakes)


def test_find_endpoints_same_host_only():
    text = """a="wss://app.test/one"; b='wss://other.test/two'; c=`wss://${window.location.host}/three`;
      d='wss://'+window.location.hostname+"/four"; new WebSocket("/five"); e="wss://app.test/${id}"; <script src="/socket.io.js">"""
    got = [re.sub("^https://app.test", "", u) for u in find_endpoints(text, "https://app.test/page")]
    assert got == ["/one", "/three", "/four", "/five", "/socket.io/?EIO=4&transport=websocket"]
    assert find_endpoints("new WebSocket('ws://app.test/dev')", "https://app.test/") == []       # would send the cookie in clear
    assert find_endpoints("new WebSocket('ws://app.test/dev')", "http://app.test/") == ["http://app.test/dev"]
    assert find_endpoints("wss://[bad/x " + "wss://" * 50_000, "https://app.test/") == []
