"""A front end and a back end in one process that may disagree on where a request ends."""
import re
import threading
import time

import pytest

from raven.active import engine
from raven.active.checks import framing
from raven.active.http import Client, StopScan
from raven.active.raw import make_raw_sender
from raven.active.session import Session
from raven.scope import Scope

from .test_raw import server

WAIT = 0.5
OK = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
BAD = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"


def strict(te):
    return te == [b"Transfer-Encoding: chunked"]


def lenient(te):
    return any(b"chunked" in ln for ln in te)


def never(te):
    return False


def body_end(head, body, reads_chunks):
    """Length of the body as this side sees it: a number, None (needs more bytes) or "bad"."""
    te = [ln for ln in re.split(rb"\r\n(?![ \t])", head) if ln.lower().startswith(b"transfer-encoding")]
    if not (te and reads_chunks(te)):
        length = int(re.search(rb"(?i)content-length: (\d+)", head).group(1))
        return length if len(body) >= length else None
    pos = 0
    while True:
        end = body.find(b"\r\n", pos)
        if end < 0:
            return None
        if not re.fullmatch(rb"[0-9a-fA-F]+", body[pos:end]):
            return "bad"
        size = int(body[pos:end], 16)
        pos = end + 2 + size + 2
        if len(body) < pos:
            return None
        if size == 0:
            return pos


class Chain:
    """``front`` and ``back`` tell for a list of raw TE lines whether that side reads chunks."""

    def __init__(self, front, back, *, delay=0.0, hang_bad=False):
        self.front, self.back, self.delay, self.hang_bad = front, back, delay, hang_bad
        self.requests, self.poisoned, self.lock = [], [], threading.Lock()

    def __call__(self, conn):
        conn.settimeout(3)
        data = b""
        while b"\r\n\r\n" not in data:
            part = conn.recv(4096)
            if not part:
                return
            data += part
        head, _, body = data.partition(b"\r\n\r\n")
        while (end := body_end(head, body, self.front)) is None:
            part = conn.recv(4096)
            if not part:
                return
            body += part
        with self.lock:
            self.requests.append(data)
        time.sleep(self.delay)
        if end == "bad":
            if self.hang_bad:
                conn.recv(1)
            return conn.sendall(BAD)
        forwarded = body[:end]
        seen = body_end(head, forwarded, self.back)
        if seen is None:
            conn.recv(1)                            # the back end waits; so does the client
            return
        if seen == "bad":
            if self.hang_bad:
                conn.recv(1)
            return conn.sendall(BAD)
        if forwarded[seen:].strip(b"\r\n"):
            self.poisoned.append(forwarded[seen:])  # would hit the next user of this connection
        conn.sendall(OK)


def scan(chain, monkeypatch, *, raw=True, **kw):
    monkeypatch.setattr(framing, "WAIT", WAIT)
    log = []
    with server(chain) as (port, conns):
        scope = Scope(include=["127.0.0.1"], exclude=[], ports=[port])
        client = Client(lambda d: {}, allows_url=scope.allows_url, rate=1e6, **kw)
        s = Session(client, scope, allow_risk=("safe", "intrusive"), log=log.append,
                    raw_send=make_raw_sender(scope, True, 5, client) if raw else None)
        found = list(framing.Framing().run_host(s, engine.origin_of(f"http://127.0.0.1:{port}/a")))
    return found, client.sent, log


def test_cl_te_is_confirmed_and_te_cl_probe_is_never_sent(monkeypatch):
    chain = Chain(never, lenient)
    (f,), sent, _ = scan(chain, monkeypatch)
    assert f.confidence == "confirmed" and f.detail["type"] == "CL.TE" and "CL.TE" in f.title
    assert sent <= 12 and not chain.poisoned
    assert not any(r.endswith(b"0\r\n\r\nX") for r in chain.requests)


def test_te_cl_is_confirmed_after_all_cl_te_probes(monkeypatch):
    chain = Chain(lenient, never)
    (f,), sent, _ = scan(chain, monkeypatch)
    assert f.confidence == "confirmed" and f.detail["type"] == "TE.CL" and sent <= 17 and not chain.poisoned
    kinds = [b"Q" if b"\r\nQ\r\n" in r else b"X" if r.endswith(b"X") else b"" for r in chain.requests]
    assert kinds.count(b"Q") == 6 and max(i for i, k in enumerate(kinds) if k == b"Q") < kinds.index(b"X")


def test_disagreement_on_an_odd_spelling_only(monkeypatch):
    chain = Chain(strict, lenient)                  # front end falls back to Content-Length for odd headers
    (f,), sent, _ = scan(chain, monkeypatch)
    assert f.detail["type"] == "CL.TE" and f.detail["te_header"] != ["Transfer-Encoding: chunked"]
    assert sent <= 13 and not chain.poisoned
    assert not any(r.endswith(b"0\r\n\r\nX") for r in chain.requests)


@pytest.mark.parametrize("front, back", [(lenient, lenient), (never, never), (strict, strict)])
def test_agreeing_servers_are_clean(front, back, monkeypatch):
    found, sent, _ = scan(Chain(front, back), monkeypatch)
    assert not found and sent == 13


def test_server_that_hangs_on_any_bad_chunk_is_not_reported(monkeypatch):
    found, sent, log = scan(Chain(lenient, lenient, hang_bad=True), monkeypatch)
    assert not found and sent == 3 and "unclear" in log[-1]


def test_slow_server_is_not_reported(monkeypatch):
    found, sent, log = scan(Chain(never, lenient, delay=0.3), monkeypatch)
    assert not found and sent == 1 and "not usable" in log[-1]


def test_single_random_stall_is_not_reported(monkeypatch):
    chain = Chain(lenient, lenient)
    count = []

    def stall(conn):
        count.append(1)
        if len(count) == 3:
            time.sleep(WAIT * 1.5)
        chain(conn)
    found, sent, _ = scan(stall, monkeypatch)
    assert not found and sent <= 7


def test_server_that_refuses_or_drops_ambiguous_requests(monkeypatch):
    def drop(conn):
        conn.recv(4096)
    found, sent, _ = scan(drop, monkeypatch)
    assert not found and sent == 13


def test_no_raw_sender_and_budget(monkeypatch):
    found, sent, log = scan(Chain(never, lenient), monkeypatch, raw=False)
    assert not found and sent == 0 and "not available here" in log[0]
    with pytest.raises(StopScan):
        scan(Chain(never, never), monkeypatch, max_requests=4)


def test_messages_have_equal_size_and_no_second_request():
    for _, te in framing.VARIANTS:
        built = [framing.message([b"POST / HTTP/1.1", b"Host: a"], te, body, n) for body, n in
                 [(framing.COMPLETE, 5), *framing.PROBES.values(), (framing.PROBES["CL.TE"][0], 10)]]
        assert len({len(m) for m in built}) == 1
        assert all(m.count(b"HTTP/1") == 1 for m in built)
    assert framing.Framing.info.risk == "intrusive" and framing.WAIT <= 5
