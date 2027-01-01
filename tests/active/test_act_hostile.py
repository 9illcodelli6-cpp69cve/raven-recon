"""The engine itself under attack: hostile servers, hostile seed files, hosts that should not get the session."""
import json
import os
import random
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from raven.active import app, engine, registry
from raven.active.cli import main
from raven.active.compare import similarity
from raven.active.engine import Scanner, ScanOptions, ScanReport
from raven.active.http import Client, Req, Resp
from raven.active.model import Check, CheckInfo, Finding, insertion_points
from raven.active.report import to_markdown, to_sarif
from raven.active.seeds import parse
from raven.active.session import BoundRawSender, Param, Session, named_targets
from raven.api import server
from raven.scope import Scope
from raven.sec_ai.cli import _public, make_sender

from .app_env import finished, running_app
from .lab import Lab, hangup

ROOT = Path(__file__).resolve().parents[2]
ESC = "\x1b]0;owned\x07\x1b[2J\x9b31m\u202e"
SECRET = "session-of-the-operator"


# ── servers that do not behave ───────────────────────────────────────────────

class Raw:
    """A server that answers every connection with what ``script(write)`` writes."""

    def __init__(self, script):
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}/"
        self.script = script
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._answer, args=(conn,), daemon=True).start()

    def _answer(self, conn):
        with conn:
            try:
                conn.recv(65536)
                self.script(conn.sendall)
            except OSError:
                pass


@pytest.fixture
def raw():
    servers = []

    def make(script):
        servers.append(Raw(script))
        return servers[-1]
    yield make
    for s in servers:
        hangup(s.sock)


def sender(port, **kw):
    return make_sender(Scope(["127.0.0.1"], [], [port]), allow_private=True, **{"timeout": 0.3, **kw})


def drip(head, piece, pause=0.05):
    def script(write):
        write(head)
        for _ in range(400):
            write(piece)
            time.sleep(pause)
    return script


SLOW = {"body": drip(b"HTTP/1.1 200 OK\r\nContent-Length: 9999\r\n\r\n", b"a"),
        "headers": drip(b"HTTP/1.1 200 OK\r\n", b"X"),
        "status line": drip(b"HTTP/1.1 2", b"0"),
        "1xx flood": drip(b"", b"HTTP/1.1 100 Continue\r\n\r\n"),
        "chunk trailer": drip(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n", b"X: 1\r\n")}


@pytest.mark.parametrize("name", SLOW)
def test_a_dripping_server_cannot_hold_a_worker(raw, name):
    s, started = raw(SLOW[name]), time.monotonic()
    got = sender(s.port)({"url": s.url})
    assert "ok" not in got and "too long" in got["error"] or "timed out" in got["error"]
    assert time.monotonic() - started < 2                    # the script would go on for 20 s


def test_the_app_sender_has_the_same_deadline(raw, tmp_path, monkeypatch):
    s = raw(SLOW["body"])
    with running_app(tmp_path, monkeypatch) as env:
        monkeypatch.setitem(server.STATE, "timeout", 0.3)
        monkeypatch.setattr(server.STATE["scope"], "ports", [s.port])
        started = time.monotonic()
        got = server.do_send({"url": s.url, "method": "GET"})
        assert "ok" not in got and "TimeoutError" in got["error"] and time.monotonic() - started < 2
        assert env.lab.hits == []


def test_a_slow_but_steady_answer_is_read_in_full(raw):
    def script(write):
        write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n")
        for c in b"hello":
            time.sleep(0.1)                                   # longer than one timeout in total
            write(bytes([c]))
    s = raw(script)
    assert sender(s.port)({"url": s.url})["body"] == "hello"


@pytest.mark.parametrize("data", [
    b"nonsense\r\n\r\n", b"HTTP/1.1 xyz OK\r\n\r\n", b"HTTP/1.1 99999 OK\r\n\r\n", b"\x00" * 5000, b"", b"HTTP/1.1 200 OK\r\n" + b"A: b\r\n" * 5000 + b"\r\n",
    b"HTTP/1.1 200 OK\r\nA: " + b"b" * 200_000 + b"\r\n\r\n",
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nabc", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-5\r\nabc"])
def test_malformed_answers_are_short_errors(raw, data):
    s = raw(lambda write: write(data))
    got = Resp.from_result(sender(s.port)({"url": s.url}))
    assert len(got.error) <= 500 and (got.error or not got.body)


def test_a_request_that_cannot_be_encoded_is_an_error_not_a_crash(monkeypatch):
    lab = Lab({"/*": lambda r: "x"})
    monkeypatch.setattr(registry, "_CHECKS", {})
    monkeypatch.setattr(registry, "_LOADED", True)
    with lab.session() as s:
        odd = [Req(lab.url("/a"), headers={"X-Name": "\u05d0"}), Req(lab.url("/c"), "REPORT", body="\ud800")]
        report = Scanner(s, ScanOptions(passive=False)).run([*odd, lab.url("/fine")])
    assert {h.path for h in lab.hits} == {"/fine"} and len(report.skipped) == 2


@pytest.mark.parametrize("method", ["DELETE ", "delete", "PURGE", "MKCOL", "GET http://other.test/"])
def test_an_imported_method_is_a_read_only_when_known(method):
    lab = Lab({"/*": lambda r: "x"})
    with lab.session() as s:
        req = Req(lab.url("/a"), method)
        assert req.state_changing
        if " " in method:
            assert not s.send(req).ok
    assert not lab.hits


def test_ipv6_forms_of_private_addresses_are_not_public():
    import ipaddress
    for bad in ("64:ff9b::a00:1", "64:ff9b::7f00:1", "2002:a00:1::", "::7f00:1", "::1", "224.0.0.251", "ff02::1", "0.0.0.0", "10.0.0.1"):
        assert not _public(ipaddress.ip_address(bad)), bad
    for good in ("1.1.1.1", "2606:4700::1111", "64:ff9b::808:808"):
        assert _public(ipaddress.ip_address(good)), good


# ── cost of hostile bodies ───────────────────────────────────────────────────

def test_similarity_is_fast_on_repetitive_pages_and_still_tells_pages_apart():
    rnd = random.Random(1)
    words = "the of user error page not found please login your account id token".split()
    prose = [" ".join(rnd.choice(words) for _ in range(900)) for _ in range(2)]
    started = time.process_time()
    assert similarity(*prose) < 0.7                           # took 100 s as characters
    assert 0.9 < similarity("a" * 7000, "a" * 6999 + "b") < 1
    assert similarity("\n".join("ab"[i % 2] for i in range(600)), "\n".join("ab"[i % 3 > 0] for i in range(600))) < 0.9
    assert time.process_time() - started < 2
    assert similarity(prose[0], prose[0] + " token") > 0.95


def test_evidence_and_deep_json_are_bounded():
    started = time.process_time()
    f = Finding("c", "t", "low", "firm", "http://in.test/", "-----BEGIN PRIVATE KEY-----" * 20_000)
    assert len(f.evidence) <= 1200 and time.process_time() - started < 1
    insertion_points(Req("http://in.test/", "POST", {"Content-Type": "application/json"}, '{"a":' * 50_000 + "1" + "}" * 50_000))
    wide = Req("http://in.test/", "POST", {"Content-Type": "application/json"}, json.dumps(list(range(5)) and {str(i): i for i in range(200_000)}))
    assert len(insertion_points(wide)) == 60


def test_baselines_do_not_pile_up(monkeypatch):
    monkeypatch.setattr("raven.active.session.MAX_BASELINE_CHARS", 1000)
    client = Client(lambda d: {"ok": True, "status": 200, "body": "x" * 200, "raw": b"x" * 200}, allows_url=lambda u: True, rate=1e6)
    session = Session(client, None)
    for i in range(20):
        base = session.baseline(Req(f"http://in.test/{i}"))
    assert len(session._baselines) <= 3 and base.samples[0].raw == b""
    sent = client.sent
    assert session.baseline(Req("http://in.test/19")) is base and client.sent == sent


def test_a_large_import_is_tested_in_batches(monkeypatch):
    class Seen(Check):
        info = CheckInfo("t.seen", "seen")

        def run_point(self, ctx, point, baseline):
            yield self.finding(url=point.request.url, evidence=baseline.body, confidence="firm", point=point)
    monkeypatch.setattr(registry, "_CHECKS", {"t.seen": Seen()})
    monkeypatch.setattr(registry, "_LOADED", True)
    monkeypatch.setattr(engine, "BATCH", 3)
    monkeypatch.setattr(engine, "MAX_QUEUED", 4)
    client = Client(lambda d: {"ok": True, "status": 200, "body": d["url"]}, allows_url=lambda u: True, rate=1e6)
    report = Scanner(Session(client, None), ScanOptions(passive=False)).run([f"http://in.test/p{c}?a=1&b=2" for c in "abcdefgh"])
    assert len(report.findings) == report.points == 16 and all(f.evidence == f.url for f in report.findings)


# ── what reaches the terminal and the reports ────────────────────────────────

def hostile_report():
    f = Finding("t.x", f"T ![p](http://evil.test/p.png) `c` {ESC}", "high", "firm", "http://in.test/a b?q=\"<x>`|" + ESC,
                "[click](http://evil.test/) <img src=x> | \ud800" + ESC, param="a`b", point="query",
                request=Req("http://in.test/", "POST", {"X-A": ESC}, "@/etc/passwd"))
    signal = {"severity": "low", "title": "a|b [x](http://evil.test)", "url": "http://in.test/|", "count": 1}
    return ScanReport(findings=[f], signals=[signal], skipped=["out of scope: http://x/" + ESC], stopped=ESC)


def test_reports_carry_no_markup_from_the_target():
    md = to_markdown(hostile_report())
    prose = "\n".join(ln for ln in md.splitlines() if not ln.startswith("curl"))
    assert "](http" not in prose.replace("\\](http", "") and "<img" not in prose and "<x>" not in prose.split("`")[0]
    assert "`http://in.test/a b?q=\"<x>%60|" in md and "| a\\|b \\[x\\]" in md
    result, = to_sarif(hostile_report())["runs"][0]["results"]
    uri = result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri.isascii() and not set(uri) & set(' "<>`|\x1b') and "\\[click\\]" in result["message"]["text"]


def test_no_terminal_sequence_in_any_cli_output(monkeypatch, capsys, tmp_path):
    lab = Lab({"/*": lambda r: "x"})
    monkeypatch.setattr("raven.active.cli._scan", lambda *a: hostile_report())
    files = [tmp_path / n for n in ("r.json", "r.md", "r.sarif")]
    common = ["scan", "--scope", "127.0.0.1", lab.url("/")]
    main([*common, "--json", str(files[0]), "--md", str(files[1]), "--sarif", str(files[2])])
    main([*common, "--json", "-"])
    main([*common, "--md", "-"])
    lab.close()
    out = capsys.readouterr()
    for text in (out.out, out.err, *(f.read_text(encoding="utf-8") for f in files)):
        assert not set(text) & set("\x1b\x07\x9b\u202e")
    assert ESC in json.loads(files[0].read_text(encoding="utf-8"))["skipped"][0]      # escaped, not lost


def test_an_unwritable_output_does_not_lose_the_others(monkeypatch, capsys, tmp_path):
    monkeypatch.setattr("raven.active.cli._scan", lambda *a: hostile_report())
    main(["scan", "--scope", "in.test", "http://in.test/", "--json", str(tmp_path / "no" / "r.json"), "--md", str(tmp_path / "r.md")])
    out = capsys.readouterr()
    assert "was not written" in out.err and "1 findings" in out.out and (tmp_path / "r.md").is_file()


@pytest.mark.skipif(not shutil.which("bash"), reason="needs bash")
def test_the_curl_line_is_safe_to_paste_and_exact():
    body = "@/etc/passwd' $(id) `id` \\x41 \n\x1b[201~; id\n\u05d0"
    req = Req("http://in.test/?a='", "POST", {"X-Session": "secretvalue", "X-A": "it's"}, body)
    line = req.to_curl()
    assert not set(line) & set("\x1b\n") and "--data-binary" not in line and "secretvalue" not in line
    out = subprocess.run(["bash", "-c", f"curl() {{ printf '%s\\0' \"$@\"; }}; {line}"], capture_output=True, text=True,
                         env={**os.environ, "LC_ALL": "C.UTF-8"}).stdout.split("\0")
    assert body in out and "X-A: it's" in out and "http://in.test/?a='" in out and "--data-raw" in out
    assert len(Req("http://in.test/", "POST", (), "x" * 1_000_000).to_curl()) < 21_000


# ── where the session goes ───────────────────────────────────────────────────

def bound(urls=(), hosts=(), headers=None):
    sent = []

    def send(d):
        sent.append(d)
        return {"ok": True, "status": 200, "body": "x"}
    client = Client(send, allows_url=lambda u: True, rate=1e6, headers=headers or {"Cookie": f"sid={SECRET}", "X-Bounty": "me"})
    client.bind_credentials(urls, hosts)
    return client, sent


def test_session_headers_stay_on_the_named_hosts():
    client, sent = bound(["https://App.example.com/x"], ["api.example.com"])
    for url, allowed in (("https://app.example.com/", True), ("https://app.example.com.:8443/", True), ("http://app.example.com/", False),
                         ("https://old.app.example.com/", False), ("https://example.com/", False), ("http://api.example.com/", True)):
        client.get(url)
        assert ("Cookie" in sent[-1]["headers"]) is allowed, url
        assert sent[-1]["headers"]["X-Bounty"] == "me"         # what the program asks for goes everywhere
    assert client.withheld == {"app.example.com", "old.app.example.com", "example.com"}
    assert "old.app.example.com" in client.withheld_note() and SECRET not in client.withheld_note()


def test_a_check_cannot_carry_the_session_elsewhere():
    client, sent = bound(["https://app.example.com/"])
    client.send(Req("https://cdn.example.com/", headers={"Cookie": f"a=b; sid={SECRET}", "X-Other": "1"}), identity=False)
    assert sent[-1]["headers"] == {"X-Other": "1"}
    other = {"Cookie": "sid=recorded-for-that-host"}            # a request the operator imported keeps its own
    client.send(Req("https://cdn.example.com/", headers=other), identity=False)
    assert sent[-1]["headers"] == other


def test_unbound_client_is_unchanged():
    client, sent = bound()
    client._bound = None
    client.get("http://anything.test/")
    assert SECRET in sent[-1]["headers"]["Cookie"] and not client.withheld_note()


def test_raw_sockets_follow_the_same_rule():
    client, _ = bound(["https://app.example.com/"])
    raw_sender = BoundRawSender(Scope(["*.example.com"], [], [443]), False, 5, client)
    assert SECRET.encode() in raw_sender.build(Req("https://app.example.com/"))
    other = raw_sender.build(Req("https://cdn.example.com/", headers={"Cookie": f"sid={SECRET}"}))
    assert SECRET.encode() not in other and b"X-Bounty: me" in other


def test_named_targets_of_a_tool():
    module = SimpleNamespace(PARAMS=(Param("url"), Param("domains", kind="list"), Param("req", kind="text", file=True, required=True),
                                     Param("wordlist", kind="text", file=True), Param("blob", file=True, binary=True)))
    urls, hosts = named_targets(module, {
        "url": "https://a.test/", "domains": ["b.test", "http://c.test/"], "blob": b"http://x.test/",
        "req": "POST /x HTTP/1.1\r\nHost: d.test:8443\r\n\r\n\n###\ncurl https://e.test/", "wordlist": "http://evil.test/"})
    assert set(urls) == {"https://a.test/", "http://c.test/", "https://e.test/"} and set(hosts) == {"b.test", "d.test"}


@pytest.mark.parametrize("extra,leaks", [([], False), (["--session-all-hosts"], True)])
def test_cli_keeps_the_session_from_hosts_a_crawl_finds(monkeypatch, capsys, extra, leaks):
    seen = {}

    def fake(scope, *a, **kw):
        def send(d):
            host = d["url"].split("/")[2]
            seen.setdefault(host, []).append(d["headers"])
            return {"ok": True, "status": 200, "headers": {"Content-Type": "text/html"}, "body": "<a href='https://old.example.com/'>x</a>"}
        return send
    monkeypatch.setattr("raven.sec_ai.cli.make_sender", fake)
    monkeypatch.setattr(registry, "_CHECKS", {})
    monkeypatch.setattr(registry, "_LOADED", True)
    main(["scan", "--scope", "*.example.com", "--crawl", "--no-passive", "--rate", "9999", "-H", f"Cookie: sid={SECRET}", *extra,
          "https://app.example.com/"])
    assert all("Cookie" in h for h in seen["app.example.com"]) and seen["old.example.com"]
    assert any("Cookie" in h for h in seen["old.example.com"]) is leaks
    assert ("session headers were not sent to old.example.com" in capsys.readouterr().out) is not leaks


def test_app_jobs_keep_the_session_on_named_hosts(tmp_path, monkeypatch):
    def run(session, params):
        from raven.active.session import ToolResult
        return ToolResult(data=[session.client.sends_credentials(u) for u in ("https://app.example.com/", "https://old.example.com/")])
    tool = SimpleNamespace(NAME="t", HELP="h", PARAMS=(Param("url"),), run=run)
    with running_app(tmp_path, monkeypatch) as env:
        env.open_workspace("wild", include=["*.example.com"])
        monkeypatch.setattr(registry, "tools", lambda: {"t": tool})
        for extra, expected in (({}, [True, False]), ({"session_all_hosts": True}, [True, True])):
            job = app.submit_tool("t", {"params": {"url": "https://app.example.com/"}, "headers": {"Cookie": f"sid={SECRET}"}, **extra})
            assert finished(job["job_id"])["result"]["data"] == expected
        with pytest.raises(ValueError, match="session_all_hosts"):
            app.submit_tool("t", {"session_all_hosts": "yes"})


# ── seed files, parameters, the app ──────────────────────────────────────────

@pytest.mark.parametrize("text", ["[" * 200_000, '{"log":{"entries":[' + "[" * 100_000, '{"openapi":"3.0.0","paths":5}', '{"info":1,"item":[{"request":7}]}',
                                  "<?xml version='1.0'?><!DOCTYPE a [<!ENTITY x SYSTEM 'file:///etc/passwd'>]><items burpVersion='1'><item>&x;</item></items>",
                                  "curl", "curl '", "openapi: [", "http://[::1", "\x00"])
def test_broken_seed_files_raise_valueerror_or_give_nothing(text):
    try:
        got = parse(text)
    except ValueError:
        return
    assert not any("root:" in r.url + r.body for r in got)


def test_number_parameters_must_be_finite():
    for kind in ("int", "float"):
        for bad in (float("inf"), float("nan"), "1e999x"):
            with pytest.raises(ValueError, match="must be a number"):
                Param("n", kind=kind).coerce(bad)


def test_deep_finding_detail_does_not_lose_the_job():
    deep = []
    for _ in range(50_000):
        deep = [deep]
    mask = app._Mask()
    mask.add("Cookie", "sid=a b/c+secret")
    out = app._jsonable({"data": None, "findings": [{"title": "t", "detail": deep}, {"title": "http://x/?a=a%20b%2Fc%2Bsecret", "detail": {"k": "a b/c+secret"}}]}, mask)
    assert out["findings"][0]["detail"] == {"note": "the detail was not kept"}
    assert "secret" not in json.dumps(out)                     # also in its URL-encoded form


def test_a_job_cancelled_in_the_queue_drops_its_session(tmp_path, monkeypatch):
    with running_app(tmp_path, monkeypatch, workers=1) as env:
        release = threading.Event()
        env.scheduler.submit("hold", "x", lambda c: release.wait(5))
        job_id = app.submit_scan({"urls": [env.url], "headers": {"Cookie": f"sid={SECRET}"}})["job_id"]
        box = app._WAITING[job_id][1]
        assert box and env.scheduler.cancel(job_id)
        assert app.get_job(job_id)["state"] == "CANCELLED" and not box and job_id not in app._WAITING
        release.set()


def test_an_approval_card_shows_every_url(tmp_path, monkeypatch):
    from raven.claude.tools import ToolBox, describe
    with running_app(tmp_path, monkeypatch) as env:
        tools = ToolBox(server._claude_ctx(), tmp_path, lambda: None)
        many = {"urls": [f"{env.url}&pad={'x' * 300}{i}" for i in range(20)], "purpose": "p"}
        assert "too much to review" in tools.precheck("active_scan", many)[0]
        few = {**many, "urls": many["urls"][:5]}
        assert tools.precheck("active_scan", few)[0] is None and all(u in describe("active_scan", few) for u in few["urls"])


# ── launchers ────────────────────────────────────────────────────────────────

@pytest.mark.skipif(os.name != "posix", reason="needs a POSIX shell")
def test_launcher_ignores_modules_in_the_current_folder(tmp_path):
    for name in ("json.py", "argparse.py"):
        (tmp_path / name).write_text("print('OWNED')\n")
    (tmp_path / "raven").mkdir()
    (tmp_path / "raven" / "__init__.py").write_text("print('OWNED')\n")
    env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    out = subprocess.run(["bash", str(ROOT / "raven-active"), "checks"], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=60)
    assert "OWNED" not in out.stdout + out.stderr and out.returncode == 0 and "sqli" in out.stdout


def test_windows_commands_quote_their_paths():
    text = (ROOT / "install.ps1").read_text(encoding="utf-8")
    lines = [ln for ln in text.splitlines() if ln.startswith("Write-Cmd ")]
    assert len(lines) == 4 and "-Encoding ASCII" not in text
    for ln in lines:
        assert "set RAVEN" not in ln and "set PYTHONPATH" not in ln and " -m " not in ln.replace(" -P -m ", "")
