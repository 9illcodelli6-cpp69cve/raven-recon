import itertools
import json
import threading

import pytest

from raven.active import registry
from raven.active.compare import Baseline, normalise, similarity
from raven.active.engine import Scanner, ScanOptions, merge_findings, request_key
from raven.active.http import Client, Req, Resp, StopScan
from raven.active.model import Check, CheckInfo, Finding, insertion_points, json_set
from raven.active.report import to_markdown, to_sarif
from raven.active.seeds import detect, parse
from raven.active.session import Param

from .lab import Lab


def fake(responder=lambda d: {}, **kw):
    sent = []

    def send(d):
        sent.append(d)
        return {"ok": True, "status": 200, "headers": {}, "body": "x", **responder(d)}
    opts = {"allows_url": lambda u: "in.test" in u, "rate": 1e6, **kw}
    return Client(send, **opts), sent


def test_client_refuses_out_of_scope_without_sending():
    c, sent = fake()
    r = c.get("http://evil.test/")
    assert r.blocked and not r.ok and not sent and c.sent == 0


def test_client_budget_and_stop():
    c, sent = fake(max_requests=2)
    c.get("http://in.test/"), c.get("http://in.test/")
    with pytest.raises(StopScan):
        c.get("http://in.test/")
    assert len(sent) == 2
    c2, sent2 = fake()
    c2.stop.set()
    with pytest.raises(StopScan):
        c2.get("http://in.test/")
    assert not sent2


def test_client_turns_scheduler_stop_into_stopscan():
    c, _ = fake(lambda d: {"ok": False, "blocked": True, "error": "workspace request budget reached (5)"})
    with pytest.raises(StopScan):
        c.get("http://in.test/")


def test_client_rate_limit_spaces_requests():
    now = [0.0]
    waits = []

    class Stop(threading.Event):
        def wait(self, t=None):
            waits.append(round(t, 3)); now[0] += t
            return False
    c, _ = fake(rate=2.0, stop=Stop(), clock=lambda: now[0])
    for _ in range(3):
        c.get("http://in.test/")
    assert waits == [0.5, 0.5]


def test_client_backs_off_on_429():
    now = [0.0]
    c, _ = fake(lambda d: {"status": 429, "headers": {"Retry-After": "9"}}, clock=lambda: now[0])
    c.get("http://in.test/")
    assert c._next["in.test"] >= 9


def test_default_headers_and_anonymous_identity():
    c, sent = fake(headers={"Cookie": "s=1", "X-Prog": "me"})
    c.send(Req("http://in.test/", headers={"x-prog": "other"}))
    assert sent[-1]["headers"] == {"Cookie": "s=1", "x-prog": "other"}
    c.send(Req("http://in.test/"), identity=False)
    assert sent[-1]["headers"] == {}


def test_curl_and_display_never_show_credentials():
    r = Req("http://in.test/a?b='c'", "POST", {"Authorization": "Bearer topsecretvalue", "X-A": "1"}, "q=1")
    for text in (r.to_curl(), json.dumps(r.to_dict())):
        assert "topsecretvalue" not in text and "X-A" in text


def test_insertion_points_cover_every_location_and_encode():
    q = Req("http://in.test/item/42?a=1&b=&a=2", headers={"Cookie": "theme=dark; sessionid=zz"})
    pts = {(p.kind, p.name, p.value) for p in insertion_points(q)}
    assert pts == {("query", "a", "1"), ("query", "b", ""), ("query", "a", "2"), ("path", "segment2", "42"),
                   ("cookie", "theme", "dark")}
    second = [p for p in insertion_points(q) if p.value == "2"][0]
    assert second.build("<'&#").url == "http://in.test/item/42?a=1&b=&a=%3C%27%26%23"
    j = Req("http://in.test/", "POST", {"Content-Type": "application/json"}, '{"u":{"id":7,"t":["x"]},"n":null}')
    by = {p.name: p for p in insertion_points(j)}
    assert set(by) == {"u.id", "u.t[0]", "n"}
    assert json.loads(by["u.id"].build('a"b').body) == {"u": {"id": 'a"b', "t": ["x"]}, "n": None}
    f = Req("http://in.test/", "POST", {"Content-Type": "application/x-www-form-urlencoded"}, "a=1&b=2")
    assert [p.build("x y&z").body for p in insertion_points(f)] == ["a=x%20y%26z&b=2", "a=1&b=x%20y%26z"]
    h = [p for p in insertion_points(q, headers=True) if p.kind == "header"]
    assert h and h[0].build("a\r\nb: c").header("User-Agent") == "ab: c"


def test_json_set_does_not_mutate():
    d = {"a": [1, {"b": 2}]}
    assert json_set(d, ("a", 1, "b"), 9) == {"a": [1, {"b": 9}]} and d == {"a": [1, {"b": 2}]}


def _r(body, status=200, **h):
    return Resp(True, status, {k.replace("_", "-"): v for k, v in h.items()}, body)


def test_baseline_ignores_noise_but_sees_change():
    page = "<p>hello</p>\n<i>{}</i>\n<b>list</b>\n<u>end</u>"
    b = Baseline([_r(page.format("token-one")), _r(page.format("token-two"))])
    assert b.noisy and b.same(_r(page.format("token-three")))
    assert b.differs(_r("<p>hello</p>\n<u>end</u>")).reason == "body"
    assert b.differs(_r(page.format("x"), 500)).reason == "status"
    assert b.differs(_r(page.format("x"), content_type="text/plain")).reason == "content_type"
    assert b.differs(_r(page.format("x"), location="/login")).reason == "location"


def test_baseline_reflection_is_not_a_change():
    b = Baseline([_r("<p>you searched AAA</p>\n<p>none</p>")] * 2, reflected=["AAA"])
    assert b.same(_r("<p>you searched BBBB</p>\n<p>none</p>"), reflected=["BBBB"])


def test_similarity_and_normalise():
    assert similarity("a", "a") == 1 and similarity("", "a") == 0
    assert normalise("at 2026-01-02T03:04:05Z id 0123456789abcdef0123") == "at # id #"


class _Echo(Check):
    info = CheckInfo("test.echo", "echo", cwe="CWE-79", remediation="escape")

    def run_point(self, ctx, point, baseline):
        r = ctx.send(point.build("zqz"))
        if "zqz" in r.body:
            yield self.finding(url=point.request.url, evidence="seen zqz", confidence="firm", point=point,
                               request=point.build("zqz"), response=r)


class _Crash(Check):
    info = CheckInfo("test.crash", "crash", scope="host")

    def run_host(self, ctx, base):
        raise RuntimeError("boom")


@pytest.fixture
def checks(monkeypatch):
    monkeypatch.setattr(registry, "load", lambda: {c.info.id: c for c in (_Echo(), _Crash())})


def _lab():
    return Lab({"/e": lambda r: "<p>%s</p>" % r.query.get("q", ""), "/s": lambda r: "static"})


def test_scanner_finds_dedupes_and_survives_broken_check(checks):
    lab = _lab()
    with lab.session() as s:
        rep = Scanner(s).run([lab.url("/e?q=1"), lab.url("/e?q=2"), lab.url("/s?q=1"), "http://elsewhere.test/"])
    assert [(f.check_id, f.param) for f in rep.findings] == [("test.echo", "q")]
    assert rep.targets == 2 and any("boom" in e for e in rep.errors)
    assert any("out of scope" in x for x in rep.skipped)
    assert rep.requests_sent == len(lab.hits)
    assert rep.signals, "passive analyzers must run on live traffic"
    md, sarif = to_markdown(rep), to_sarif(rep)
    assert "test.echo" in md and "curl" in md and sarif["runs"][0]["results"][0]["ruleId"] == "test.echo"


def test_scanner_leaves_state_changing_requests_alone(checks):
    lab = Lab({"/p": lambda r: r.body})
    post = Req(lab.url("/p"), "POST", {"Content-Type": "application/x-www-form-urlencoded"}, "a=1")
    with lab.session() as s:
        rep = Scanner(s).run([post])
    assert not lab.hits and "may change data" in rep.skipped[0]
    lab = Lab({"/p": lambda r: r.body})
    with lab.session(allow=("safe", "state_changing")) as s:
        rep = Scanner(s).run([post.with_(url=lab.url("/p"))])
    assert rep.findings


def test_scanner_stops_at_budget_and_keeps_results(checks):
    lab = _lab()
    with lab.session(budget=4) as s:
        rep = Scanner(s, ScanOptions(workers=1)).run([lab.url(f"/e?q{i}=1") for i in range(20)])
    assert rep.requests_sent == 4 and "budget" in rep.stopped


def test_merge_keeps_best():
    mk = lambda sev, conf: Finding("c", "t", sev, conf, "http://in.test/u/1", "e")
    got = merge_findings([mk("low", "firm"), mk("high", "tentative"), mk("high", "confirmed")])
    assert len(got) == 1 and got[0].confidence == "confirmed"


def test_request_key_ignores_values():
    assert request_key(Req("http://in.test/u/1?a=1")) == request_key(Req("http://in.test/u/2?a=9"))
    assert request_key(Req("http://in.test/u/1?a=1")) != request_key(Req("http://in.test/u/1?b=1"))


def test_evidence_is_redacted():
    f = Finding("c", "t", "low", "firm", "http://in.test/", "Authorization: Bearer abcdefghijklmnop")
    assert "abcdefghijklmnop" not in f.evidence


def test_select_filters(checks):
    assert [c.info.id for c in registry.select()] == ["test.crash", "test.echo"]
    with pytest.raises(ValueError):
        registry.select(ids=("nope",))


@pytest.mark.parametrize("text,fmt", [
    ("http://a.test/\n", "urls"), ('{"openapi":"3.0.0"}', "openapi"), ('{"log":{"entries":[]}}', "har"),
    ('{"info":{},"item":[]}', "postman"), ("curl http://a.test/", "curl"), ("openapi: 3.0.0\n", "openapi")])
def test_detect(text, fmt):
    assert detect(text) == fmt


def test_parse_curl_and_openapi():
    r = parse("curl -X POST -H 'A: b' -d 'x=1' http://a.test/p")[0]
    assert (r.method, r.url, r.header("A"), r.body) == ("POST", "http://a.test/p", "b", "x=1")
    spec = {"openapi": "3.0.0", "info": {"title": "t", "version": "1"}, "servers": [{"url": "http://a.test"}],
            "paths": {"/u/{id}": {"get": {"parameters": [{"name": "id", "in": "path", "required": True,
                                                          "schema": {"type": "integer"}}], "responses": {}}}}}
    assert parse(json.dumps(spec))[0].url.startswith("http://a.test/u/")


def test_param_coercion():
    assert Param("n", kind="int").coerce("3") == 3 and Param("l", kind="list").coerce("a\n b \n") == ["a", "b"]
    for bad in (Param("n", kind="int").coerce, Param("c", kind="choice", choices=("a",)).coerce):
        with pytest.raises(ValueError):
            bad("zz")
    with pytest.raises(ValueError):
        Param("r", required=True).coerce("")


def test_real_registry_loads_clean():
    registry.load()
    registry.tools()
    assert registry.errors() == {}


def test_cli_scan_end_to_end(checks, capsys, tmp_path):
    from raven.active.cli import main
    lab = _lab()
    out = tmp_path / "r.json"
    code = main(["scan", "--scope", f"127.0.0.1:{lab.port}", "--allow-private", "--rate", "9999", "-q",
                 "--json", str(out), lab.url("/e?q=1")])
    lab.close()
    assert code == 1 and json.loads(out.read_text())["findings"][0]["check_id"] == "test.echo"
    assert main(["scan", "http://x.test/"]) == 2
    assert "--scope is required" in capsys.readouterr().err
