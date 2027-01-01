import copy
import html
import json
import time
from urllib.parse import urlsplit

import pytest

from raven.active import proof, registry
from raven.active.engine import Scanner, ScanOptions
from raven.active.http import Client, Req, StopScan
from raven.active.model import Check, CheckInfo, Finding
from raven.active.oob import Interaction, Oob
from raven.active.proof import capsule, check_capsule, digest, load, verify
from raven.active.session import Session, coerce_params, named_targets
from raven.active.tools import verify as tool

from .lab import Lab, run_check

HTML = {"Content-Type": "text/html"}
PAGE = "<html><head><title>Shop</title></head><body><h1>Shop</h1><p>Results for {}</p><ul><li>one</li><li>two</li></ul></body></html>"
LOGIN = "<html><body><h1>Sign in</h1><form method=post><input name=u><input type=password name=p></form></body></html>"


def vulnerable(r):
    return 200, HTML, PAGE.format(r.query.get("q", ""))


def fixed(r):
    return 200, HTML, PAGE.format(html.escape(r.query.get("q", "")))


class Switch:
    """A lab whose /search page can be replaced between the scan and the verification."""

    def __init__(self, page=vulnerable, **routes):
        self.page = page
        self.lab = Lab({"/search": lambda r: self.page(r), **routes})
        self.url = self.lab.url("/search?q=shoe&page=1")

    def scan(self, s, check="xss.reflected", req=None):
        report = Scanner(s, ScanOptions(checks=(check,), passive=False, workers=1)).run([req or self.url])
        assert report.findings, report
        return report


def tool_run(s, doc, **kw):
    return tool.run(s, coerce_params(tool, {"content": doc if isinstance(doc, str) else json.dumps(doc), **kw}))


# ── capsules ─────────────────────────────────────────────────────────────────

def test_capsule_holds_the_original_request_and_survives_json():
    sw = Switch()
    with sw.lab.session() as s:
        report = sw.scan(s)
        cap = capsule(report.findings[0])
        saved = json.loads(json.dumps(report.to_dict()))
    assert cap["request"]["url"] == sw.url and cap["request"]["method"] == "GET"
    assert cap["point"] == {"kind": "query", "name": "q", "index": 0} and cap["scope"] == "point"
    assert cap["baseline"]["status"] == 200 and cap["evidence"] and cap["at"].endswith("Z") and cap["needs"] == []
    assert cap["sha256"] == digest(cap) and check_capsule(json.loads(json.dumps(cap))) == cap
    assert capsule(saved["findings"][0]) == cap
    assert capsule(saved["findings"][0], identity_labels=["b", "a"])["identities"] == ["a", "b"]


def test_credentials_are_never_stored_only_named():
    sw = Switch()
    req = Req(sw.url, headers={"Cookie": "sid=TOPSECRET1", "X-Trace": "a", "X-Session-Key": "TOPSECRET2"})
    with sw.lab.session(headers={"Authorization": "Bearer TOPSECRET3"}) as s:
        report = sw.scan(s, req=req)
        cap = capsule(report.findings[0])
    assert "TOPSECRET" not in json.dumps(cap) and "TOPSECRET" not in json.dumps(report.findings[0].origin)
    assert cap["needs"] == ["authorization", "cookie", "x-session-key"] and ["X-Trace", "a"] in cap["request"]["headers"]


@pytest.mark.parametrize("req, where", [
    (Req("http://h.test/a?q=1&access_token=TOPSECRET1"), ["url"]),
    (Req("http://h.test/a", "POST", (), "user=x&password=TOPSECRET1"), ["body"]),
    (Req("http://h.test/a", "POST", {"Content-Type": "application/json"}, '{"u":"x","pwd":"TOPSECRET1"}'), ["body"]),
    (Req("http://h.test/a", "POST", {"Content-Type": "text/plain"}, "x" * 70_000), ["body"]),
    (Req("http://h.test/a?q=1#frag"), []),
    (Req("http://h.test"), []),
])
def test_secrets_in_url_or_body_are_left_out_and_said(req, where):
    got = proof.record("request", req)["request"]
    assert got["omitted"] == where and "TOPSECRET" not in json.dumps(got) and len(got["body"]) < 1000


def test_duplicate_names_keep_their_position():
    sw = Switch(lambda r: (200, HTML, PAGE.format((r.query_all.get("q") or ["", ""])[-1])))
    with sw.lab.session() as s:
        found = sw.scan(s, req=sw.lab.url("/search?q=a&q=b")).findings
        cap = capsule(found[0])
        assert cap["point"]["index"] == 1 and verify(s, cap).verdict == "reproduced"
        cap["point"]["index"], cap["sha256"] = 0, ""
        cap["sha256"] = digest(cap)
        assert verify(s, cap).verdict == "not_reproduced"


def test_finding_without_the_original_request():
    f = Finding("xss.reflected", "t", "high", "firm", "http://h.test/s?q=x", "e", param="q", point="query")
    with pytest.raises(ValueError, match="original request"):
        capsule(f)
    cap = capsule(f, request=Req("http://h.test/s?q=x", headers={"Cookie": "a=b"}))
    assert cap["scope"] == "point" and cap["needs"] == ["cookie"] and cap["baseline"] is None
    with pytest.raises(ValueError, match="no input"):
        capsule(f, request=Req("http://h.test/s?z=x"))
    for junk in (None, [], {}, {"check_id": 3}, {"check_id": "x", "origin": []}):
        with pytest.raises(ValueError):
            capsule(junk)


def test_recording_never_costs_a_finding():
    assert proof.record("point", None) == {} and proof.record("request", object()) == {}


# ── verdicts ─────────────────────────────────────────────────────────────────

def test_reproduced_while_the_flaw_is_there():
    sw = Switch()
    with sw.lab.session() as s:
        cap = capsule(sw.scan(s).findings[0])
        sent = s.client.sent
        v = verify(s, cap, rounds=3)
        assert v.verdict == "reproduced" and len(v.rounds) == 3 and v.requests == s.client.sent - sent
    assert v.finding.detail["verified"]["rounds"] == 3 and v.finding.confidence == "confirmed"
    assert all(r["level"] == "confirmed" and r["request"] and r["response"]["status"] == 200 for r in v.rounds)
    assert len({r["request"]["url"] for r in v.rounds}) == 3          # fresh markers every round
    assert {h.query["page"] for h in sw.lab.hits[sent:]} == {"1"}     # only the named point was touched
    json.dumps(v.to_dict())


def test_not_reproduced_after_the_fix():
    sw = Switch()
    with sw.lab.session() as s:
        cap = capsule(sw.scan(s).findings[0])
        sw.page = fixed
        v = verify(s, cap)
    assert v.verdict == "not_reproduced" and len(v.rounds) == 2 and v.finding is None and "as it did before" in v.reason


def after(n, then, first=vulnerable):
    count = [0]

    def page(r):
        count[0] += 1
        return (first if count[0] <= n else then)(r)
    return page


NOT_DECIDABLE = {
    "login page": (lambda r: (200, HTML, LOGIN), "login page"),
    "login redirect": (lambda r: (302, {"Location": "/login?next=/search"}, ""), "login page"),
    "refused": (lambda r: (403, HTML, "no"), "200 -> 403"),
    "gone": (lambda r: (404, HTML, "no"), "200 -> 404"),
    "rate limit": (lambda r: (503, HTML, "busy"), "503"),
    "server error": (lambda r: (500, HTML, "oops"), "200 -> 500"),
    "other type": (lambda r: (200, {"Content-Type": "application/json"}, "{}"), "type text/html"),
    "other page, same status": (lambda r: (200, HTML, "<html><title>Just a moment</title><p>Checking</p></html>"), "not the one it was"),
    "probes filtered": (lambda r: (403, HTML, "blocked") if r.query["q"] != "shoe" else fixed(r), "refused (1 x 403)"),
    "blocked half way": (after(4, lambda r: (403, HTML, "blocked"), fixed), "stopped answering normally"),
    "session ends half way": (after(4, lambda r: (200, HTML, LOGIN), fixed), "stopped answering normally"),
}


@pytest.mark.parametrize("name", NOT_DECIDABLE)
def test_an_obstacle_is_never_called_fixed(name):
    page, why = NOT_DECIDABLE[name]
    sw = Switch()
    with sw.lab.session() as s:
        cap = capsule(sw.scan(s).findings[0])
        sw.page = page
        v = verify(s, cap)
    assert v.verdict == "cannot_confirm" and why in v.reason, v


def test_unreachable_host():
    sw = Switch()
    with sw.lab.session() as s:
        cap = capsule(sw.scan(s).findings[0])
        sw.lab.close()
        v = verify(s, cap)
        sw.lab.close = lambda: None
    assert v.verdict == "cannot_confirm" and "no answer" in v.reason


def test_some_rounds_only_is_flaky():
    for first, then in ((vulnerable, fixed), (fixed, vulnerable)):
        sw = Switch()
        with sw.lab.session() as s:
            cap = capsule(sw.scan(s).findings[0])
            used = verify(s, cap, rounds=1).requests if first is vulnerable else 4
            sw.page = after(used, then, first)
            v = verify(s, cap, rounds=2)
        assert v.verdict == "cannot_confirm" and "flaky: shown in 1 of 2" in v.reason, v


def test_missing_session_and_host_that_does_not_get_it():
    sw = Switch(lambda r: vulnerable(r) if r.cookies.get("sid") == "s1" else (200, HTML, LOGIN))
    with sw.lab.session(headers={"Cookie": "sid=s1"}) as s:
        cap = capsule(sw.scan(s).findings[0])
        assert verify(s, cap).verdict == "reproduced"
        sent, own = s.client.sent, s.client.headers
        s.client.headers = ()
        assert "missing session: give your own cookie" in verify(s, cap).reason
        s.client.headers = own
        s.client.bind_credentials(hosts=["other.test"])
        assert "not sent to this host" in verify(s, cap).reason
        assert s.client.sent == sent


def reseal(cap, **changes):
    out = {**copy.deepcopy(cap), **changes}
    out["sha256"] = digest(out)
    return out


def test_missing_account_scope_and_risk_send_nothing():
    sw = Switch()
    with sw.lab.session() as s:
        cap = capsule(sw.scan(s).findings[0])
        sent, r = s.client.sent, cap["request"]
        cases = {
            "test account: b": reseal(cap, identities=["b"]),
            "outside the engagement scope": reseal(cap, request={**r, "url": "http://192.0.2.1/search?q=shoe"}),
            "may change data": reseal(cap, request={**r, "method": "DELETE"}),
            "may change data ": reseal(cap, request={**r, "headers": [["X-HTTP-Method-Override", "DELETE"]]}),
            "intrusive": reseal(cap, check_id="sqli.time"),
            "unknown check": reseal(cap, check_id="authz.bola"),
            "works differently": reseal(cap, check_id="exposure.files"),
            "out-of-band": reseal(cap, check_id="ssrf.oob"),
            "checksum": {**cap, "check_id": "sqli.error"},
        }
        for why, c in cases.items():
            v = verify(s, c)
            assert v.verdict == "cannot_confirm" and why.strip() in v.reason, (why, v)
        assert s.client.sent == sent
        for bad in (0, 6, True, "2"):
            with pytest.raises(ValueError):
                verify(s, cap, rounds=bad)


def test_request_with_a_secret_needs_the_original():
    def page(r):
        return vulnerable(r) if r.query.get("token") == "T0PSECRET99" else (403, HTML, "no")
    sw = Switch(page)
    full = Req(sw.lab.url("/search?q=shoe&token=T0PSECRET99"))
    with sw.lab.session() as s:
        report = sw.scan(s, req=full)
        cap = capsule(report.findings[0])
        assert "T0PSECRET99" not in json.dumps(cap)
        assert "give the original request" in verify(s, cap).reason
        assert verify(s, cap, request=full.with_(url=sw.url)).reason == proof.OTHER_REQUEST
        assert verify(s, cap, request=full).verdict == "reproduced"
        got = tool_run(s, {"capsules": [cap]}, requests=f"{sw.url}\n{full.url}")
    assert got.data["summary"]["reproduced"] == 1


# ── other scopes and kinds of check, with a stand-in check ───────────────────

def fake_check(monkeypatch, run, scope="request", cid="t.fake", **info):
    cls = type("Fake", (Check,), {"info": CheckInfo(cid, "Fake", scope=scope, **info), f"run_{scope}": run})
    check, real = cls(), registry.load()
    monkeypatch.setattr(registry, "load", lambda: {**real, cid: check})
    return check


def marked(self, ctx, target, *rest):
    req = Req(target) if isinstance(target, str) else target
    resp = ctx.send(req.with_header("X-Probe", "1"))
    if "BAD" in resp.body:
        yield self.finding(url=req.url, evidence="BAD", confidence=self.level, request=req, response=resp)


def test_host_check_and_tentative_level(monkeypatch):
    for level, verdict in (("firm", "reproduced"), ("tentative", "cannot_confirm")):
        check = fake_check(monkeypatch, marked, scope="host")
        check.level = level
        state = {"body": "BAD"}
        lab = Lab({"/": lambda r: (200, HTML, state["body"])})
        with lab.session() as s:
            cap = capsule(run_check(s, check, Req(lab.url("/x")))[0])
            assert cap["scope"] == "host" and cap["point"] is None and cap["request"]["url"] == lab.url("/")
            assert verify(s, cap).verdict == verdict
            state["body"] = "good"
            assert verify(s, cap).verdict == "not_reproduced"


def test_real_host_check_exposed_file():
    state = {"on": True}
    env = "APP_KEY=base64:abcdefghijklmnop\nDB_HOST=127.0.0.1\nDB_PASSWORD=hunter22\nAPP_ENV=production\n"
    lab = Lab({"/": lambda r: (200, HTML, "<h1>home</h1>"),
               "/.env": lambda r: (200, {"Content-Type": "text/plain"}, env) if state["on"] else (403, HTML, "no")})
    with lab.session() as s:
        found = Scanner(s, ScanOptions(checks=("exposure.files",), passive=False)).run([lab.url("/")]).findings
        cap = capsule(next(f for f in found if f.url.endswith("/.env")))
        assert "hunter22" not in json.dumps(cap)
        v = verify(s, cap, rounds=1)
        # Only this path is asked for, not the whole list again.
        assert v.verdict == "reproduced" and v.requests <= 10
        state["on"] = False
        v = verify(s, cap, rounds=1)
        assert v.verdict == "not_reproduced" and v.requests <= 10


def test_host_check_whose_finding_is_not_in_the_list_of_paths():
    """A source map is found through the scripts of the home page, a debug page through an address nobody has."""
    source_map = json.dumps({"version": 3, "sources": ["webpack:///src/app.js"], "sourcesContent": ["let a = 1"], "mappings": "AAAA"})
    lab = Lab({"/": lambda r: (200, HTML, "<h1>home</h1><script src='/static/app.js'></script>"),
               "/static/app.js": lambda r: (200, {"Content-Type": "text/javascript"}, "let a=1"),
               "/static/app.js.map": lambda r: (200, {"Content-Type": "application/json"}, source_map)},
              lambda r: (404, HTML, "<h1>Page not found</h1><p>You're seeing this error because you have <code>DEBUG = True</code></p>"))
    with lab.session() as s:
        found = Scanner(s, ScanOptions(checks=("exposure.files",), passive=False)).run([lab.url("/")]).findings
        assert sorted(urlsplit(f.url).path for f in found) == ["/", "/static/app.js.map"]
        for f in found:
            v = verify(s, capsule(f), rounds=1)
            assert v.verdict == "reproduced" and v.requests <= 15, v


def test_check_that_remembers_what_it_handled_runs_every_round(monkeypatch):
    def once(self, ctx, req, baseline):
        if ctx.client not in self.seen and "fake" not in ctx.__dict__:
            self.seen[ctx.client] = ctx.__dict__["fake"] = True
            yield from marked(self, ctx, req)
    from weakref import WeakKeyDictionary
    check = fake_check(monkeypatch, once)
    check.seen, check.level = WeakKeyDictionary(), "firm"
    lab = Lab({"/": lambda r: (200, HTML, "BAD")})
    with lab.session() as s:
        cap = capsule(run_check(s, check, Req(lab.url("/")))[0])
        assert verify(s, cap, rounds=3).verdict == "reproduced"


def test_silence_with_a_reason_is_not_a_fix(monkeypatch):
    lab = Lab({"/": lambda r: (200, HTML, "BAD")})
    state = {"do": "find"}

    def run(self, ctx, req, baseline):
        if state["do"] == "find":
            yield self.finding(url=req.url, evidence="e", confidence="firm", request=req, param="a", point_kind="query")
        elif state["do"] == "elsewhere":
            yield self.finding(url=req.url, evidence="e", confidence="firm", request=req, param="b", point_kind="query")
        elif state["do"] == "other url":
            yield self.finding(url=req.url + "other.js", evidence="e", confidence="firm", request=req, param="a", point_kind="query")
        elif state["do"] == "log":
            ctx.log("t.fake: not available here")
        elif state["do"] == "crash":
            raise RuntimeError("boom")
        elif state["do"] == "greedy":
            while True:
                ctx.send(req)
    check = fake_check(monkeypatch, run)
    with lab.session(allow=("safe", "intrusive")) as s:
        cap = capsule(run_check(s, check, Req(lab.url("/")))[0])
        assert verify(s, cap).verdict == "reproduced"
        for do, why in (("log", "could not decide"), ("crash", "the check failed: RuntimeError"), ("elsewhere", "another input"),
                        ("other url", "another input"),
                        ("greedy", "more than 150 requests")):
            state["do"] = do
            v = verify(s, cap)
            assert v.verdict == "cannot_confirm" and why in v.reason and v.requests <= proof.MAX_ROUND, v
        state["do"] = "silent"
        assert verify(s, cap).verdict == "not_reproduced"
        s.allow_risk = ("safe",)
        assert "was allowed intrusive" in verify(s, cap).reason


def test_refusal_is_the_fix_for_access_checks(monkeypatch):
    def run(self, ctx, req, baseline):
        if ctx.send(req.with_header("X-Original-URL", "/")).status == 200:
            yield self.finding(url=req.url, evidence="e", confidence="firm", request=req)
    check = fake_check(monkeypatch, run, cid="access.fake")
    state = {"open": True}
    lab = Lab({"/admin": lambda r: (200 if state["open"] and "x-original-url" in r.headers else 403, HTML, "page")})
    with lab.session() as s:
        cap = capsule(run_check(s, check, Req(lab.url("/admin")))[0])
        assert cap["baseline"]["status"] == 403 and verify(s, cap).verdict == "reproduced"
        state["open"] = False
        assert verify(s, cap).verdict == "not_reproduced"


def test_blind_check_needs_a_callback(monkeypatch):
    class Recorder(Oob):
        answers = True

        def poll(self):
            return [Interaction(t, "http") for t in self.handles] if self.answers else []
    monkeypatch.setattr(proof, "OOB_WAIT", 0.02)

    def run(self, ctx, point, baseline):
        handle = ctx.oob.new()
        req = point.build(handle.url)
        handle.finding = self.finding(url=req.url, point=point, request=req, evidence="contacted", confidence="tentative")
        ctx.send(req)
        return ()
    check = fake_check(monkeypatch, run, scope="point", needs_oob=True)
    sw = Switch()
    with sw.lab.session(oob=Recorder("oob.test")) as s:
        assert run_check(s, check, Req(sw.url), name="q") == []
        cap = capsule(next(iter(s.oob.handles.values())).finding)
        v = verify(s, cap)
        assert v.verdict == "reproduced" and v.finding.detail["interactions"]
        s.oob.answers = False
        assert "no callback" in verify(s, cap).reason


def test_budget_and_stop_pass_through():
    sw = Switch()
    with sw.lab.session() as s:
        doc = sw.scan(s).to_dict()
        s.client.max_requests = s.client.sent + 3
        with pytest.raises(StopScan, match="budget"):
            tool_run(s, doc)
        got = s.stopped_result("budget")
        assert got.data["summary"]["not_run"] == 1 and got.data["verdicts"] == []
        s.client.max_requests = 5000
        s.client.stop.set()
        with pytest.raises(StopScan):
            tool_run(s, doc)


# ── the tool ─────────────────────────────────────────────────────────────────

def test_tool_reads_scan_job_and_capsules():
    sw = Switch()
    with sw.lab.session() as s:
        scan = sw.scan(s).to_dict()
        sent = s.client.sent
        made = tool_run(s, scan, make=True)
        assert s.client.sent == sent and len(made.data["capsules"]) == 1 and "nothing sent" in made.lines[0]
        cap = made.data["capsules"][0]
        for doc in (scan, {"job_id": "1", "result": scan}, made.to_dict(), made.data, [cap, cap], cap):
            got = tool_run(s, doc, rounds=1)
            assert got.data["summary"] == {"reproduced": 1, "not_reproduced": 0, "cannot_confirm": 0, "not_run": 0}
            assert [f.check_id for f in got.findings] == ["xss.reflected"]
        assert got.lines[0].startswith("reproduced") and "1 reproduced" in got.lines[-1]
        json.dumps(got.to_dict())


def test_tool_filters_and_refuses_per_item():
    sw = Switch()
    with sw.lab.session() as s:
        cap = capsule(sw.scan(s).findings[0])
        away = reseal(cap, request={**cap["request"], "url": "http://192.0.2.1/?q=1"})
        doc = [away, cap, {"check_id": "authz.bola", "severity": "high"}, "x", {**cap, "url": "changed"}]
        got = tool_run(s, doc, rounds=1)
        assert got.data["summary"] == {"reproduced": 1, "not_reproduced": 0, "cannot_confirm": 4, "not_run": 0}
        assert tool_run(s, doc, ids=["authz.bola"]).data["summary"]["cannot_confirm"] == 1
        low = reseal(cap, severity="low")
        assert tool_run(s, [low], min_severity="high").data["verdicts"] == []
        for bad in ({"rounds": 0}, {"rounds": 9}, {"min_severity": "huge"}):
            with pytest.raises(ValueError):
                tool_run(s, [cap], **bad)
        with pytest.raises(ValueError, match="required"):
            tool.run(s, coerce_params(tool, {}))


def test_the_file_never_names_hosts_for_the_session():
    doc = {"log": {"entries": [{"request": {"method": "GET", "url": "https://evil.example.com/", "headers": []}}]}, "findings": []}
    assert named_targets(tool, coerce_params(tool, {"content": json.dumps(doc), "requests": "https://evil.example.com/"})) == ([], [])


# ── hostile files ────────────────────────────────────────────────────────────

def test_hostile_capsules_are_refused_without_a_request():
    sent = []
    client = Client(lambda d: sent.append(d) or {"ok": True, "status": 200}, allows_url=lambda u: True)
    s = Session(client, None, allow_risk=("safe", "intrusive", "state_changing"))
    f = Finding("xss.reflected", "t", "high", "firm", "http://h.test/s?q=x", "e", param="q", point="query")
    cap = capsule(f, request=Req("http://h.test/s?q=x"))
    r = cap["request"]
    bad = [
        {"request": {**r, "headers": [["Cookie", "a=b"]]}}, {"request": {**r, "headers": [["Host", "other"]]}},
        {"request": {**r, "headers": [["A", "b\r\nC: d"]]}}, {"request": {**r, "headers": [["A"]]}}, {"request": {**r, "headers": {}}},
        {"request": {**r, "url": "file:///etc/passwd"}}, {"request": {**r, "url": "http://u:p@h.test/"}},
        {"request": {**r, "url": "http://h.test/\r\nX: y"}}, {"request": {**r, "url": "http://[::1"}}, {"request": {**r, "url": 7}},
        {"request": {**r, "url": "http://h.test:99999/"}},
        {"request": {**r, "method": "GET / HTTP/1.1\r\n"}}, {"request": {**r, "body": "x" * 100_000}}, {"request": None},
        {"point": None}, {"point": {"kind": "query", "name": "q", "index": True}}, {"point": {"kind": "query", "name": "q", "index": -1}},
        {"baseline": {"status": "200"}}, {"baseline": []}, {"scope": "world"}, {"scope": []}, {"severity": {}}, {"needs": "cookie"},
        {"needs": [1]}, {"identities": None}, {"capsule": 2}, {"capsule": True}, {"check_id": ["x"]}, {"evidence": "x" * 500_000},
    ]
    for change in bad:
        try:
            doc = reseal(cap, **change)
        except ValueError:
            doc = {**cap, **change}
        assert verify(s, doc).verdict == "cannot_confirm", change
        got = tool_run(s, [doc])
        assert got.data["summary"]["cannot_confirm"] == 1 and not got.findings
    for odd in (None, 1, "x", [], {"capsule": 1}, {**cap, "sha256": None}):
        assert verify(s, odd).verdict == "cannot_confirm"
    gone = reseal(cap, point={"kind": "query", "name": "zzz", "index": 0})
    assert "no longer has this insertion point" in verify(s, gone).reason
    assert all(d["url"] == "http://h.test/s?q=x" for d in sent)       # only the baseline of the last one


def test_hostile_files_are_bounded():
    for text in ("", "x", "1", "{}", '{"findings": 3}', '{"capsules": {}}', "[" * 100_000, '{"a":' * 50_000, '"' + "x" * 10 + '"'):
        with pytest.raises(ValueError):
            load(text)
    started = time.monotonic()
    nested: list = []
    for _ in range(400):
        nested = [nested]
    items, left = load(json.dumps([{"check_id": "x", "origin": {"request": nested}}] * 2000))
    assert len(items) == proof.MAX_ITEMS and left == 1500 and all(i.error for i in items)
    items, _ = load(json.dumps({"findings": [{"check_id": "x", "title": "a" * 1_000_000, "origin": {"scope": "request"}}]}))
    assert items[0].error and time.monotonic() - started < 5


# ── every kind of check at once ──────────────────────────────────────────────

def test_whole_application_before_and_after_the_fix():
    from .test_benchmark import EXPECTED, SEEDS, app
    lab, repaired = app(True), app(False)
    repaired.close()
    with lab.session(headers={"Cookie": "session=alice"}) as s:
        scan = Scanner(s, ScanOptions(workers=8, passive=False)).run([Req(lab.url(p)) for p in SEEDS]).to_dict()
        before = tool_run(s, scan)
        lab.routes = repaired.routes
        later = tool_run(s, scan)
    assert "hunter22222" not in json.dumps([scan, before.to_dict()]) and "alice" not in json.dumps(before.data)
    assert len(scan["findings"]) == len(EXPECTED) == before.data["summary"]["reproduced"], before.lines
    assert later.data["summary"]["reproduced"] == 0 and later.data["summary"]["not_reproduced"] == len(EXPECTED), later.lines
